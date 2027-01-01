// SPDX-License-Identifier: RPL-1.5
//
// Unless explicitly acquired and licensed from Licensor under another license, the contents of
// this file are subject to the Reciprocal Public License ("RPL") Version 1.5, or subsequent
// versions as allowed by the RPL, and You may not copy or use this file in either source code
// or executable form, except in compliance with the terms and conditions of the RPL.
//
// All software distributed under the RPL is provided strictly on an "AS IS" basis, WITHOUT
// WARRANTY OF ANY KIND, EITHER EXPRESS OR IMPLIED, AND LICENSOR HEREBY DISCLAIMS ALL SUCH
// WARRANTIES, INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
// PARTICULAR PURPOSE, QUIET ENJOYMENT, OR NON-INFRINGEMENT. See the RPL for specific language
// governing rights and limitations under the RPL.

extern crate csv;

use chrono::{DateTime, Duration, TimeZone, Utc};
use compact_str::CompactString;
use hashbrown::HashMap;
use itertools::Itertools;
use nested::Nested;
use num_format::{Locale, ToFormattedString};
use serde_json::Value;
use std::cell::LazyCell;
use std::collections::HashSet;
use std::default::Default;
use std::fmt::Write;
use std::path::Path;
use std::sync::Arc;
use termcolor::{BufferWriter, Color, ColorChoice};
use tokio::{runtime::Runtime, spawn, task::JoinHandle};
use yaml_rust2::Yaml;

use crate::detections::configs::Action;
use crate::detections::field_data_map::FieldDataMapKey;
use crate::detections::message::{AlertMessage, DetectInfo, TAGS_CONFIG};
use crate::detections::rule::correlation_parser::parse_correlation_rules;
use crate::detections::rule::count::{AggRecordTimeInfo, get_sec_timeframe};
use crate::detections::rule::{
    self, AggResult, CorrelationType, RuleGate, RuleNode, extract_rule_gate,
};
use crate::detections::utils::{
    check_header_timestamp, create_recordinfos, format_time, get_writable_color, write_color_buffer,
};
use crate::detections::utils::{get_serde_number_to_string, make_ascii_titlecase};
use crate::filter;
use crate::level::LEVEL;
use crate::options::htmlreport;
use crate::options::pivot::insert_pivot_keyword;
use crate::options::profile::Profile::{
    self, Channel, Computer, EventID, EvtxFile, HeaderTimestamp, Level, MitreTactics, MitreTags,
    OtherTags, Provider, RecordID, RecoveredRecord, RenderedMessage, RuleAuthor, RuleCreationDate,
    RuleFile, RuleID, RuleModifiedDate, RuleTitle, SrcASN, SrcCity, SrcCountry, Status, TgtASN,
    TgtCity, TgtCountry, Timestamp, TimestampGap, TimestampMatch,
};
use crate::yaml::ParseYaml;

use super::configs::{EventKeyAliasConfig, StoredStatic};
use super::message;

/// Original times for a single EVTX record. These can be more precise than
/// the event fields serialized for filtering, rule matching and sorting.
#[derive(Clone, Copy, Debug)]
pub struct RecordTimestamps {
    pub header: DateTime<Utc>,
    pub event: DateTime<Utc>,
}

/// Struct to hold information for one record of an event file.
#[derive(Clone, Debug)]
pub struct EvtxRecordInfo {
    pub evtx_filepath: String, // File path of the event file, used when outputting logs.
    pub record: Value,         // Data for one record serialized in JSON format.
    pub data_string: String,   // Data within one record converted to a string.
    pub key_to_value: HashMap<String, String>, // Map of hierarchical keys joined by "." and their values.
    pub recovered_record: bool,                // Whether the record was recovered.
    pub timestamps: Option<RecordTimestamps>,
}

impl EvtxRecordInfo {
    pub fn get_value(&self, key: &str) -> Option<&String> {
        self.key_to_value.get(key)
    }
}

struct ChannelBucket {
    all_slice: usize,
    by_event_id: HashMap<CompactString, usize>,
}

struct BatchIndex {
    slices: Vec<Vec<usize>>,
    by_channel: HashMap<CompactString, ChannelBucket>,
    by_event_id: HashMap<CompactString, usize>,
}

#[derive(Clone, Debug)]
enum CandidateRecords {
    None,
    All,
    SingleSlice(usize),
    Merged(Vec<usize>),
}

enum SliceCollector {
    Empty,
    One(usize),
    Many(Vec<usize>),
}

impl SliceCollector {
    fn push(&mut self, slice_id: usize) {
        match self {
            SliceCollector::Empty => *self = SliceCollector::One(slice_id),
            SliceCollector::One(prev) => {
                let first = *prev;
                *self = SliceCollector::Many(vec![first, slice_id]);
            }
            SliceCollector::Many(ids) => ids.push(slice_id),
        }
    }

    fn finish(self, slices: &[Vec<usize>]) -> CandidateRecords {
        match self {
            SliceCollector::Empty => CandidateRecords::None,
            SliceCollector::One(id) => CandidateRecords::SingleSlice(id),
            SliceCollector::Many(ids) => {
                let cap: usize = ids.iter().map(|&id| slices[id].len()).sum();
                let mut merged = Vec::with_capacity(cap);
                for id in ids {
                    merged.extend_from_slice(&slices[id]);
                }
                // Slices may come from multiple EventIDs within the same batch; restore strict
                // ascending batch record order and remove duplicates (if a rule gate lists duplicates).
                merged.sort_unstable();
                merged.dedup();
                CandidateRecords::Merged(merged)
            }
        }
    }
}

fn append_slice_index(
    slices: &mut Vec<Vec<usize>>,
    map: &mut HashMap<CompactString, usize>,
    key_lower: &str,
    record_idx: usize,
) {
    if let Some(&slice_idx) = map.get(key_lower) {
        slices[slice_idx].push(record_idx);
    } else {
        let slice_idx = slices.len();
        slices.push(vec![record_idx]);
        map.insert(CompactString::from(key_lower), slice_idx);
    }
}

impl BatchIndex {
    fn build(records: &[EvtxRecordInfo], build_event_id_index: bool) -> Self {
        let mut slices: Vec<Vec<usize>> = Vec::new();
        let mut by_channel: HashMap<CompactString, ChannelBucket> = HashMap::new();
        let mut by_event_id: HashMap<CompactString, usize> = HashMap::new();

        let mut ch_buf = String::with_capacity(64);
        let mut eid_buf = String::with_capacity(16);

        for (idx, rec) in records.iter().enumerate() {
            let has_eid = if let Some(eid_raw) = rec.get_value("EventID") {
                rule::fold_key_into(eid_raw, &mut eid_buf);
                true
            } else {
                false
            };

            if let Some(ch_raw) = rec.get_value("Channel") {
                rule::fold_key_into(ch_raw, &mut ch_buf);
                if let Some(bucket) = by_channel.get_mut(ch_buf.as_str()) {
                    slices[bucket.all_slice].push(idx);
                    if has_eid {
                        append_slice_index(
                            &mut slices,
                            &mut bucket.by_event_id,
                            eid_buf.as_str(),
                            idx,
                        );
                    }
                } else {
                    let all_slice = slices.len();
                    slices.push(vec![idx]);
                    let mut bucket_eids = HashMap::new();
                    if has_eid {
                        append_slice_index(&mut slices, &mut bucket_eids, eid_buf.as_str(), idx);
                    }
                    by_channel.insert(
                        CompactString::from(ch_buf.as_str()),
                        ChannelBucket {
                            all_slice,
                            by_event_id: bucket_eids,
                        },
                    );
                }
            }

            if build_event_id_index && has_eid {
                append_slice_index(&mut slices, &mut by_event_id, eid_buf.as_str(), idx);
            }
        }

        BatchIndex {
            slices,
            by_channel,
            by_event_id,
        }
    }

    fn candidates_for(&self, gate: &RuleGate) -> CandidateRecords {
        match gate {
            RuleGate::Never => CandidateRecords::None,
            RuleGate::All => CandidateRecords::All,
            RuleGate::ChannelOnly(channels) => {
                let mut collector = SliceCollector::Empty;
                for ch in channels {
                    if let Some(bucket) = self.by_channel.get(ch.as_str()) {
                        collector.push(bucket.all_slice);
                    }
                }
                collector.finish(&self.slices)
            }
            RuleGate::EventIdOnly(event_ids) => {
                let mut collector = SliceCollector::Empty;
                for eid in event_ids {
                    if let Some(&slice_id) = self.by_event_id.get(eid.as_str()) {
                        collector.push(slice_id);
                    }
                }
                collector.finish(&self.slices)
            }
            RuleGate::ChannelAndEventId {
                channels,
                event_ids,
            } => {
                let mut collector = SliceCollector::Empty;
                for ch in channels {
                    if let Some(bucket) = self.by_channel.get(ch.as_str()) {
                        for eid in event_ids {
                            if let Some(&slice_id) = bucket.by_event_id.get(eid.as_str()) {
                                collector.push(slice_id);
                            }
                        }
                    }
                }
                collector.finish(&self.slices)
            }
        }
    }
}

enum RuleExecution {
    Skipped(Box<RuleNode>),
    Spawned(JoinHandle<(RuleNode, Vec<DetectInfo>)>),
}

/// Converts a temporal correlation's timespan in seconds to a `Duration`. A timespan beyond
/// chrono's range (about 292 million years) is clamped instead of panicking.
fn timespan_duration(seconds: i64) -> Duration {
    Duration::try_seconds(seconds).unwrap_or(if seconds < 0 {
        Duration::MIN
    } else {
        Duration::MAX
    })
}

/// Holds all loaded detection rules and runs them against event records.
#[derive(Debug)]
pub struct Detection {
    rules: Vec<RuleNode>,
    rule_gates: Vec<RuleGate>,
    has_event_id_only_gates: bool,
}

impl Detection {
    pub fn new(rule_nodes: Vec<RuleNode>) -> Detection {
        let mut has_event_id_only_gates = false;
        let rule_gates = rule_nodes
            .iter()
            .map(|rule| {
                let gate = extract_rule_gate(rule);
                if matches!(gate, RuleGate::EventIdOnly(_)) {
                    has_event_id_only_gates = true;
                }
                gate
            })
            .collect();
        Detection {
            rules: rule_nodes,
            rule_gates,
            has_event_id_only_gates,
        }
    }

    pub fn start(
        self,
        runtime: &Runtime,
        records: Vec<EvtxRecordInfo>,
        stored_static: Arc<StoredStatic>,
    ) -> (Self, Vec<DetectInfo>) {
        runtime.block_on(self.execute_rules(records, stored_static))
    }

    /// Parses the rule files under the given path and returns the successfully initialized rules,
    /// after applying the level/status/ID filters and resolving correlation rules.
    pub fn parse_rule_files(
        min_level: &str,
        target_level: &str,
        rulespath: &Path,
        exclude_ids: &filter::RuleExclude,
        stored_static: &StoredStatic,
        html_reporter: &mut htmlreport::HtmlReporter,
    ) -> Vec<RuleNode> {
        // Execute rule file parsing.
        let mut rulefile_loader = ParseYaml::new(stored_static);
        let result_readdir = rulefile_loader.read_dir(
            rulespath,
            min_level,
            target_level,
            exclude_ids,
            stored_static,
        );
        if let Err(e) = result_readdir {
            let errmsg = format!("{}", e);
            if stored_static.verbose_flag {
                AlertMessage::alert(&errmsg).ok();
            }
            if !stored_static.quiet_errors_flag {
                stored_static
                    .error_log_stack
                    .lock()
                    .unwrap()
                    .push(format!("[ERROR] {errmsg}"));
            }
            return vec![];
        }
        let mut parse_error_count = rulefile_loader.error_rule_count;
        let return_if_success = |mut rule: RuleNode| {
            let err_msgs_result = rule.init(stored_static);
            if err_msgs_result.is_ok() {
                return Some(rule);
            }

            // Output an error if rule file parsing fails.
            err_msgs_result.err().iter().for_each(|err_msgs| {
                let errmsg_body =
                    format!("Failed to parse rule file. (FilePath : {})", rule.rule_path);
                if stored_static.verbose_flag {
                    AlertMessage::warn(&errmsg_body).ok();
                    err_msgs.iter().for_each(|err_msg| {
                        AlertMessage::warn(err_msg).ok();
                    });
                    crate::stdout::newline();
                }
                if !stored_static.quiet_errors_flag {
                    stored_static
                        .error_log_stack
                        .lock()
                        .unwrap()
                        .push(format!("[WARN] {errmsg_body}"));
                    err_msgs.iter().for_each(|err_msg| {
                        stored_static
                            .error_log_stack
                            .lock()
                            .unwrap()
                            .push(format!("[WARN] {err_msg}"));
                    });
                }
                parse_error_count += 1;
            });
            None
        };
        // Create a RuleNode from each loaded YAML document and keep only the rules that
        // initialize successfully.
        let mut ret = rulefile_loader
            .files
            .clone()
            .into_iter()
            .map(|rule_file_tuple| rule::create_rule(rule_file_tuple.0, rule_file_tuple.1))
            .filter_map(return_if_success)
            .collect();
        ret = parse_correlation_rules(ret, stored_static, &mut parse_error_count);
        if !(stored_static.logon_summary_flag
            || stored_static.search_flag
            || stored_static.metrics_flag
            || stored_static.computer_metrics_flag
            || stored_static.log_metrics_flag)
        {
            Detection::print_rule_load_info(
                &rulefile_loader,
                &parse_error_count,
                stored_static,
                html_reporter,
            );
        }
        ret
    }

    // Execute all rules against candidate event records admitted by each rule's AST log-source gate;
    // each active rule runs in its own async task.
    async fn execute_rules(
        mut self,
        records: Vec<EvtxRecordInfo>,
        stored_static: Arc<StoredStatic>,
    ) -> (Self, Vec<DetectInfo>) {
        let batch_index = Arc::new(BatchIndex::build(&records, self.has_event_id_only_gates));
        let records_arc = Arc::new(records);
        let rules = self.rules;
        let executions: Vec<RuleExecution> = rules
            .into_iter()
            .zip(&self.rule_gates)
            .map(|(rule, gate)| {
                let candidates = batch_index.candidates_for(gate);
                if matches!(candidates, CandidateRecords::None) {
                    return RuleExecution::Skipped(Box::new(rule));
                }
                let records_cloned = Arc::clone(&records_arc);
                let batch_cloned = Arc::clone(&batch_index);
                let stored_static_cloned = Arc::clone(&stored_static);
                RuleExecution::Spawned(spawn(async move {
                    Detection::execute_rule(
                        rule,
                        records_cloned,
                        batch_cloned,
                        candidates,
                        stored_static_cloned,
                    )
                }))
            })
            .collect();

        // Wait for all tasks to complete execution, preserving exact rule and record ordering.
        let mut rules = Vec::with_capacity(executions.len());
        let mut all_log_records = vec![];
        for exec in executions {
            match exec {
                RuleExecution::Skipped(ret_rule) => rules.push(*ret_rule),
                RuleExecution::Spawned(handle) => {
                    let (ret_rule, log_records) = handle.await.unwrap();
                    rules.push(ret_rule);
                    for log_record in log_records {
                        all_log_records.push(log_record);
                    }
                }
            }
        }

        // Ownership is returned to self.rules after moving items into spawned/skipped tasks.
        self.rules = rules;

        (self, all_log_records)
    }

    /// Creates the detection messages for rules with an aggregation condition
    /// (count() rules and correlation rules). Must run after all records have been processed.
    pub fn add_aggcondition_msgs(
        self,
        runtime: &Runtime,
        stored_static: &StoredStatic,
    ) -> Vec<DetectInfo> {
        runtime.block_on(self.add_aggcondition_msg(stored_static))
    }

    /// For each base event, find one match per participant in the same group and time window.
    fn detect_within_timeframe(
        ids: &[String],
        temporal_ref_all_results: &HashMap<String, Vec<AggResult>>,
        timeframe: Duration,
        temporal_ordered: bool,
    ) -> Vec<AggResult> {
        if timeframe < Duration::zero() {
            return Vec::new();
        }
        let Some((first, rest)) = ids.split_first() else {
            return Vec::new();
        };
        let Some(bases) = temporal_ref_all_results.get(first) else {
            return Vec::new();
        };
        let mut participants = Vec::with_capacity(rest.len());
        for id in rest {
            let Some(records) = temporal_ref_all_results.get(id) else {
                return Vec::new();
            };
            let mut groups: HashMap<&str, Vec<DateTime<Utc>>> = HashMap::new();
            for record in records {
                groups
                    .entry(&record.key)
                    .or_default()
                    .push(record.start_datetime);
            }
            for times in groups.values_mut() {
                times.sort_unstable();
            }
            participants.push(groups);
        }

        let mut matches = Vec::new();
        'base: for base in bases {
            let anchor = base.start_datetime;
            let mut floor = anchor;
            let mut candidates = Vec::new();
            for (participant, groups) in participants.iter().enumerate() {
                let Some(times) = groups.get(base.key.as_str()) else {
                    continue 'base;
                };
                let i = times.partition_point(|time| *time < floor);
                let after = times.get(i).copied().filter(|t| *t - anchor <= timeframe);
                if temporal_ordered {
                    let Some(time) = after else { continue 'base };
                    floor = time;
                } else {
                    // A shared window containing the base can always use the nearest event
                    // on either side of it. More distant events cannot improve that window.
                    let before = i
                        .checked_sub(1)
                        .map(|j| times[j])
                        .filter(|t| anchor - *t <= timeframe);
                    if before.is_none() && after.is_none() {
                        continue 'base;
                    }
                    candidates.extend(
                        before
                            .into_iter()
                            .chain(after)
                            .map(|t| (t, participant + 1)),
                    );
                }
            }
            if temporal_ordered || rest.len() <= 1 {
                matches.push(base.clone());
                continue;
            }
            // Candidates on opposite sides of the base must still fit in one timespan.
            candidates.push((anchor, 0));
            candidates.sort_unstable();
            let mut counts = vec![0usize; ids.len()];
            let (mut left, mut present) = (0, 0);
            for &(end, participant) in &candidates {
                if counts[participant] == 0 {
                    present += 1;
                }
                counts[participant] += 1;
                while end - candidates[left].0 > timeframe {
                    let old = candidates[left].1;
                    counts[old] -= 1;
                    if counts[old] == 0 {
                        present -= 1;
                    }
                    left += 1;
                }
                if present == ids.len() {
                    matches.push(base.clone());
                    break;
                }
            }
        }
        matches
    }

    async fn add_aggcondition_msg(&self, stored_static: &StoredStatic) -> Vec<DetectInfo> {
        let mut ret = vec![];
        let mut detected_temporal_refs: HashMap<String, Vec<AggResult>> = HashMap::new();
        // First pass: evaluate each rule's aggregation condition. Results of rules referenced by
        // a temporal correlation rule are stashed in detected_temporal_refs and are only output
        // directly when the referenced rule has generate: true.
        for rule in &self.rules {
            if !rule.has_agg_condition() {
                continue;
            }
            for value in rule.judge_satisfy_aggcondition(stored_static) {
                let mut output = true;
                if let CorrelationType::TemporalRef(generate, uuid) = &rule.correlation_type {
                    detected_temporal_refs
                        .entry(uuid.clone())
                        .or_insert_with(Vec::new)
                        .push(value.clone());
                    output = *generate;
                }
                if output {
                    ret.push(Detection::create_agg_log_record(rule, value, stored_static));
                }
            }
        }
        // Temporal correlation rules can only be evaluated after all individual rule evaluations
        // are complete, so loop through the rules again to evaluate them.
        for rule in self.rules.iter() {
            let (ref_ids, temporal_ordered) = match &rule.correlation_type {
                CorrelationType::Temporal(ref_ids) => (ref_ids, false),
                CorrelationType::TemporalOrdered(ref_ids) => (ref_ids, true),
                _ => continue,
            };
            if let Some(seconds) = get_sec_timeframe(rule, stored_static) {
                let results = Detection::detect_within_timeframe(
                    ref_ids,
                    &detected_temporal_refs,
                    timespan_duration(seconds),
                    temporal_ordered,
                );
                for res in results {
                    ret.push(Detection::create_agg_log_record(rule, res, stored_static));
                }
            }
        }
        ret
    }

    // Execute one rule against its admitted candidate event records.
    fn execute_rule(
        mut rule: RuleNode,
        records: Arc<Vec<EvtxRecordInfo>>,
        batch_index: Arc<BatchIndex>,
        candidates: CandidateRecords,
        stored_static: Arc<StoredStatic>,
    ) -> (RuleNode, Vec<DetectInfo>) {
        let agg_condition = rule.has_agg_condition();
        let stored_static_ref = stored_static.as_ref();
        let all_records = records.as_ref();
        let mut ret = vec![];

        let mut eval_one = |record_info: &EvtxRecordInfo| {
            let result = rule.select(
                record_info,
                stored_static_ref.verbose_flag,
                stored_static_ref.quiet_errors_flag,
                stored_static_ref.json_input_flag,
                &stored_static_ref.eventkey_alias,
                &stored_static_ref.error_log_stack,
            );
            if !result {
                return;
            }

            if stored_static_ref.pivot_keyword_list_flag {
                insert_pivot_keyword(
                    &record_info.record,
                    &stored_static_ref.eventkey_alias,
                    &stored_static_ref.pivot_keyword,
                );
                return;
            }

            if !agg_condition {
                ret.push(Detection::create_log_record(
                    &rule,
                    record_info,
                    stored_static_ref,
                ));
            }
        };

        match candidates {
            CandidateRecords::None => {}
            CandidateRecords::All => {
                for record_info in all_records {
                    eval_one(record_info);
                }
            }
            CandidateRecords::SingleSlice(slice_id) => {
                for &idx in &batch_index.slices[slice_id] {
                    eval_one(&all_records[idx]);
                }
            }
            CandidateRecords::Merged(indices) => {
                for idx in indices {
                    eval_one(&all_records[idx]);
                }
            }
        }

        (rule, ret)
    }

    /// Creates a DetectInfo detection message for a single record that matched a rule, filling in
    /// every column requested by the output profile (timestamp, channel, level, MITRE tags,
    /// GeoIP data, etc.).
    fn create_log_record(
        rule: &RuleNode,
        record_info: &EvtxRecordInfo,
        stored_static: &StoredStatic,
    ) -> DetectInfo {
        let tag_info: &Nested<String> = &Detection::get_tag_info(rule);
        let rec_id = if stored_static
            .profiles
            .as_ref()
            .unwrap()
            .iter()
            .any(|(_s, profile)| *profile == RecordID(Default::default()))
        {
            get_serde_number_to_string(
                &record_info.record["Event"]["System"]["EventRecordID"],
                false,
            )
            .unwrap_or_default()
        } else {
            CompactString::from("")
        };
        let channel_str =
            &get_serde_number_to_string(&record_info.record["Event"]["System"]["Channel"], false)
                .unwrap_or_default();
        let provider = get_serde_number_to_string(
            &record_info.record["Event"]["System"]["Provider_attributes"]["Name"],
            false,
        )
        .unwrap_or_default()
        .replace('\'', "");
        let eid =
            get_serde_number_to_string(&record_info.record["Event"]["System"]["EventID"], false)
                .unwrap_or_else(|| "".into());
        let recovered_record = if record_info.recovered_record {
            "Y"
        } else {
            ""
        };

        let default_time = Utc.with_ymd_and_hms(1970, 1, 1, 0, 0, 0).unwrap();
        let time = message::get_event_time(&record_info.record, stored_static.json_input_flag)
            .unwrap_or(default_time);
        // Do the comparison once, and only when a timestamp-check column is rendered.
        let checked = LazyCell::new(|| {
            check_header_timestamp(
                record_info.timestamps,
                &stored_static
                    .output_option
                    .as_ref()
                    .unwrap()
                    .time_format_options,
            )
        });
        let level_str = rule.yaml["level"].as_str().unwrap_or("-");
        let mut level = &LEVEL::from(level_str);

        let mut profile_converter: HashMap<&str, Profile> = HashMap::new();
        let tags_config_values: Vec<&CompactString> = TAGS_CONFIG.values().collect();
        let eventkey_alias = &stored_static.eventkey_alias;
        let is_json_timeline = matches!(
            &stored_static.config.action,
            Some(Action::DfirTimeline(opt)) if !matches!(opt.output_type, crate::detections::configs::OutputType::Csv)
        );
        let computer_name = CompactString::from(
            record_info.record["Event"]["System"]["Computer"]
                .as_str()
                .unwrap_or_default()
                .replace('\"', ""),
        );
        let mut computer_name_to_mitre_tactics = CompactString::default();
        for (key, profile) in stored_static.profiles.as_ref().unwrap().iter() {
            match profile {
                Timestamp(_) => {
                    profile_converter.insert(
                        key.as_str(),
                        Timestamp(
                            format_time(
                                &time,
                                false,
                                &stored_static
                                    .output_option
                                    .as_ref()
                                    .unwrap()
                                    .time_format_options,
                            )
                            .into(),
                        ),
                    );
                }
                Computer(_) => {
                    if stored_static.html_report_flag {
                        computer_name_to_mitre_tactics = computer_name.clone();
                    }
                    profile_converter.insert(key.as_str(), Computer(computer_name.clone().into()));
                }
                Channel(_) => {
                    profile_converter.insert(
                        key.as_str(),
                        Channel(
                            stored_static
                                .generic_abbr_matcher
                                .replace_all(
                                    stored_static
                                        .channel_abbr_config
                                        .get(&channel_str.to_ascii_lowercase())
                                        .unwrap_or(channel_str)
                                        .as_str(),
                                    &stored_static.generic_abbr_values,
                                )
                                .into(),
                        ),
                    );
                }
                Level(_) => {
                    level = level.convert(computer_name.as_str());

                    let level_str = if stored_static.disable_abbreviation {
                        level.to_full()
                    } else {
                        level.to_abbrev()
                    };
                    let prof_level = if stored_static.output_path.is_none() {
                        level_str
                    } else {
                        level_str.trim()
                    };
                    profile_converter.insert(key.as_str(), Level(prof_level.to_string().into()));
                }
                EventID(_) => {
                    profile_converter.insert(key.as_str(), EventID(eid.to_string().into()));
                }
                RecordID(_) => {
                    profile_converter.insert(key.as_str(), RecordID(rec_id.to_string().into()));
                }
                RuleTitle(_) => {
                    profile_converter.insert(
                        key.as_str(),
                        RuleTitle(
                            rule.yaml["title"]
                                .as_str()
                                .unwrap_or_default()
                                .to_string()
                                .into(),
                        ),
                    );
                }
                RuleFile(_) => {
                    let rule_file_path = CompactString::from(
                        Path::new(&rule.rule_path)
                            .file_name()
                            .unwrap_or_default()
                            .to_str()
                            .unwrap_or_default(),
                    );
                    profile_converter.insert(key.as_str(), RuleFile(rule_file_path.into()));
                }
                EvtxFile(_) => {
                    profile_converter.insert(
                        key.as_str(),
                        EvtxFile(
                            Path::new(&record_info.evtx_filepath)
                                .display()
                                .to_string()
                                .into(),
                        ),
                    );
                }
                MitreTactics(_) => {
                    let tactics = tag_info
                        .iter()
                        .filter(|tag| tags_config_values.contains(&&CompactString::from(*tag)));
                    // .map(|x| TAGS_CONFIG.get(x.into()).unwrap());
                    let output_tactics_str = CompactString::from(
                        tactics
                            .clone()
                            .filter_map(|tag| tag.split(',').next())
                            .join(" ¦ "),
                    );

                    profile_converter.insert(
                        key.as_str(),
                        MitreTactics(output_tactics_str.clone().into()),
                    );

                    let html_output_tactics_str = tactics
                        .into_iter()
                        .map(|tag| tag.split(',').nth(1).unwrap_or_default())
                        .collect_vec();
                    if stored_static.html_report_flag && !html_output_tactics_str.is_empty() {
                        let mut computer_entry = stored_static
                            .computer_mitre_attck_map
                            .entry(computer_name_to_mitre_tactics.clone())
                            .or_default();
                        let (_, attack_tactics) = computer_entry.pair_mut();
                        for html_attck_tac in html_output_tactics_str {
                            let tactic_key: CompactString = html_attck_tac.into();
                            let unique_key = CompactString::from(format!(
                                "{}|{}|{}",
                                computer_name_to_mitre_tactics, tactic_key, rule.rule_path
                            ));
                            let is_unique = stored_static
                                .computer_mitre_attck_unique_keys
                                .insert(unique_key);
                            if let Some(entry) =
                                attack_tactics.iter_mut().find(|(t, _, _)| t == tactic_key)
                            {
                                entry.1 += if is_unique { 1 } else { 0 };
                                entry.2 += 1;
                            } else {
                                attack_tactics.push((tactic_key, if is_unique { 1 } else { 0 }, 1));
                                attack_tactics.sort_unstable_by(|a, b| a.0.cmp(&b.0));
                            }
                        }
                    }
                    // profile_converter.insert(key.as_str(), MitreTactics(output_tactics_str.into()));
                }
                MitreTags(_) => {
                    let techniques = tag_info
                        .iter()
                        .filter(|tag| {
                            !tags_config_values.contains(&&CompactString::from(*tag))
                                && (tag.starts_with("attack.t")
                                    || tag.starts_with("attack.g")
                                    || tag.starts_with("attack.s"))
                        })
                        .map(|tag| {
                            let replaced_tag = tag.replace("attack.", "");
                            make_ascii_titlecase(&replaced_tag)
                        })
                        .join(" ¦ ");
                    profile_converter.insert(key.as_str(), MitreTags(techniques.into()));
                }
                OtherTags(_) => {
                    let tags = tag_info
                        .iter()
                        .filter(|tag| {
                            !(TAGS_CONFIG.values().contains(&CompactString::from(*tag))
                                || tag.starts_with("attack.t")
                                || tag.starts_with("attack.g")
                                || tag.starts_with("attack.s"))
                        })
                        .join(" ¦ ");
                    profile_converter.insert(key.as_str(), OtherTags(tags.into()));
                }
                RuleAuthor(_) => {
                    // Store the raw author string; the multi-author formatting for multiline/tab
                    // CSV is applied at the output boundary (see results::csv::emit_csv_inner).
                    let author = rule.yaml["author"].as_str().unwrap_or("-").to_string();
                    profile_converter.insert(key.as_str(), RuleAuthor(author.into()));
                }
                RuleCreationDate(_) => {
                    profile_converter.insert(
                        key.as_str(),
                        RuleCreationDate(
                            rule.yaml["date"].as_str().unwrap_or("-").to_string().into(),
                        ),
                    );
                }
                RuleModifiedDate(_) => {
                    profile_converter.insert(
                        key.as_str(),
                        RuleModifiedDate(
                            rule.yaml["modified"]
                                .as_str()
                                .unwrap_or("")
                                .to_string()
                                .into(),
                        ),
                    );
                }
                Status(_) => {
                    profile_converter.insert(
                        key.as_str(),
                        Status(
                            rule.yaml["status"]
                                .as_str()
                                .unwrap_or("-")
                                .to_string()
                                .into(),
                        ),
                    );
                }
                RuleID(_) => {
                    profile_converter.insert(
                        key.as_str(),
                        RuleID(rule.yaml["id"].as_str().unwrap_or("-").to_string().into()),
                    );
                }
                Provider(_) => {
                    let provider_value = CompactString::from(
                        record_info.record["Event"]["System"]["Provider_attributes"]["Name"]
                            .to_string()
                            .replace('\"', ""),
                    );
                    profile_converter.insert(
                        key.as_str(),
                        Provider(
                            stored_static
                                .generic_abbr_matcher
                                .replace_all(
                                    stored_static
                                        .provider_abbr_config
                                        .get(&provider_value)
                                        .unwrap_or(&provider_value),
                                    &stored_static.generic_abbr_values,
                                )
                                .into(),
                        ),
                    );
                }
                RecoveredRecord(_) => {
                    profile_converter
                        .insert("RecoveredRecord", RecoveredRecord(recovered_record.into()));
                }
                TimestampMatch(_) => {
                    profile_converter.insert(key.as_str(), TimestampMatch(checked.0.into()));
                }
                HeaderTimestamp(_) => {
                    profile_converter
                        .insert(key.as_str(), HeaderTimestamp(checked.1.to_string().into()));
                }
                TimestampGap(_) => {
                    profile_converter
                        .insert(key.as_str(), TimestampGap(checked.2.to_string().into()));
                }
                RenderedMessage(_) => {
                    let convert_value = if let Some(message) =
                        record_info.record["Event"]["RenderingInfo"]["Message"].as_str()
                    {
                        message
                            .replace('\t', "\\t")
                            .split("\r\n")
                            .map(|x| x.trim())
                            .join("\\r\\n")
                    } else {
                        "n/a".into()
                    };
                    profile_converter.insert(key.as_str(), RenderedMessage(convert_value.into()));
                }
                TgtASN(_) | TgtCountry(_) | TgtCity(_) => {
                    if profile_converter.contains_key(key.as_str()) {
                        continue;
                    }
                    // Initialize the GeoIP Tgt-related fields.
                    profile_converter.insert("TgtASN", TgtASN("".into()));
                    profile_converter.insert("TgtCountry", TgtCountry("".into()));
                    profile_converter.insert("TgtCity", TgtCity("".into()));
                    let Some(geo_ip_mapping) = stored_static.geo_ip_db_yaml.as_ref() else {
                        continue;
                    };
                    if geo_ip_mapping.is_empty() {
                        continue;
                    }
                    let (Some(target_alias), Some(target_condition), Some(geo_ip_search)) = (
                        geo_ip_mapping.get("TgtIP"),
                        stored_static.geo_ip_filter.as_ref(),
                        stored_static.geo_ip_search.as_ref(),
                    ) else {
                        continue;
                    };
                    if !geoip_filter_matches(target_condition, channel_str.as_str(), eid.as_str()) {
                        continue;
                    }
                    let Some(alias_list) = target_alias.as_vec() else {
                        continue;
                    };
                    let alias_data = Self::get_alias_data(
                        alias_list
                            .iter()
                            .filter_map(|alias| alias.as_str())
                            .collect(),
                        &record_info.record,
                        eventkey_alias,
                        false,
                    );
                    let Ok(binding) = geo_ip_search.convert_ip_to_geo(&alias_data) else {
                        continue;
                    };
                    let mut tgt_data = binding.split('🦅');
                    profile_converter.entry("TgtASN").and_modify(|p| {
                        *p = TgtASN(tgt_data.next().unwrap_or_default().to_owned().into())
                    });
                    profile_converter.entry("TgtCountry").and_modify(|p| {
                        *p = TgtCountry(tgt_data.next().unwrap_or_default().to_owned().into())
                    });
                    profile_converter.entry("TgtCity").and_modify(|p| {
                        *p = TgtCity(tgt_data.next().unwrap_or_default().to_owned().into())
                    });
                }
                SrcASN(_) | SrcCountry(_) | SrcCity(_) => {
                    if profile_converter.contains_key(key.as_str()) {
                        continue;
                    }
                    // Initialize the GeoIP Src-related fields.
                    profile_converter.insert("SrcASN", SrcASN("".into()));
                    profile_converter.insert("SrcCountry", SrcCountry("".into()));
                    profile_converter.insert("SrcCity", SrcCity("".into()));
                    let Some(geo_ip_mapping) = stored_static.geo_ip_db_yaml.as_ref() else {
                        continue;
                    };
                    if geo_ip_mapping.is_empty() {
                        continue;
                    }
                    let (Some(target_alias), Some(target_condition), Some(geo_ip_search)) = (
                        geo_ip_mapping.get("SrcIP"),
                        stored_static.geo_ip_filter.as_ref(),
                        stored_static.geo_ip_search.as_ref(),
                    ) else {
                        continue;
                    };
                    if !geoip_filter_matches(target_condition, channel_str.as_str(), eid.as_str()) {
                        continue;
                    }
                    let Some(alias_list) = target_alias.as_vec() else {
                        continue;
                    };
                    let alias_data = Self::get_alias_data(
                        alias_list
                            .iter()
                            .filter_map(|alias| alias.as_str())
                            .collect(),
                        &record_info.record,
                        eventkey_alias,
                        false,
                    );
                    let Ok(binding) = geo_ip_search.convert_ip_to_geo(&alias_data) else {
                        continue;
                    };
                    let mut src_data = binding.split('🦅');
                    profile_converter.entry("SrcASN").and_modify(|p| {
                        *p = SrcASN(src_data.next().unwrap_or_default().to_owned().into())
                    });
                    profile_converter.entry("SrcCountry").and_modify(|p| {
                        *p = SrcCountry(src_data.next().unwrap_or_default().to_owned().into())
                    });
                    profile_converter.entry("SrcCity").and_modify(|p| {
                        *p = SrcCity(src_data.next().unwrap_or_default().to_owned().into())
                    });
                }
                _ => {}
            }
        }
        let field_data_map_key = if stored_static.field_data_map.is_none() {
            FieldDataMapKey::default()
        } else {
            FieldDataMapKey {
                channel: channel_str.clone().to_lowercase(),
                event_id: eid.clone(),
            }
        };
        // If the rule has a details entry, output it as-is. Otherwise fall back to the default
        // details configured for this provider and event ID combination, and if none exists,
        // output all of the record's field data.
        let (details_fmt_str, details_from_record_fields) = match rule.yaml["details"].as_str() {
            Some(details) => (details.to_string(), false),
            None => match stored_static
                .default_details
                .get(&CompactString::from(format!("{provider}_{eid}")))
            {
                Some(str) => (str.to_string(), false),
                None => (
                    create_recordinfos(
                        &record_info.record,
                        &field_data_map_key,
                        &stored_static.field_data_map,
                    )
                    .join(" ¦ "),
                    true,
                ),
            },
        };
        let detect_info = DetectInfo {
            detected_time: time,
            rule_path: CompactString::from(&rule.rule_path),
            ruleid: CompactString::from(rule.yaml["id"].as_str().unwrap_or("-")),
            ruletitle: CompactString::from(rule.yaml["title"].as_str().unwrap_or("-")),
            ruleauthor: CompactString::from(rule.yaml["author"].as_str().unwrap_or("-")),
            level: level.clone(),
            computername: computer_name,
            eventid: eid,
            rec_id,
            detail: CompactString::default(),
            output_fields: stored_static.profiles.as_ref().unwrap().to_owned(),
            agg_result: None,
            details_convert_map: HashMap::default(),
        };

        let create_message = if details_from_record_fields {
            message::create_message_from_record_fields
        } else {
            message::create_message
        };
        create_message(
            &record_info.record,
            CompactString::new(details_fmt_str),
            detect_info,
            &profile_converter,
            (false, is_json_timeline),
            (
                eventkey_alias,
                &field_data_map_key,
                &stored_static.field_data_map,
            ),
        )
    }

    /// Creates a DetectInfo detection message for one aggregation condition (count/correlation)
    /// result. Record-specific profile columns are filled with "-" or with deduplicated joined
    /// values taken from all of the records that contributed to the aggregation.
    fn create_agg_log_record(
        rule: &RuleNode,
        agg_result: AggResult,
        stored_static: &StoredStatic,
    ) -> DetectInfo {
        let tag_info: &Nested<String> = &Detection::get_tag_info(rule);
        let output = Detection::create_count_output(rule, &agg_result);

        let mut profile_converter: HashMap<&str, Profile> = HashMap::new();
        let level_str = rule.yaml["level"].as_str().unwrap_or("-");
        let mut level = &LEVEL::from(level_str);
        let computers =
            Detection::join_agg_values(&agg_result.agg_record_time_info, |x| x.computer.clone());
        let tags_config_values: Vec<&CompactString> = TAGS_CONFIG.values().collect();
        let is_json_timeline = matches!(
            &stored_static.config.action,
            Some(Action::DfirTimeline(opt)) if !matches!(opt.output_type, crate::detections::configs::OutputType::Csv)
        );
        for (key, profile) in stored_static.profiles.as_ref().unwrap().iter() {
            match profile {
                Timestamp(_) => {
                    profile_converter.insert(
                        key.as_str(),
                        Timestamp(
                            format_time(
                                &agg_result.start_datetime,
                                false,
                                &stored_static
                                    .output_option
                                    .as_ref()
                                    .unwrap()
                                    .time_format_options,
                            )
                            .into(),
                        ),
                    );
                }
                Computer(_) => {
                    profile_converter.insert(key.as_str(), Computer(computers.clone().into()));
                }
                Channel(_) => {
                    profile_converter.insert(
                        key.as_str(),
                        Channel(
                            Detection::join_agg_values(&agg_result.agg_record_time_info, |x| {
                                stored_static.generic_abbr_matcher.replace_all(
                                    stored_static
                                        .channel_abbr_config
                                        .get(&CompactString::from(&x.channel.to_ascii_lowercase()))
                                        .unwrap_or(&CompactString::from(&x.channel))
                                        .as_str(),
                                    &stored_static.generic_abbr_values,
                                )
                            })
                            .into(),
                        ),
                    );
                }
                Level(_) => {
                    level = level.convert(computers.as_str());
                    let level_str = if stored_static.disable_abbreviation {
                        level.to_full()
                    } else {
                        level.to_abbrev()
                    };
                    let prof_level = if stored_static.output_path.is_none() {
                        level_str
                    } else {
                        level_str.trim()
                    };
                    profile_converter.insert(key.as_str(), Level(prof_level.to_string().into()));
                }
                EventID(_) => {
                    profile_converter.insert(
                        key.as_str(),
                        EventID(
                            Detection::join_agg_values(&agg_result.agg_record_time_info, |x| {
                                x.event_id.clone()
                            })
                            .into(),
                        ),
                    );
                }
                RecordID(_) => {
                    profile_converter.insert(key.as_str(), RecordID("".into()));
                }
                RuleTitle(_) => {
                    profile_converter.insert(
                        key.as_str(),
                        RuleTitle(
                            rule.yaml["title"]
                                .as_str()
                                .unwrap_or_default()
                                .to_owned()
                                .into(),
                        ),
                    );
                }
                RuleFile(_) => {
                    let rule_file_path = CompactString::from(
                        Path::new(&rule.rule_path)
                            .file_name()
                            .unwrap_or_default()
                            .to_str()
                            .unwrap_or_default(),
                    );
                    profile_converter.insert(key.as_str(), RuleFile(rule_file_path.into()));
                }
                EvtxFile(_) => {
                    profile_converter.insert(
                        key.as_str(),
                        EvtxFile(
                            Detection::join_agg_values(&agg_result.agg_record_time_info, |x| {
                                x.evtx_file_path.clone()
                            })
                            .into(),
                        ),
                    );
                }
                MitreTactics(_) => {
                    let tactics = tag_info
                        .iter()
                        .filter(|tag| tags_config_values.contains(&&CompactString::from(*tag)));
                    let output_tactics_str = CompactString::from(
                        tactics
                            .clone()
                            .filter_map(|tag| tag.split(',').next())
                            .join(" ¦ "),
                    );
                    profile_converter.insert(
                        key.as_str(),
                        MitreTactics(output_tactics_str.clone().into()),
                    );
                }
                MitreTags(_) => {
                    let techniques = tag_info
                        .iter()
                        .filter(|tag| {
                            !tags_config_values.contains(&&CompactString::from(*tag))
                                && (tag.starts_with("attack.t")
                                    || tag.starts_with("attack.g")
                                    || tag.starts_with("attack.s"))
                        })
                        .map(|tag| {
                            let replaced_tag = tag.replace("attack.", "");
                            make_ascii_titlecase(&replaced_tag)
                        })
                        .join(" ¦ ");
                    profile_converter.insert(key.as_str(), MitreTags(techniques.into()));
                }
                OtherTags(_) => {
                    let tags = tag_info
                        .iter()
                        .filter(|tag| {
                            !(tags_config_values.contains(&&CompactString::from(*tag))
                                || tag.starts_with("attack.t")
                                || tag.starts_with("attack.g")
                                || tag.starts_with("attack.s"))
                        })
                        .join(" ¦ ");
                    profile_converter.insert(key.as_str(), OtherTags(tags.into()));
                }
                RuleAuthor(_) => {
                    // Store the raw author string; the multi-author formatting for multiline/tab
                    // CSV is applied at the output boundary (see results::csv::emit_csv_inner).
                    let author = rule.yaml["author"].as_str().unwrap_or("-").to_string();
                    profile_converter.insert(key.as_str(), RuleAuthor(author.into()));
                }
                RuleCreationDate(_) => {
                    profile_converter.insert(
                        key.as_str(),
                        RuleCreationDate(
                            rule.yaml["date"].as_str().unwrap_or("-").to_owned().into(),
                        ),
                    );
                }
                RuleModifiedDate(_) => {
                    profile_converter.insert(
                        key.as_str(),
                        RuleModifiedDate(
                            rule.yaml["modified"]
                                .as_str()
                                .unwrap_or("")
                                .to_owned()
                                .into(),
                        ),
                    );
                }
                Status(_) => {
                    profile_converter.insert(
                        key.as_str(),
                        Status(
                            rule.yaml["status"]
                                .as_str()
                                .unwrap_or("-")
                                .to_owned()
                                .into(),
                        ),
                    );
                }
                RuleID(_) => {
                    profile_converter.insert(
                        key.as_str(),
                        RuleID(rule.yaml["id"].as_str().unwrap_or("-").to_owned().into()),
                    );
                }
                Provider(_) => {
                    profile_converter.insert(key.as_str(), Provider("-".into()));
                }
                RecoveredRecord(_) => {
                    profile_converter.insert("RecoveredRecord", RenderedMessage("".into()));
                }
                // An aggregation result is not a single record, so there is nothing to compare.
                TimestampMatch(_) => {
                    profile_converter.insert(key.as_str(), TimestampMatch("-".into()));
                }
                HeaderTimestamp(_) => {
                    profile_converter.insert(key.as_str(), HeaderTimestamp("-".into()));
                }
                TimestampGap(_) => {
                    profile_converter.insert(key.as_str(), TimestampGap("-".into()));
                }
                RenderedMessage(_) => {
                    profile_converter.insert(key.as_str(), RenderedMessage("-".into()));
                }
                TgtASN(_) | TgtCountry(_) | TgtCity(_) => {
                    if profile_converter.contains_key(key.as_str()) {
                        continue;
                    }
                    profile_converter.insert("TgtASN", TgtASN("-".into()));
                    profile_converter.insert("TgtCountry", TgtCountry("-".into()));
                    profile_converter.insert("TgtCity", TgtCity("-".into()));
                }
                SrcASN(_) | SrcCountry(_) | SrcCity(_) => {
                    if profile_converter.contains_key(key.as_str()) {
                        continue;
                    }
                    profile_converter.insert("SrcASN", SrcASN("-".into()));
                    profile_converter.insert("SrcCountry", SrcCountry("-".into()));
                    profile_converter.insert("SrcCity", SrcCity("-".into()));
                }
                _ => {}
            }
        }
        let detect_info = DetectInfo {
            detected_time: agg_result.start_datetime,
            rule_path: CompactString::from(&rule.rule_path),
            ruleid: CompactString::from(rule.yaml["id"].as_str().unwrap_or("-")),
            ruletitle: CompactString::from(rule.yaml["title"].as_str().unwrap_or("-")),
            ruleauthor: CompactString::from(rule.yaml["author"].as_str().unwrap_or("-")),
            level: level.clone(),
            computername: CompactString::from("-"),
            eventid: CompactString::from("-"),
            rec_id: CompactString::from("-"),
            detail: output,
            output_fields: stored_static.profiles.as_ref().unwrap().to_owned(),
            agg_result: Some(agg_result),
            details_convert_map: HashMap::default(),
        };
        let eventkey_alias = &stored_static.eventkey_alias;

        let field_data_map_key = FieldDataMapKey::default();

        message::create_message(
            &Value::default(),
            CompactString::from(detect_info.detail.as_str()),
            detect_info,
            &profile_converter,
            (true, is_json_timeline),
            (eventkey_alias, &field_data_map_key, &None),
        )
    }

    /// Extracts a value from each aggregated record, removes duplicates, and joins the sorted
    /// values with " ¦ ".
    fn join_agg_values<F>(
        agg_record_time_infos: &[AggRecordTimeInfo],
        extractor: F,
    ) -> CompactString
    where
        F: Fn(&AggRecordTimeInfo) -> String,
    {
        agg_record_time_infos
            .iter()
            .map(&extractor)
            .collect::<HashSet<_>>() // Convert to HashSet to remove duplicates
            .into_iter()
            .sorted()
            .join(" ¦ ")
            .into()
    }
    /// Function to return the contents of tags in a rule as an array.
    fn get_tag_info(rule: &RuleNode) -> Nested<String> {
        Nested::from_iter(
            rule.yaml["tags"]
                .as_vec()
                .unwrap_or(&Vec::default())
                .iter()
                .map(|info| {
                    if let Some(tag) = TAGS_CONFIG.get(info.as_str().unwrap_or_default()) {
                        tag.to_owned()
                    } else {
                        CompactString::from(info.as_str().unwrap_or_default())
                    }
                }),
        )
    }

    /// Function that returns the detection output string for the count portion of the aggregation condition.
    fn create_count_output(rule: &RuleNode, agg_result: &AggResult) -> CompactString {
        let mut ret: String = "".to_string();
        // This function is only called for rules that have an aggregation condition, so the
        // unwrap() here is safe.
        let agg_condition = rule.get_agg_condition().unwrap();
        write!(ret, "Count:{}", agg_result.data).ok();
        let mut sorted_field_values = agg_result.field_values.clone();
        sorted_field_values.sort();
        if let Some(_field_name) = agg_condition._field_name.as_ref() {
            write!(ret, " ¦ {}:{}", _field_name, sorted_field_values.join("/")).ok();
        }

        if let Some(_by_field_name) = agg_condition._by_field_name.as_ref() {
            let field_name = _by_field_name;
            if field_name.contains(',') {
                write!(
                    ret,
                    " ¦ {}",
                    Self::zip_and_concat_strings(field_name, &agg_result.key)
                )
                .ok();
            } else {
                write!(ret, " ¦ {}:{}", field_name, agg_result.key).ok();
            }
        }

        CompactString::from(ret)
    }

    /// Pairs the comma-separated field names in `s1` with the comma-separated values in `s2` and
    /// joins the resulting "name:value" pairs with " ¦ " (used for `count() by fieldA,fieldB`
    /// output).
    fn zip_and_concat_strings(s1: &str, s2: &str) -> String {
        let v1: Vec<&str> = s1.split(',').collect();
        let v2: Vec<&str> = s2.split(',').collect();
        v1.into_iter()
            .zip(v2)
            .map(|(s1, s2)| format!("{s1}:{s2}"))
            .collect::<Vec<String>>()
            .join(" ¦ ")
    }

    /// Prints the rule loading summary to stdout (rule counts by category, status,
    /// correlation/expand rules and the total) and accumulates the same lines for the HTML
    /// report (except the expand-rule lines, which are printed to stdout only).
    pub fn print_rule_load_info(
        parse_yaml: &ParseYaml,
        err_rc: &u128,
        stored_static: &StoredStatic,
        html_reporter: &mut htmlreport::HtmlReporter,
    ) {
        let rc = &parse_yaml.rule_type_cnt;
        let ld_rc = &parse_yaml.rule_load_cnt;
        let st_rc = &parse_yaml.rule_status_cnt;
        let cor_rc = &parse_yaml.rule_cor_cnt;
        let cor_ref_rc = &parse_yaml.rule_cor_ref_cnt;

        let mut sorted_ld_rc: Vec<(&CompactString, &u128)> = ld_rc.iter().collect();
        sorted_ld_rc.sort_by(|a, b| a.0.cmp(b.0));
        let mut html_report_stock = Nested::<String>::new();

        sorted_ld_rc.into_iter().for_each(|(key, value)| {
            if value != &0_u128 {
                let options = stored_static.output_option.as_ref().unwrap();
                let disable_flag = match key.as_str() {
                    "noisy" if !options.enable_noisy_rules => " (Disabled)",
                    "SACL" if !options.enable_sacl_rules => " (Disabled, enable with -w -L)",
                    _ => "",
                };
                // Change the first character to uppercase, assuming that the titles use ASCII characters.
                let key = format!("{} rules: ", make_ascii_titlecase(key));
                let val = format!("{}{}", value.to_formatted_string(&Locale::en), disable_flag);
                write_color_buffer(
                    &BufferWriter::stdout(ColorChoice::Always),
                    get_writable_color(
                        Some(Color::Rgb(0, 255, 0)),
                        stored_static.common_options.no_color,
                    ),
                    key.as_str(),
                    false,
                )
                .ok();
                write_color_buffer(
                    &BufferWriter::stdout(ColorChoice::Always),
                    None,
                    val.as_str(),
                    true,
                )
                .ok();
                if stored_static.html_report_flag {
                    let output_str = format!("{key}{val}");
                    html_report_stock.push(format!("- {output_str}"));
                }
            }
        });
        if err_rc != &0_u128 {
            write_color_buffer(
                &BufferWriter::stdout(ColorChoice::Always),
                Some(Color::Rgb(255, 0, 0)),
                &format!("Rule parsing errors: {err_rc}"),
                true,
            )
            .ok();
        }
        if !ld_rc.is_empty() {
            crate::stdout::newline();
        }
        let mut sorted_st_rc: Vec<(&CompactString, &u128)> = st_rc.iter().collect();
        let output_opt = stored_static.output_option.as_ref().unwrap();
        let enable_deprecated_flag = output_opt.enable_deprecated_rules;
        let enable_unsupported_flag = output_opt.enable_unsupported_rules;
        let is_filtered_rule_flag = |status: &CompactString| {
            status == "deprecated" && !enable_deprecated_flag
                || status == "unsupported" && !enable_unsupported_flag
        };
        let total_loaded_rule_cnt: u128 = sorted_st_rc
            .iter()
            .filter(|(status, _)| !is_filtered_rule_flag(status))
            .map(|(_, count)| *count)
            .sum();
        sorted_st_rc.sort_by(|a, b| a.0.cmp(b.0));
        sorted_st_rc.into_iter().for_each(|(key, value)| {
            if value != &0_u128 {
                let rate = if total_loaded_rule_cnt == 0 {
                    0.0
                } else {
                    (*value as f64) / (total_loaded_rule_cnt as f64) * 100.0
                };
                let disabled_flag = if is_filtered_rule_flag(key) {
                    " (Disabled)"
                } else {
                    ""
                };
                let key = format!("{} rules: ", make_ascii_titlecase(key));
                let val = format!(
                    "{} ({:.2}%){}",
                    value.to_formatted_string(&Locale::en),
                    rate,
                    disabled_flag
                );
                write_color_buffer(
                    &BufferWriter::stdout(ColorChoice::Always),
                    get_writable_color(
                        Some(Color::Rgb(0, 255, 0)),
                        stored_static.common_options.no_color,
                    ),
                    key.as_str(),
                    false,
                )
                .ok();
                write_color_buffer(
                    &BufferWriter::stdout(ColorChoice::Always),
                    None,
                    val.as_str(),
                    true,
                )
                .ok();
                if stored_static.html_report_flag {
                    let output_str = format!("{key}{val}");
                    html_report_stock.push(format!("- {output_str}"));
                }
            }
        });
        crate::stdout::newline();

        let cor_total: u128 = cor_rc.values().sum();
        let cor_ref_total: u128 = cor_ref_rc.values().sum();
        if cor_total != 0 {
            let key = "Correlation rules: ";
            let val = format!(
                "{} ({:.2}%)",
                cor_total.to_formatted_string(&Locale::en),
                (cor_total as f64) / (total_loaded_rule_cnt as f64) * 100.0
            );
            write_color_buffer(
                &BufferWriter::stdout(ColorChoice::Always),
                get_writable_color(
                    Some(Color::Rgb(0, 255, 0)),
                    stored_static.common_options.no_color,
                ),
                key,
                false,
            )
            .ok();
            write_color_buffer(
                &BufferWriter::stdout(ColorChoice::Always),
                get_writable_color(None, stored_static.common_options.no_color),
                val.as_str(),
                true,
            )
            .ok();
            let col = format!("{key}{val}");
            let key = "Correlation referenced rules: ";
            let val = format!(
                "{} ({:.2}%)",
                cor_ref_total.to_formatted_string(&Locale::en),
                (cor_ref_total as f64) / (total_loaded_rule_cnt as f64) * 100.0
            );
            write_color_buffer(
                &BufferWriter::stdout(ColorChoice::Always),
                get_writable_color(
                    Some(Color::Rgb(0, 255, 0)),
                    stored_static.common_options.no_color,
                ),
                key,
                false,
            )
            .ok();
            write_color_buffer(
                &BufferWriter::stdout(ColorChoice::Always),
                None,
                val.as_str(),
                true,
            )
            .ok();
            let col_ref = format!("{key}{val}");
            if stored_static.html_report_flag {
                html_report_stock.push(format!("- {col}"));
                html_report_stock.push(format!("- {col_ref}"));
            }
            crate::stdout::newline();
        }

        let expand_total = parse_yaml.rule_expand_cnt;
        let expand_enabled_total = parse_yaml.rule_expand_enabled_cnt;
        let rate = if total_loaded_rule_cnt != 0 {
            (expand_total as f64) / (total_loaded_rule_cnt as f64) * 100.0
        } else {
            0.0
        };
        let key = "Expand rules: ";
        let val = format!(
            "{} ({:.2}%)",
            expand_total.to_formatted_string(&Locale::en),
            rate
        );
        write_color_buffer(
            &BufferWriter::stdout(ColorChoice::Always),
            get_writable_color(
                Some(Color::Rgb(0, 255, 0)),
                stored_static.common_options.no_color,
            ),
            key,
            false,
        )
        .ok();
        write_color_buffer(
            &BufferWriter::stdout(ColorChoice::Always),
            get_writable_color(None, stored_static.common_options.no_color),
            val.as_str(),
            true,
        )
        .ok();
        let rate = if total_loaded_rule_cnt != 0 {
            (expand_enabled_total as f64) / (total_loaded_rule_cnt as f64) * 100.0
        } else {
            0.0
        };
        let key = "Enabled expand rules: ";
        let val = format!(
            "{} ({:.2}%)",
            expand_enabled_total.to_formatted_string(&Locale::en),
            rate
        );
        write_color_buffer(
            &BufferWriter::stdout(ColorChoice::Always),
            get_writable_color(
                Some(Color::Rgb(0, 255, 0)),
                stored_static.common_options.no_color,
            ),
            key,
            false,
        )
        .ok();
        write_color_buffer(
            &BufferWriter::stdout(ColorChoice::Always),
            None,
            val.as_str(),
            true,
        )
        .ok();
        crate::stdout::newline();

        let mut sorted_rc: Vec<(&CompactString, &u128)> = rc.iter().collect();
        sorted_rc.sort_by(|a, b| a.0.cmp(b.0));
        sorted_rc.into_iter().for_each(|(key, value)| {
            let key = format!("{key} rules: ");
            let val = value.to_formatted_string(&Locale::en);
            write_color_buffer(
                &BufferWriter::stdout(ColorChoice::Always),
                get_writable_color(
                    Some(Color::Rgb(0, 255, 0)),
                    stored_static.common_options.no_color,
                ),
                key.as_str(),
                false,
            )
            .ok();
            write_color_buffer(
                &BufferWriter::stdout(ColorChoice::Always),
                None,
                val.as_str(),
                true,
            )
            .ok();
            if stored_static.html_report_flag {
                html_report_stock.push(format!(
                    "- {}{val}",
                    crate::results::html_escape_value(&key)
                ));
            }
        });
        let key = "Total detection rules: ";
        let val = total_loaded_rule_cnt.to_formatted_string(&Locale::en);
        let tmp_total_detect_output = format!(
            "Total detection rules: {}",
            total_loaded_rule_cnt.to_formatted_string(&Locale::en)
        );
        write_color_buffer(
            &BufferWriter::stdout(ColorChoice::Always),
            get_writable_color(
                Some(Color::Rgb(0, 255, 0)),
                stored_static.common_options.no_color,
            ),
            key,
            false,
        )
        .ok();
        write_color_buffer(
            &BufferWriter::stdout(ColorChoice::Always),
            None,
            val.as_str(),
            true,
        )
        .ok();
        crate::stdout::newline();
        if stored_static.html_report_flag {
            html_report_stock.push(format!("- {tmp_total_detect_output}"));
        }
        if !html_report_stock.is_empty() {
            html_reporter.add_md_data(htmlreport::GENERAL_OVERVIEW_SECTION, html_report_stock);
        }
    }

    /// Retrieves the value of the first alias that resolves in the record, or "-" when none of
    /// the given aliases yield a value.
    fn get_alias_data(
        target_alias: Vec<&str>,
        record: &Value,
        eventkey_alias: &EventKeyAliasConfig,
        is_csv_output: bool,
    ) -> CompactString {
        for alias in target_alias {
            let (search_data, _) = message::parse_message(
                record,
                &CompactString::from(alias),
                eventkey_alias,
                is_csv_output,
                &FieldDataMapKey::default(),
                &None,
            );
            if search_data != "n/a" {
                return search_data;
            }
        }
        CompactString::from("-")
    }
}

fn geoip_filter_matches(conditions: &[Yaml], channel: &str, eid: &str) -> bool {
    let eid_yaml = Yaml::from_str(eid);
    conditions.iter().any(|condition| {
        condition
            .as_hash()
            .map(|entries| {
                entries.iter().any(|(target_channel, target_eids)| {
                    target_channel.as_str() == Some(channel)
                        && target_eids
                            .as_vec()
                            .map(|eids| eids.contains(&eid_yaml))
                            .unwrap_or(false)
                })
            })
            .unwrap_or(false)
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use chrono::TimeZone;
    use chrono::Utc;
    use compact_str::CompactString;
    use serde_json::Value;
    use yaml_rust2::Yaml;
    use yaml_rust2::YamlLoader;

    use crate::detections;
    use crate::detections::configs::Action;
    use crate::detections::configs::CURRENT_EXE_PATH;
    use crate::detections::configs::Config;
    use crate::detections::configs::DfirTimelineOption;
    use crate::detections::configs::OutputOption;
    use crate::detections::configs::StoredStatic;
    use crate::detections::configs::load_eventkey_alias;
    use crate::detections::detection::Detection;
    use crate::detections::rule::AggResult;
    use crate::detections::rule::RuleNode;
    use crate::detections::rule::create_rule;
    use crate::detections::utils;
    use crate::filter;
    use crate::options::profile::Profile;

    fn create_dummy_stored_static() -> StoredStatic {
        StoredStatic::create_static_data(Config {
            action: Some(Action::DfirTimeline(DfirTimelineOption {
                output_options: OutputOption {
                    min_level: "informational".to_string(),
                    include_status: Some(vec!["*".to_string()]),
                    no_wizard: true,
                    ..Default::default()
                },
                ..Default::default()
            })),
            ..Default::default()
        })
    }

    #[test]
    fn test_generated_details_keep_percent_delimited_values() {
        // A rule without `details` and an event without a default_details entry: Details is
        // generated from the record's fields, so `%...%` in a value is literal text.
        let test_filepath: &str = "test.evtx";
        let dummy_action = Action::DfirTimeline(DfirTimelineOption {
            output_options: OutputOption {
                min_level: "informational".to_string(),
                no_summary: true,
                no_wizard: true,
                ..Default::default()
            },
            output: Some(Path::new("./test_emit_csv.csv").to_path_buf()),
            ..Default::default()
        });
        let stored_static = StoredStatic::create_static_data(Config {
            action: Some(dummy_action),
            debug: false,
        });
        let eventkey_alias = load_eventkey_alias(
            utils::check_setting_path(
                &CURRENT_EXE_PATH.to_path_buf(),
                "rules/config/eventkey_alias.txt",
                true,
            )
            .unwrap()
            .to_str()
            .unwrap(),
        );
        let val = r#"
            {
                "Event": {
                    "EventData": {
                        "Path": "file:///C:/Program%20Files%20/App.msix",
                        "TaskContentNew": "<Exec>%systemroot%\\system32\\task.exe</Exec>"
                    },
                    "System": {
                        "TimeCreated_attributes": {
                            "SystemTime": "1996-02-27T01:05:01Z"
                        },
                        "EventRecordID": "11111",
                        "Channel": "Dummy",
                        "EventID": "4624"
                    }
                }
            }
        "#;
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Channel: 'Dummy'
        "#;
        let event: Value = serde_json::from_str(val).unwrap();
        let mut rule_yaml = YamlLoader::load_from_str(rule_str).unwrap().into_iter();
        let mut rule_node = create_rule(test_filepath.to_string(), rule_yaml.next().unwrap());
        assert!(rule_node.init(&create_dummy_stored_static()).is_ok());
        let keys = detections::rule::get_detection_keys(&rule_node);
        let input_evtxrecord = utils::create_rec_info(
            event,
            test_filepath.to_owned(),
            &keys,
            &false,
            &false,
            &eventkey_alias,
        );
        let detect_info =
            Detection::create_log_record(&rule_node, &input_evtxrecord, &stored_static);
        let output_fields = detect_info.output_fields;
        assert!(
            output_fields.contains(&(
                "Details".into(),
                Profile::Details(
                    "Path: file:///C:/Program%20Files%20/App.msix ¦ TaskContentNew: <Exec>%systemroot%\\system32\\task.exe</Exec>".into()
                )
            )),
            "{output_fields:?}"
        );
        assert!(
            output_fields.contains(&("ExtraFieldInfo".into(), Profile::ExtraFieldInfo("-".into())))
        );
    }

    #[test]
    fn test_parse_rule_files() {
        let level = "informational";
        let opt_rule_path = Path::new("./test_files/rules/level_yaml");
        let dummy_stored_static = create_dummy_stored_static();
        let cole = Detection::parse_rule_files(
            level,
            "",
            opt_rule_path,
            &filter::exclude_ids(&dummy_stored_static),
            &dummy_stored_static,
            &mut crate::options::htmlreport::HtmlReporter::default(),
        );
        assert_eq!(5, cole.len());
    }

    #[test]
    fn test_detect_within_timeframe_enforces_group_by() {
        use chrono::Duration;
        use hashbrown::HashMap;

        let base_time = Utc.with_ymd_and_hms(2024, 1, 1, 10, 0, 0).unwrap();
        let at = |min: i64| base_time + Duration::minutes(min);
        // `AggResult.key` holds the group-by value (e.g. the Computer name).
        let agg = |key: &str, time| AggResult::new(1, key.to_string(), vec![], time, vec![]);
        let ids = vec!["a".to_string(), "b".to_string()];
        let timeframe = Duration::minutes(10);

        // Base rule "a" matched for Host1, but rule "b" only matched for Host2 within the
        // window. The correlation must NOT fire because the matches are from different groups.
        let mut diff_group: HashMap<String, Vec<AggResult>> = HashMap::new();
        diff_group.insert("a".to_string(), vec![agg("Host1", at(0))]);
        diff_group.insert("b".to_string(), vec![agg("Host2", at(5))]);
        for ordered in [true, false] {
            assert!(
                Detection::detect_within_timeframe(&ids, &diff_group, timeframe, ordered)
                    .is_empty(),
                "matches from different group-by values must not correlate (ordered={ordered})"
            );
        }

        // When rule "b" also matched for Host1 within the window, the correlation fires and the
        // returned base result is the Host1 group (the mismatched Host2 candidate is ignored).
        let mut same_group: HashMap<String, Vec<AggResult>> = HashMap::new();
        same_group.insert("a".to_string(), vec![agg("Host1", at(0))]);
        same_group.insert(
            "b".to_string(),
            vec![agg("Host2", at(3)), agg("Host1", at(5))],
        );
        for ordered in [true, false] {
            let res = Detection::detect_within_timeframe(&ids, &same_group, timeframe, ordered);
            assert_eq!(
                res.len(),
                1,
                "same-group matches should correlate (ordered={ordered})"
            );
            assert_eq!(res[0].key, "Host1");
        }
    }

    #[test]
    fn test_detect_within_timeframe_ordered_enforces_order() {
        use chrono::Duration;
        use hashbrown::HashMap;

        let base = Utc.with_ymd_and_hms(2024, 1, 1, 10, 0, 0).unwrap();
        let at = |min: i64| base + Duration::minutes(min);
        let agg = |time| AggResult::new(1, "_".to_string(), vec![], time, vec![]);
        let ids = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        let timeframe = Duration::minutes(10);

        // In-order events a(0) -> b(5) -> c(8) satisfy an ordered correlation.
        let mut in_order: HashMap<String, Vec<AggResult>> = HashMap::new();
        in_order.insert("a".to_string(), vec![agg(at(0))]);
        in_order.insert("b".to_string(), vec![agg(at(5))]);
        in_order.insert("c".to_string(), vec![agg(at(8))]);
        assert_eq!(
            Detection::detect_within_timeframe(&ids, &in_order, timeframe, true).len(),
            1,
            "in-order events should satisfy an ordered correlation"
        );

        // Out-of-order events a(0), c(2), b(5): the rule order is a,b,c but c occurs before b,
        // so an ordered correlation must NOT fire (regression test for issue #1810).
        let mut out_of_order: HashMap<String, Vec<AggResult>> = HashMap::new();
        out_of_order.insert("a".to_string(), vec![agg(at(0))]);
        out_of_order.insert("b".to_string(), vec![agg(at(5))]);
        out_of_order.insert("c".to_string(), vec![agg(at(2))]);
        assert!(
            Detection::detect_within_timeframe(&ids, &out_of_order, timeframe, true).is_empty(),
            "out-of-order events must not satisfy an ordered correlation"
        );

        // The same events DO satisfy an unordered temporal correlation.
        assert_eq!(
            Detection::detect_within_timeframe(&ids, &out_of_order, timeframe, false).len(),
            1,
            "an unordered correlation ignores event order"
        );

        // Events that fall outside the timeframe window are not correlated even when ordered.
        let mut out_of_window: HashMap<String, Vec<AggResult>> = HashMap::new();
        out_of_window.insert("a".to_string(), vec![agg(at(0))]);
        out_of_window.insert("b".to_string(), vec![agg(at(5))]);
        out_of_window.insert("c".to_string(), vec![agg(at(12))]);
        assert!(
            Detection::detect_within_timeframe(&ids, &out_of_window, timeframe, true).is_empty(),
            "events beyond the timeframe window must not correlate"
        );
    }

    #[test]
    fn unordered_participants_must_share_a_single_window() {
        use chrono::Duration;
        use hashbrown::HashMap;
        let t = Utc.with_ymd_and_hms(2024, 1, 1, 10, 0, 0).unwrap();
        let event = |minutes| {
            AggResult::new(
                1,
                "workstation".to_owned(),
                vec![],
                t + Duration::minutes(minutes),
                vec![],
            )
        };
        let ids = ["a".to_owned(), "b".to_owned(), "c".to_owned()];
        let mut records = HashMap::from_iter([
            (ids[0].clone(), vec![event(0)]),
            (ids[1].clone(), vec![event(-4)]),
            (ids[2].clone(), vec![event(4)]),
        ]);
        let span = Duration::minutes(5);
        assert!(Detection::detect_within_timeframe(&ids, &records, span, false).is_empty());
        records.get_mut("c").unwrap().push(event(1));
        assert_eq!(
            Detection::detect_within_timeframe(&ids, &records, span, false).len(),
            1
        );
        for ordered in [false, true] {
            assert_eq!(
                Detection::detect_within_timeframe(&ids[..1], &records, span, ordered).len(),
                1
            );
        }
    }

    #[test]
    fn test_detect_within_timeframe_clamps_huge_timespans() {
        use super::timespan_duration;
        use chrono::Duration;
        use hashbrown::HashMap;

        assert_eq!(timespan_duration(300), Duration::minutes(5));
        // 9999999999999999s does not fit in a chrono Duration.
        assert_eq!(timespan_duration(9_999_999_999_999_999), Duration::MAX);
        assert_eq!(timespan_duration(-9_999_999_999_999_999), Duration::MIN);

        // 99999999d fits in a Duration but reaches past chrono's last date.
        let timeframe = timespan_duration(99_999_999 * 86_400);
        let base = Utc.with_ymd_and_hms(2024, 1, 1, 10, 0, 0).unwrap();
        let agg = |time| AggResult::new(1, "_".to_string(), vec![], time, vec![]);
        let ids = vec!["a".to_string(), "b".to_string()];
        let mut results: HashMap<String, Vec<AggResult>> = HashMap::new();
        results.insert("a".to_string(), vec![agg(base)]);
        results.insert("b".to_string(), vec![agg(base + Duration::days(365))]);
        for ordered in [true, false] {
            assert_eq!(
                Detection::detect_within_timeframe(&ids, &results, timeframe, ordered).len(),
                1
            );
        }
        results.insert("b".to_string(), vec![agg(base - Duration::days(365))]);
        assert!(Detection::detect_within_timeframe(&ids, &results, timeframe, true).is_empty());
        assert_eq!(
            Detection::detect_within_timeframe(&ids, &results, Duration::MAX, false).len(),
            1
        );
    }

    #[test]
    fn test_output_aggregation_output_with_output() {
        let default_time = Utc.with_ymd_and_hms(1977, 1, 1, 0, 0, 0).unwrap();
        let agg_result: AggResult =
            AggResult::new(2, "_".to_string(), vec![], default_time, vec![]);
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Log'
            condition: selection1 and selection2 and selection3 | count() >= 1
        output: testdata
        "#;
        let mut rule_yaml = YamlLoader::load_from_str(rule_str).unwrap().into_iter();
        let test = rule_yaml.next().unwrap();
        let mut rule_node = create_rule("testpath".to_string(), test);
        rule_node.init(&create_dummy_stored_static()).ok();
        let expected_output = "Count:2";
        assert_eq!(
            Detection::create_count_output(&rule_node, &agg_result),
            expected_output
        );
    }

    #[test]
    fn test_output_aggregation_output_no_field_by() {
        let default_time = Utc.with_ymd_and_hms(1977, 1, 1, 0, 0, 0).unwrap();
        let agg_result: AggResult =
            AggResult::new(2, "_".to_string(), vec![], default_time, vec![]);
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Log'
            condition: selection1 and selection2 and selection3 |   count() >= 1
        "#;
        let mut rule_yaml = YamlLoader::load_from_str(rule_str).unwrap().into_iter();
        let test = rule_yaml.next().unwrap();
        let mut rule_node = create_rule("testpath".to_string(), test);
        rule_node.init(&create_dummy_stored_static()).ok();
        let expected_output = "Count:2";
        assert_eq!(
            Detection::create_count_output(&rule_node, &agg_result),
            expected_output
        );
    }

    #[test]
    fn test_output_aggregation_output_with_timeframe() {
        let default_time = Utc.with_ymd_and_hms(1977, 1, 1, 0, 0, 0).unwrap();
        let agg_result: AggResult =
            AggResult::new(2, "_".to_string(), vec![], default_time, vec![]);
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                EventID: 7040
            selection3:
                param1: 'Windows Event Log'
            condition: selection1 and selection2 and selection3 |   count() >= 1
            timeframe: 15m
        "#;
        let mut rule_yaml = YamlLoader::load_from_str(rule_str).unwrap().into_iter();
        let test = rule_yaml.next().unwrap();
        let mut rule_node = create_rule("testpath".to_string(), test);
        rule_node.init(&create_dummy_stored_static()).ok();
        let expected_output = "Count:2";
        assert_eq!(
            Detection::create_count_output(&rule_node, &agg_result),
            expected_output
        );
    }

    #[test]
    fn test_output_aggregation_output_with_field() {
        let default_time = Utc.with_ymd_and_hms(1977, 1, 1, 0, 0, 0).unwrap();
        let agg_result: AggResult = AggResult::new(
            2,
            "_".to_string(),
            vec!["7040".to_owned(), "9999".to_owned()],
            default_time,
            vec![],
        );
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                param1: 'Windows Event Log'
            condition: selection1 and selection2 | count(EventID) >= 1
        "#;
        let mut rule_yaml = YamlLoader::load_from_str(rule_str).unwrap().into_iter();
        let test = rule_yaml.next().unwrap();
        let mut rule_node = create_rule("testpath".to_string(), test);
        rule_node.init(&create_dummy_stored_static()).ok();
        let expected_output = "Count:2 ¦ EventID:7040/9999";
        assert_eq!(
            Detection::create_count_output(&rule_node, &agg_result),
            expected_output
        );
    }

    #[test]
    fn test_output_aggregation_output_with_field_by() {
        let default_time = Utc.with_ymd_and_hms(1977, 1, 1, 0, 0, 0).unwrap();
        let agg_result: AggResult = AggResult::new(
            2,
            "lsass.exe".to_string(),
            vec!["0000".to_owned(), "1111".to_owned()],
            default_time,
            vec![],
        );
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                param1: 'Windows Event Log'
            condition: selection1 and selection2 | count(EventID) by process >= 1
        "#;
        let mut rule_yaml = YamlLoader::load_from_str(rule_str).unwrap().into_iter();
        let test = rule_yaml.next().unwrap();
        let mut rule_node = create_rule("testpath".to_string(), test);
        rule_node.init(&create_dummy_stored_static()).ok();
        let expected_output = "Count:2 ¦ EventID:0000/1111 ¦ process:lsass.exe";
        assert_eq!(
            Detection::create_count_output(&rule_node, &agg_result),
            expected_output
        );
    }
    #[test]
    fn test_output_aggregation_output_with_by() {
        let default_time = Utc.with_ymd_and_hms(1977, 1, 1, 0, 0, 0).unwrap();
        let agg_result: AggResult =
            AggResult::new(2, "lsass.exe".to_string(), vec![], default_time, vec![]);
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'System'
            selection2:
                param1: 'Windows Event Log'
            condition: selection1 and selection2 | count() by process >= 1
        "#;
        let mut rule_yaml = YamlLoader::load_from_str(rule_str).unwrap().into_iter();
        let test = rule_yaml.next().unwrap();
        let mut rule_node = create_rule("testpath".to_string(), test);
        rule_node.init(&create_dummy_stored_static()).ok();
        let expected_output = "Count:2 ¦ process:lsass.exe";
        assert_eq!(
            Detection::create_count_output(&rule_node, &agg_result),
            expected_output
        );
    }

    #[test]
    fn test_insert_message_with_geoip() {
        let test_filepath: &str = "test.evtx";
        let test_rule_path: &str = "test-rule.yml";
        let dummy_action = Action::DfirTimeline(DfirTimelineOption {
            output_options: OutputOption {
                min_level: "informational".to_string(),
                no_summary: true,
                no_wizard: true,
                ..Default::default()
            },
            geo_ip: Some(Path::new("test_files/mmdb").to_path_buf()),
            output: Some(Path::new("./test_emit_csv.csv").to_path_buf()),
            ..Default::default()
        });
        let dummy_config = Config {
            action: Some(dummy_action),
            debug: false,
        };
        let stored_static = StoredStatic::create_static_data(dummy_config);
        {
            let eventkey_alias = load_eventkey_alias(
                utils::check_setting_path(
                    &CURRENT_EXE_PATH.to_path_buf(),
                    "rules/config/eventkey_alias.txt",
                    true,
                )
                .unwrap()
                .to_str()
                .unwrap(),
            );

            let val = r#"
            {
                "Event": {
                    "EventData": {
                        "CommandRLine": "hoge",
                        "IpAddress": "89.160.20.128",
                        "DestAddress": "2.125.160.216"
                    },
                    "System": {
                        "TimeCreated_attributes": {
                            "SystemTime": "1996-02-27T01:05:01Z"
                        },
                        "EventRecordID": "11111",
                        "Channel": "Security",
                        "EventID": "4624"
                    }
                }
            }
        "#;
            let event: Value = serde_json::from_str(val).unwrap();
            let dummy_rule = RuleNode::new(test_rule_path.to_string(), Yaml::from_str(""));
            let keys = detections::rule::get_detection_keys(&dummy_rule);

            let input_evtxrecord = utils::create_rec_info(
                event,
                test_filepath.to_owned(),
                &keys,
                &false,
                &false,
                &eventkey_alias,
            );
            {
                let rule = &dummy_rule;
                let record_info = &input_evtxrecord;
                let stored_static = &stored_static;
                let detect_info = Detection::create_log_record(rule, record_info, stored_static);

                let expect_geo_ip_data: Vec<(CompactString, Profile)> = vec![
                    ("SrcASN".into(), Profile::SrcASN("Bredband2 AB".into())),
                    ("SrcCountry".into(), Profile::SrcCountry("Sweden".into())),
                    ("SrcCity".into(), Profile::SrcCity("Linköping".into())),
                    ("TgtASN".into(), Profile::TgtASN("".into())),
                    (
                        "TgtCountry".into(),
                        Profile::TgtCountry("United Kingdom".into()),
                    ),
                    ("TgtCity".into(), Profile::TgtCity("Boxford".into())),
                ];
                let output_fields = detect_info.output_fields.clone();
                for expect in expect_geo_ip_data.iter() {
                    assert!(output_fields.contains(expect));
                }
            };
        }
    }

    #[test]
    fn test_tgt_geoip_without_filter_does_not_panic() {
        let mut stored_static = StoredStatic::create_static_data(Config {
            action: Some(Action::DfirTimeline(DfirTimelineOption {
                output_options: OutputOption {
                    min_level: "informational".to_string(),
                    no_summary: true,
                    no_wizard: true,
                    ..Default::default()
                },
                geo_ip: None,
                output: Some(Path::new("./test_emit_csv.csv").to_path_buf()),
                ..Default::default()
            })),
            debug: false,
        });
        use hashbrown::HashMap;
        let mut geo_map = HashMap::new();
        geo_map.insert(
            CompactString::from("TgtIP"),
            Yaml::Array(vec![Yaml::String("DestAddress".to_string())]),
        );
        stored_static.geo_ip_db_yaml = Some(geo_map);
        stored_static.geo_ip_filter = None;
        let profiles = stored_static.profiles.as_mut().unwrap();
        profiles.push((CompactString::from("TgtASN"), Profile::TgtASN("".into())));
        profiles.push((
            CompactString::from("TgtCountry"),
            Profile::TgtCountry("".into()),
        ));
        profiles.push((CompactString::from("TgtCity"), Profile::TgtCity("".into())));

        let event: Value = serde_json::from_str(
            r#"{
                "Event": {
                    "EventData": { "DestAddress": "2.125.160.216" },
                    "System": {
                        "TimeCreated_attributes": { "SystemTime": "1996-02-27T01:05:01Z" },
                        "EventRecordID": "11112",
                        "Channel": "Security",
                        "EventID": "4624"
                    }
                }
            }"#,
        )
        .unwrap();
        let dummy_rule = RuleNode::new("test-rule.yml".to_string(), Yaml::from_str(""));
        let keys = detections::rule::get_detection_keys(&dummy_rule);
        let input_evtxrecord = utils::create_rec_info(
            event,
            "test.evtx".to_owned(),
            &keys,
            &false,
            &false,
            &super::EventKeyAliasConfig::default(),
        );
        let detect_info =
            Detection::create_log_record(&dummy_rule, &input_evtxrecord, &stored_static);
        let output_fields = detect_info.output_fields.clone();
        assert!(output_fields.contains(&("TgtASN".into(), Profile::TgtASN("".into()))));
        assert!(output_fields.contains(&("TgtCountry".into(), Profile::TgtCountry("".into()))));
        assert!(output_fields.contains(&("TgtCity".into(), Profile::TgtCity("".into()))));
    }

    #[test]
    fn test_geoip_filter_matches_malformed_entries() {
        let docs = YamlLoader::load_from_str(
            "- 42\n- 123: [\"4624\"]\n- Security: 4624\n- Security: [4624, 4625]\n",
        )
        .unwrap();
        let conditions = docs[0].as_vec().unwrap();
        assert!(super::geoip_filter_matches(conditions, "Security", "4624"));
        assert!(!super::geoip_filter_matches(conditions, "Security", "4688"));
        assert!(!super::geoip_filter_matches(conditions, "System", "4624"));
    }

    #[test]
    /// #1698: with --timestamp-check, a detection shows whether the timestamp in the evtx record
    /// header matches the timestamp in the event data, and when it does not, the header timestamp
    /// and the gap between the two.
    fn test_create_log_record_timestamp_check() {
        let stored_static = StoredStatic::create_static_data(Config {
            action: Some(Action::DfirTimeline(DfirTimelineOption {
                output_options: OutputOption {
                    min_level: "informational".to_string(),
                    no_summary: true,
                    no_wizard: true,
                    timestamp_check: true,
                    time_format_options: crate::detections::configs::TimeFormatOptions {
                        utc: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            })),
            debug: false,
        });
        let eventkey_alias = load_eventkey_alias(
            utils::check_setting_path(
                &CURRENT_EXE_PATH.to_path_buf(),
                "rules/config/eventkey_alias.txt",
                true,
            )
            .unwrap()
            .to_str()
            .unwrap(),
        );
        let event: Value = serde_json::from_str(
            r#"
            {
                "Event": {
                    "EventData": {
                        "CommandLine": "hoge"
                    },
                    "System": {
                        "TimeCreated_attributes": {
                            "SystemTime": "2021-05-06T07:08:09.123456Z"
                        },
                        "EventRecordID": "11111",
                        "Channel": "Security",
                        "EventID": "4688"
                    }
                }
            }
        "#,
        )
        .unwrap();
        let dummy_rule = RuleNode::new("test-rule.yml".to_string(), Yaml::from_str(""));
        let keys = detections::rule::get_detection_keys(&dummy_rule);
        let mut record_info = utils::create_rec_info(
            event,
            "test.evtx".to_owned(),
            &keys,
            &false,
            &false,
            &eventkey_alias,
        );
        let timestamp_columns =
            |detect_info: crate::detections::message::DetectInfo| -> Vec<(CompactString, Profile)> {
                detect_info
                    .output_fields
                    .into_iter()
                    .filter(|(key, _)| {
                        ["TimestampMatch", "HeaderTimestamp", "TimestampGap"]
                            .contains(&key.as_str())
                    })
                    .collect()
            };
        let event = crate::detections::message::get_event_time(&record_info.record, false).unwrap();
        let times = |header: &str| {
            Some(super::RecordTimestamps {
                header: header.parse().unwrap(),
                event,
            })
        };

        // The record header and event timestamps differ by less than one second.
        record_info.timestamps = times("2021-05-06T07:08:09.1234567Z");
        assert_eq!(
            timestamp_columns(Detection::create_log_record(
                &dummy_rule,
                &record_info,
                &stored_static
            )),
            vec![
                ("TimestampMatch".into(), Profile::TimestampMatch("Y".into())),
                (
                    "HeaderTimestamp".into(),
                    Profile::HeaderTimestamp("".into())
                ),
                ("TimestampGap".into(), Profile::TimestampGap("".into())),
            ]
        );

        // The record header holds a different timestamp.
        record_info.timestamps = times("2021-05-06T19:08:09.5Z");
        assert_eq!(
            timestamp_columns(Detection::create_log_record(
                &dummy_rule,
                &record_info,
                &stored_static
            )),
            vec![
                ("TimestampMatch".into(), Profile::TimestampMatch("N".into())),
                (
                    "HeaderTimestamp".into(),
                    Profile::HeaderTimestamp("2021-05-06 19:08:09.500 +00:00".into())
                ),
                ("TimestampGap".into(), Profile::TimestampGap("12h1s".into())),
            ]
        );

        // An aggregation result is not a single record, so the columns are not applicable.
        let rule_str = r#"
        enabled: true
        detection:
            selection1:
                Channel: 'Security'
            condition: selection1 | count() >= 1
        "#;
        let mut rule_yaml = YamlLoader::load_from_str(rule_str).unwrap().into_iter();
        let mut rule_node = create_rule("testpath".to_string(), rule_yaml.next().unwrap());
        rule_node.init(&create_dummy_stored_static()).ok();
        let agg_result = AggResult::new(
            2,
            "_".to_string(),
            vec![],
            Utc.with_ymd_and_hms(2021, 5, 6, 7, 8, 9).unwrap(),
            vec![],
        );
        assert_eq!(
            timestamp_columns(Detection::create_agg_log_record(
                &rule_node,
                agg_result,
                &stored_static
            )),
            vec![
                ("TimestampMatch".into(), Profile::TimestampMatch("-".into())),
                (
                    "HeaderTimestamp".into(),
                    Profile::HeaderTimestamp("-".into())
                ),
                ("TimestampGap".into(), Profile::TimestampGap("-".into())),
            ]
        );
    }

    #[test]
    fn test_filtered_insert_message_with_geoip() {
        let test_filepath: &str = "test.evtx";
        let test_rule_path: &str = "test-rule.yml";
        let dummy_action = Action::DfirTimeline(DfirTimelineOption {
            output_options: OutputOption {
                min_level: "informational".to_string(),
                no_summary: true,
                no_wizard: true,
                ..Default::default()
            },
            geo_ip: Some(Path::new("test_files/mmdb").to_path_buf()),
            output: Some(Path::new("./test_emit_csv.csv").to_path_buf()),
            ..Default::default()
        });
        let dummy_config = Config {
            action: Some(dummy_action),
            debug: false,
        };
        let stored_static = StoredStatic::create_static_data(dummy_config);
        {
            let eventkey_alias = load_eventkey_alias(
                utils::check_setting_path(
                    &CURRENT_EXE_PATH.to_path_buf(),
                    "rules/config/eventkey_alias.txt",
                    true,
                )
                .unwrap()
                .to_str()
                .unwrap(),
            );

            let val = r#"
            {
                "Event": {
                    "EventData": {
                        "CommandRLine": "hoge",
                        "IpAddress": "89.160.20.128",
                        "DestAddress": "2.125.160.216"
                    },
                    "System": {
                        "TimeCreated_attributes": {
                            "SystemTime": "1996-02-27T01:05:01Z"
                        },
                        "EventRecordID": "11111",
                        "Channel": "Dummy",
                        "EventID": "4624"
                    }
                }
            }
        "#;
            let event: Value = serde_json::from_str(val).unwrap();
            let dummy_rule = RuleNode::new(test_rule_path.to_string(), Yaml::from_str(""));
            let keys = detections::rule::get_detection_keys(&dummy_rule);

            let input_evtxrecord = utils::create_rec_info(
                event,
                test_filepath.to_owned(),
                &keys,
                &false,
                &false,
                &eventkey_alias,
            );
            {
                let rule = &dummy_rule;
                let record_info = &input_evtxrecord;
                let stored_static = &stored_static;
                let detect_info = Detection::create_log_record(rule, record_info, stored_static);
                let expect_geo_ip_data: Vec<(CompactString, Profile)> = vec![
                    ("SrcASN".into(), Profile::SrcASN("".into())),
                    ("SrcCountry".into(), Profile::SrcCountry("".into())),
                    ("SrcCity".into(), Profile::SrcCity("".into())),
                    ("TgtASN".into(), Profile::TgtASN("".into())),
                    ("TgtCountry".into(), Profile::TgtCountry("".into())),
                    ("TgtCity".into(), Profile::TgtCity("".into())),
                ];
                let output_fields = detect_info.output_fields.clone();
                for expect in expect_geo_ip_data.iter() {
                    assert!(output_fields.contains(expect));
                }
            };
        }
    }

    #[test]
    fn test_insert_message_extra_field_info() {
        let test_filepath: &str = "test.evtx";
        let dummy_action = Action::DfirTimeline(DfirTimelineOption {
            output_options: OutputOption {
                min_level: "informational".to_string(),
                no_summary: true,
                no_wizard: true,
                ..Default::default()
            },
            geo_ip: None,
            output: Some(Path::new("./test_emit_csv.csv").to_path_buf()),
            multiline: true,
            ..Default::default()
        });
        let dummy_config = Config {
            action: Some(dummy_action),
            debug: false,
        };
        let mut stored_static = StoredStatic::create_static_data(dummy_config);
        stored_static.profiles.as_mut().unwrap().push((
            "ExtraFieldInfo".into(),
            Profile::ExtraFieldInfo(Default::default()),
        ));
        {
            let eventkey_alias = load_eventkey_alias(
                utils::check_setting_path(
                    &CURRENT_EXE_PATH.to_path_buf(),
                    "rules/config/eventkey_alias.txt",
                    true,
                )
                .unwrap()
                .to_str()
                .unwrap(),
            );

            let val = r#"
            {
                "Event": {
                    "EventData": {
                        "CommandRLine": "hoge",
                        "IpAddress": "89.160.20.128",
                        "DestAddress": "2.125.160.216"
                    },
                    "System": {
                        "TimeCreated_attributes": {
                            "SystemTime": "1996-02-27T01:05:01Z"
                        },
                        "EventRecordID": "11111",
                        "Channel": "Dummy",
                        "EventID": "4624"
                    }
                }
            }
        "#;
            let rule_str = r#"
        enabled: true
        author: "Test, Test2/Test3; Test4 "
        detection:
            selection:
                Channel: 'Dummy'
        details: 'Channel: %Channel% ¦ EventID: %EventID% ¦ EventRecordID: %EventRecordID% ¦ TimeCreated: %TimeCreated% ¦ IpAddress: %IpAddress%'
        "#;
            let event: Value = serde_json::from_str(val).unwrap();
            let rule_yaml = YamlLoader::load_from_str(rule_str);
            assert!(rule_yaml.is_ok());
            let rule_yamls = rule_yaml.unwrap();
            let mut rule_yaml = rule_yamls.into_iter();
            let mut rule_node = create_rule(test_filepath.to_string(), rule_yaml.next().unwrap());
            assert!(rule_node.init(&create_dummy_stored_static()).is_ok());

            let keys = detections::rule::get_detection_keys(&rule_node);
            let input_evtxrecord = utils::create_rec_info(
                event,
                test_filepath.to_owned(),
                &keys,
                &false,
                &false,
                &eventkey_alias,
            );
            {
                let rule = &rule_node;
                let record_info = &input_evtxrecord;
                let stored_static: &StoredStatic = &stored_static.clone();
                let detect_info = Detection::create_log_record(rule, record_info, stored_static);

                let expect_extra_field_data: Vec<(CompactString, Profile)> = vec![(
                    "ExtraFieldInfo".into(),
                    Profile::ExtraFieldInfo(
                        "CommandRLine: hoge ¦ DestAddress: 2.125.160.216".into(),
                    ),
                )];
                let output_fields = detect_info.output_fields.clone();
                for expect in expect_extra_field_data.iter() {
                    assert!(output_fields.contains(expect));
                }
            };
        }
    }

    #[test]
    fn test_insert_message_multiline_ruleauthor() {
        let test_filepath: &str = "test.evtx";
        let dummy_action = Action::DfirTimeline(DfirTimelineOption {
            output_options: OutputOption {
                min_level: "informational".to_string(),
                no_wizard: true,
                ..Default::default()
            },
            output: Some(Path::new("./test_emit_csv.csv").to_path_buf()),
            multiline: true,
            ..Default::default()
        });
        let dummy_config = Config {
            action: Some(dummy_action),
            debug: false,
        };
        let mut stored_static = StoredStatic::create_static_data(dummy_config);
        stored_static
            .profiles
            .as_mut()
            .unwrap()
            .push(("RuleAuthor".into(), Profile::RuleAuthor(Default::default())));
        {
            let eventkey_alias = load_eventkey_alias(
                utils::check_setting_path(
                    &CURRENT_EXE_PATH.to_path_buf(),
                    "rules/config/eventkey_alias.txt",
                    true,
                )
                .unwrap()
                .to_str()
                .unwrap(),
            );

            let val = r#"
            {
                "Event": {
                    "EventData": {
                        "CommandRLine": "hoge",
                        "IpAddress": "89.160.20.128",
                        "DestAddress": "2.125.160.216"
                    },
                    "System": {
                        "TimeCreated_attributes": {
                            "SystemTime": "1996-02-27T01:05:01Z"
                        },
                        "EventRecordID": "11111",
                        "Channel": "Dummy",
                        "EventID": "4624"
                    }
                }
            }
        "#;
            let rule_str = r#"
        enabled: true
        author: "Test, Test2/Test3; Test4 "
        detection:
            selection:
                Channel: 'Dummy'
        details: 'Test'
        "#;
            let event: Value = serde_json::from_str(val).unwrap();
            let rule_yaml = YamlLoader::load_from_str(rule_str);
            assert!(rule_yaml.is_ok());
            let rule_yamls = rule_yaml.unwrap();
            let mut rule_yaml = rule_yamls.into_iter();
            let mut rule_node = create_rule(test_filepath.to_string(), rule_yaml.next().unwrap());
            assert!(rule_node.init(&create_dummy_stored_static()).is_ok());

            let keys = detections::rule::get_detection_keys(&rule_node);
            let input_evtxrecord = utils::create_rec_info(
                event,
                test_filepath.to_owned(),
                &keys,
                &false,
                &false,
                &eventkey_alias,
            );
            {
                let rule = &rule_node;
                let record_info = &input_evtxrecord;
                let stored_static: &StoredStatic = &stored_static.clone();
                let detect_info = Detection::create_log_record(rule, record_info, stored_static);

                println!("{:?}", detect_info.output_fields);
                // The RuleAuthor field now holds the raw author string; the multiline/tab
                // author formatting is applied at CSV emit time (results::csv).
                assert!(detect_info.output_fields.iter().any(|field| field
                    == &(
                        CompactString::from("RuleAuthor"),
                        Profile::RuleAuthor("Test, Test2/Test3; Test4 ".into())
                    )));
            }
        }
    }

    fn gate_record(config: &StoredStatic, channel: &str, event_id: u32) -> super::EvtxRecordInfo {
        utils::create_rec_info(
            serde_json::json!({"Event": {"System": {
                "Channel": channel,
                "EventID": event_id,
                "Computer": "host",
                "TimeCreated_attributes": {"SystemTime": "2026-01-01T00:00:00Z"}
            }}}),
            "gate.evtx".to_string(),
            &nested::Nested::from_iter(["Channel", "EventID"]),
            &false,
            &false,
            &config.eventkey_alias,
        )
    }

    #[test]
    fn unicode_exact_rules_reach_the_same_records_with_the_batch_index() {
        use super::{BatchIndex, CandidateRecords};

        let config = create_dummy_stored_static();
        for (selection, channel, id) in [
            ("Channel: Système", "SYSTÈME", "4"),
            ("Channel: Security, EventID: 4", "ſecurity", "4"),
            ("Channel: κόσμος, EventID: µ", "ΚΌΣΜΟΣ", "Μ"),
            ("EventID: K", "System", "k"),
        ] {
            let yaml =
                format!("detection:\n    selection: {{{selection}}}\n    condition: selection");
            let mut rule = create_rule(
                "unicode.yml".into(),
                YamlLoader::load_from_str(&yaml).unwrap().remove(0),
            );
            rule.init(&config).unwrap();
            let record = utils::create_rec_info(
                serde_json::json!({"Event": {"System": {"Channel": channel, "EventID": id}}}),
                "unicode.evtx".into(),
                &nested::Nested::from_iter(["Channel", "EventID"]),
                &false,
                &false,
                &config.eventkey_alias,
            );
            assert!(
                rule.detection.select(&record, &config.eventkey_alias),
                "{selection}"
            );
            let detection = Detection::new(vec![rule]);
            let index = BatchIndex::build(&[record], detection.has_event_id_only_gates);
            let gate = &detection.rule_gates[0];
            let CandidateRecords::SingleSlice(slice) = index.candidates_for(gate) else {
                panic!("expected the matching record for {selection} with {gate:?}");
            };
            assert_eq!(index.slices[slice], [0]);
        }
    }

    #[test]
    fn merged_candidates_follow_record_order_without_duplicates() {
        use super::{BatchIndex, CandidateRecords, RuleGate};

        let config = create_dummy_stored_static();
        let records = [
            gate_record(&config, "Security", 4624),
            gate_record(&config, "System", 4625),
            gate_record(&config, "SECURITY", 4625),
            gate_record(&config, "Security", 4688),
            gate_record(&config, "Security", 4624),
        ];
        let index = BatchIndex::build(&records, true);
        // Deliberately request the same slice twice and in a different order from the log.
        let ids = vec!["4625".into(), "4624".into(), "4625".into()];
        for (gate, expected) in [
            (RuleGate::EventIdOnly(ids.clone()), vec![0, 1, 2, 4]),
            (
                RuleGate::ChannelAndEventId {
                    channels: vec!["security".into()],
                    event_ids: ids,
                },
                vec![0, 2, 4],
            ),
            (
                RuleGate::ChannelOnly(vec!["system".into(), "security".into()]),
                vec![0, 1, 2, 3, 4],
            ),
        ] {
            let CandidateRecords::Merged(indices) = index.candidates_for(&gate) else {
                panic!("expected merged candidates for {gate:?}");
            };
            assert_eq!(indices, expected, "{gate:?}");
        }
    }

    #[tokio::test]
    async fn count_survives_a_batch_without_candidates() {
        use std::sync::Arc;

        let config = Arc::new(create_dummy_stored_static());
        let yaml = YamlLoader::load_from_str(
            r#"
title: Count across batches
detection:
    selection:
        Channel: Security
        EventID: [4624, 4625, 4624]
    condition: selection | count() >= 2
"#,
        )
        .unwrap()
        .remove(0);
        let mut rule = create_rule("count.yml".into(), yaml);
        rule.init(&config).unwrap();
        let mut detection = Detection::new(vec![rule]);

        // The middle batch skips this rule. Its accumulated state must survive the skip.
        for id in [4624, 4688, 4625] {
            let batch = vec![gate_record(&config, "Security", id)];
            (detection, _) = detection.execute_rules(batch, Arc::clone(&config)).await;
            if id != 4625 {
                assert!(
                    detection.rules[0]
                        .judge_satisfy_aggcondition(&config)
                        .is_empty()
                );
            }
        }
        let results = detection.rules[0].judge_satisfy_aggcondition(&config);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].data, 2);
    }

    #[test]
    fn test_shadow_equivalence_real_rules_and_edge_cases() {
        use super::{BatchIndex, CandidateRecords};
        use crate::detections::utils;
        use crate::options::htmlreport;
        use nested::Nested;
        use std::collections::HashSet;
        use std::sync::Arc;

        let stored_static = Arc::new(create_dummy_stored_static());
        let mut html_reporter = htmlreport::HtmlReporter::new();
        let exclude = filter::RuleExclude::default();
        let rules_dir = Path::new("rules/sigma/builtin/security");
        let loaded_rules = if rules_dir.exists() {
            Detection::parse_rule_files(
                "informational",
                "",
                rules_dir,
                &exclude,
                stored_static.as_ref(),
                &mut html_reporter,
            )
        } else {
            vec![]
        };

        // Add synthetic rules covering every AST gate construct and edge case.
        let extra_yamls = [
            r#"
title: Plain Sec 4688
level: medium
status: stable
detection:
    selection:
        Channel: Security
        EventID: 4688
    condition: selection
details: 'hit'
"#,
            r#"
title: Wildcard Channel EventIdOnly
level: medium
status: stable
detection:
    selection:
        Channel: 'Microsoft-Windows-Security-Mitigations*'
        EventID: [11, 12]
    condition: selection
details: 'hit'
"#,
            r#"
title: Or With Unconstrained Opts Out
level: medium
status: stable
detection:
    s1:
        Channel: System
        EventID: 7045
    s2:
        Image|contains: 'whoami'
    condition: s1 or s2
details: 'hit'
"#,
            r#"
title: Case Insensitive Channel and Not Filter
level: medium
status: stable
detection:
    sel:
        Channel: 'mIcRoSoFt-wInDoWs-sYsMoN/oPeRaTiOnAl'
        EventID: ['1', '3']
    filter:
        Channel: Application
    condition: sel and not filter
details: 'hit'
"#,
        ];

        let mut all_rules = loaded_rules;
        for (i, ys) in extra_yamls.iter().enumerate() {
            let mut doc = YamlLoader::load_from_str(ys)
                .unwrap()
                .into_iter()
                .next()
                .unwrap();
            let mut rn = create_rule(
                format!("synth_{i}.yml"),
                std::mem::replace(&mut doc, Yaml::Null),
            );
            rn.init(stored_static.as_ref()).unwrap();
            all_rules.push(rn);
        }

        let record_jsons = [
            r#"{"Event":{"System":{"Channel":"Security","EventID":"4688","Computer":"DC1","EventRecordID":"1","TimeCreated_attributes":{"SystemTime":"2026-01-01T00:00:01Z"}},"EventData":{"NewProcessName":"C:\\Windows\\System32\\cmd.exe","CommandLine":"cmd.exe"}}}"#,
            r#"{"Event":{"System":{"Channel":"SECURITY","EventID":"4624","Computer":"DC1","EventRecordID":"2","TimeCreated_attributes":{"SystemTime":"2026-01-01T00:00:02Z"}},"EventData":{"LogonType":"10","TargetUserName":"admin"}}}"#,
            r#"{"Event":{"System":{"Channel":"Microsoft-Windows-Security-Mitigations/KernelMode","EventID":"12","Computer":"WK1","EventRecordID":"3","TimeCreated_attributes":{"SystemTime":"2026-01-01T00:00:03Z"}},"EventData":{}}}"#,
            r#"{"Event":{"System":{"Channel":"Microsoft-Windows-Sysmon/Operational","EventID":"1","Computer":"WK1","EventRecordID":"4","TimeCreated_attributes":{"SystemTime":"2026-01-01T00:00:04Z"}},"EventData":{"Image":"C:\\Tools\\whoami.exe"}}}"#,
            r#"{"Event":{"System":{"Channel":"System","EventID":"104","Computer":"WK2","EventRecordID":"5","TimeCreated_attributes":{"SystemTime":"2026-01-01T00:00:05Z"}},"EventData":{}}}"#,
            r#"{"Event":{"System":{"EventID":"11","Computer":"WK2","EventRecordID":"6","TimeCreated_attributes":{"SystemTime":"2026-01-01T00:00:06Z"}},"EventData":{"Image":"C:\\Temp\\whoami.exe"}}}"#,
        ];

        let mut all_keys: HashSet<String> = HashSet::from([
            "Channel".to_string(),
            "EventID".to_string(),
            "Computer".to_string(),
            "EventRecordID".to_string(),
        ]);
        for r in &all_rules {
            for k in detections::rule::get_detection_keys(r).iter() {
                all_keys.insert(k.to_string());
            }
        }
        let mut key_nested = Nested::<String>::new();
        for k in &all_keys {
            key_nested.push(k.as_str());
        }

        let mut records = Vec::new();
        for rj in &record_jsons {
            let val: Value = serde_json::from_str(rj).unwrap();
            records.push(utils::create_rec_info(
                val,
                "shadow.evtx".to_string(),
                &key_nested,
                &false,
                &false,
                &stored_static.eventkey_alias,
            ));
        }

        let detection = Detection::new(all_rules);
        let batch_index = BatchIndex::build(&records, detection.has_event_id_only_gates);

        // Shadow proof: for every rule AND every record skipped by its RuleGate, verify that
        // evaluating the rule directly produces `false` (zero false negatives).
        let mut skipped_pairs = 0usize;
        for (r_idx, rule) in detection.rules.iter().enumerate() {
            let gate = &detection.rule_gates[r_idx];
            let candidates = batch_index.candidates_for(gate);
            let mut admitted: HashSet<usize> = HashSet::new();
            match &candidates {
                CandidateRecords::None => {}
                CandidateRecords::All => admitted.extend(0..records.len()),
                CandidateRecords::SingleSlice(sid) => {
                    admitted.extend(batch_index.slices[*sid].iter().copied());
                }
                CandidateRecords::Merged(idxs) => {
                    admitted.extend(idxs.iter().copied());
                }
            }
            for (rec_idx, rec) in records.iter().enumerate() {
                if !admitted.contains(&rec_idx) {
                    skipped_pairs += 1;
                    assert!(
                        !rule.detection.select(rec, &stored_static.eventkey_alias),
                        "Shadow mismatch: rule {} was gated out on record {} ({:?}, {:?}) yet matched!",
                        rule.rule_path,
                        rec_idx,
                        rec.get_value("Channel"),
                        rec.get_value("EventID"),
                    );
                }
            }
        }
        assert!(
            skipped_pairs > 0,
            "expected gate to skip non-matching pairs"
        );
    }
}
