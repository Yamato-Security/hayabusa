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

use crate::detections::configs::{OutputOption, SearchOption};
use crate::detections::field_data_map::{FieldDataMap, FieldDataMapKey};
use crate::detections::message::{self, DetectInfo};
use crate::detections::utils::{format_time, get_writable_color};
use crate::results::{OutputWriter, ResultOutputState, ResultWriter};
use crate::{
    detections::{
        configs::{Action, EventKeyAliasConfig, StoredStatic},
        detection::EvtxRecordInfo,
        message::AlertMessage,
        utils::{self, write_color_buffer},
    },
    options::profile::Profile,
    results::output_json_str,
};
use chrono::{TimeZone, Utc};
use compact_str::CompactString;
use downcast_rs::__std::process;
use hashbrown::{HashMap, HashSet};
use itertools::Itertools;
use num_format::{Locale, ToFormattedString};
use regex::Regex;
use std::io::{self, Write};
use termcolor::{BufferWriter, Color, ColorChoice};
use wildmatch::WildMatch;

// Column headers for the search output (CSV header row / terminal column names).
const OUTPUT_HEADERS: [&str; 8] = [
    "Timestamp",
    "EventTitle",
    "Hostname",
    "Channel",
    "Event ID",
    "Record ID",
    "AllFieldInfo",
    "EvtxFile",
];

// Timestamp, hostname, channel, event ID, record ID, all field info and source path.
type SearchHit = (
    CompactString,
    CompactString,
    CompactString,
    CompactString,
    CompactString,
    CompactString,
    CompactString,
);

/// Runs the `search` command: checks event records against the given keywords or regex and either
/// collects the hits for sorted output or writes them out on the fly.
#[derive(Debug, Clone)]
pub struct EventSearch {
    // Path of the evtx file that the record currently being processed came from.
    pub filepath: CompactString,
    // Hit records collected for later sorting when the sort_events option is set.
    pub search_result: HashSet<SearchHit>,
    // Total number of hits, counted even when records are written on the fly instead of collected.
    pub search_result_cnt: u64,
}

impl EventSearch {
    pub fn new(filepath: CompactString, search_result: HashSet<SearchHit>) -> EventSearch {
        EventSearch {
            filepath,
            search_result,
            search_result_cnt: 0,
        }
    }

    /// Entry point of the search process. Runs the keyword search when keywords were given and
    /// the regex search when a regex was given; otherwise does nothing.
    pub fn search_start(
        &mut self,
        records: &[EvtxRecordInfo],
        stored_static: &StoredStatic,
        output: &mut OutputWriter,
    ) -> io::Result<()> {
        let search_option = stored_static.search_option.as_ref().unwrap();
        let default_details_abbr = self.get_default_details_mapping_table(stored_static);
        if search_option
            .keywords
            .as_ref()
            .is_some_and(|keywords| !keywords.is_empty())
        {
            self.search_keyword(
                records,
                search_option,
                stored_static,
                &default_details_abbr,
                output,
            )?;
        }
        if search_option.regex.is_some() {
            self.search_regex(
                records,
                search_option,
                stored_static,
                &default_details_abbr,
                output,
            )?;
        }
        // A buffered write may succeed even on a full disk. Check it before reading another batch.
        if !search_option.sort_events {
            output.flush()?;
        }
        Ok(())
    }

    /// Returns whether the event record satisfies every filter condition. For each filtered
    /// field, all of its wildcard patterns must match the field value, which is resolved through
    /// the event key aliases first and the raw EventData fields second.
    fn filter_record(
        &mut self,
        record: &EvtxRecordInfo,
        filter_rule: &HashMap<String, Vec<WildMatch>>,
        eventkey_alias: &EventKeyAliasConfig,
    ) -> bool {
        filter_rule.iter().all(|(field_name, patterns)| {
            let alias_target_val = utils::get_serde_number_to_string(
                utils::get_event_value(field_name, &record.record, eventkey_alias)
                    .unwrap_or(&serde_json::Value::Null),
                true,
            )
            .unwrap_or_else(|| "n/a".into())
            .replace(['"', '\''], "");
            // If matched by alias, there is no need to search fields not registered in the alias, so return true.
            if patterns
                .iter()
                .all(|search_target| search_target.matches(&alias_target_val))
            {
                return true;
            }

            // Also search fields not registered in the alias.
            let allfieldinfo = match utils::get_serde_number_to_string(
                &record.record["Event"]["EventData"][field_name],
                true,
            ) {
                Some(eventdata) => eventdata,
                _ => CompactString::new("-"),
            };
            patterns
                .iter()
                .all(|search_target| search_target.matches(&allfieldinfo))
        })
    }

    /// Builds a per-"Provider_EventID" table that maps full field names to their abbreviations
    /// (e.g. "CommandLine" -> "Cmdline"), parsed from the default_details.txt templates of the
    /// form "Cmdline: %CommandLine% ¦ Proc: %Image% ...". Used to shorten the AllFieldInfo output.
    fn get_default_details_mapping_table(
        &self,
        stored_static: &StoredStatic,
    ) -> HashMap<CompactString, HashMap<CompactString, CompactString>> {
        let mut ret: HashMap<CompactString, HashMap<CompactString, CompactString>> = HashMap::new();
        let mut default_details_abbr: HashMap<CompactString, CompactString> = HashMap::new();
        for (provider_eventid, details_template) in stored_static.default_details.iter() {
            details_template.split(" ¦ ").for_each(|field_template| {
                let abbr_and_full = field_template.split(": ").collect_vec();
                if abbr_and_full.len() == 2 {
                    let abbr: CompactString = abbr_and_full[0].into();
                    let full: CompactString = abbr_and_full[1].replace("%", "").trim().into();
                    default_details_abbr.insert(full, abbr);
                }
            });
            ret.insert(provider_eventid.clone(), default_details_abbr.clone());
            default_details_abbr.clear();
        }
        ret
    }

    /// Checks each record against the keywords given in the search command options and collects
    /// or outputs the matching records.
    fn search_keyword(
        &mut self,
        records: &[EvtxRecordInfo],
        search_option: &SearchOption,
        stored_static: &StoredStatic,
        allfield_replace_table: &HashMap<CompactString, HashMap<CompactString, CompactString>>,
        output: &mut OutputWriter,
    ) -> io::Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        if search_option.keywords.is_none() {
            return Ok(());
        }
        let keywords = search_option.keywords.as_ref().unwrap();
        if keywords.is_empty() {
            return Ok(());
        }

        let filter_rule = create_filter_rule(&search_option.filter);
        let (case_insensitive_flag, and_logic_flag) = match &stored_static.config.action {
            Some(Action::Search(opt)) => (opt.ignore_case, opt.and_logic),
            _ => (false, false),
        };

        for record in records.iter() {
            // Skip records that do not satisfy the filter conditions.
            if !self.filter_record(record, &filter_rule, &stored_static.eventkey_alias) {
                continue;
            }

            // Check whether the record contains the keywords (all of them when the and_logic
            // option is set, otherwise any of them).
            let search_target = if case_insensitive_flag {
                record.data_string.to_lowercase()
            } else {
                record.data_string.to_string()
            };
            self.filepath = CompactString::from(record.evtx_filepath.as_str());

            let contain_keywords = |keywords: &[String]| -> bool {
                if and_logic_flag {
                    keywords.iter().all(|key| {
                        let converted_key = if case_insensitive_flag {
                            key.to_lowercase()
                        } else {
                            key.to_string()
                        };
                        utils::contains_str(&search_target, &converted_key)
                    })
                } else {
                    keywords.iter().any(|key| {
                        let converted_key = if case_insensitive_flag {
                            key.to_lowercase()
                        } else {
                            key.to_string()
                        };
                        utils::contains_str(&search_target, &converted_key)
                    })
                }
            };
            if !contain_keywords(keywords) {
                continue;
            }

            self.emit_hit(
                record,
                output,
                search_option,
                stored_static,
                allfield_replace_table,
            )?;
        }
        Ok(())
    }

    /// Checks each record against the regex given in the search command options and collects or
    /// outputs the matching records.
    fn search_regex(
        &mut self,
        records: &[EvtxRecordInfo],
        search_option: &SearchOption,
        stored_static: &StoredStatic,
        allfield_replace_table: &HashMap<CompactString, HashMap<CompactString, CompactString>>,
        output: &mut OutputWriter,
    ) -> io::Result<()> {
        let re = Regex::new(search_option.regex.as_ref().unwrap()).unwrap_or_else(|err| {
            AlertMessage::alert(&format!("Failed to create regex pattern. \n{err}")).ok();
            process::exit(1);
        });
        if records.is_empty() {
            return Ok(());
        }

        let filter_rule = create_filter_rule(&search_option.filter);
        for record in records.iter() {
            // Skip this record if it does not satisfy the filter conditions.
            if !self.filter_record(record, &filter_rule, &stored_static.eventkey_alias) {
                continue;
            }

            // Check whether the regex matches the record.
            self.filepath = CompactString::from(record.evtx_filepath.as_str());
            if !re.is_match(&record.data_string) {
                continue;
            }

            self.emit_hit(
                record,
                output,
                search_option,
                stored_static,
                allfield_replace_table,
            )?;
        }
        Ok(())
    }

    /// Emits one matched record: with `--sort` it collects the hit for later sorting, otherwise it
    /// writes it out on the fly. Shared tail of `search_keyword` and `search_regex` (the caller
    /// sets `self.filepath` before invoking this). Looks up the record's abbreviation table by
    /// `Provider_EventID`, normalizes the AllFieldInfo whitespace, and applies the abbreviations.
    fn emit_hit(
        &mut self,
        record: &EvtxRecordInfo,
        output: &mut OutputWriter,
        search_option: &SearchOption,
        stored_static: &StoredStatic,
        allfield_replace_table: &HashMap<CompactString, HashMap<CompactString, CompactString>>,
    ) -> io::Result<()> {
        let (timestamp, hostname, channel, eventid, recordid, allfieldinfo) =
            extract_search_event_info(
                record,
                &stored_static.eventkey_alias,
                stored_static.output_option.as_ref().unwrap(),
                &stored_static.field_data_map,
            );
        // Look up the field-name abbreviation table for this record's provider and event ID.
        let target_allfieldinfo_abbr_table = allfield_replace_table.get(
            format!(
                "{}_{}",
                record.record["Event"]["System"]["Provider_attributes"]["Name"]
                    .to_string()
                    .replace('\"', ""),
                eventid
            )
            .as_str(),
        );
        // Field values now carry real \r/\n/\t (kept by utils::remove_sp_char); split on them, drop
        // empty pieces, re-join with single spaces, and shorten full field names to abbreviations.
        let abbreviated_all_field_info = self.replace_all_field_info_abbr(
            allfieldinfo
                .split(['\r', '\n', '\t'])
                .filter(|segment| !segment.is_empty())
                .join(" ")
                .as_str(),
            target_allfieldinfo_abbr_table,
        );

        let hit = (
            timestamp,
            hostname,
            channel,
            eventid,
            recordid,
            abbreviated_all_field_info,
            self.filepath.clone(),
        );
        if search_option.sort_events {
            self.search_result.insert(hit);
        } else {
            output.write_search_hit(
                hit,
                search_option,
                stored_static,
                self.search_result_cnt == 0,
            )?;
        }
        self.search_result_cnt += 1;
        Ok(())
    }

    /// Replaces full field names in the given AllFieldInfo string with their abbreviations from
    /// default_details.txt (e.g. "CommandLine" -> "Cmdline"). Replacement is applied in ascending
    /// order of field-name length.
    fn replace_all_field_info_abbr(
        &self,
        value: &str,
        all_field_info_abbr: Option<&HashMap<CompactString, CompactString>>,
    ) -> CompactString {
        let mut pairs = if let Some(abbr_map) = all_field_info_abbr {
            abbr_map.iter().collect::<Vec<_>>()
        } else {
            vec![]
        };
        if pairs.is_empty() {
            return value.into();
        }
        pairs.sort_unstable_by_key(|pair| pair.0.len());
        let mut all_field_info = value.to_string();
        for (full_name, abbr) in pairs {
            all_field_info = all_field_info.replace(full_name.as_str(), abbr.as_str());
        }
        all_field_info.into()
    }
}

impl OutputWriter {
    /// Use one writer for the entire search, including the sorted results at the end.
    fn write_search_hit(
        &mut self,
        (timestamp, hostname, channel, event_id, record_id, all_field_info, evtx_file): SearchHit,
        search_option: &SearchOption,
        stored_static: &StoredStatic,
        first_hit: bool,
    ) -> io::Result<()> {
        if first_hit {
            if self.display_flag {
                write_color_buffer(
                    &self.display_writer,
                    None,
                    &OUTPUT_HEADERS.join(" · "),
                    true,
                )?;
            } else if let ResultWriter::Csv(csv) = &mut self.result_writer {
                csv.write_record(OUTPUT_HEADERS)?;
            }
        }

        let event_title = if let Some(event_info) = stored_static
            .event_timeline_config
            .get_event_id(&channel.to_ascii_lowercase(), &event_id)
        {
            CompactString::from(event_info.event_title.as_str())
        } else {
            "-".into()
        };
        let abbr_channel = stored_static.generic_abbr_matcher.replace_all(
            stored_static
                .channel_abbr_config
                .get(&channel.to_ascii_lowercase())
                .unwrap_or(&channel)
                .as_str(),
            &stored_static.generic_abbr_values,
        );
        let get_char_color = |output_char_color: Option<Color>| {
            if stored_static.common_options.no_color {
                None
            } else {
                output_char_color
            }
        };

        let fmted_all_field_info = all_field_info.split_whitespace().join(" ");
        // Depending on the output options, the " ¦ " separator between fields is replaced with a
        // newline (multiline file output) or a tab.
        let all_field_info = if search_option.output.is_some() && stored_static.multiline_flag {
            fmted_all_field_info.replace(" ¦ ", "\r\n")
        } else if stored_static.tab_separator_flag {
            fmted_all_field_info.replace(" ¦ ", "\t")
        } else {
            fmted_all_field_info
        };
        let record_data = vec![
            timestamp.as_str(),
            event_title.as_str(),
            hostname.as_str(),
            abbr_channel.as_str(),
            event_id.as_str(),
            record_id.as_str(),
            all_field_info.as_str(),
            evtx_file.as_str(),
        ];
        if !self.display_flag
            && let ResultWriter::Csv(csv) = &mut self.result_writer
        {
            csv.write_record(&record_data)?;
        } else if !self.display_flag
            && let ResultWriter::Json { writer, first } = &mut self.result_writer
        {
            let mut detail_infos: HashMap<CompactString, Vec<CompactString>> = HashMap::default();
            detail_infos.insert(
                CompactString::from("#AllFieldInfo"),
                all_field_info
                    .split('¦')
                    .map(CompactString::from)
                    .collect_vec(),
            );
            let mut detect_info = DetectInfo::default();
            detect_info.output_fields.push((
                CompactString::from("Timestamp"),
                Profile::Timestamp(timestamp.into()),
            ));
            detect_info.output_fields.push((
                CompactString::from("Hostname"),
                Profile::Computer(hostname.into()),
            ));
            detect_info.output_fields.push((
                CompactString::from("Channel"),
                Profile::Channel(abbr_channel.into()),
            ));
            detect_info.output_fields.push((
                CompactString::from("Event ID"),
                Profile::EventID(event_id.into()),
            ));
            detect_info.output_fields.push((
                CompactString::from("Record ID"),
                Profile::RecordID(record_id.into()),
            ));
            detect_info.output_fields.push((
                CompactString::from("EventTitle"),
                Profile::Literal(event_title.into()),
            ));
            detect_info.output_fields.push((
                CompactString::from("AllFieldInfo"),
                Profile::AllFieldInfo(all_field_info.into()),
            ));
            detect_info.output_fields.push((
                CompactString::from("EvtxFile"),
                Profile::EvtxFile(evtx_file.into()),
            ));
            detect_info.details_convert_map = detail_infos;
            let mut result_state = ResultOutputState::default();
            let (output_json_str_ret, _) = output_json_str(
                &detect_info,
                &mut result_state,
                search_option.jsonl_output,
                false,
                false,
            );

            if search_option.jsonl_output {
                writeln!(writer, "{{{output_json_str_ret}}}")?;
            } else {
                if !*first {
                    writer.write_all(b"\n")?;
                }
                write!(writer, "{{\n{output_json_str_ret}\n}}")?;
                *first = false;
            }
        } else {
            for (record_field_idx, record_field_data) in record_data.iter().enumerate() {
                let newline_flag = record_field_idx == record_data.len() - 1;
                if record_field_idx == 6 {
                    // Output the AllFieldInfo column: print each "name: value" pair in two
                    // colors, with " ¦ " between pairs.
                    let all_field_sep_info = all_field_info.split('¦').collect::<Vec<&str>>();
                    for (field_idx, fields) in all_field_sep_info.iter().enumerate() {
                        let mut separated_fields_data = fields
                            .split(':')
                            .map(|part| part.split_whitespace().join(" "));
                        write_color_buffer(
                            &self.display_writer,
                            get_char_color(Some(Color::Rgb(255, 158, 61))),
                            &format!("{}: ", separated_fields_data.next().unwrap()),
                            newline_flag,
                        )?;
                        write_color_buffer(
                            &self.display_writer,
                            get_char_color(Some(Color::Rgb(0, 255, 255))),
                            separated_fields_data.join(":").trim(),
                            newline_flag,
                        )?;
                        if field_idx != all_field_sep_info.len() - 1 {
                            write_color_buffer(&self.display_writer, None, " ¦ ", newline_flag)?;
                        }
                    }
                } else if record_field_idx == 0 || record_field_idx == 1 {
                    // Display timestamp and event title in the same color.
                    write_color_buffer(
                        &self.display_writer,
                        get_char_color(Some(Color::Rgb(0, 255, 0))),
                        record_field_data,
                        newline_flag,
                    )?;
                } else {
                    write_color_buffer(
                        &self.display_writer,
                        None,
                        record_field_data,
                        newline_flag,
                    )?;
                }

                if !newline_flag {
                    write_color_buffer(
                        &self.display_writer,
                        get_char_color(Some(Color::Rgb(238, 102, 97))),
                        " · ",
                        false,
                    )?;
                }
            }
            writeln!(io::stdout()).inspect_err(crate::stdout::record)?;
        }
        Ok(())
    }
}

/// Parses the filter conditions ("FieldName:value" strings with wildcard support) into a map from
/// field name to wildcard patterns. Surrounding double quotes are stripped, and conditions
/// without a colon are ignored.
fn create_filter_rule(filters: &[String]) -> HashMap<String, Vec<WildMatch>> {
    filters
        .iter()
        .fold(HashMap::new(), |mut acc, filter_condition| {
            let prefix_trim_condition = filter_condition
                .strip_prefix('"')
                .unwrap_or(filter_condition);
            let trimmed_condition = prefix_trim_condition
                .strip_suffix('"')
                .unwrap_or(prefix_trim_condition);
            let condition = trimmed_condition.split(':').map(|x| x.trim()).collect_vec();
            if condition.len() != 1 {
                let acc_val = acc.entry(condition[0].to_string()).or_insert(vec![]);
                condition[1..]
                    .iter()
                    .for_each(|pattern| acc_val.push(WildMatch::new(pattern)));
            }
            acc
        })
}

/// Extracts the output fields (timestamp, hostname, channel, event ID, record ID, AllFieldInfo)
/// from an event record that matched the search conditions.
fn extract_search_event_info(
    record: &EvtxRecordInfo,
    eventkey_alias: &EventKeyAliasConfig,
    output_option: &OutputOption,
    field_data_map: &Option<FieldDataMap>,
) -> (
    CompactString,
    CompactString,
    CompactString,
    CompactString,
    CompactString,
    CompactString,
) {
    // Fall back to the UNIX epoch when the record's timestamp cannot be parsed.
    let default_time = Utc.with_ymd_and_hms(1970, 1, 1, 0, 0, 0).unwrap();
    let timestamp_datetime = message::get_event_time(&record.record, false).unwrap_or(default_time);

    let timestamp = format_time(
        &timestamp_datetime,
        false,
        &output_option.time_format_options,
    );

    let hostname = CompactString::from(
        utils::get_serde_number_to_string(
            utils::get_event_value("Computer", &record.record, eventkey_alias)
                .unwrap_or(&serde_json::Value::Null),
            true,
        )
        .unwrap_or_else(|| "n/a".into())
        .replace(['"', '\''], ""),
    );

    let channel =
        utils::get_serde_number_to_string(&record.record["Event"]["System"]["Channel"], false)
            .unwrap_or_default();
    let mut eventid = String::new();
    match utils::get_event_value("EventID", &record.record, eventkey_alias) {
        Some(evtid) if evtid.is_u64() => {
            eventid.push_str(evtid.to_string().as_str());
        }
        _ => {
            eventid.push('-');
        }
    }

    let recordid = match utils::get_serde_number_to_string(
        &record.record["Event"]["System"]["EventRecordID"],
        true,
    ) {
        Some(recid) => recid,
        _ => CompactString::new("-"),
    };

    // Map only matched records, using the original channel and field names before
    // display abbreviations. Keywords, regexes and -F still see the raw event.
    let map_key = FieldDataMapKey {
        channel: channel.to_lowercase(),
        event_id: eventid.into(),
    };
    // Most event types have no mappings. Skip per-field lookups for those events.
    let mappings = match field_data_map {
        Some(map) if map.contains_key(&map_key) => field_data_map,
        _ => &None,
    };
    let datainfo = utils::create_recordinfos(&record.record, &map_key, mappings);
    let allfieldinfo = if !datainfo.is_empty() {
        datainfo.join(" ¦ ").into()
    } else {
        CompactString::new("-")
    };

    (
        timestamp,
        hostname,
        channel,
        map_key.event_id,
        recordid,
        allfieldinfo,
    )
}

/// Outputs the collected search results to standard output or a file, followed by the total
/// number of findings. When the sort_events option is false, the hits were already written on
/// the fly, so only the summary is printed here.
pub fn search_result_dsp_msg(
    event_search: &mut EventSearch,
    search_option: &SearchOption,
    stored_static: &StoredStatic,
    output: &mut OutputWriter,
) -> io::Result<()> {
    if search_option.sort_events {
        // Sort hits by timestamp, then record ID (string comparison), then evtx file path.
        let hit_records = std::mem::take(&mut event_search.search_result)
            .into_iter()
            .sorted_unstable_by(|a, b| {
                Ord::cmp(&a.0, &b.0)
                    .then_with(|| Ord::cmp(&a.4, &b.4))
                    .then_with(|| Ord::cmp(&a.6, &b.6))
            });
        for (index, hit) in hit_records.enumerate() {
            output.write_search_hit(hit, search_option, stored_static, index == 0)?;
        }
    }
    output.finish_search()?;

    if event_search.search_result_cnt == 0 {
        write_color_buffer(
            &BufferWriter::stdout(ColorChoice::Always),
            Some(Color::Rgb(238, 102, 97)),
            "\nNo matches found.\n",
            true,
        )
        .ok();
    }
    write_color_buffer(
        &BufferWriter::stdout(ColorChoice::Always),
        get_writable_color(
            Some(Color::Rgb(0, 255, 0)),
            stored_static.common_options.no_color,
        ),
        "Total findings: ",
        false,
    )
    .ok();
    write_color_buffer(
        &BufferWriter::stdout(ColorChoice::Always),
        None,
        event_search
            .search_result_cnt
            .to_formatted_string(&Locale::en)
            .as_str(),
        true,
    )
    .ok();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detections::configs::Config;
    use crate::results::{OutputPathChanged, init_writer};
    use std::fs;

    fn search_config(options: SearchOption) -> StoredStatic {
        StoredStatic::create_static_data(Config {
            action: Some(Action::Search(options)),
            debug: false,
        })
    }

    fn event(file: &str) -> EvtxRecordInfo {
        let record =
            serde_json::json!({"Event": {"System": {"Channel": "Security", "EventID": 4698}}});
        EvtxRecordInfo {
            evtx_filepath: file.to_owned(),
            data_string: record.to_string(),
            record,
            key_to_value: HashMap::new(),
            recovered_record: false,
            header_timestamp: None,
        }
    }

    // A short write is legal. The next write fails. With no limit, only flush fails.
    struct FailingDestination(Option<usize>);

    impl Write for FailingDestination {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let Some(left) = &mut self.0 else {
                return Ok(bytes.len());
            };
            if *left == 0 {
                return Err(io::Error::other("write failed after partial data"));
            }
            let written = bytes.len().min(*left);
            *left -= written;
            Ok(written)
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.0.is_none() {
                return Err(io::Error::other("flush failed"));
            }
            Ok(())
        }
    }

    #[test]
    fn search_propagates_partial_write_and_flush_only_errors() {
        for sort_events in [false, true] {
            for (limit, reason) in [
                (Some(10), "write failed after partial data"),
                (None, "flush failed"),
            ] {
                let dir = tempfile::tempdir().unwrap();
                let config = search_config(SearchOption {
                    output: Some(dir.path().join("out.jsonl")),
                    keywords: Some(vec!["Security".into()]),
                    jsonl_output: true,
                    sort_events,
                    ..Default::default()
                });
                let mut output = init_writer(&config);
                let ResultWriter::Json { writer, .. } = &mut output.result_writer else {
                    panic!("expected JSON output");
                };
                *writer = Box::new(FailingDestination(limit));
                let mut search = EventSearch::new("".into(), HashSet::new());
                let batch = search.search_start(&[event("a.evtx")], &config, &mut output);
                let error = if sort_events {
                    batch.unwrap();
                    search_result_dsp_msg(
                        &mut search,
                        config.search_option.as_ref().unwrap(),
                        &config,
                        &mut output,
                    )
                    .unwrap_err()
                } else {
                    batch.unwrap_err()
                };
                assert_eq!(error.to_string(), reason);
            }
        }
    }

    #[test]
    fn moved_export_keeps_every_record_and_is_reported_as_moved() {
        // With and without a new file put in the export's place.
        for replace in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("out.csv");
            let original = dir.path().join("moved.csv");
            let config = search_config(SearchOption {
                output: Some(path.clone()),
                regex: Some(".*".into()),
                ..Default::default()
            });
            let mut search = EventSearch::new("".into(), HashSet::new());
            let mut output = init_writer(&config);
            search
                .search_start(&[event("a.evtx")], &config, &mut output)
                .unwrap();
            fs::rename(&path, &original).unwrap();
            if replace {
                fs::write(&path, "unrelated").unwrap();
            }
            search
                .search_start(&[event("b.evtx")], &config, &mut output)
                .unwrap();
            let error = search_result_dsp_msg(
                &mut search,
                config.search_option.as_ref().unwrap(),
                &config,
                &mut output,
            )
            .unwrap_err();
            assert!(OutputPathChanged::is(&error), "{replace}: {error}");
            if replace {
                assert_eq!(fs::read_to_string(&path).unwrap(), "unrelated");
            } else {
                assert!(!path.exists());
            }
            let mut csv = csv::Reader::from_path(original).unwrap();
            assert!(csv.headers().unwrap().iter().eq(OUTPUT_HEADERS));
            let files: Vec<_> = csv
                .records()
                .map(|row| row.unwrap()[7].to_owned())
                .collect();
            assert_eq!(files, ["a.evtx", "b.evtx"]);
        }
    }
}
