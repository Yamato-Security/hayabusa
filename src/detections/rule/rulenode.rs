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

use hashbrown::HashMap;
use indexmap::IndexMap;
use itertools::Itertools;
use nested::Nested;
use std::cmp::PartialEq;
use std::{
    fmt::Debug,
    sync::{Arc, Mutex},
    vec,
};
use yaml_rust2::Yaml;

use crate::detections::configs::{EventKeyAliasConfig, StoredStatic};
use crate::detections::detection::EvtxRecordInfo;

use super::aggregation_parser::{self, AggregationParseInfo};
use super::condition_parser;
use super::count::{self, AggRecordTimeInfo, AggResult, TimeFrameInfo};
use super::selectionnodes::{self, ContainsList, SelectionNode};

pub fn create_rule(rule_path: String, yaml: Yaml) -> RuleNode {
    RuleNode::new(rule_path, yaml)
}

/// The `correlation.type` of a Sigma correlation rule.
#[derive(Debug, PartialEq, Eq)]
pub enum CorrelationType {
    /// Not a correlation rule (also used for unknown correlation types).
    None,
    /// `event_count`: counts matching events per group.
    EventCount,
    /// `value_count`: counts distinct field values per group.
    ValueCount,
    /// `temporal`: all referenced rules (matched by id, title or name) must match within the
    /// timespan, in any order.
    Temporal(Vec<String>),
    /// `temporal_ordered`: like `temporal`, but the referenced rules are expected to occur in
    /// the listed order (the current implementation only checks order relative to the first
    /// referenced rule's results).
    TemporalOrdered(Vec<String>),
    /// Assigned by the correlation parser (never by `CorrelationType::new`) to a rule that is
    /// referenced by a temporal correlation rule. The bool is the correlation rule's `generate`
    /// flag (whether the referenced rule's own matches are also output) and the String is the
    /// rule id used to link its results to the temporal rule.
    TemporalRef(bool, String),
}

impl CorrelationType {
    fn new(yaml: &Yaml) -> CorrelationType {
        if yaml["correlation"]["type"].as_str().is_none() {
            return CorrelationType::None;
        }
        let correlation_type = yaml["correlation"]["type"].as_str().unwrap();
        match correlation_type {
            "event_count" => CorrelationType::EventCount,
            "value_count" => CorrelationType::ValueCount,
            "temporal" | "temporal_ordered" => {
                let rules: Vec<String> = yaml["correlation"]["rules"]
                    .as_vec()
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|rule| rule.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                if correlation_type == "temporal" {
                    CorrelationType::Temporal(rules)
                } else {
                    CorrelationType::TemporalOrdered(rules)
                }
            }
            // Unknown correlation types map to None; the correlation parser later rejects such
            // rules with a parse error, so they never match.
            _ => CorrelationType::None,
        }
    }
}

/// Node representing a Rule file.
pub struct RuleNode {
    pub rule_path: String,
    pub yaml: Yaml,
    pub detection: DetectionNode,
    pub(super) countdata: HashMap<String, Vec<AggRecordTimeInfo>>,
    pub correlation_type: CorrelationType,
}

// Debug cannot be derived because DetectionNode holds `dyn SelectionNode` trait objects, so this
// implementation intentionally produces no output.
impl Debug for RuleNode {
    fn fmt(&self, _f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Result::Ok(())
    }
}

impl RuleNode {
    pub fn new(rule_path: String, yaml_data: Yaml) -> RuleNode {
        RuleNode {
            correlation_type: CorrelationType::new(&yaml_data),
            rule_path,
            yaml: yaml_data,
            detection: DetectionNode::new(),
            countdata: HashMap::new(),
        }
    }

    /// Creates a RuleNode with a pre-built DetectionNode. Used by the correlation parser, which
    /// assembles the detection from the rules referenced by a correlation rule.
    pub(super) fn new_with_detection(
        rule_path: String,
        yaml_data: Yaml,
        detection: DetectionNode,
    ) -> RuleNode {
        RuleNode {
            correlation_type: CorrelationType::new(&yaml_data),
            rule_path,
            yaml: yaml_data,
            detection,
            countdata: HashMap::new(),
        }
    }

    /// Parses and validates the rule's detection section, collecting all error messages.
    pub fn init(&mut self, _stored_static: &StoredStatic) -> Result<(), Vec<String>> {
        let mut errmsgs: Vec<String> = vec![];
        // Correlation rules get their DetectionNode built later by
        // correlation_parser::parse_correlation_rules, so there is nothing to initialize here.
        if !&self.yaml["correlation"].is_badvalue() {
            return Result::Ok(());
        }

        // Initialize the detection node.
        let detection_result = self.detection.init(&self.yaml["detection"]);
        if let Err(err_detail) = detection_result {
            errmsgs.extend(err_detail);
        }

        if errmsgs.is_empty() {
            Result::Ok(())
        } else {
            Result::Err(errmsgs)
        }
    }

    /// Evaluates this rule's condition against a single event record. When the record matches and
    /// the rule has an aggregation condition (count etc.), the record is also registered in
    /// countdata for later aggregation evaluation.
    pub fn select(
        &mut self,
        event_record: &EvtxRecordInfo,
        verbose_flag: bool,
        quiet_errors_flag: bool,
        json_input_flag: bool,
        eventkey_alias: &EventKeyAliasConfig,
        error_log_stack: &Mutex<Nested<String>>,
    ) -> bool {
        let result = self.detection.select(event_record, eventkey_alias);
        if result && self.has_agg_condition() {
            count::count(
                self,
                event_record,
                verbose_flag,
                quiet_errors_flag,
                json_input_flag,
                eventkey_alias,
                error_log_stack,
            );
        }
        result
    }
    /// Returns whether an aggregation condition exists.
    pub fn has_agg_condition(&self) -> bool {
        self.detection.aggregation_condition.is_some()
    }
    /// Returns the results of evaluating the aggregation condition as an array.
    pub fn judge_satisfy_aggcondition(&self, stored_static: &StoredStatic) -> Vec<AggResult> {
        let mut ret = Vec::new();
        if !self.has_agg_condition() {
            return ret;
        }
        ret.append(&mut count::aggregation_condition_select(
            self,
            stored_static,
        ));
        ret
    }
    /// Returns whether any records have been accumulated for count aggregation.
    pub fn check_exist_countdata(&self) -> bool {
        !self.countdata.is_empty()
    }
    /// Returns the AggregationParseInfo (aggregation condition) of this rule, if any.
    pub fn get_agg_condition(&self) -> Option<&AggregationParseInfo> {
        if self.detection.aggregation_condition.as_ref().is_some() {
            return self.detection.aggregation_condition.as_ref();
        }
        None
    }
}

/// Collects every field key referenced by the leaf selection nodes in the rule's detection
/// section. These keys determine which values are extracted up front from each event record.
pub fn get_detection_keys(node: &RuleNode) -> Nested<String> {
    let mut ret = Nested::<String>::new();
    let detection = &node.detection;
    for selection in detection.name_to_selection.values() {
        for node in selection.get_descendants() {
            ret.extend(node.get_keys().into_iter().filter(|key| !key.is_empty()));
        }
    }

    ret
}

/// Selections in YAML declaration order. Wildcard conditions visit matching names in this
/// order so authors can place a cheap short-circuit check before an expensive one.
pub type SelectionMap = IndexMap<String, Arc<Box<dyn SelectionNode>>>;

/// Node representing the detection of a Rule file.
pub struct DetectionNode {
    /// Compiled selection trees, keyed by their name under the detection node (e.g. "selection").
    pub name_to_selection: SelectionMap,
    /// The condition expression compiled into a single selection tree.
    pub condition: Option<Box<dyn SelectionNode>>,
    /// The aggregation part of the condition (after the pipe), e.g. `count() by field > 3`.
    pub aggregation_condition: Option<AggregationParseInfo>,
    /// The parsed `timeframe` value, used when evaluating the aggregation condition.
    pub timeframe: Option<TimeFrameInfo>,
}

impl DetectionNode {
    pub(super) fn new() -> DetectionNode {
        DetectionNode {
            name_to_selection: SelectionMap::new(),
            condition: Option::None,
            aggregation_condition: Option::None,
            timeframe: Option::None,
        }
    }

    /// Builds a DetectionNode directly from pre-compiled parts. Used by the correlation parser.
    pub fn new_with_data(
        name_to_selection: SelectionMap,
        condition: Option<Box<dyn SelectionNode>>,
        aggregation_condition: Option<AggregationParseInfo>,
        timeframe: Option<TimeFrameInfo>,
    ) -> DetectionNode {
        DetectionNode {
            name_to_selection,
            condition,
            aggregation_condition,
            timeframe,
        }
    }

    fn init(&mut self, detection_yaml: &Yaml) -> Result<(), Vec<String>> {
        // Initialize selection nodes.
        self.parse_name_to_selection(detection_yaml)?;

        // Get the value specified in timeframe.
        let timeframe = &detection_yaml["timeframe"];
        if !timeframe.is_badvalue() {
            let value = timeframe
                .as_str()
                .ok_or_else(|| vec!["Expected a timeframe string such as 5m.".to_owned()])?;
            let frame = TimeFrameInfo::from_text(value);
            frame.seconds().map_err(|msg| vec![msg])?;
            self.timeframe = Some(frame);
        }

        // Get the expression specified in condition.
        let condition = &detection_yaml["condition"].as_str();
        let raw_condition_str = if let Some(cond_str) = condition {
            *cond_str
        } else {
            // If condition is not specified, use the sole selection as the condition; having two
            // or more selections without a condition is an error.
            let mut keys = self.name_to_selection.keys();
            if keys.len() >= 2 {
                return Result::Err(vec![
                    "There is no condition node under detection.".to_string(),
                ]);
            }

            keys.next().unwrap()
        };
        // YAML block scalars preserve line breaks, but both the condition grammar and the
        // aggregation extraction expect a single-line expression. Normalize every whitespace run
        // to one space here so the selection and aggregation compilers see the same string.
        let single_line_condition = raw_condition_str.split_whitespace().join(" ");
        let condition_str = single_line_condition.as_str();

        // Parse condition and convert to SelectionNode.
        let mut err_msgs = vec![];
        let compiler = condition_parser::ConditionCompiler::new();
        let compile_result = compiler.compile_condition(condition_str, &self.name_to_selection);
        if let Result::Err(err_msg) = compile_result {
            err_msgs.extend(vec![err_msg]);
        } else {
            self.condition = Option::Some(compile_result.unwrap());
        }

        // Parse the aggregation condition (the part after the pipe in condition).
        let agg_compiler = aggregation_parser::AggregationConditionCompiler::new();
        let compile_result = agg_compiler.compile(condition_str);
        if let Result::Err(err_msg) = compile_result {
            err_msgs.push(err_msg);
        } else if let Result::Ok(info) = compile_result {
            self.aggregation_condition = info;
        }

        if err_msgs.is_empty() {
            Result::Ok(())
        } else {
            Result::Err(err_msgs)
        }
    }

    pub fn select(
        &self,
        event_record: &EvtxRecordInfo,
        eventkey_alias: &EventKeyAliasConfig,
    ) -> bool {
        if self.condition.is_none() {
            return false;
        }

        let condition = &self.condition.as_ref().unwrap();
        condition.select(event_record, eventkey_alias)
    }

    /// Parses every named selection under the detection node into a selection tree and stores it
    /// in name_to_selection.
    fn parse_name_to_selection(&mut self, detection_yaml: &Yaml) -> Result<(), Vec<String>> {
        let detection_hash = detection_yaml.as_hash();
        if detection_hash.is_none() {
            return Result::Err(vec!["Detection node was not found.".to_string()]);
        }

        // Parse selection.
        let detection_hash = detection_hash.unwrap();
        let keys = detection_hash.keys();
        let mut err_msgs = vec![];
        for key in keys {
            let Some(name) = key.as_str() else {
                err_msgs.push("Detection selection name must be a string.".to_owned());
                continue;
            };
            if name.is_empty() {
                continue;
            }
            // Ignore special keywords such as condition.
            if name == "condition" || name == "timeframe" {
                continue;
            }

            // Parse; if there are error messages, accumulate them in an array and return them.
            match self.parse_selection(&detection_hash[key]) {
                Ok(mut selection_node) => {
                    if let Err(err_detail) = selection_node.init() {
                        err_msgs.extend(err_detail);
                    } else {
                        let rc_selection = Arc::new(selection_node);
                        self.name_to_selection
                            .insert(name.to_string(), rc_selection);
                    }
                }
                Err(err_msg) => err_msgs.push(err_msg),
            }
        }
        if !err_msgs.is_empty() {
            return Result::Err(err_msgs);
        }

        // Having no selection node is an error.
        if self.name_to_selection.is_empty() {
            return Result::Err(vec![
                "There is no selection node under detection.".to_string(),
            ]);
        }

        Result::Ok(())
    }

    /// Parses a single named selection into a selection tree.
    fn parse_selection(&self, selection_yaml: &Yaml) -> Result<Box<dyn SelectionNode>, String> {
        Self::parse_selection_recursively(&Nested::<String>::new(), selection_yaml)
    }

    /// Recursively converts a selection's YAML into a tree of SelectionNodes: hashes become AND
    /// nodes, arrays become OR nodes (or AND/All nodes when the `|all` modifier is present), and
    /// scalars become leaf nodes holding the key path (`key_list`) and the value to match.
    fn parse_selection_recursively(
        key_list: &Nested<String>,
        yaml: &Yaml,
    ) -> Result<Box<dyn SelectionNode>, String> {
        // Empty lists and maps have no leaves to validate, and an empty AND matches every
        // event. Treat missing Base64 patterns as empty strings so matcher initialization
        // reports the same field-specific error. Preserve normal null checks on other fields.
        if (yaml.is_null()
            || yaml.as_vec().is_some_and(Vec::is_empty)
            || yaml.as_hash().is_some_and(|map| map.is_empty()))
            && key_list.get(0).is_some_and(|key| {
                key.split('|')
                    .skip(1)
                    .any(|p| matches!(p, "base64" | "base64offset"))
            })
        {
            return Ok(Box::new(selectionnodes::LeafSelectionNode::new(
                key_list.clone(),
                Yaml::String(String::new()),
            )));
        }
        if let Some(yaml_hash) = yaml.as_hash() {
            // Associative arrays are interpreted as AND conditions.
            let mut and_node = selectionnodes::NarySelectionNode::and();
            for (hash_key, child_yaml) in yaml_hash {
                let key_str = hash_key
                    .as_str()
                    .ok_or_else(|| "Detection selection key must be a string.".to_string())?;
                // Validate the field before dispatching on its value. Null, empty
                // collections and specialized map matchers can bypass DefaultMatcher.
                if key_list.is_empty() {
                    let mut modifiers = key_str.split('|').skip(1);
                    if modifiers.clone().any(|m| m == "windash") && modifiers.any(|m| m == "re") {
                        return Err(format!("Incompatible regex modifiers. [key:{key_str}]"));
                    }
                }
                let mut child_key_list = key_list.clone();
                child_key_list.push(key_str);
                let child_node = Self::parse_selection_recursively(&child_key_list, child_yaml)?;
                and_node.child_nodes.push(child_node);
            }
            Ok(Box::new(and_node))
        } else if let Some(values) = yaml.as_vec() {
            if key_list.len() == 1 && key_list[0].eq("|all") {
                // If the key is just "|all" (the keyless all modifier), every keyword in the list has
                // to match, so combine the children with an AND-op NarySelectionNode (AND semantics).
                let mut all_node = selectionnodes::NarySelectionNode::and();
                for child_yaml in values {
                    all_node
                        .child_nodes
                        .push(Self::parse_selection_recursively(key_list, child_yaml)?);
                }
                Ok(Box::new(all_node))
            } else if key_list.iter().any(|key: &str| key.contains("|all")) {
                // If the key carries the |all modifier (e.g. field|contains|all), the array of child
                // elements is interpreted as an AND condition.
                // When `neq` is also present, De Morgan flips the connective:
                // NOT(a AND b) == (NOT a) OR (NOT b), so build an OR node of the negated leaves instead.
                let mut children = Vec::with_capacity(values.len());
                for child_yaml in values {
                    children.push(Self::parse_selection_recursively(key_list, child_yaml)?);
                }
                if key_list
                    .iter()
                    .any(|key| key.split('|').skip(1).any(|modifier| modifier == "neq"))
                {
                    let mut or_node = selectionnodes::NarySelectionNode::or();
                    or_node.child_nodes = children;
                    Ok(Box::new(or_node))
                } else {
                    let mut and_node = selectionnodes::NarySelectionNode::and();
                    and_node.child_nodes = children;
                    Ok(Box::new(and_node))
                }
            } else if key_list
                .iter()
                .any(|key| key.split('|').skip(1).any(|modifier| modifier == "neq"))
            {
                // `neq` negates the whole comparison, so a plain (OR-linked) list of values under a `neq`
                // modifier means "different from ALL of them" (De Morgan: NOT(a OR b) == NOT a AND NOT b).
                // Interpret the array as an AND condition instead of the usual OR.
                let mut and_node = selectionnodes::NarySelectionNode::and();
                for child_yaml in values {
                    and_node
                        .child_nodes
                        .push(Self::parse_selection_recursively(key_list, child_yaml)?);
                }
                Ok(Box::new(and_node))
            } else {
                let mut or_node = selectionnodes::NarySelectionNode::or();
                if let Some((literals, remaining)) = ContainsList::compile(key_list, values) {
                    if remaining.is_empty() {
                        return Ok(Box::new(literals));
                    }
                    or_node.child_nodes.push(Box::new(literals));
                    for value in remaining {
                        or_node
                            .child_nodes
                            .push(Self::parse_selection_recursively(key_list, value)?);
                    }
                } else {
                    for value in values {
                        or_node
                            .child_nodes
                            .push(Self::parse_selection_recursively(key_list, value)?);
                    }
                }
                Ok(Box::new(or_node))
            }
        } else {
            // Items other than associative arrays and arrays are leaf nodes.
            Ok(Box::new(selectionnodes::LeafSelectionNode::new(
                key_list.clone(),
                yaml.to_owned(),
            )))
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use yaml_rust2::YamlLoader;

    use super::RuleNode;
    use crate::detections::{
        self,
        configs::{Action, Config, DfirTimelineOption, OutputOption, StoredStatic},
        rule::{aggregation_parser::AggregationConditionToken, create_rule},
        utils,
    };

    fn create_dummy_stored_static() -> StoredStatic {
        StoredStatic::create_static_data(Config {
            action: Some(Action::DfirTimeline(DfirTimelineOption {
                output_options: OutputOption {
                    min_level: "informational".to_string(),
                    no_wizard: true,
                    ..Default::default()
                },
                ..Default::default()
            })),
            debug: false,
        })
    }

    pub fn parse_rule_from_str(rule_str: &str) -> RuleNode {
        let rule_yaml = YamlLoader::load_from_str(rule_str);
        assert!(rule_yaml.is_ok());
        let rule_yamls = rule_yaml.unwrap();
        let mut rule_yaml = rule_yamls.into_iter();
        let mut rule_node = create_rule("testpath".to_string(), rule_yaml.next().unwrap());
        assert!(rule_node.init(&create_dummy_stored_static()).is_ok());
        rule_node
    }

    #[test]
    fn non_string_selection_name_does_not_silently_drop_a_condition() {
        let data = YamlLoader::load_from_str(
            "detection:\n  selection: {Channel: Security}\n  7: {EventID: 4625}",
        )
        .unwrap();
        let mut rule = create_rule("test.yml".to_owned(), data.into_iter().next().unwrap());
        let errors = rule.init(&create_dummy_stored_static()).unwrap_err();
        assert!(errors.iter().any(|msg| msg.contains("selection name")));
    }

    #[test]
    fn test_non_string_detection_key_returns_error() {
        let rule_str = r#"
title: Non-string key
id: 00000000-0000-0000-0000-000000000001
level: low
detection:
    selection:
        4625: true
    condition: selection
"#;
        let yaml = YamlLoader::load_from_str(rule_str)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let mut rule_node = create_rule("testpath".to_string(), yaml);
        let res = rule_node.init(&create_dummy_stored_static());
        assert!(res.is_err());
    }

    fn check_select(rule_str: &str, record_str: &str, expect_select: bool) {
        let mut rule_node = parse_rule_from_str(rule_str);
        let dummy_stored_static = create_dummy_stored_static();

        match serde_json::from_str(record_str) {
            Ok(record) => {
                let keys = detections::rule::get_detection_keys(&rule_node);
                let recinfo = utils::create_rec_info(
                    record,
                    "testpath".to_owned(),
                    &keys,
                    &false,
                    &false,
                    &dummy_stored_static.eventkey_alias,
                );
                assert_eq!(
                    rule_node.select(
                        &recinfo,
                        dummy_stored_static.verbose_flag,
                        dummy_stored_static.quiet_errors_flag,
                        dummy_stored_static.json_input_flag,
                        &dummy_stored_static.eventkey_alias,
                        &dummy_stored_static.error_log_stack
                    ),
                    expect_select
                );
            }
            Err(_rec) => {
                panic!("Failed to parse json record.");
            }
        }
    }

    #[test]
    fn contains_list_agrees_with_scalar_selections() {
        use super::ContainsList;
        use itertools::Itertools;
        use serde_json::json;

        // Compare the list with the original per-value OR, including alternatives that must
        // still go through the Sigma wildcard parser.
        let values = [
            "Kettle",
            "sheriff",
            "item",
            "Σ.",
            "Café[0]",
            "🦅",
            "*️⃣",
            "a?b",
            r"x\*z",
            r"C:\Tools",
            "prefix*suffix",
        ];
        let list = serde_json::to_string(&values).unwrap();
        let combined = parse_rule_from_str(&format!(
            "detection:\n  sel:\n    CommandLine|contains: {list}\n  condition: sel"
        ));
        let scalar_selections = values
            .iter()
            .map(|v| {
                format!(
                    "    - CommandLine|contains: {}",
                    serde_json::to_string(v).unwrap()
                )
            })
            .join("\n");
        let reference = parse_rule_from_str(&format!(
            "detection:\n  sel:\n{scalar_selections}\n  condition: sel"
        ));
        let selection = &combined.detection.name_to_selection["sel"];
        assert!(
            selection
                .get_descendants()
                .iter()
                .any(|node| node.is::<ContainsList>())
        );
        let keys = super::get_detection_keys(&combined);
        let aliases = create_dummy_stored_static().eventkey_alias;
        for (value, expected) in [
            (Some("a KETTLE"), true),
            (Some("SHERIFF"), true),
            (Some("ſheriff"), false),
            (Some("İtem"), false),
            (Some("ς."), true),
            (Some("Σx"), false),
            (Some("begin\nCAFÉ[0]\nend"), true),
            (Some("café0"), false),
            (Some("🦅"), true),
            (Some("1️⃣"), true),
            (Some("a!b"), true),
            (Some("a\nb"), false),
            (Some("x*z"), true),
            (Some("xyz"), false),
            (Some(r"C:\TOOLS"), true),
            (Some("prefix\nsuffix"), true),
            (Some(""), false),
            (None, false),
        ] {
            let payload = value.map_or_else(|| json!({}), |value| json!({"CommandLine":value}));
            let record = utils::create_rec_info(
                json!({"Event":{"EventData":payload}}),
                String::new(),
                &keys,
                &false,
                &false,
                &aliases,
            );
            assert_eq!(
                reference.detection.name_to_selection["sel"].select(&record, &aliases),
                expected,
                "{value:?}"
            );
            assert_eq!(selection.select(&record, &aliases), expected, "{value:?}");
        }
    }

    #[test]
    fn contains_list_preserves_scalar_fallbacks() {
        let rule = |extra: &str| {
            format!(
                "detection:\n  sel:\n    CustomField|contains: [one, two, {extra}]\n  condition: sel"
            )
        };
        let record = r#"{"Event":{"EventData":{"CustomField":"A42B"}}}"#;
        check_select(&rule("42"), record, true);
        check_select(&rule("false"), record, false);
        check_select(&rule("''"), record, true);
        check_select(&rule("null"), r#"{"Event":{"EventData":{}}}"#, true);
    }

    #[test]
    fn contains_list_field_extraction_and_scope() {
        use super::ContainsList;
        // An all-literal list has no scalar leaves left to register its field.
        for list in ["[one, TWO]", "[🦅, 猫]", "[ascii, 猫]"] {
            let rule = parse_rule_from_str(&format!(
                "detection:\n  sel:\n    CustomField|contains: {list}\n  condition: sel"
            ));
            assert_eq!(
                super::get_detection_keys(&rule).iter().collect::<Vec<_>>(),
                ["CustomField"]
            );
            assert!(rule.detection.name_to_selection["sel"].get_children()[0].is::<ContainsList>());
        }
        for key in [
            "CustomField",
            "CustomField|contains|cased",
            "CustomField|contains|all",
            "CustomField|neq|contains",
            "CustomField|contains|windash",
            "CustomField|base64offset|contains",
            "Data|contains",
            "EventData|contains",
            "|all",
        ] {
            let rule = parse_rule_from_str(&format!(
                "detection:\n  sel:\n    '{key}': [one, two]\n  condition: sel"
            ));
            assert!(
                !rule.detection.name_to_selection["sel"]
                    .get_descendants()
                    .iter()
                    .any(|node| node.is::<ContainsList>()),
                "{key}"
            );
        }
        let rule = parse_rule_from_str("detection:\n  sel: [one, two]\n  condition: sel");
        assert!(
            !rule.detection.name_to_selection["sel"]
                .get_descendants()
                .iter()
                .any(|node| node.is::<ContainsList>())
        );
    }

    #[test]
    fn test_init_multiline_aggregation_condition() {
        // A YAML block scalar can break the aggregation part of a condition across lines. The
        // whole condition must be normalized before both the selection and aggregation compilers
        // see it, otherwise the aggregation extraction stops at the newline.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                EventID: 4625
            condition: |
                selection
                | count() by TargetUserName
                >= 5
        details: 'user=%TargetUserName%'
        "#;

        let rule_yamls = YamlLoader::load_from_str(rule_str).unwrap();
        let mut rule_node = create_rule(
            "testpath".to_string(),
            rule_yamls.into_iter().next().unwrap(),
        );
        let init_result = rule_node.init(&create_dummy_stored_static());
        assert!(init_result.is_ok(), "{:?}", init_result.unwrap_err());

        let agg = rule_node.detection.aggregation_condition.as_ref().unwrap();
        assert!(agg._field_name.is_none());
        assert_eq!(agg._by_field_name.as_deref(), Some("TargetUserName"));
        assert!(matches!(agg._cmp_op, AggregationConditionToken::GE));
        assert_eq!(agg._cmp_num, 5);
    }

    #[test]
    fn test_detect_dotkey() {
        // Verify that a key written as a dot-joined path (instead of an alias) is detected
        // correctly.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Event.System.Computer: DESKTOP-ICHIICHI
        details: 'command=%CommandLine%'
        "#;

        let record_json_str = r#"
        {
            "Event": {"System": {"EventID": 4103, "Channel": "Security", "Computer":"DESKTOP-ICHIICHI"}},
            "Event_attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}
        }"#;
        check_select(rule_str, record_json_str, true);
    }

    #[test]
    fn test_notdetect_dotkey() {
        // Verify that a record which should not be detected is not detected when the key is a
        // dot-joined path instead of an alias.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Event.System.Computer: DESKTOP-ICHIICHIN
        details: 'command=%CommandLine%'
        "#;

        let record_json_str = r#"
        {
            "Event": {"System": {"EventID": 4103, "Channel": "Security", "Computer":"DESKTOP-ICHIICHI"}},
            "Event_attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}
        }"#;
        check_select(rule_str, record_json_str, false);
    }

    #[test]
    fn test_notdetect_differentkey() {
        // Verify that a record is not detected when the value of the rule's field (here the
        // aliased key Channel) differs from the value in the record.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Channel: NOTDETECT
        details: 'command=%CommandLine%'
        "#;

        let record_json_str = r#"
        {
            "Event": {"System": {"EventID": 4103, "Channel": "Security", "Computer":"DESKTOP-ICHIICHI"}},
            "Event_attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}
        }"#;

        check_select(rule_str, record_json_str, false);
    }

    #[test]
    fn test_detect_attribute() {
        // Test for cases where JSON is parsed in a special way when a value exists in the
        // attribute part of an XML tag.
        // The original XML looks like the following, and this is a test to detect Name or Guid
        // in the Provider tag.
        /*         - <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        - <System>
          <Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}" />
          <EventID>4672</EventID>
          <Version>0</Version>
          <Level>0</Level>
          <Task>12548</Task>
          <Opcode>0</Opcode>
          <Keywords>0x8020000000000000</Keywords>
          <TimeCreated SystemTime="2021-05-12T13:33:08.0144343Z" />
          <EventRecordID>244666</EventRecordID>
          <Correlation ActivityID="{0188dd7a-447d-000c-82dd-88017d44d701}" />
          <Execution ProcessID="1172" ThreadID="22352" />
          <Channel>Security</Channel>
          <Security />
          </System>
        - <EventData>
          <Data Name="SubjectUserName">SYSTEM</Data>
          <Data Name="SubjectDomainName">NT AUTHORITY</Data>
          <Data Name="PrivilegeList">SeAssignPrimaryTokenPrivilege SeTcbPrivilege SeSecurityPrivilege SeTakeOwnershipPrivilege SeLoadDriverPrivilege SeBackupPrivilege SeRestorePrivilege SeDebugPrivilege SeAuditPrivilege SeSystemEnvironmentPrivilege SeImpersonatePrivilege SeDelegateSessionUserImpersonatePrivilege</Data>
          </EventData>
          </Event> */

        let rule_str = r#"
        enabled: true
        detection:
            selection:
                EventID: 4797
                Event.System.Provider_attributes.Guid: '{54849625-5478-4994-A5BA-3E3B0328C30D}'
        details: 'command=%CommandLine%'
        "#;

        let record_json_str = r#"
        {
            "Event": {
              "System": {
                "Channel": "Security",
                "Correlation_attributes": {
                  "ActivityID": "{0188DD7A-447D-000C-82DD-88017D44D701}"
                },
                "EventID": 4797,
                "EventRecordID": 239219,
                "Execution_attributes": {
                  "ProcessID": 1172,
                  "ThreadID": 23236
                },
                "Keywords": "0x8020000000000000",
                "Level": 0,
                "Opcode": 0,
                "Provider_attributes": {
                  "Guid": "{54849625-5478-4994-A5BA-3E3B0328C30D}",
                  "Name": "Microsoft-Windows-Security-Auditing"
                },
                "Security": null,
                "Task": 13824,
                "TimeCreated_attributes": {
                  "SystemTime": "2021-05-12T09:39:19.828403Z"
                },
                "Version": 0
              }
            },
            "Event_attributes": {
              "xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"
            }
          }"#;
        check_select(rule_str, record_json_str, true);
    }

    #[test]
    fn test_notdetect_attribute() {
        // Verify a case where a value in an XML tag attribute should not be detected.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                EventID: 4797
                Event.System.Provider_attributes.Guid: '{54849625-5478-4994-A5BA-3E3B0328C30E}'
        details: 'command=%CommandLine%'
        "#;

        let record_json_str = r#"
        {
            "Event": {
              "System": {
                "Channel": "Security",
                "Correlation_attributes": {
                  "ActivityID": "{0188DD7A-447D-000C-82DD-88017D44D701}"
                },
                "EventID": 4797,
                "EventRecordID": 239219,
                "Execution_attributes": {
                  "ProcessID": 1172,
                  "ThreadID": 23236
                },
                "Keywords": "0x8020000000000000",
                "Level": 0,
                "Opcode": 0,
                "Provider_attributes": {
                  "Guid": "{54849625-5478-4994-A5BA-3E3B0328C30D}",
                  "Name": "Microsoft-Windows-Security-Auditing"
                },
                "Security": null,
                "Task": 13824,
                "TimeCreated_attributes": {
                  "SystemTime": "2021-05-12T09:39:19.828403Z"
                },
                "Version": 0
              }
            },
            "Event_attributes": {
              "xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"
            }
          }"#;
        check_select(rule_str, record_json_str, false);
    }

    #[test]
    fn test_detect_eventdata() {
        // In a special XML format pattern, there is a tag called EventData, and the value that
        // acts as the field key comes in the Name= attribute.
        /* - <EventData>
        <Data Name="SubjectUserSid">S-1-5-21-2673273881-979819022-3746999991-1001</Data>
        <Data Name="SubjectUserName">takai</Data>
        <Data Name="SubjectDomainName">DESKTOP-ICHIICH</Data>
        <Data Name="SubjectLogonId">0x312cd</Data>
        <Data Name="Workstation">DESKTOP-ICHIICH</Data>
        <Data Name="TargetUserName">Administrator</Data>
        <Data Name="TargetDomainName">DESKTOP-ICHIICH</Data>
        </EventData> */

        // In that case, the JSON produced by the event parser looks like the following, so test
        // that it can be correctly detected.
        /*         {
            "Event": {
              "EventData": {
                "TargetDomainName": "TEST-DOMAIN",
                "Workstation": "TEST WorkStation"
                "TargetUserName": "ichiichi11",
              },
            }
        } */

        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Event.EventData.Workstation: 'TEST WorkStation'
                Event.EventData.TargetUserName: ichiichi11
        details: 'command=%CommandLine%'
        "#;

        let record_json_str = r#"
        {
            "Event": {
              "EventData": {
                "Workstation": "TEST WorkStation",
                "TargetUserName": "ichiichi11"
              },
              "System": {
                "Channel": "Security",
                "EventID": 4103,
                "EventRecordID": 239219,
                "Security": null
              }
            },
            "Event_attributes": {
              "xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"
            }
        }
        "#;
        check_select(rule_str, record_json_str, true);
    }

    #[test]
    fn test_detect_eventdata2() {
        // Verify that an EventData field can be matched by its bare name: keys without an alias
        // or dots fall back to Event.EventData.<key>.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                EventID: 4103
                TargetUserName: ichiichi11
        details: 'command=%CommandLine%'
        "#;

        let record_json_str = r#"
        {
            "Event": {
              "EventData": {
                "Workstation": "TEST WorkStation",
                "TargetUserName": "ichiichi11"
              },
              "System": {
                "Channel": "Security",
                "EventID": 4103,
                "EventRecordID": 239219,
                "Security": null
              }
            },
            "Event_attributes": {
              "xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"
            }
        }
        "#;
        check_select(rule_str, record_json_str, true);
    }

    #[test]
    fn test_notdetect_eventdata() {
        // Patterns where EventData is not detected.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                EventID: 4103
                TargetUserName: ichiichi12
        details: 'command=%CommandLine%'
        "#;

        let record_json_str = r#"
        {
            "Event": {
              "EventData": {
                "Workstation": "TEST WorkStation",
                "TargetUserName": "ichiichi11"
              },
              "System": {
                "Channel": "Security",
                "EventID": 4103,
                "EventRecordID": 239219,
                "Security": null
              }
            },
            "Event_attributes": {
              "xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"
            }
        }
        "#;
        check_select(rule_str, record_json_str, false);
    }

    #[test]
    fn test_detect_special_eventdata() {
        // A further special case of EventData beyond the above test case, where there is no Name
        // key inside the Data tag as shown below.
        // For this reason, only the EventData key receives special handling in the rule file.
        // Currently, this case has only been confirmed with the downgrade_attack.yml rule.
        let rule_str = r"
        enabled: true
        detection:
            selection:
                EventID: 403
                EventData|re: '[\s\S]*EngineVersion=2\.0[\s\S]*'
        details: 'command=%CommandLine%'
        ";

        let record_json_str = r#"
        {
            "Event": {
              "EventData": {
                "Binary": null,
                "Data": [
                  "Stopped",
                  "Available",
                  "\tNewEngineState=Stopped\n\tPreviousEngineState=Available\n\n\tSequenceNumber=10\n\n\tHostName=ConsoleHost\n\tHostVersion=2.0\n\tHostId=5cbb33bf-acf7-47cc-9242-141cd0ba9f0c\n\tEngineVersion=2.0\n\tRunspaceId=c6e94dca-0daf-418c-860a-f751a9f2cbe1\n\tPipelineId=\n\tCommandName=\n\tCommandType=\n\tScriptName=\n\tCommandPath=\n\tCommandLine="
                ]
              },
              "System": {
                "Channel": "Windows PowerShell",
                "Computer": "DESKTOP-ST69BPO",
                "EventID": 403,
                "EventID_attributes": {
                  "Qualifiers": 0
                },
                "EventRecordID": 730,
                "Keywords": "0x80000000000000",
                "Level": 4,
                "Provider_attributes": {
                  "Name": "PowerShell"
                },
                "Security": null,
                "Task": 4,
                "TimeCreated_attributes": {
                  "SystemTime": "2021-01-28T10:40:54.946866Z"
                }
              }
            },
            "Event_attributes": {
              "xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"
            }
          }
        "#;

        check_select(rule_str, record_json_str, true);
    }

    #[test]
    fn test_notdetect_special_eventdata() {
        // A further special case of EventData beyond the above test case, where there is no Name
        // key inside the Data tag as shown below.
        // For this reason, only the EventData key receives special handling in the rule file.
        // Currently, this case has only been confirmed with the downgrade_attack.yml rule.
        let rule_str = r"
        enabled: true
        detection:
            selection:
                EventID: 403
                EventData: '[\s\S]*EngineVersion=3.0[\s\S]*'
        details: 'command=%CommandLine%'
        ";

        let record_json_str = r#"
        {
            "Event": {
              "EventData": {
                "Binary": null,
                "Data": [
                  "Stopped",
                  "Available",
                  "\tNewEngineState=Stopped\n\tPreviousEngineState=Available\n\n\tSequenceNumber=10\n\n\tHostName=ConsoleHost\n\tHostVersion=2.0\n\tHostId=5cbb33bf-acf7-47cc-9242-141cd0ba9f0c\n\tEngineVersion=2.0\n\tRunspaceId=c6e94dca-0daf-418c-860a-f751a9f2cbe1\n\tPipelineId=\n\tCommandName=\n\tCommandType=\n\tScriptName=\n\tCommandPath=\n\tCommandLine="
                ]
              },
              "System": {
                "Channel": "Windows PowerShell",
                "Computer": "DESKTOP-ST69BPO",
                "EventID": 403,
                "EventID_attributes": {
                  "Qualifiers": 0
                },
                "EventRecordID": 730,
                "Keywords": "0x80000000000000",
                "Level": 4,
                "Provider_attributes": {
                  "Name": "PowerShell"
                },
                "Security": null,
                "Task": 4,
                "TimeCreated_attributes": {
                  "SystemTime": "2021-01-28T10:40:54.946866Z"
                }
              }
            },
            "Event_attributes": {
              "xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"
            }
          }
        "#;

        check_select(rule_str, record_json_str, false);
    }

    #[test]
    fn test_use_strfeature_in_or_node() {
        // Test that startswith can also be used within an OR node (a list of values).
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Channel: 'System'
                EventID: 7040
                param1: 'Windows Event Log'
                param2|startswith:
                    - "disa"
                    - "aut"
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        let record_json_str = r#"
        {
          "Event": {
            "System": {
              "EventID": 7040,
              "Channel": "System"
            },
            "EventData": {
              "param1": "Windows Event Log",
              "param2": "auto start"
            }
          },
          "Event_attributes": {
            "xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"
          }
        }"#;

        check_select(rule_str, record_json_str, true);
    }

    #[test]
    fn test_detect_undefined_rule_option() {
        // Test that a warning is issued when an unknown string option is written in a rule.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Channel|failed: Security
                EventID: 0
        details: 'Rule parse test'
        "#;
        let mut rule_yaml = YamlLoader::load_from_str(rule_str).unwrap().into_iter();
        let mut rule_node = create_rule("testpath".to_string(), rule_yaml.next().unwrap());

        assert_eq!(
            rule_node.init(&create_dummy_stored_static()),
            Err(vec![
                "An unknown pipe element was specified. key:detection -> selection -> Channel|failed"
                    .to_string()
            ])
        );
    }

    #[test]
    fn test_invalid_base64_patterns_are_rejected_at_rule_load() {
        let config = create_dummy_stored_static();
        for (modifiers, value, reason) in [
            ("base64|contains", "''", "empty"),
            ("base64offset|contains", "''", "empty"),
            ("utf16|base64|contains", "''", "empty"),
            ("base64|contains|all", "['ok', '']", "empty"),
            ("base64|contains", "null", "empty"),
            ("base64offset|contains", "", "empty"),
            ("base64offset|contains|all", "[]", "empty"),
            ("base64|contains", "{}", "empty"),
            ("base64|contains|all", "['ok', null]", "empty"),
            ("base64|contains|windash", "'valid'", "Unsupported"),
            ("base64offset|contains|re", "'valid'", "Unsupported"),
            ("base64offset|contains|all|all", "'valid'", "Unsupported"),
            ("base64offset", "'a'", "at least 2 bytes"),
            ("base64offset|contains", "'a'", "at least 2 bytes"),
            (
                "base64offset|contains|cased",
                "['ok', 'a']",
                "at least 2 bytes",
            ),
            (
                "contains|base64offset|all|neq",
                "['a', 'ok']",
                "at least 2 bytes",
            ),
        ] {
            let key = format!("Payload|{modifiers}");
            let rule = format!("enabled: true\ndetection:\n  selection:\n    {key}: {value}");
            let yaml = YamlLoader::load_from_str(&rule).unwrap().remove(0);
            let errors = create_rule("testpath".to_string(), yaml)
                .init(&config)
                .unwrap_err();
            assert!(
                errors
                    .iter()
                    .any(|msg| msg.contains(&key) && msg.contains(reason)),
                "{rule} produced {errors:?}"
            );
        }
    }

    #[test]
    fn test_neq_on_keyless_all_is_rejected() {
        // `|all|neq` has no field to negate: the keyless `|all` whole-record path only handles an
        // exact `|all` key, so this combination must be rejected at rule load rather than silently
        // matching every record (regression test for the Copilot review on #1800).
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                '|all|neq':
                    - foo
                    - bar
        details: 'Rule parse test'
        "#;
        let mut rule_yaml = YamlLoader::load_from_str(rule_str).unwrap().into_iter();
        let mut rule_node = create_rule("testpath".to_string(), rule_yaml.next().unwrap());
        let result = rule_node.init(&create_dummy_stored_static());
        assert!(
            result.is_err(),
            "expected `|all|neq` to be rejected at init"
        );
        assert!(
            result
                .unwrap_err()
                .iter()
                .any(|msg| msg.contains("neq") && msg.contains("|all")),
            "error should explain the neq/|all conflict"
        );
    }

    #[test]
    fn test_invalid_regex_flags_are_rejected_at_rule_load() {
        // Only `i`, `m` and `s` are `re` flags, and they need a preceding `re`. The former
        // internal names of the single-flag pipes are not modifiers either.
        let config = create_dummy_stored_static();
        for modifiers in ["re|i|x", "re|m|u", "i", "contains|m", "reignorecase"] {
            let key = format!("Payload|{modifiers}");
            let rule = format!("enabled: true\ndetection:\n  selection:\n    {key}: 'a.b'");
            let yaml = YamlLoader::load_from_str(&rule).unwrap().remove(0);
            let errors = create_rule("testpath".to_string(), yaml)
                .init(&config)
                .unwrap_err();
            assert!(
                errors
                    .iter()
                    .any(|msg| msg.contains(&key) && msg.contains("unknown pipe element")),
                "{rule} produced {errors:?}"
            );
        }
    }

    #[test]
    fn regex_windash_is_rejected_even_without_a_literal_matcher() {
        let config = create_dummy_stored_static();
        for value in ["null", "{}", "[]", "[null]", "{min_length: 1}"] {
            let rule = format!("detection:\n  selection:\n    Payload|windash|re|i: {value}");
            let yaml = YamlLoader::load_from_str(&rule).unwrap().remove(0);
            let result = create_rule("test.yml".into(), yaml).init(&config);
            assert!(result.is_err(), "unexpectedly accepted {value}");
            assert!(
                result
                    .unwrap_err()
                    .iter()
                    .any(|msg| msg.contains("Incompatible regex modifiers"))
            );
        }
    }

    #[test]
    fn incompatible_regex_matchers_fail_at_rule_load() {
        let config = create_dummy_stored_static();
        for modifiers in [
            "re|i|fieldref",
            "cidr|re",
            "re|i|re",
            "re|windash",
            "windash|re",
            "re|i|contains|windash",
        ] {
            let key = format!("Payload|{modifiers}");
            let rule = format!("detection:\n  selection:\n    {key}: 'OtherField'");
            let yaml = YamlLoader::load_from_str(&rule).unwrap().remove(0);
            let errors = create_rule("testpath".to_string(), yaml)
                .init(&config)
                .unwrap_err();
            assert!(
                errors
                    .iter()
                    .any(|msg| msg.contains("Incompatible regex") && msg.contains(&key))
            );
        }
    }

    #[test]
    fn test_detect_not_defined_selection() {
        // Test that an error is returned when the detection node has no content.
        let rule_str = r#"
        enabled: true
        detection:
        details: 'Rule parse test'
        "#;
        let mut rule_yaml = YamlLoader::load_from_str(rule_str).unwrap().into_iter();
        let mut rule_node = create_rule("testpath".to_string(), rule_yaml.next().unwrap());

        assert_eq!(
            rule_node.init(&create_dummy_stored_static()),
            Err(vec!["Detection node was not found.".to_string()])
        );
    }

    #[test]
    fn test_use_allfeature_() {
        // Test that when the |all modifier is given, the listed values are combined with AND.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Channel: 'System'
                EventID: 7040
                param1: 'Windows Event Log'
                param2|contains|all:
                    - "star"
                    - "aut"
        details: 'Service name : %param1%¥nMessage : Event Log Service Stopped¥nResults: Selective event log manipulation may follow this event.'
        "#;

        let record_json_str = r#"
        {
          "Event": {
            "System": {
              "EventID": 7040,
              "Channel": "System"
            },
            "EventData": {
              "param1": "Windows Event Log",
              "param2": "auto start"
            }
          },
          "Event_attributes": {
            "xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"
          }
        }"#;

        // A record that should not match: param2 contains "aut" but not "star", so contains|all
        // fails.
        let record_json_str2 = r#"
        {
          "Event": {
            "System": {
              "EventID": 7040,
              "Channel": "System"
            },
            "EventData": {
              "param1": "Windows Event Log",
              "param2": "auts"
            }
          },
          "Event_attributes": {
            "xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"
          }
        }"#;

        check_select(rule_str, record_json_str, true);
        check_select(rule_str, record_json_str2, false);
    }

    /// Test helper that verifies the number of records accumulated for the count aggregation.
    fn _check_count(rule_str: &str, record_str: &str, key: &str, expect_count: i32) {
        let mut rule_yaml = YamlLoader::load_from_str(rule_str).unwrap().into_iter();
        let test = rule_yaml.next().unwrap();
        let mut rule_node = create_rule("testpath".to_string(), test);
        let _init = rule_node.init(&create_dummy_stored_static());
        let dummy_stored_static = create_dummy_stored_static();

        match serde_json::from_str(record_str) {
            Ok(record) => {
                let keys = detections::rule::get_detection_keys(&rule_node);
                let recinfo = utils::create_rec_info(
                    record,
                    "testpath".to_owned(),
                    &keys,
                    &false,
                    &false,
                    &dummy_stored_static.eventkey_alias,
                );
                let result = rule_node.select(
                    &recinfo,
                    dummy_stored_static.verbose_flag,
                    dummy_stored_static.quiet_errors_flag,
                    dummy_stored_static.json_input_flag,
                    &dummy_stored_static.eventkey_alias,
                    &dummy_stored_static.error_log_stack,
                );
                assert!(rule_node.detection.aggregation_condition.is_some());
                assert!(result);
                assert_eq!(
                    rule_node.countdata.get(key).unwrap().len() as i32,
                    expect_count
                );
            }
            Err(_rec) => {
                panic!("Failed to parse json record.");
            }
        }
    }
}
