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

use crate::detections::{configs::EventKeyAliasConfig, detection::EvtxRecordInfo, utils};
use aho_corasick::{AhoCorasick, AhoCorasickKind};
use compact_str::CompactString;
use downcast_rs::Downcast;
use nested::Nested;
use regex::Regex;
use serde_json::Value;
use std::{sync::Arc, vec};
use yaml_rust2::Yaml;

use super::matchers::{self, DefaultMatcher};

/// Trait implemented by every node under the detection-selection section of a rule file.
pub trait SelectionNode: Downcast + Send + Sync {
    /// Determines whether the given event log record matches this node's condition.
    /// Each struct implementing this trait must provide its own matching logic.
    fn select(&self, event_record: &EvtxRecordInfo, eventkey_alias: &EventKeyAliasConfig) -> bool;

    /// Performs initialization.
    /// Since this method can return errors, report here when the rule file is invalid and a
    /// SelectionNode cannot be constructed. NarySelectionNode and the like also provide lightweight
    /// constructors (e.g. `new`/`and`/`or`) in addition to init(), but those are only meant to
    /// create an instance and should not contain lengthy processing. This keeps the error handling
    /// for rule file parsing consolidated in init().
    fn init(&mut self) -> Result<(), Vec<String>>;

    /// Event fields to extract before evaluating this node.
    fn get_keys(&self) -> Vec<&String> {
        vec![]
    }

    /// Gets the child nodes ("child" in the graph-theory sense).
    fn get_children(&self) -> Vec<&dyn SelectionNode>;

    /// Gets the descendant nodes ("descendant" in the graph-theory sense).
    fn get_descendants(&self) -> Vec<&dyn SelectionNode>;
}
// Allow callers to inspect the concrete node types in a compiled selection.
downcast_rs::impl_downcast!(SelectionNode);

/// Logical combinator for a [`NarySelectionNode`]'s children.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LogicalOp {
    /// AND: the node matches only when **all** children match. Built from a YAML hash (every
    /// key/value pair must match), from a value list whose field key carries the `|all` modifier,
    /// and for `and` operators in condition expressions.
    All,
    /// OR: the node matches when **any** child matches. Built from a YAML array of values, for `or`
    /// operators in condition expressions, and when the correlation parser merges referenced rules.
    Any,
}

/// Node combining child selection nodes with a logical AND ([`LogicalOp::All`]) or OR
/// ([`LogicalOp::Any`]). Replaces the former separate AndSelectionNode / AllSelectionNode /
/// OrSelectionNode types, which differed only in the combinator used by `select`.
pub struct NarySelectionNode {
    pub op: LogicalOp,
    pub child_nodes: Vec<Box<dyn SelectionNode>>,
}

impl NarySelectionNode {
    pub fn new(op: LogicalOp) -> NarySelectionNode {
        NarySelectionNode {
            op,
            child_nodes: vec![],
        }
    }

    /// Convenience constructor for an AND node (matches only when every child matches).
    pub fn and() -> NarySelectionNode {
        NarySelectionNode::new(LogicalOp::All)
    }

    /// Convenience constructor for an OR node (matches when any child matches).
    pub fn or() -> NarySelectionNode {
        NarySelectionNode::new(LogicalOp::Any)
    }
}

impl SelectionNode for NarySelectionNode {
    fn select(&self, event_record: &EvtxRecordInfo, eventkey_alias: &EventKeyAliasConfig) -> bool {
        match self.op {
            LogicalOp::All => self
                .child_nodes
                .iter()
                .all(|child_node| child_node.select(event_record, eventkey_alias)),
            LogicalOp::Any => self
                .child_nodes
                .iter()
                .any(|child_node| child_node.select(event_record, eventkey_alias)),
        }
    }

    fn init(&mut self) -> Result<(), Vec<String>> {
        let err_msgs = self
            .child_nodes
            .iter_mut()
            .map(|child_node| {
                let res = child_node.init();
                if let Err(err) = res { err } else { vec![] }
            })
            .fold(
                vec![],
                |mut acc: Vec<String>, cur: Vec<String>| -> Vec<String> {
                    acc.extend(cur);
                    acc
                },
            );

        if err_msgs.is_empty() {
            Result::Ok(())
        } else {
            Result::Err(err_msgs)
        }
    }

    fn get_children(&self) -> Vec<&dyn SelectionNode> {
        let mut ret = vec![];
        self.child_nodes.iter().for_each(|child_node| {
            ret.push(child_node.as_ref());
        });

        ret
    }

    fn get_descendants(&self) -> Vec<&dyn SelectionNode> {
        let mut ret = self.get_children();

        self.child_nodes
            .iter()
            .flat_map(|child_node| child_node.get_descendants())
            .for_each(|descendant_node| {
                ret.push(descendant_node);
            });

        ret
    }
}

/// Node representing a `not` in the condition expression; inverts the result of the wrapped node.
pub struct NotSelectionNode {
    node: Box<dyn SelectionNode>,
}

impl NotSelectionNode {
    pub fn new(select_node: Box<dyn SelectionNode>) -> NotSelectionNode {
        NotSelectionNode { node: select_node }
    }
}

impl SelectionNode for NotSelectionNode {
    fn select(&self, event_record: &EvtxRecordInfo, eventkey_alias: &EventKeyAliasConfig) -> bool {
        !self.node.select(event_record, eventkey_alias)
    }

    fn init(&mut self) -> Result<(), Vec<String>> {
        // Nothing to initialize: this node is created when the condition expression is compiled,
        // which happens after all named selections have already been initialized.
        Result::Ok(())
    }

    fn get_children(&self) -> Vec<&dyn SelectionNode> {
        vec![]
    }

    fn get_descendants(&self) -> Vec<&dyn SelectionNode> {
        self.get_children()
    }
}

/// Used to reference a named selection defined under detection from the condition expression.
pub struct RefSelectionNode {
    // selection_node is owned by DetectionNode's name_to_selection map, so RefSelectionNode cannot
    // take ownership of it. Arc is used so that ownership is shared between name_to_selection and
    // this field. Arc is used instead of Rc for multi-thread support.
    selection_node: Arc<Box<dyn SelectionNode>>,
}

impl RefSelectionNode {
    pub fn new(select_node: Arc<Box<dyn SelectionNode>>) -> RefSelectionNode {
        RefSelectionNode {
            selection_node: select_node,
        }
    }

    pub(super) fn inner(&self) -> &dyn SelectionNode {
        self.selection_node.as_ref().as_ref()
    }
}

impl SelectionNode for RefSelectionNode {
    fn select(&self, event_record: &EvtxRecordInfo, eventkey_alias: &EventKeyAliasConfig) -> bool {
        self.selection_node.select(event_record, eventkey_alias)
    }

    fn init(&mut self) -> Result<(), Vec<String>> {
        // Nothing to initialize: the referenced selection is initialized by DetectionNode before
        // the condition expression is compiled.
        Result::Ok(())
    }

    fn get_children(&self) -> Vec<&dyn SelectionNode> {
        vec![self.selection_node.as_ref().as_ref()]
    }

    fn get_descendants(&self) -> Vec<&dyn SelectionNode> {
        self.get_children()
    }
}

/// Shares a substring search across the literal alternatives of a plain field|contains list.
pub(super) struct ContainsList {
    field: String,
    ascii: Option<AhoCorasick>,
    unicode: Option<Regex>,
}

impl ContainsList {
    /// Return the entries that still need the normal selection parser (e.g. Sigma wildcards).
    /// If a combined matcher exceeds its compiler's limits, let the caller parse the whole
    /// list normally so a valid rule can still run.
    pub(super) fn compile<'a>(
        keys: &Nested<String>,
        values: &'a [Yaml],
    ) -> Option<(Self, Vec<&'a Yaml>)> {
        if keys.len() != 1 || values.len() < 2 {
            return None;
        }
        let (field, modifier) = keys[0].split_once('|')?;
        if modifier != "contains" || matches!(field, "" | "Data" | "EventData") {
            return None;
        }

        let mut ascii = Vec::new();
        let mut unicode = Vec::new();
        let mut remaining = Vec::new();
        for value in values {
            match value.as_str() {
                Some(s) if !s.is_empty() && !s.contains(['*', '?', '\\']) => {
                    if s.is_ascii() {
                        ascii.push(s.to_ascii_lowercase());
                    } else {
                        unicode.push(regex::escape(s));
                    }
                }
                _ => remaining.push(value),
            }
        }
        if ascii.len() + unicode.len() < 2 {
            return None;
        }
        let ascii = if ascii.is_empty() {
            None
        } else {
            // Thousands of rules can be loaded together. Avoid a dense DFA for every short list.
            Some(
                AhoCorasick::builder()
                    .kind(Some(AhoCorasickKind::ContiguousNFA))
                    .build(ascii)
                    .ok()?,
            )
        };
        let unicode = if unicode.is_empty() {
            None
        } else {
            Some(Regex::new(&format!("(?i:{})", unicode.join("|"))).ok()?)
        };
        Some((
            Self {
                field: field.to_owned(),
                ascii,
                unicode,
            },
            remaining,
        ))
    }
}

impl SelectionNode for ContainsList {
    fn select(&self, record: &EvtxRecordInfo, _: &EventKeyAliasConfig) -> bool {
        let Some(value) = record.get_value(&self.field) else {
            return false;
        };
        // Legacy ASCII contains lowercases the whole Unicode field (e.g. K → k).
        // Non-ASCII literals use regex simple folding (e.g. ς ≡ σ), which differs from lowercase.
        self.ascii
            .as_ref()
            .is_some_and(|matcher| matcher.is_match(&value.to_lowercase()))
            || self.unicode.as_ref().is_some_and(|re| re.is_match(value))
    }

    fn init(&mut self) -> Result<(), Vec<String>> {
        Ok(())
    }

    fn get_keys(&self) -> Vec<&String> {
        vec![&self.field]
    }

    fn get_children(&self) -> Vec<&dyn SelectionNode> {
        vec![]
    }

    fn get_descendants(&self) -> Vec<&dyn SelectionNode> {
        vec![]
    }
}

/// Leaf node under detection-selection: a single field/value pair.
/// key_list holds the chain of YAML keys leading to the value (e.g. `["CommandLine|contains"]` or
/// `["field", "min_length"]`), key holds the field name with any pipe modifiers stripped, and the
/// actual comparison is delegated to the LeafMatcher chosen during init().
pub struct LeafSelectionNode {
    key: String,
    key_list: Nested<String>,
    select_value: Yaml,
    pub matcher: Option<Box<dyn matchers::LeafMatcher>>,
}

impl LeafSelectionNode {
    pub fn new(keys: Nested<String>, value_yaml: Yaml) -> LeafSelectionNode {
        LeafSelectionNode {
            key: String::default(),
            key_list: keys,
            select_value: value_yaml,
            matcher: Option::None,
        }
    }

    pub fn get_key(&self) -> &String {
        &self.key
    }

    /// If this leaf strictly matches an exact `Channel` or `EventID` value (no pipe modifiers,
    /// no wildcards, no null, not negated), returns `Some(("Channel" | "EventID", lowercased))`.
    pub(super) fn exact_channel_or_event_id(&self) -> Option<(&'static str, CompactString)> {
        let matcher = self.matcher.as_ref()?;
        if self.select_value.is_null() || self.key_list.len() != 1 {
            return None;
        }
        match &self.key_list[0] {
            "EventID" => {
                if let Some(event_id) = self.select_value.as_i64() {
                    return Some(("EventID", CompactString::from(event_id.to_string())));
                }
                let lit = matcher
                    .downcast_ref::<DefaultMatcher>()
                    .and_then(DefaultMatcher::exact_literal)?;
                Some(("EventID", CompactString::from(lit.to_ascii_lowercase())))
            }
            "Channel" => {
                let lit = matcher
                    .downcast_ref::<DefaultMatcher>()
                    .and_then(DefaultMatcher::exact_literal)?;
                Some(("Channel", CompactString::from(lit.to_ascii_lowercase())))
            }
            _ => None,
        }
    }

    /// Derives the field name from key_list: the first element with any pipe modifiers
    /// (e.g. "|contains") stripped off.
    fn _create_key(&self) -> String {
        if self.key_list.is_empty() {
            return String::default();
        }

        let first_key = &self.key_list[0];
        first_key.split('|').next().unwrap_or_default().to_string()
    }

    /// Gets the value for this leaf's key from the event record JSON.
    /// Event key aliases are also taken into account.
    fn get_event_value<'a>(&self, record: &'a EvtxRecordInfo) -> Option<&'a String> {
        // If no key is specified (a keyword-style rule), match against the whole record string.
        if self.key_list.is_empty() {
            return Option::Some(&record.data_string);
        }

        record.get_value(self.get_key())
    }

    /// Gets the list of candidate matchers::LeafMatcher implementations.
    /// They are examined in order from the top, and the first matcher whose is_target_key()
    /// returns true is applied, so the most permissive matcher (DefaultMatcher) must stay last.
    fn get_matchers(&self) -> Vec<Box<dyn matchers::LeafMatcher>> {
        vec![
            Box::new(matchers::MinlengthMatcher::new()),
            Box::new(matchers::RegexesFileMatcher::new()),
            Box::new(matchers::AllowlistFileMatcher::new()),
            Box::new(matchers::DefaultMatcher::new()),
        ]
    }
}

impl SelectionNode for LeafSelectionNode {
    /// Returns the event keys this leaf refers to: the leaf's own field key plus, for field
    /// comparison modifiers such as `equalsfield`/`fieldref`, the key of the field being compared
    /// against. Used to decide which values to extract from each record up front.
    fn get_keys(&self) -> Vec<&String> {
        let mut keys = vec![];
        if !self.key.is_empty() {
            keys.push(&self.key);
        }

        if let Some(matcher) = &self.matcher {
            let matcher = matcher.downcast_ref::<DefaultMatcher>();
            if let Some(matcher) = matcher
                && let Some(eq_key) = matcher.get_eqfield_key()
            {
                keys.push(eq_key);
            }
        }

        keys
    }

    fn select(&self, event_record: &EvtxRecordInfo, eventkey_alias: &EventKeyAliasConfig) -> bool {
        // The matcher is set in init(); if init() failed, this node never matches.
        if self.matcher.is_none() {
            return false;
        }

        // EventData requires special handling because its XML has a special format.
        // The original XML looks like this:
        /*
            <EventData>
            <Data>Available</Data>
            <Data>None</Data>
            <Data>NewEngineState=Available PreviousEngineState=None SequenceNumber=9 HostName=ConsoleHost HostVersion=2.0 HostId=5cbb33bf-acf7-47cc-9242-141cd0ba9f0c EngineVersion=2.0 RunspaceId=c6e94dca-0daf-418c-860a-f751a9f2cbe1 PipelineId= CommandName= CommandType= ScriptName= CommandPath= CommandLine=</Data>
            </EventData>
        */
        // When the XML is parsed into JSON, it takes the following format.
        // Rules that target the case where the JSON becomes an array like this cannot currently
        // be written.
        /*     "EventData": {
                    "Binary": null,
                    "Data": [
                        "",
                        "\tDetailSequence=1\r\n\tDetailTotal=1\r\n\r\n\tSequenceNumber=15\r\n\r\n\tUserId=DESKTOP-ST69BPO\\user01\r\n\tHostName=ConsoleHost\r\n\tHostVersion=5.1.18362.145\r\n\tHostId=64821494-0737-4ce9-ad67-3ac0e50a81b8\r\n\tHostApplication=powershell calc\r\n\tEngineVersion=5.1.18362.145\r\n\tRunspaceId=74ae21ca-7fa9-40cc-a265-7a41fdb168a6\r\n\tPipelineId=1\r\n\tScriptName=\r\n\tCommandLine=",
                        "CommandInvocation(Out-Default): \"Out-Default\"\r\n"
                    ]
                }
        */
        if self.get_key() == "EventData" || self.get_key() == "Data" {
            // `Data` may be nested below either EventData or UserData, so use the same shared
            // resolver as other selection fields. Keep the legacy EventData key pinned to the
            // EventData.Data path because it historically means that specific XML payload.
            let lookup_key = if self.get_key() == "Data" {
                "Data"
            } else {
                "Event.EventData.Data"
            };
            let values = utils::get_event_value(lookup_key, &event_record.record, eventkey_alias);
            if values.is_none() {
                return self
                    .matcher
                    .as_ref()
                    .unwrap()
                    .is_match(Option::None, event_record);
            }

            let event_data_value = values.unwrap();
            match event_data_value {
                // For strings or numbers (not arrays), compare normally.
                Value::Bool(_) | Value::Number(_) | Value::String(_) => {
                    let event_value = event_record.get_value(self.get_key());
                    return self
                        .matcher
                        .as_ref()
                        .unwrap()
                        .is_match(event_value, event_record);
                }
                // For arrays, the leaf matches if any element matches.
                Value::Array(_) => {
                    let matcher = self.matcher.as_ref().unwrap();
                    let per_element = |array_element: &Value| {
                        let event_value = utils::value_to_string(array_element);
                        matcher.is_match(event_value.as_ref(), event_record)
                    };
                    let array = event_data_value.as_array().unwrap();
                    // For a negated matcher (`neq`), each element's result is already inverted, so the
                    // negation must apply over the whole array: NOT(e1 OR e2 OR ...) == (NOT e1) AND (NOT e2) ...
                    // Combine with `all` in that case; otherwise combine with `any` (a value matches if any element does).
                    return if matcher.is_negated() {
                        array.iter().all(per_element)
                    } else {
                        array.iter().any(per_element)
                    };
                }
                _ => {
                    return self
                        .matcher
                        .as_ref()
                        .unwrap()
                        .is_match(Option::None, event_record);
                }
            }
        }

        let mut event_value = self.get_event_value(event_record);
        if self.get_key() == "EventID"
            && !self.select_value.is_null()
            && !self.key_list.is_empty()
            && !self.key_list[0].contains("|")
            && let Some(event_id) = self.select_value.as_i64()
        {
            // Regex matching is heavy, so when the rule specifies EventID as a plain integer
            // (no pipe modifiers), use exact string comparison instead.
            return event_value.unwrap_or(&String::default()) == &event_id.to_string();
        }
        // For the keyless `|all` modifier, match against the entire record JSON string.
        if !self.key_list.is_empty() && self.key_list[0].eq("|all") {
            event_value = Some(&event_record.data_string);
        }
        self.matcher
            .as_ref()
            .unwrap()
            .is_match(event_value, event_record)
    }

    fn init(&mut self) -> Result<(), Vec<String>> {
        let matchers = self.get_matchers();
        self.matcher = matchers
            .into_iter()
            .find(|matcher| matcher.is_target_key(&self.key_list));

        // Error: no matcher accepted this key.
        if self.matcher.is_none() {
            return Result::Err(vec![format!(
                "Found unknown key. key:{}",
                utils::concat_selection_key(&self.key_list)
            )]);
        }

        // Error: the YAML value could not be parsed.
        if self.select_value.is_badvalue() {
            return Result::Err(vec![format!(
                "Cannot parse yml file. key:{}",
                utils::concat_selection_key(&self.key_list)
            )]);
        }

        self.key = self._create_key();
        self.matcher
            .as_mut()
            .unwrap()
            .init(&self.key_list, &self.select_value)
    }

    fn get_children(&self) -> Vec<&dyn SelectionNode> {
        vec![]
    }

    fn get_descendants(&self) -> Vec<&dyn SelectionNode> {
        vec![]
    }
}

#[cfg(test)]
mod tests {
    use crate::detections::{
        self,
        configs::{Action, Config, DfirTimelineOption, OutputOption, StoredStatic},
        rule::tests::parse_rule_from_str,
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
            ..Default::default()
        })
    }

    // Parses the rule, wraps the JSON record, and asserts that rule_node.select() returns
    // expect_select.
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
    fn test_detect_multiple_regex_and() {
        // Verify that AND conditions are correctly detected.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Channel: Security
                EventID: 4103
        details: 'command=%CommandLine%'
        "#;

        let record_json_str = r#"
        {
            "Event": {"System": {"EventID": 4103, "Channel": "Security"}},
            "Event_attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}
        }"#;

        check_select(rule_str, record_json_str, true);
    }

    #[test]
    fn test_notdetect_multiple_regex_and() {
        // Verify that if even one condition in an AND condition does not match, it is not detected.
        // In this example, the Computer value is different.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Channel: Security
                EventID: 4103
                Computer: DESKTOP-ICHIICHIN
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
    fn test_detect_or() {
        // Verify that OR conditions are correctly detected.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Channel:
                    - PowerShell
                    - Security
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
    fn test_detect_or2() {
        // Verify that OR conditions are correctly detected.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Channel:
                    - PowerShell
                    - Security
        details: 'command=%CommandLine%'
        "#;

        let record_json_str = r#"
        {
            "Event": {"System": {"EventID": 4103, "Channel": "PowerShell", "Computer":"DESKTOP-ICHIICHI"}},
            "Event_attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}
        }"#;

        check_select(rule_str, record_json_str, true);
    }

    #[test]
    fn test_notdetect_or() {
        // Verify that an OR condition does not match when none of the listed values match.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Channel:
                    - PowerShell
                    - Security
        details: 'command=%CommandLine%'
        "#;

        let record_json_str = r#"
        {
            "Event": {"System": {"EventID": 4103, "Channel": "not detect", "Computer":"DESKTOP-ICHIICHI"}},
            "Event_attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}
        }"#;

        check_select(rule_str, record_json_str, false);
    }

    #[test]
    fn test_neq_contains_all_detect() {
        // `contains|all|neq` with a list negates the AND-linked comparison (De Morgan):
        // NOT(contains "cur" AND contains "ity"). "curabc" contains "cur" but not "ity",
        // so NOT(true AND false) = true -> MATCH.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Channel|contains|all|neq:
                    - cur
                    - ity
        details: 'command=%CommandLine%'
        "#;
        let record_json_str = r#"
        {
            "Event": {"System": {"EventID": 4103, "Channel": "curabc"}},
            "Event_attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}
        }"#;
        check_select(rule_str, record_json_str, true);
    }

    #[test]
    fn test_neq_contains_all_notdetect() {
        // NOT(contains "cur" AND contains "ity"). "curity" contains both, so NOT(true AND true) = false.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Channel|contains|all|neq:
                    - cur
                    - ity
        details: 'command=%CommandLine%'
        "#;
        let record_json_str = r#"
        {
            "Event": {"System": {"EventID": 4103, "Channel": "curity"}},
            "Event_attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}
        }"#;
        check_select(rule_str, record_json_str, false);
    }

    #[test]
    fn test_neq_data_array_notdetect() {
        // Multi-valued EventData.Data with neq: Data = ["X","Y"], `neq: X`.
        // The negation applies over the whole field: NOT(any element == X). X is present, so NO MATCH.
        // (This must agree with condition-level `not` on the same data.)
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Data|neq: X
        details: 'command=%CommandLine%'
        "#;
        let record_json_str = r#"
        {
            "Event": {"EventData": {"Data": ["X", "Y"]}, "System": {"EventID": 4103, "Channel": "Sec"}},
            "Event_attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}
        }"#;
        check_select(rule_str, record_json_str, false);
    }

    #[test]
    fn test_neq_data_array_detect() {
        // Data = ["X","Y"], `neq: Z`. Z is absent, so NOT(any element == Z) = NOT(false) = MATCH.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Data|neq: Z
        details: 'command=%CommandLine%'
        "#;
        let record_json_str = r#"
        {
            "Event": {"EventData": {"Data": ["X", "Y"]}, "System": {"EventID": 4103, "Channel": "Sec"}},
            "Event_attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}
        }"#;
        check_select(rule_str, record_json_str, true);
    }

    #[test]
    fn test_detect_nested_user_data_scalar() {
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Data: hit
        details: 'Data: %Data%'
        "#;
        let record_json_str = r#"
        {
            "Event": {
                "EventData": {},
                "UserData": {"Wrapper": {"Data": "hit"}},
                "System": {"EventID": 1, "Channel": "Test"}
            },
            "Event_attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}
        }"#;

        check_select(rule_str, record_json_str, true);
    }

    #[test]
    fn test_detect_nested_user_data_array() {
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Data: hit
        details: 'Data: %Data%'
        "#;
        let record_json_str = r#"
        {
            "Event": {
                "EventData": {},
                "UserData": {"Wrapper": {"Data": ["miss", "hit"]}},
                "System": {"EventID": 1, "Channel": "Test"}
            },
            "Event_attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}
        }"#;

        check_select(rule_str, record_json_str, true);
    }

    #[test]
    fn test_neq_repeated_is_idempotent() {
        // Repeating `neq` is idempotent (matches Sigma's SigmaNegateModifier, which sets `negated = true`
        // rather than toggling). `Channel|neq|neq: Security` against Channel=Security stays a single
        // negation: NOT(Channel == Security) = false.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Channel|neq|neq: Security
        details: 'command=%CommandLine%'
        "#;
        let record_json_str = r#"
        {
            "Event": {"System": {"EventID": 4103, "Channel": "Security"}},
            "Event_attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}
        }"#;
        check_select(rule_str, record_json_str, false);
    }

    #[test]
    fn test_neq_list_detect() {
        // A list of values under `neq` means "different from ALL of them" (De Morgan).
        // "PowerShell" differs from both "Security" and "System", so it matches.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Channel|neq:
                    - Security
                    - System
        details: 'command=%CommandLine%'
        "#;

        let record_json_str = r#"
        {
            "Event": {"System": {"EventID": 4103, "Channel": "PowerShell"}},
            "Event_attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}
        }"#;

        check_select(rule_str, record_json_str, true);
    }

    #[test]
    fn test_neq_list_notdetect_first() {
        // If the field equals any value in the `neq` list, it must not match.
        // (If the list were treated as OR instead of AND, this would wrongly match.)
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Channel|neq:
                    - Security
                    - System
        details: 'command=%CommandLine%'
        "#;

        let record_json_str = r#"
        {
            "Event": {"System": {"EventID": 4103, "Channel": "Security"}},
            "Event_attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}
        }"#;

        check_select(rule_str, record_json_str, false);
    }

    #[test]
    fn test_neq_list_notdetect_second() {
        // Same as above but matching the second value in the list.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Channel|neq:
                    - Security
                    - System
        details: 'command=%CommandLine%'
        "#;

        let record_json_str = r#"
        {
            "Event": {"System": {"EventID": 4103, "Channel": "System"}},
            "Event_attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}
        }"#;

        check_select(rule_str, record_json_str, false);
    }

    #[test]
    fn test_detect_event_id_wildcard() {
        // Verify that EventID wildcard matching is correctly detected.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Channel: Security
                EventID: 41*3
        details: 'command=%CommandLine%'
        "#;

        let record_json_str = r#"
        {
            "Event": {"System": {"EventID": 4103, "Channel": "Security"}},
            "Event_attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}
        }"#;

        check_select(rule_str, record_json_str, true);
    }

    #[test]
    fn test_detect_event_id_question() {
        // Verify that EventID single-character "?" matching is correctly detected.
        let rule_str = r#"
        enabled: true
        detection:
            selection:
                Channel: Security
                EventID: 41?3
        details: 'command=%CommandLine%'
        "#;

        let record_json_str = r#"
        {
            "Event": {"System": {"EventID": 4103, "Channel": "Security"}},
            "Event_attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}
        }"#;

        check_select(rule_str, record_json_str, true);
    }
}
