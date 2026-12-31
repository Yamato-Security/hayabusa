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

use std::error::Error;

use crate::detections::configs::StoredStatic;
use crate::detections::message::AlertMessage;
use crate::detections::rule::aggregation_parser::{
    AggregationConditionToken, AggregationParseInfo,
};
use crate::detections::rule::count::TimeFrameInfo;
use crate::detections::rule::selectionnodes::NarySelectionNode;
use crate::detections::rule::{CorrelationType, DetectionNode, RuleNode, SelectionMap};
use uuid::Uuid;
use yaml_rust2::Yaml;
use yaml_rust2::yaml::Hash;

/// Returns true if the rule's `id`, `title` or `name` equals the given reference string
/// (a correlation rule may reference other rules by any of the three).
fn is_referenced_rule(rule_node: &RuleNode, id_or_title: &str) -> bool {
    if let Some(hash) = rule_node.yaml.as_hash() {
        if let Some(id) = hash.get(&Yaml::String("id".to_string()))
            && id.as_str() == Some(id_or_title)
        {
            return true;
        }
        if let Some(title) = hash.get(&Yaml::String("title".to_string()))
            && title.as_str() == Some(id_or_title)
        {
            return true;
        }
        if let Some(title) = hash.get(&Yaml::String("name".to_string()))
            && title.as_str() == Some(id_or_title)
        {
            return true;
        }
    }
    false
}
/// Looks for a `field` entry among the `correlation.condition` key/value pairs. Only meaningful
/// for `value_count` rules, where `field` names the field whose distinct values are counted;
/// returns None for every other correlation type.
fn find_condition_field_value(
    rule_type: Option<&Yaml>,
    pair: Vec<(&Yaml, &Yaml)>,
) -> Option<String> {
    for (key, value) in pair {
        if let Some(key_str) = key.as_str()
            && key_str == "field"
            && rule_type == Some(&Yaml::String("value_count".to_string()))
        {
            return value.as_str().map(|s| s.to_string());
        }
    }
    None
}

/// Finds the first comparison entry (eq/lte/gte/lt/gt) among the `correlation.condition`
/// key/value pairs and returns it as (operator token, threshold, optional value_count field).
fn process_condition_pairs(
    pair: Vec<(&Yaml, &Yaml)>,
    field: Option<String>,
) -> Result<(AggregationConditionToken, i64, Option<String>), Box<dyn Error>> {
    for (key, value) in pair {
        if let Some(key_str) = key.as_str() {
            let token = match key_str {
                "eq" => AggregationConditionToken::EQ,
                "lte" => AggregationConditionToken::LE,
                "gte" => AggregationConditionToken::GE,
                "lt" => AggregationConditionToken::LT,
                "gt" => AggregationConditionToken::GT,
                _ => continue,
            };
            let value_num = value
                .as_i64()
                .ok_or("Failed to convert condition value to i64")?;
            return Ok((token, value_num, field.clone()));
        }
    }
    Err("Failed to match any condition".into())
}

/// Parses the `condition` mapping of a correlation rule (the argument is the whole `correlation`
/// mapping) into (comparison operator, threshold, optional `field` for value_count rules).
fn parse_condition(
    yaml: &Yaml,
) -> Result<(AggregationConditionToken, i64, Option<String>), Box<dyn Error>> {
    if let Some(hash) = yaml.as_hash() {
        let rule_type = hash.get(&Yaml::String("type".to_string()));
        if let Some(condition) = hash.get(&Yaml::String("condition".to_string()))
            && let Some(condition_hash) = condition.as_hash()
        {
            let pair: Vec<(&Yaml, &Yaml)> = condition_hash.iter().collect();
            let field = find_condition_field_value(rule_type, pair.clone());
            return process_condition_pairs(pair, field);
        }
    }
    Err("Failed to parse condition".into())
}

/// ORs together the referenced rules' condition trees so that the merged correlation rule
/// matches any event matched by any of the referenced rules.
fn to_or_selection_node(related_rule_nodes: Vec<RuleNode>) -> NarySelectionNode {
    let mut or_selection_node = NarySelectionNode::or();
    for rule_node in related_rule_nodes {
        or_selection_node
            .child_nodes
            .push(rule_node.detection.condition.unwrap());
    }
    or_selection_node
}

/// Returns the list of references (rule IDs, titles or names) under `correlation.rules`.
fn get_related_rules_id(yaml: &Yaml) -> Result<Vec<String>, Box<dyn Error>> {
    let correlation = yaml["correlation"]
        .as_hash()
        .ok_or("Failed to get 'correlation'")?;
    let rules_yaml = correlation
        .get(&Yaml::String("rules".to_string()))
        .ok_or("Failed to get 'rules'")?;

    let mut rules = Vec::new();
    for rule_yaml in rules_yaml
        .as_vec()
        .ok_or("Failed to convert 'rules' to Vec")?
    {
        let rule = rule_yaml
            .as_str()
            .filter(|name| !name.trim().is_empty())
            .ok_or("Expected a nonempty rule reference")?
            .to_string();
        rules.push(rule);
    }

    if rules.is_empty() {
        return Err("Expected at least one rule reference".into());
    }
    Ok(rules)
}

/// Returns the `correlation.group-by` field names joined with "," (the comma-separated format
/// that count::create_count_key expects), or Ok(None) if the rule has no group-by key.
fn get_group_by_from_yaml(yaml: &Yaml) -> Result<Option<String>, Box<dyn Error>> {
    let correlation = yaml["correlation"]
        .as_hash()
        .ok_or("Failed to get 'correlation'")?;
    let group_by_yaml = match correlation.get(&Yaml::String("group-by".to_string())) {
        Some(value) => value,
        None => return Ok(None),
    };

    let fields = group_by_yaml
        .as_vec()
        .ok_or("Expected group-by to be a list of field names")?;
    let fields = fields
        .iter()
        .map(|item| {
            item.as_str()
                .filter(|field| !field.trim().is_empty())
                .ok_or("Expected a nonempty group-by field")
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((!fields.is_empty()).then(|| fields.join(",")))
}
/// Parse and range-check the configured span before changing any referenced rules.
fn parse_tframe(value: &str) -> Result<TimeFrameInfo, Box<dyn Error>> {
    let number = value.trim_end_matches(['s', 'm', 'h', 'd']);
    let unit = &value[number.len()..];
    let multiplier = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => return Err("Expected timespan to end in s, m, h or d".into()),
    };
    let n: i64 = number.parse()?;
    if n < 0 || n.checked_mul(multiplier).is_none() {
        return Err(format!("Timespan outside the supported range: {value}").into());
    }
    Ok(TimeFrameInfo {
        time_unit: unit.to_string(),
        time_value: Ok(n),
    })
}

/// Resolves each reference in `correlation.rules` to freshly initialized copies of every
/// matching rule and collects their named selections. Fails if a reference matches no rule.
fn create_related_rule_nodes(
    related_rules_ids: &Vec<String>,
    other_rules: &[RuleNode],
    stored_static: &StoredStatic,
) -> Result<(Vec<RuleNode>, SelectionMap), Box<dyn Error>> {
    let mut related_rule_nodes: Vec<RuleNode> = Vec::new();
    let mut name_to_selection = SelectionMap::new();
    for id in related_rules_ids {
        let mut any_referenced = false;
        for other_rule in other_rules {
            if is_referenced_rule(other_rule, id) {
                any_referenced = true;
                let mut node = RuleNode::new(other_rule.rule_path.clone(), other_rule.yaml.clone());
                node.init(stored_static)
                    .map_err(|errors| errors.join(", "))?;
                name_to_selection.extend(node.detection.name_to_selection.clone());
                related_rule_nodes.push(node);
            }
        }
        if !any_referenced {
            let msg = format!("The referenced rule was not found: {id}");
            return Err(msg.into());
        }
    }
    Ok((related_rule_nodes, name_to_selection))
}

/// Builds the DetectionNode of a merged `event_count`/`value_count` correlation rule: an OR over
/// the referenced rules' conditions, plus an aggregation condition assembled from the rule's
/// `condition`, `group-by` and `timespan` settings.
fn create_detection(
    rule_node: &RuleNode,
    related_rule_nodes: Vec<RuleNode>,
    name_to_selection: SelectionMap,
) -> Result<DetectionNode, Box<dyn Error>> {
    let condition = parse_condition(&rule_node.yaml["correlation"])?;
    let group_by = get_group_by_from_yaml(&rule_node.yaml)?;
    let timespan = rule_node.yaml["correlation"]["timespan"].as_str();
    match timespan {
        None => Err("Failed to get 'timespan'".into()),
        Some(timespan) => {
            let time_frame = parse_tframe(timespan)?;
            let node = to_or_selection_node(related_rule_nodes);
            let agg_info = AggregationParseInfo {
                _field_name: condition.2,
                _by_field_name: group_by,
                _cmp_op: condition.0,
                _cmp_num: condition.1,
            };
            Ok(DetectionNode::new_with_data(
                name_to_selection,
                Some(Box::new(node)),
                Some(agg_info),
                Some(time_frame),
            ))
        }
    }
}

/// Records a correlation rule parse failure: prints the message when --verbose is set, stacks it
/// for the error log file unless --quiet-errors is set, and bumps the parse error counter.
fn error_log(
    rule_path: &str,
    reason: &str,
    stored_static: &StoredStatic,
    parse_error_count: &mut u128,
) {
    let msg = format!("Failed to parse rule. (FilePath : {rule_path}) {reason}");
    if stored_static.verbose_flag {
        AlertMessage::alert(msg.as_str()).ok();
    }
    if !stored_static.quiet_errors_flag {
        stored_static
            .error_log_stack
            .lock()
            .unwrap()
            .push(format!("[WARN] {msg}"));
    }
    *parse_error_count += 1;
}

/// Converts an `event_count`/`value_count` correlation rule into a single self-contained
/// RuleNode whose detection is an OR over the rules it references, tagged with the aggregation
/// condition to evaluate. The `temporal`/`temporal_ordered` early-return is defensive only: in
/// the current flow parse_correlation_rules partitions temporal rules out before this function
/// is called, so they are validated and expanded by parse_temporal_rules instead.
/// On any validation failure the reason is logged and the rule is returned unchanged (it will
/// simply never match).
fn merge_referenced_rule(
    rule: RuleNode,
    other_rules: &mut Vec<RuleNode>,
    stored_static: &StoredStatic,
    parse_error_count: &mut u128,
) -> RuleNode {
    let rule_type = rule.yaml["correlation"]["type"].as_str();
    if rule_type != Some("event_count")
        && rule_type != Some("value_count")
        && rule_type != Some("temporal")
        && rule_type != Some("temporal_ordered")
    {
        let msg = "The type of correlation rule only supports event_count/value_count/temporal/temporal_ordered.";
        error_log(&rule.rule_path, msg, stored_static, parse_error_count);
        return rule;
    }
    let referenced_ids = match get_related_rules_id(&rule.yaml) {
        Ok(related_rules_ids) => related_rules_ids,
        Err(_) => {
            let msg = "Referenced rule not found.";
            error_log(&rule.rule_path, msg, stored_static, parse_error_count);
            return rule;
        }
    };
    if referenced_ids.is_empty() {
        let msg = "Referenced rule not found.";
        error_log(&rule.rule_path, msg, stored_static, parse_error_count);
        return rule;
    }
    if rule.yaml["correlation"]["timespan"].as_str().is_none() {
        let msg = "key timespan not found.";
        error_log(&rule.rule_path, msg, stored_static, parse_error_count);
        return rule;
    }
    if rule.yaml["correlation"]["group-by"].as_vec().is_none() {
        let msg = "key group-by  not found.";
        error_log(&rule.rule_path, msg, stored_static, parse_error_count);
        return rule;
    }
    if rule_type == Some("temporal") || rule_type == Some("temporal_ordered") {
        return rule;
    }
    let (referenced_rules, name_to_selection) =
        match create_related_rule_nodes(&referenced_ids, other_rules, stored_static) {
            Ok(result) => result,
            Err(e) => {
                error_log(
                    &rule.rule_path,
                    e.to_string().as_str(),
                    stored_static,
                    parse_error_count,
                );
                return rule;
            }
        };
    let is_not_referenced_rule = |rule_node: &RuleNode| {
        let id = rule_node.yaml["id"].as_str().unwrap_or_default();
        let title = rule_node.yaml["title"].as_str().unwrap_or_default();
        let name = rule_node.yaml["name"].as_str().unwrap_or_default();
        !referenced_ids.contains(&id.to_string())
            && !referenced_ids.contains(&title.to_string())
            && !referenced_ids.contains(&name.to_string())
    };
    let referenced_hashes: Vec<Hash> = referenced_rules
        .iter()
        .filter_map(|rule_node| rule_node.yaml.as_hash().cloned())
        .collect();
    let detection = match create_detection(&rule, referenced_rules, name_to_selection) {
        Ok(detection) => detection,
        Err(e) => {
            error_log(
                &rule.rule_path,
                e.to_string().as_str(),
                stored_static,
                parse_error_count,
            );
            return rule;
        }
    };
    // Unless `generate: true` is set, remove the referenced rules from the rule set so they do
    // not also emit detections of their own.
    if !rule.yaml["correlation"]["generate"]
        .as_bool()
        .unwrap_or_default()
    {
        other_rules.retain(is_not_referenced_rule);
    }
    // Build the merged rule: the correlation rule's own YAML (metadata and correlation settings)
    // with the referenced rules' YAML embedded under the `detection` key, plus the pre-built
    // DetectionNode.
    let referenced_yaml: Yaml =
        Yaml::Array(referenced_hashes.into_iter().map(Yaml::Hash).collect());
    let mut merged_yaml = rule.yaml.as_hash().unwrap().clone();
    merged_yaml.insert(Yaml::String("detection".to_string()), referenced_yaml);
    RuleNode::new_with_detection(rule.rule_path, Yaml::Hash(merged_yaml), detection)
}

/// Resolve all temporal participants before changing the rule set. Count correlations keep
/// their own aggregation. For ordinary rules create a private participant that keeps each
/// distinct event time and uses the parent's group-by fields. The parent then applies its
/// timespan across participants. Keep standalone output when a valid parent requests it.
fn parse_temporal_rules(
    temporal_rules: Vec<RuleNode>,
    other_rules: &mut Vec<RuleNode>,
    stored_static: &StoredStatic,
    parse_error_count: &mut u128,
) -> Vec<RuleNode> {
    let mut parsed_temporal_rules: Vec<RuleNode> = Vec::new();
    let mut temporal_ref_rules: Vec<RuleNode> = Vec::new();
    // None means no temporal rule claimed this standalone rule.
    let mut emit_original = vec![None; other_rules.len()];
    for temporal in temporal_rules.iter() {
        let temporal_yaml = &temporal.yaml;
        // Resolve the entire list first. A filtered or missing participant makes the whole
        // correlation unavailable and must leave the standalone rules eligible to alert.
        let participants = get_related_rules_id(temporal_yaml).and_then(|ids| {
            let mut participants = Vec::new();
            for id in ids {
                let start = participants.len();
                for (index, rule) in other_rules.iter().enumerate() {
                    if is_referenced_rule(rule, &id) && rule.detection.condition.is_some() {
                        participants.push((index, id.clone()));
                    }
                }
                if participants.len() == start {
                    return Err(format!("Referenced rule unavailable: {id}").into());
                }
            }
            Ok(participants)
        });
        let participants = match participants {
            Ok(participants) => participants,
            Err(err) => {
                error_log(
                    &temporal.rule_path,
                    &err.to_string(),
                    stored_static,
                    parse_error_count,
                );
                continue;
            }
        };
        let Some(timespan) = temporal_yaml["correlation"]["timespan"].as_str() else {
            error_log(
                &temporal.rule_path,
                "Failed to get 'timespan'",
                stored_static,
                parse_error_count,
            );
            continue;
        };
        let time_frame = match parse_tframe(timespan) {
            Ok(tf) => tf,
            Err(err) => {
                error_log(
                    &temporal.rule_path,
                    &err.to_string(),
                    stored_static,
                    parse_error_count,
                );
                continue;
            }
        };
        let group_by = match get_group_by_from_yaml(&temporal.yaml) {
            Ok(gb) => gb,
            Err(err) => {
                error_log(
                    &temporal.rule_path,
                    &err.to_string(),
                    stored_static,
                    parse_error_count,
                );
                continue;
            }
        };
        let mut temporal_ref_ids: Vec<Yaml> = Vec::new();
        let generate = temporal_yaml["correlation"]["generate"]
            .as_bool()
            .unwrap_or_default();
        for (index, ref_id) in participants {
            let other_rule = &mut other_rules[index];
            // Different temporal rules can refer to one aggregate by different aliases.
            // Keep a single result key and retain standalone output if any caller requested it.
            if other_rule.correlation_type != CorrelationType::None {
                let (emit, key) = match &other_rule.correlation_type {
                    CorrelationType::TemporalRef(previous, key) => {
                        (generate || *previous, key.clone())
                    }
                    _ => (
                        generate,
                        other_rule.yaml["id"].as_str().unwrap_or(&ref_id).to_owned(),
                    ),
                };
                other_rule.correlation_type = CorrelationType::TemporalRef(emit, key.clone());
                temporal_ref_ids.push(Yaml::String(key));
                continue;
            }
            let mut new_yaml = other_rule.yaml.clone();
            // Otherwise register a copy of the referenced rule under a fresh UUID so
            // that each temporal rule gets its own evaluation of the referenced rule
            // (group-by and timespan differ per temporal rule).
            let new_id = Uuid::new_v4().to_string();
            if let Some(hash) = new_yaml.as_mut_hash() {
                hash.insert(
                    Yaml::String("id".to_string()),
                    Yaml::String(new_id.to_string()),
                );
            }
            let mut node = RuleNode::new(other_rule.rule_path.clone(), new_yaml);
            let _ = node.init(stored_static);
            // The original handles standalone output. This private copy only supplies timestamps.
            node.correlation_type = CorrelationType::TemporalRef(false, new_id.to_string());
            // The copy counts matches per group-by value within the temporal rule's
            // timespan; "count() >= 1" because a single match of each referenced
            // rule is enough for the temporal correlation.
            let agg_info = AggregationParseInfo {
                _field_name: None,
                _by_field_name: group_by.clone(),
                _cmp_op: AggregationConditionToken::GE,
                _cmp_num: 1,
            };
            let mut detection = DetectionNode::new();
            detection.name_to_selection = node.detection.name_to_selection;
            detection.condition = node.detection.condition;
            // Keep each distinct event time. Collapsing an entire parent timespan to
            // its first timestamp could hide a later event that completes a sequence.
            detection.timeframe = Some(TimeFrameInfo {
                time_unit: "s".into(),
                time_value: Ok(0),
            });
            detection.aggregation_condition = Some(agg_info);
            node.detection = detection;
            temporal_ref_rules.push(node);
            temporal_ref_ids.push(Yaml::String(new_id.to_string()));
            *emit_original[index].get_or_insert(false) |= generate;
        }
        // Rewrite the temporal rule so its correlation.rules list points at the ids the
        // TemporalRef rules were registered under.
        let mut new_yaml = temporal_yaml.clone();
        new_yaml["correlation"]["rules"] = Yaml::Array(temporal_ref_ids);
        let mut node = RuleNode::new(temporal.rule_path.clone(), new_yaml);
        node.detection.aggregation_condition = Some(AggregationParseInfo {
            _field_name: None,
            _by_field_name: group_by,
            _cmp_op: AggregationConditionToken::GE,
            _cmp_num: 1,
        });
        node.detection.timeframe = Some(time_frame);
        parsed_temporal_rules.push(node);
    }
    *other_rules = std::mem::take(other_rules)
        .into_iter()
        .zip(emit_original)
        .filter_map(|(rule, emit)| (emit != Some(false)).then_some(rule))
        .chain(temporal_ref_rules)
        .collect();
    parsed_temporal_rules
}

/// Entry point for Sigma correlation rule support, called once after all rule files have been
/// loaded: rewrites the rule set so that correlation rules become directly evaluable RuleNodes.
/// `event_count`/`value_count` rules are merged with the rules they reference
/// (merge_referenced_rule) first, then `temporal`/`temporal_ordered` rules are expanded
/// (parse_temporal_rules) — in that order, so temporal rules can also reference already merged
/// count-based correlation rules. Rules referenced with `generate: false` (the default) no
/// longer emit their own detections. Non-correlation rules pass through unchanged.
pub fn parse_correlation_rules(
    rule_nodes: Vec<RuleNode>,
    stored_static: &StoredStatic,
    parse_error_count: &mut u128,
) -> Vec<RuleNode> {
    let (correlation_rules, mut not_correlation_rules): (Vec<RuleNode>, Vec<RuleNode>) = rule_nodes
        .into_iter()
        .partition(|rule_node| !rule_node.yaml["correlation"].is_badvalue());
    let (temporal_rules, not_temporal_rules): (Vec<RuleNode>, Vec<RuleNode>) =
        correlation_rules.into_iter().partition(|rule_node| {
            rule_node.yaml["correlation"]["type"].as_str() == Some("temporal")
                || rule_node.yaml["correlation"]["type"].as_str() == Some("temporal_ordered")
        });
    let mut parsed_rules: Vec<RuleNode> = not_temporal_rules
        .into_iter()
        .map(|correlation_rule_node| {
            merge_referenced_rule(
                correlation_rule_node,
                &mut not_correlation_rules,
                stored_static,
                parse_error_count,
            )
        })
        .collect();
    parsed_rules.extend(not_correlation_rules);
    let parsed_temporal_rules = parse_temporal_rules(
        temporal_rules,
        &mut parsed_rules,
        stored_static,
        parse_error_count,
    );
    parsed_rules.extend(parsed_temporal_rules);
    parsed_rules
}

#[cfg(test)]
mod tests {
    use yaml_rust2::YamlLoader;

    use super::*;

    #[test]
    fn test_parse_condition_valid() {
        let yaml_str = r#"
        condition:
            gte: 3
        "#;
        let yaml = &YamlLoader::load_from_str(yaml_str).unwrap()[0];
        let result = parse_condition(yaml);
        assert!(result.is_ok());
        let (_, value, _) = result.unwrap();
        assert_eq!(value, 3);
    }

    #[test]
    fn test_parse_condition_invalid_token() {
        let yaml_str = r#"
        condition:
            invalid_token: 3
        "#;
        let yaml = &YamlLoader::load_from_str(yaml_str).unwrap()[0];
        let result = parse_condition(yaml);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_condition_invalid_value() {
        let yaml_str = r#"
        condition:
            gte: invalid_value
        "#;
        let yaml = &YamlLoader::load_from_str(yaml_str).unwrap()[0];
        let result = parse_condition(yaml);
        assert!(result.is_err());
    }

    #[test]
    fn merged_selection_order_follows_references_then_yaml() {
        use crate::detections::rule::tests::parse_rule_from_str;

        let first = parse_rule_from_str(
            "name: first\ndetection:\n  z: {Field: z}\n  a: {Field: a}\n  condition: z or a",
        );
        let second = parse_rule_from_str(
            "name: second\ndetection:\n  m: {Field: m}\n  b: {Field: b}\n  condition: m or b",
        );
        let references = vec!["second".to_owned(), "first".to_owned()];
        let (_, selections) = create_related_rule_nodes(
            &references,
            &[first, second],
            &StoredStatic::create_static_data(Default::default()),
        )
        .unwrap();
        assert_eq!(
            selections.keys().map(String::as_str).collect::<Vec<_>>(),
            ["m", "b", "z", "a"]
        );
    }

    #[test]
    fn test_get_rules_from_yaml() {
        let yaml_str = r#"
        title: Many failed logins to the same computer
        id: 0e95725d-7320-415d-80f7-004da920fc11
        correlation:
          type: event_count
          rules:
            - e87bd730-df45-4ae9-85de-6c75369c5d29 # Logon Failure (Wrong Password)
            - 8afa97ce-a217-4f7c-aced-3e320a57756d # Logon Failure (User Does Not Exist)
          group-by:
            - Computer
          timespan: 5m
          condition:
            gte: 3
        "#;
        let yaml = &YamlLoader::load_from_str(yaml_str).unwrap()[0];
        let result = get_related_rules_id(yaml).unwrap();
        assert_eq!(result.len(), 2);
        assert_eq!(result[0], "e87bd730-df45-4ae9-85de-6c75369c5d29");
        assert_eq!(result[1], "8afa97ce-a217-4f7c-aced-3e320a57756d");
    }

    #[test]
    fn test_find_field_value() {
        let yaml_str = r#"
        field: "test_field"
        other_key: "other_value"
        "#;
        let yaml = &YamlLoader::load_from_str(yaml_str).unwrap()[0];
        let pair: Vec<(&Yaml, &Yaml)> = yaml.as_hash().unwrap().iter().collect();
        let result =
            find_condition_field_value(Some(&Yaml::String("value_count".to_string())), pair);
        assert_eq!(result, Some("test_field".to_string()));
    }

    #[test]
    fn test_find_field_value_no_field() {
        let yaml_str = r#"
        other_key: "other_value"
        another_key: "another_value"
        "#;
        let yaml = &YamlLoader::load_from_str(yaml_str).unwrap()[0];
        let pair: Vec<(&Yaml, &Yaml)> = yaml.as_hash().unwrap().iter().collect();
        let result =
            find_condition_field_value(Some(&Yaml::String("value_count".to_string())), pair);
        assert_eq!(result, None);
    }

    #[test]
    fn test_process_condition_pairs_valid() {
        let yaml_str = r#"
        eq: 3
        other_key: "other_value"
        "#;
        let yaml = &YamlLoader::load_from_str(yaml_str).unwrap()[0];
        let pair: Vec<(&Yaml, &Yaml)> = yaml.as_hash().unwrap().iter().collect();
        let result = process_condition_pairs(pair, Some("test_field".to_string()));
        assert!(result.is_ok());
        let (_, value, field) = result.unwrap();
        assert_eq!(value, 3);
        assert_eq!(field, Some("test_field".to_string()));
    }

    #[test]
    fn test_process_condition_pairs_invalid_token() {
        let yaml_str = r#"
        invalid_token: 3
        other_key: "other_value"
        "#;
        let yaml = &YamlLoader::load_from_str(yaml_str).unwrap()[0];
        let pair: Vec<(&Yaml, &Yaml)> = yaml.as_hash().unwrap().iter().collect();
        let result = process_condition_pairs(pair, Some("test_field".to_string()));
        assert!(result.is_err());
    }

    #[test]
    fn test_temporal_rule_invalid_timespan_does_not_panic_or_drop_referenced_rule() {
        use crate::detections::rule::tests::parse_rule_from_str;

        let stored_static = StoredStatic::create_static_data(Default::default());
        for (name, timespan_line) in [
            ("missing", ""),
            ("bad_unit", "  timespan: 5w"),
            ("negative", "  timespan: -5m"),
            ("unrepresentable", "  timespan: 9223372036854775807d"),
            ("bad_num", "  timespan: abcs"),
            ("non_string", "  timespan: 60"),
        ] {
            let base = parse_rule_from_str(
                "title: Base\nid: 11111111-1111-1111-1111-111111111111\ndetection:\n  sel: {EventID: 4624}\n  condition: sel",
            );
            let yml = format!(
                "title: BadTemporal-{name}\nid: 22222222-2222-2222-2222-222222222222\ncorrelation:\n  type: temporal\n  rules:\n    - 11111111-1111-1111-1111-111111111111\n{timespan_line}\n"
            );
            let temporal = parse_rule_from_str(&yml);
            let mut parse_error_count: u128 = 0;
            let out = parse_correlation_rules(
                vec![base, temporal],
                &stored_static,
                &mut parse_error_count,
            );
            assert_eq!(parse_error_count, 1, "case {name}");
            assert_eq!(out.len(), 1, "case {name}: base rule must be preserved");
            assert_eq!(
                out[0].yaml["id"].as_str(),
                Some("11111111-1111-1111-1111-111111111111"),
                "case {name}"
            );
        }

        let no_rules = RuleNode::new(
            "no-rules.yml".to_string(),
            YamlLoader::load_from_str(
                "title: NoRules\nid: 33333333-3333-3333-3333-333333333333\ncorrelation:\n  type: temporal\n  timespan: 5m\n",
            )
            .unwrap()[0]
                .clone(),
        );
        let mut errs: u128 = 0;
        let out = parse_correlation_rules(vec![no_rules], &stored_static, &mut errs);
        assert_eq!(errs, 1);
        assert!(out.is_empty());

        let base_ok = parse_rule_from_str(
            "title: Base\nid: 11111111-1111-1111-1111-111111111111\ndetection:\n  sel: {EventID: 4624}\n  condition: sel",
        );
        let mixed = RuleNode::new(
            "valid-temp.yml".to_string(),
            YamlLoader::load_from_str(
                "title: ValidTemporal\nid: 44444444-4444-4444-4444-444444444444\ncorrelation:\n  type: temporal\n  rules:\n    - 12345\n    - ''\n    - 11111111-1111-1111-1111-111111111111\n  group-by:\n    - Computer\n  timespan: 5m\n",
            )
            .unwrap()[0]
                .clone(),
        );
        let mut errors: u128 = 0;
        let remaining = parse_correlation_rules(vec![base_ok, mixed], &stored_static, &mut errors);
        assert_eq!(errors, 1);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].correlation_type, CorrelationType::None);
    }

    #[test]
    fn temporal_participants_keep_later_events_and_emit_the_original_only_once() {
        use crate::detections::rule::{count::AggRecordTimeInfo, tests::parse_rule_from_str};
        use chrono::{TimeZone, Utc};
        let settings = StoredStatic::create_static_data(Default::default());
        let mut rules = vec![parse_rule_from_str(
            "title: login\nid: one\ndetection:\n  sel: {EventID: 4624}\n  condition: sel",
        )];
        for (name, reference, generate) in [("first", "one", false), ("second", "login", true)] {
            rules.push(parse_rule_from_str(&format!("title: {name}\nid: {name}\ncorrelation:\n  type: temporal_ordered\n  rules: [{reference}]\n  generate: {generate}\n  timespan: 5m")));
        }
        let mut errors = 0;
        let mut parsed = parse_correlation_rules(rules, &settings, &mut errors);
        assert_eq!(errors, 0);
        assert_eq!(
            parsed
                .iter()
                .filter(|r| r.correlation_type == CorrelationType::None)
                .count(),
            1
        );
        let times = [0, 4].map(|m| Utc.with_ymd_and_hms(2026, 1, 1, 0, m, 0).unwrap());
        let mut copies = 0;
        for participant in parsed
            .iter_mut()
            .filter(|r| matches!(r.correlation_type, CorrelationType::TemporalRef(..)))
        {
            assert!(matches!(
                participant.correlation_type,
                CorrelationType::TemporalRef(false, _)
            ));
            participant.countdata.insert(
                "host".into(),
                times
                    .iter()
                    .map(|t| AggRecordTimeInfo {
                        time: *t,
                        ..Default::default()
                    })
                    .collect(),
            );
            let hits = participant.judge_satisfy_aggcondition(&settings);
            assert_eq!(
                hits.iter().map(|r| r.start_datetime).collect::<Vec<_>>(),
                times
            );
            copies += 1;
        }
        assert_eq!(copies, 2);
    }

    #[test]
    fn temporal_rules_share_a_count_participant_referenced_by_name_or_id() {
        use crate::detections::rule::tests::parse_rule_from_str;
        let settings = StoredStatic::create_static_data(Default::default());
        let mut input = vec![
            parse_rule_from_str(
                "title: login\nid: one\ndetection:\n  sel: {EventID: 4624}\n  condition: sel",
            ),
            parse_rule_from_str(
                "title: logins\nid: two\ncorrelation:\n  type: event_count\n  rules: [one]\n  group-by: [Computer]\n  timespan: 5m\n  condition: {gte: 2}",
            ),
        ];
        for (name, reference, generate) in [("first", "two", true), ("second", "logins", false)] {
            input.push(parse_rule_from_str(&format!("title: {name}\nid: {name}\ncorrelation:\n  type: temporal\n  rules: [{reference}]\n  generate: {generate}\n  timespan: 5m")));
        }
        let mut errors = 0;
        let out = parse_correlation_rules(input, &settings, &mut errors);
        assert_eq!(errors, 0);
        assert_eq!(out.len(), 3);
        assert_eq!(
            out[0].correlation_type,
            CorrelationType::TemporalRef(true, "two".into())
        );
        for parent in &out[1..] {
            assert_eq!(
                parent.correlation_type,
                CorrelationType::Temporal(vec!["two".into()])
            );
        }
    }

    #[test]
    fn incomplete_correlations_preserve_standalone_detections() {
        use crate::detections::rule::tests::parse_rule_from_str;
        let settings = StoredStatic::create_static_data(Default::default());
        for (kind, refs, grouping, condition) in [
            ("temporal", "[base, missing]", "[Computer]", ""),
            ("temporal_ordered", "[]", "[Computer]", ""),
            ("temporal", "[base]", "Computer", ""),
            ("temporal_ordered", "[base]", "[Computer, 42]", ""),
            (
                "event_count",
                "[base]",
                "[Computer]",
                "  condition: {gte: invalid}",
            ),
        ] {
            let base = parse_rule_from_str(
                "title: base\nid: one\ndetection:\n  sel: {EventID: 4624}\n  condition: sel",
            );
            let corr = parse_rule_from_str(&format!(
                "title: example\nid: two\ncorrelation:\n  type: {kind}\n  rules: {refs}\n  group-by: {grouping}\n  timespan: 5m\n{condition}"
            ));
            let mut errors = 0;
            let out = parse_correlation_rules(vec![base, corr], &settings, &mut errors);
            assert_eq!(errors, 1, "{kind} {refs} {grouping}");
            assert!(out.iter().any(|r| r.yaml["id"].as_str() == Some("one")
                && r.correlation_type == CorrelationType::None));
            assert!(
                !out.iter()
                    .any(|r| matches!(r.correlation_type, CorrelationType::TemporalRef(..)))
            );
        }
    }

    #[test]
    fn test_process_condition_pairs_invalid_value() {
        let yaml_str = r#"
        eq: invalid_value
        other_key: "other_value"
        "#;
        let yaml = &YamlLoader::load_from_str(yaml_str).unwrap()[0];
        let pair: Vec<(&Yaml, &Yaml)> = yaml.as_hash().unwrap().iter().collect();
        let result = process_condition_pairs(pair, Some("test_field".to_string()));
        assert!(result.is_err());
    }
}
