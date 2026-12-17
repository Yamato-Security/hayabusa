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

//! Determine whether a Sigma rule depends on file or registry object auditing
//! before building its matchers. The wizard and the loader use the same test.

use super::condition_parser::{ConditionCompiler, ConditionToken};
use itertools::Itertools;
use yaml_rust2::Yaml;

/// A list of values is an OR. Every alternative must prove the same constraint.
fn all_values(value: &Yaml, matches: fn(&Yaml) -> bool) -> bool {
    match value.as_vec() {
        Some(values) => !values.is_empty() && values.iter().all(matches),
        None => matches(value),
    }
}

fn security(selection: &Yaml) -> bool {
    all_values(&selection["Channel"], |channel| {
        channel
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("Security"))
    })
}

fn event_id(value: &Yaml) -> Option<i64> {
    value.as_i64().or_else(|| value.as_str()?.parse().ok())
}

fn object_access(selection: &Yaml) -> bool {
    all_values(&selection["EventID"], |id| {
        matches!(event_id(id), Some(4656..=4660 | 4663 | 4670))
    })
}

fn file_or_key(selection: &Yaml) -> bool {
    // Security 4657 is specific to registry values. A 4656/4663 alone could
    // just as easily refer to a process or the Service Control Manager.
    all_values(&selection["EventID"], |id| event_id(id) == Some(4657))
        || all_values(&selection["ObjectType"], |kind| {
            kind.as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("File") || s.eq_ignore_ascii_case("Key"))
        })
}

/// Some converted rules test paths without an ObjectType. Only infer the
/// object type for reviewed IDs from WELA config/audit_sacl_rules.csv (7ee2658).
/// An arbitrary ObjectName such as a process image path is ambiguous.
fn reviewed_path_rule(rule: &Yaml) -> bool {
    matches!(
        rule["id"].as_str().unwrap_or_default(),
        "7bd85790-c82a-56af-7127-f257e5ef6c6f" | // Defender exclusion deleted
        "1aeb71a3-31b4-1a5e-85d8-1631c3a73d43" | // Outlook NetworkProvider keys
        "32337bc9-8e75-bdaf-eaf4-d3b19ee08a67" | // Microphone and webcam consent keys
        "d1909400-93d7-de3c-ba13-153c64499c7c" | // Service registry key read
        "249d836c-8857-1b98-5d7b-050c2d34e275" | // Sysmon channel registry keys
        "04a055ea-ffa9-540b-e1d2-d5c1bfd5bc7b" | // Teams data files
        "de10da38-ee60-f6a4-7d70-4d308558158b" | // WCE wceaux.dll
        "70c3269a-a7f2-49bd-1e28-a0921f353db7" | // SDelete
        "777523b0-14f8-1ca2-12c9-d668153661ff" | // Defender exclusion key write
        "888d3e17-a1ed-6b11-895c-e1f9b96b35be" // Decoy files
    )
}

fn has_object_path(selection: &Yaml) -> bool {
    selection.as_hash().is_some_and(|fields| {
        fields
            .keys()
            .filter_map(Yaml::as_str)
            .any(|key| key == "ObjectName" || key.starts_with("ObjectName|"))
    })
}

/// A necessary restriction can come from either side of AND but must hold
/// on both sides of OR. Never infer a requirement from a negated selection.
fn requires(token: &ConditionToken, detection: &Yaml, constraint: fn(&Yaml) -> bool) -> bool {
    let required = |child| requires(child, detection, constraint);
    match token {
        ConditionToken::SelectionReference(name) => {
            all_values(&detection[name.as_str()], constraint)
        }
        ConditionToken::ParenthesisContainer(child) => required(child),
        ConditionToken::AndContainer(children) => children.as_slice().iter().any(required),
        ConditionToken::OrContainer(children) => children.as_slice().iter().all(required),
        _ => false,
    }
}

pub(crate) fn requires_sacl(rule: &Yaml) -> bool {
    if !rule["ruletype"]
        .as_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("Sigma"))
    {
        return false;
    }
    let detection = &rule["detection"];
    let Some(fields) = detection.as_hash() else {
        return false;
    };
    // Avoid parsing conditions for the rest of the rule pack.
    if !fields.values().any(|v| all_values(v, object_access)) {
        return false;
    }
    // Audit Removable Storage also produces 4663 with ObjectType File, but
    // Windows does not require an object SACL for these events.
    if rule["logsource"]["definition"]
        .as_str()
        .is_some_and(|s| s.to_ascii_lowercase().contains("removable storage"))
    {
        return false;
    }
    let names = fields
        .keys()
        .filter_map(Yaml::as_str)
        .filter(|&k| !matches!(k, "condition" | "timeframe" | ""))
        .map(str::to_owned)
        .collect_vec();
    let condition = match detection["condition"].as_str() {
        Some(s) => s.split_whitespace().join(" "),
        None if names.len() == 1 => names[0].clone(),
        None => return false,
    };
    let Ok(token) = ConditionCompiler::new().parse_condition(&condition, &names) else {
        // Leave validation and error reporting to normal rule compilation.
        return false;
    };
    requires(&token, detection, security)
        && requires(&token, detection, object_access)
        && (requires(&token, detection, file_or_key)
            || (reviewed_path_rule(rule)
                && requires(&token, detection, has_object_path)
                && !fields.values().any(|v| !v["ObjectType"].is_badvalue())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use yaml_rust2::YamlLoader;

    fn sigma(detection: &str) -> Yaml {
        YamlLoader::load_from_str(&format!(
            "id: fixture\nruletype: Sigma\nlogsource: {{}}\ndetection:\n{detection}"
        ))
        .unwrap()
        .remove(0)
    }

    #[test]
    fn security_file_or_registry_access_must_be_required() {
        for selection in [
            "  selection: {Channel: Security, EventID: '4657'}",
            "  selection: {Channel: security, EventID: [4656, '4663'], ObjectType: key}",
            "  selection: {Channel: [Security], EventID: 4663, ObjectType: [File, Key]}",
            "  selection: [{Channel: Security, EventID: 4657}, {Channel: Security, EventID: 4663, ObjectType: File}]",
            r#"  channel: {Channel: Security}
  filter: {EventID: 4688}
  sel_file: {EventID: 4663, ObjectType: File}
  sel_registry: {EventID: 4657}
  condition: |
    channel and (1 of sel_*)
      and not filter | count() > 3"#,
        ] {
            assert!(requires_sacl(&sigma(selection)), "{selection}");
        }
    }

    #[test]
    fn keep_unrelated_or_ambiguous_rules_and_independent_alternatives() {
        for detection in [
            "  selection: {Channel: Other, EventID: 4657}",
            "  selection: {Channel: [Security, Other], EventID: 4657}",
            "  selection: {Channel: Microsoft-Windows-Sysmon/Operational, EventID: 13}",
            "  selection: {Channel: Security, EventID: 4662, ObjectType: Key}",
            "  selection: {Channel: Security, EventID: 4663, ObjectType: Process}",
            "  selection: {Channel: Security, EventID: 4656, ObjectType: [File, Process]}",
            "  selection: {Channel: Security, EventID: 4663, ObjectName: lsass.exe}",
            "  selection: {Channel: Security, EventID: [4663, 5145], ObjectType: File}",
            "  selection: {Channel: Security, EventID: 4657}\n  condition: not selection",
            "  selection: {Channel: Security, EventID: 4657}\n  condition: selection or",
            "  selection: {Channel: Security, EventID: 4657}\n  other: {Channel: System}",
            r#"  channel: {Channel: Security}
  access: {EventID: 4663, ObjectType: File}
  share: {EventID: 5145}
  condition: channel and (access or share)"#,
            r#"  channel: {Channel: Security}
  filter: {EventID: 4657}
  condition: channel and not filter"#,
        ] {
            assert!(!requires_sacl(&sigma(detection)), "{detection}");
        }
    }

    #[test]
    fn use_rule_type_and_reviewed_context_for_ambiguous_events() {
        let mut rule = sigma("  selection: {Channel: Security, EventID: 4657}");
        rule["ruletype"] = Yaml::String("Hayabusa".into());
        assert!(!requires_sacl(&rule));
        let mut removable =
            sigma("  selection: {Channel: Security, EventID: 4663, ObjectType: File}");
        removable["logsource"] = YamlLoader::load_from_str("definition: Audit Removable Storage")
            .unwrap()
            .remove(0);
        assert!(!requires_sacl(&removable));
        let mut path = sigma(
            "  selection: {Channel: Security, EventID: 4663, ObjectName|contains: 'ControlSet\\Services\\'}",
        );
        assert!(!requires_sacl(&path));
        path["id"] = Yaml::String("d1909400-93d7-de3c-ba13-153c64499c7c".into());
        assert!(requires_sacl(&path));
        let mut other = sigma(
            "  selection: {Channel: Security, EventID: 4663, ObjectName: example, ObjectType: Process}",
        );
        other["id"] = path["id"].clone();
        assert!(!requires_sacl(&other));
        path["detection"]["selection"]["EventID"] = Yaml::Integer(5145);
        assert!(!requires_sacl(&path));
    }
}
