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

use compact_str::CompactString;
use indexmap::IndexSet;

use super::RuleNode;
use super::selectionnodes::{LogicalOp, NarySelectionNode, RefSelectionNode};
use crate::detections::rule::selectionnodes::{LeafSelectionNode, SelectionNode};

/// Sound per-rule log-source prefilter derived directly from the compiled `SelectionNode` AST.
///
/// Whenever `rule.detection.select(record)` returns `true`, the record's `(Channel, EventID)` pair
/// (each ASCII-lowercased to match `fast_match::eq_ignore_case` and `EventID` integer matching) is
/// guaranteed to be admitted by its [`RuleGate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleGate {
    /// Condition is absent (e.g. Temporal correlation containers) or unsatisfiable.
    Never,
    /// Unconstrained: rule must evaluate every record in the batch.
    All,
    /// Constrained to a non-empty set of ASCII-lowercased `Channel` values.
    ChannelOnly(Vec<CompactString>),
    /// Constrained to a non-empty set of ASCII-lowercased `EventID` values (e.g. wildcard Channel).
    EventIdOnly(Vec<CompactString>),
    /// Constrained to both non-empty `Channel` and `EventID` sets.
    ChannelAndEventId {
        channels: Vec<CompactString>,
        event_ids: Vec<CompactString>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ValueSet {
    Any,
    // Deduplicate as we combine selections without repeatedly scanning long lists.
    // Preserve the rule's first-seen order when producing the gate vectors.
    OneOf(IndexSet<CompactString>),
}

impl ValueSet {
    fn empty() -> Self {
        ValueSet::OneOf(IndexSet::new())
    }

    fn is_empty(&self) -> bool {
        matches!(self, ValueSet::OneOf(v) if v.is_empty())
    }

    fn intersect(self, other: Self) -> Self {
        match (self, other) {
            (ValueSet::Any, x) | (x, ValueSet::Any) => x,
            (ValueSet::OneOf(mut a), ValueSet::OneOf(b)) => {
                a.retain(|value| b.contains(value));
                ValueSet::OneOf(a)
            }
        }
    }

    fn union(self, other: Self) -> Self {
        match (self, other) {
            (ValueSet::Any, _) | (_, ValueSet::Any) => ValueSet::Any,
            (ValueSet::OneOf(mut a), ValueSet::OneOf(b)) => {
                a.extend(b);
                ValueSet::OneOf(a)
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Constraint {
    channel: ValueSet,
    event_id: ValueSet,
}

impl Constraint {
    fn any() -> Self {
        Constraint {
            channel: ValueSet::Any,
            event_id: ValueSet::Any,
        }
    }

    fn never() -> Self {
        Constraint {
            channel: ValueSet::empty(),
            event_id: ValueSet::empty(),
        }
    }

    fn normalize(self) -> Self {
        if self.channel.is_empty() || self.event_id.is_empty() {
            Constraint::never()
        } else {
            self
        }
    }

    fn intersect(self, other: Self) -> Self {
        Constraint {
            channel: self.channel.intersect(other.channel),
            event_id: self.event_id.intersect(other.event_id),
        }
        .normalize()
    }

    fn union(self, other: Self) -> Self {
        Constraint {
            channel: self.channel.union(other.channel),
            event_id: self.event_id.union(other.event_id),
        }
        .normalize()
    }
}

fn extract_node(node: &dyn SelectionNode) -> Constraint {
    if let Some(leaf) = node.downcast_ref::<LeafSelectionNode>() {
        return match leaf.exact_channel_or_event_id() {
            Some(("Channel", val)) => Constraint {
                channel: ValueSet::OneOf(IndexSet::from([val])),
                event_id: ValueSet::Any,
            },
            Some(("EventID", val)) => Constraint {
                channel: ValueSet::Any,
                event_id: ValueSet::OneOf(IndexSet::from([val])),
            },
            _ => Constraint::any(),
        };
    }

    if let Some(r) = node.downcast_ref::<RefSelectionNode>() {
        return extract_node(r.inner());
    }

    if let Some(nary) = node.downcast_ref::<NarySelectionNode>() {
        return match nary.op {
            LogicalOp::All => {
                let mut acc = Constraint::any();
                for child in &nary.child_nodes {
                    acc = acc.intersect(extract_node(child.as_ref()));
                    if acc.channel.is_empty() {
                        return Constraint::never();
                    }
                }
                acc
            }
            LogicalOp::Any => {
                let mut acc = Constraint::never();
                for child in &nary.child_nodes {
                    acc = acc.union(extract_node(child.as_ref()));
                    if matches!(
                        (&acc.channel, &acc.event_id),
                        (ValueSet::Any, ValueSet::Any)
                    ) {
                        return Constraint::any();
                    }
                }
                acc
            }
        };
    }

    // NotSelectionNode, ContainsList, or any future node type: sound over-approximation.
    Constraint::any()
}

/// Extracts a sound [`RuleGate`] from a compiled [`RuleNode`].
pub fn extract_rule_gate(rule: &RuleNode) -> RuleGate {
    let Some(root) = rule.detection.condition.as_deref() else {
        return RuleGate::Never;
    };
    let constraint = extract_node(root).normalize();
    match (constraint.channel, constraint.event_id) {
        (ValueSet::OneOf(c), _) if c.is_empty() => RuleGate::Never,
        (_, ValueSet::OneOf(e)) if e.is_empty() => RuleGate::Never,
        (ValueSet::Any, ValueSet::Any) => RuleGate::All,
        (ValueSet::OneOf(channels), ValueSet::Any) => {
            RuleGate::ChannelOnly(channels.into_iter().collect())
        }
        (ValueSet::Any, ValueSet::OneOf(event_ids)) => {
            RuleGate::EventIdOnly(event_ids.into_iter().collect())
        }
        (ValueSet::OneOf(channels), ValueSet::OneOf(event_ids)) => RuleGate::ChannelAndEventId {
            channels: channels.into_iter().collect(),
            event_ids: event_ids.into_iter().collect(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detections::configs::{Config, StoredStatic};
    use crate::detections::rule::create_rule;
    use yaml_rust2::YamlLoader;

    fn gate_from_yaml(rule_yaml: &str) -> RuleGate {
        let mut docs = YamlLoader::load_from_str(rule_yaml).unwrap();
        let mut node = create_rule("test.yml".to_string(), docs.remove(0));
        let stored_static = StoredStatic::create_static_data(Config::default());
        node.init(&stored_static).unwrap();
        extract_rule_gate(&node)
    }

    #[test]
    fn test_plain_channel_and_event_id() {
        let gate = gate_from_yaml(
            r#"
title: Test
detection:
    selection:
        Channel: Security
        EventID: 4688
    condition: selection
"#,
        );
        assert_eq!(
            gate,
            RuleGate::ChannelAndEventId {
                channels: vec!["security".into()],
                event_ids: vec!["4688".into()],
            }
        );
    }

    #[test]
    fn test_list_channel_and_event_id_with_not_filter() {
        let gate = gate_from_yaml(
            r#"
title: Test
detection:
    selection:
        Channel:
            - System
            - Microsoft-Windows-Sysmon/Operational
        EventID:
            - 104
            - '1102'
    filter:
        Channel: Application
    condition: selection and not filter
"#,
        );
        assert_eq!(
            gate,
            RuleGate::ChannelAndEventId {
                channels: vec![
                    "system".into(),
                    "microsoft-windows-sysmon/operational".into(),
                ],
                event_ids: vec!["104".into(), "1102".into()],
            }
        );
    }

    #[test]
    fn large_event_id_lists_keep_first_seen_order_across_union_and_intersection() {
        // The two selections repeat IDs in different orders.
        let ids = (1..=1024)
            .map(|id| id.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let gate = gate_from_yaml(&format!(
            r#"
title: Test
detection:
    first:
        EventID: [1024, 42, {ids}, 42]
    second:
        EventID: [5000, 17, 42, 17, 1024, 1]
    condition: first and second
"#
        ));
        assert_eq!(
            gate,
            RuleGate::EventIdOnly(vec!["1024".into(), "42".into(), "1".into(), "17".into()])
        );
    }

    #[test]
    fn test_top_level_or_with_unconstrained_branch_opts_out() {
        let gate = gate_from_yaml(
            r#"
title: Test
detection:
    sel1:
        Channel: Security
        EventID: 4624
    sel2:
        CommandLine|contains: whoami
    condition: sel1 or sel2
"#,
        );
        assert_eq!(gate, RuleGate::All);
    }

    #[test]
    fn test_top_level_or_both_constrained_combines_sets() {
        let gate = gate_from_yaml(
            r#"
title: Test
detection:
    sel1:
        Channel: Security
        EventID: 4688
    sel2:
        Channel: Microsoft-Windows-Sysmon/Operational
        EventID: 1
    condition: sel1 or sel2
"#,
        );
        assert_eq!(
            gate,
            RuleGate::ChannelAndEventId {
                channels: vec![
                    "security".into(),
                    "microsoft-windows-sysmon/operational".into(),
                ],
                event_ids: vec!["4688".into(), "1".into()],
            }
        );
    }

    #[test]
    fn test_all_of_and_one_of_expansion() {
        let gate_all = gate_from_yaml(
            r#"
title: Test
detection:
    sel_a:
        Channel: Security
    sel_b:
        EventID: 4625
    condition: all of sel_*
"#,
        );
        assert_eq!(
            gate_all,
            RuleGate::ChannelAndEventId {
                channels: vec!["security".into()],
                event_ids: vec!["4625".into()],
            }
        );

        let gate_one = gate_from_yaml(
            r#"
title: Test
detection:
    sel_a:
        Channel: Security
        EventID: 4625
    sel_b:
        CommandLine|contains: net.exe
    condition: 1 of sel_*
"#,
        );
        assert_eq!(gate_one, RuleGate::All);
    }

    #[test]
    fn test_wildcard_channel_keeps_exact_event_id() {
        let gate = gate_from_yaml(
            r#"
title: Test
detection:
    selection:
        Channel: Microsoft-Windows-Security-Mitigations*
        EventID:
            - 11
            - 12
    condition: selection
"#,
        );
        assert_eq!(gate, RuleGate::EventIdOnly(vec!["11".into(), "12".into()]));
    }

    #[test]
    fn test_modifiers_null_and_not_top_level_opt_out() {
        assert_eq!(
            gate_from_yaml(
                r#"
title: Test
detection:
    selection:
        Channel|contains: Security
        EventID|neq: 4624
    condition: selection
"#,
            ),
            RuleGate::All
        );

        assert_eq!(
            gate_from_yaml(
                r#"
title: Test
detection:
    selection:
        Channel: null
    condition: selection
"#,
            ),
            RuleGate::All
        );

        assert_eq!(
            gate_from_yaml(
                r#"
title: Test
detection:
    selection:
        Channel: Security
        EventID: 4624
    condition: not selection
"#,
            ),
            RuleGate::All
        );
    }

    #[test]
    fn test_contradictory_channels_reduce_to_never() {
        let gate = gate_from_yaml(
            r#"
title: Test
detection:
    sel1:
        Channel: Security
    sel2:
        Channel: System
    condition: sel1 and sel2
"#,
        );
        assert_eq!(gate, RuleGate::Never);
    }

    #[test]
    fn test_unescaped_channel_literal_matches_fast_match() {
        let gate = gate_from_yaml(
            r#"
title: Test
detection:
    selection:
        Channel: 'Foo\\Bar\*'
    condition: selection
"#,
        );
        assert_eq!(gate, RuleGate::ChannelOnly(vec!["foo\\bar*".into()]));
    }
}
