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

use nested::Nested;
use regex::Regex;
use yaml_rust2::Yaml;

use super::LeafMatcher;
use super::modifiers::ValueMatcher;
use super::modifiers::encoding::{self, Encoding, Utf16Kind};
use super::modifiers::string::{
    mark_windash, render_marked_windash, wildcard_to_regex_with_options, wrap_pattern,
};
use super::pipe_element::PipeElement;
use crate::detections::rule::fast_match::{
    FastMatch, check_fast_match, convert_to_all_only_fast_match, convert_to_fast_match,
};
use crate::detections::{detection::EvtxRecordInfo, utils};

/// Default match class, used when no special matcher (min_length/regexes/allowlist) applies.
/// Handles wildcards and pipes.
pub struct DefaultMatcher {
    re: Option<Vec<Regex>>,
    pub(super) fast_match: Option<Vec<FastMatch>>,
    pipes: Vec<PipeElement>,
    key_list: Nested<String>,
    // Set to true when the `neq` modifier is used. `neq` negates the whole comparison
    // (equivalent to Sigma's SigmaNegateModifier), so the final match result is inverted.
    neg_match: bool,
}

impl DefaultMatcher {
    pub fn new() -> DefaultMatcher {
        DefaultMatcher {
            re: None,
            fast_match: None,
            pipes: Vec::new(),
            key_list: Nested::<String>::new(),
            neg_match: false,
        }
    }

    /// Returns the field name referenced by an equalsfield/endswithfield/fieldref-style pipe,
    /// if this matcher uses one.
    pub fn get_eqfield_key(&self) -> Option<&String> {
        let pipe = self.pipes.first()?;
        pipe.get_eqfield()
    }

    /// Returns the unescaped exact literal if this matcher is a plain, un-negated exact match
    /// (Unicode case-insensitive equality via `FastMatch::Exact`). Any pipe modifier, negation,
    /// wildcard, or regex fallback returns `None`.
    pub(in crate::detections::rule) fn exact_literal(&self) -> Option<&str> {
        if self.neg_match || !self.pipes.is_empty() {
            return None;
        }
        match self.fast_match.as_deref() {
            Some([FastMatch::Exact(literal)]) => Some(literal.as_str()),
            _ => None,
        }
    }

    /// Returns true if the value matches any of this matcher's compiled regexes.
    /// Note that Regex::is_match() performs a substring search, so any anchoring must be
    /// expressed in the pattern itself.
    fn is_regex_fullmatch(&self, value: &str) -> bool {
        self.re
            .as_ref()
            .unwrap()
            .iter()
            .any(|regex| regex.is_match(value))
    }

    /// Converts a rule value (pattern) into a regex string by applying, in order, the pipes
    /// specified after the field name in the rule file.
    /// Wildcard-to-regex conversion is also implemented through this method: pass the wildcard
    /// string as `pattern` and include PipeElement::Wildcard in `pipes`.
    fn from_pattern_to_regex_str(pattern: String, pipes: &[PipeElement]) -> String {
        let is_cased = pipes.contains(&PipeElement::Cased);
        let has_windash = pipes.contains(&PipeElement::Windash);
        let has_wildcard = pipes.contains(&PipeElement::Wildcard);
        let is_regex = pipes.iter().any(|pipe| matches!(pipe, PipeElement::Re(_)));

        // Windash positions are marked in the rule and emitted as compact regex character
        // classes. The wildcard conversion also needs the complete modifier set so it can honor
        // `cased` instead of unconditionally enabling case-insensitive matching.
        let pattern = pipes.iter().fold(pattern, |pattern, pipe| match pipe {
            // Regex::is_match already searches anywhere. Anchor the whole expression for
            // prefix/suffix matches, including when the expression contains alternatives.
            PipeElement::Contains if is_regex => pattern,
            PipeElement::Startswith if is_regex => format!(r"\A(?:{pattern})"),
            PipeElement::Endswith if is_regex => format!(r"(?:{pattern})\z"),
            PipeElement::Windash => mark_windash(&pattern),
            PipeElement::Wildcard => {
                wildcard_to_regex_with_options(pattern, !is_cased, has_windash)
            }
            _ => pipe.pipe_pattern(pattern),
        });

        if has_windash && !has_wildcard {
            render_marked_windash(pattern)
        } else {
            pattern
        }
    }
}

/// How the pattern is wrapped before matching (the surrounding wildcards).
#[derive(PartialEq)]
enum Wrap {
    /// The bare pattern with no surrounding wildcards (no `contains`/`startswith`/`endswith`).
    None,
    StartsWith,
    EndsWith,
    Contains,
    /// The keyless `|all` form, which uses the internal `allOnly*` sentinel prefix.
    AllOnly,
}

// `Encoding` and `Utf16Kind` (the base64 / UTF-16 classification) live in the `encoding` category
// module and are imported above.

/// A field's fast-path pipe modifiers, normalized from the pipe list in a single pass.
///
/// `from_pipes` folds the modifiers into these canonical fields (O(n)) instead of matching a
/// hand-enumerated table of pipe tuples; `build_fast_match` then maps a recognized plan to a
/// `FastMatch` list. Because the plan is built by a single scan it is order- and count-independent:
/// for the canonical Sigma modifier order (every real rule) it produces exactly the same matcher the
/// former table did, but a non-canonical order the old index-based table missed — e.g.
/// `|cased|contains` or `|contains|base64` — is now normalized like its canonical form instead of
/// silently falling back to the regex path (which ignored the missed modifier). See the
/// `test_reordered_*` / `test_utf16_base64_contains_*` tests. `from_pipes` returns `None` when the
/// list contains a modifier the fast path does not build a `FastMatch` for (regex, field reference,
/// numeric comparison, cidr, exists, …), and `build_fast_match` returns `None` for a
/// recognized-but-unsupported combination; in both cases the caller uses the regex path.
struct MatchPlan {
    wrap: Wrap,
    encoding: Encoding,
    utf16: Utf16Kind,
    cased: bool,
    windash: bool,
    all: bool,
}

impl MatchPlan {
    fn from_pipes(pipes: &[PipeElement]) -> Option<MatchPlan> {
        let mut plan = MatchPlan {
            wrap: Wrap::None,
            encoding: Encoding::Plain,
            utf16: Utf16Kind::None,
            cased: false,
            windash: false,
            all: false,
        };
        for pipe in pipes {
            match pipe {
                PipeElement::Startswith => plan.wrap = Wrap::StartsWith,
                PipeElement::Endswith => plan.wrap = Wrap::EndsWith,
                PipeElement::Contains => plan.wrap = Wrap::Contains,
                PipeElement::AllOnly => plan.wrap = Wrap::AllOnly,
                PipeElement::Base64 => plan.encoding = Encoding::Base64,
                PipeElement::Base64offset => plan.encoding = Encoding::Base64offset,
                PipeElement::Utf16 => plan.utf16 = Utf16Kind::Utf16,
                PipeElement::Utf16Le => plan.utf16 = Utf16Kind::Utf16Le,
                PipeElement::Utf16Be => plan.utf16 = Utf16Kind::Utf16Be,
                PipeElement::Wide => plan.utf16 = Utf16Kind::Wide,
                PipeElement::Cased => plan.cased = true,
                PipeElement::Windash => plan.windash = true,
                PipeElement::All => plan.all = true,
                // Any other modifier is handled off the fast path (regex, field reference, numeric,
                // cidr, exists, …); leave the fast matcher unset so the caller builds a regex.
                _ => return None,
            }
        }
        Some(plan)
    }

    /// A regex fallback would search for plaintext if an encoded contains search failed
    /// to compile. Reject invalid patterns at rule load, before matching any events.
    fn for_pattern(pipes: &[PipeElement], pattern: &str) -> Result<Option<Self>, &'static str> {
        let plan = Self::from_pipes(pipes);
        let encoded = pipes
            .iter()
            .any(|p| matches!(p, PipeElement::Base64 | PipeElement::Base64offset));
        if encoded && pattern.is_empty() {
            return Err("Base64 patterns cannot be empty.");
        }
        // At offset 1 a single byte supplies no complete Base64 character. Any nonempty
        // UTF-16 input already supplies at least two bytes, even for one ASCII character.
        if pattern.len() == 1
            && plan
                .as_ref()
                .is_some_and(|p| p.encoding == Encoding::Base64offset && p.utf16 == Utf16Kind::None)
        {
            return Err("base64offset requires at least 2 bytes before Base64 encoding.");
        }
        if !encoded || !pipes.contains(&PipeElement::Contains) {
            if plan.is_none()
                && let Some(index) = pipes.iter().position(|p| matches!(p, PipeElement::Re(_)))
            {
                // Only one matcher can consume the field. A second matcher (e.g. fieldref)
                // would otherwise be silently ignored or leave the regex uncompiled.
                // `windash` rewrites dashes in plain strings. In regex source it would also
                // rewrite escaped dashes such as `\-` and skip dashes after classes such as
                // `\s`, so the rule would silently match the wrong values.
                if pipes[..index].iter().chain(&pipes[index + 1..]).any(|p| {
                    !matches!(
                        p,
                        PipeElement::All
                            | PipeElement::Startswith
                            | PipeElement::Endswith
                            | PipeElement::Contains
                            | PipeElement::Cased
                    )
                }) {
                    return Err("Incompatible regex modifiers.");
                }
            }
            if pipes.len() >= 4 {
                return Err("Multiple pipe elements cannot be used.");
            }
            return Ok(plan);
        }

        // Allow one encoding and one contains, plus optional UTF-16, cased and all.
        // The count also excludes duplicate or conflicting modifiers after normalization.
        let unsupported = "Unsupported Base64 modifier combination. Check for duplicate or incompatible modifiers.";
        let plan = plan.ok_or(unsupported)?;
        let expected = 2
            + usize::from(plan.utf16 != Utf16Kind::None)
            + usize::from(plan.cased)
            + usize::from(plan.all);
        if plan.windash || pipes.len() != expected {
            return Err(unsupported);
        }
        Ok(Some(plan))
    }

    /// Builds the `FastMatch` list for a recognized plan, or `None` when the fast path does not
    /// handle the combination (the caller then falls back to the regex path). Windash uses one
    /// compact regex rather than materializing every permutation as fast matchers.
    fn build_fast_match(
        &self,
        pattern: &[String],
        err_msgs: &mut Vec<String>,
    ) -> Option<Vec<FastMatch>> {
        match self.encoding {
            Encoding::Plain => {
                // UTF-16 only applies together with a base64 encoding.
                if self.utf16 != Utf16Kind::None || self.windash {
                    return None;
                }
                match self.wrap {
                    Wrap::None => {
                        if self.cased || self.all {
                            return None;
                        }
                        convert_to_fast_match(&pattern[0], true)
                    }
                    Wrap::StartsWith | Wrap::EndsWith => {
                        if self.all {
                            return None;
                        }
                        let wrapped = if self.wrap == Wrap::StartsWith {
                            wrap_pattern(&PipeElement::Startswith, pattern[0].clone())
                        } else {
                            wrap_pattern(&PipeElement::Endswith, pattern[0].clone())
                        };
                        // `|cased` makes the comparison case-sensitive (ignore_case = false).
                        convert_to_fast_match(&wrapped, !self.cased)
                    }
                    Wrap::AllOnly => {
                        if self.cased || self.all {
                            return None;
                        }
                        let wrapped = wrap_pattern(&PipeElement::Contains, pattern[0].clone());
                        convert_to_all_only_fast_match(&wrapped)
                    }
                    Wrap::Contains => {
                        // |contains, |contains|all (parse-split, treated as plain contains), or
                        // |contains|cased (case-sensitive).
                        if self.all && self.cased {
                            return None;
                        }
                        let wrapped = wrap_pattern(&PipeElement::Contains, pattern[0].clone());
                        convert_to_fast_match(&wrapped, !self.cased)
                    }
                }
            }
            Encoding::Base64 => {
                // |base64|contains, optionally UTF-16-encoded first (|utf16|base64|contains).
                // Base64 is already case-sensitive. The selection tree handles |all across
                // children, so each leaf still searches for its own encoded value.
                if self.wrap != Wrap::Contains || self.windash {
                    return None;
                }
                let encoded = encoding::base64_encoded(&self.utf16, pattern[0].as_str());
                let wrapped = wrap_pattern(&PipeElement::Contains, encoded);
                convert_to_fast_match(&wrapped, false)
            }
            Encoding::Base64offset => {
                // |base64offset|contains (all three byte-alignment variants), optionally UTF-16
                // encoded first. Plain |utf16| tries both byte orders.
                if self.wrap != Wrap::Contains || self.windash {
                    return None;
                }
                encoding::base64offset_fast_match(&self.utf16, pattern[0].as_str(), err_msgs)
            }
        }
    }
}

impl LeafMatcher for DefaultMatcher {
    fn is_target_key(&self, key_list: &Nested<String>) -> bool {
        if key_list.len() <= 1 {
            return true;
        }

        key_list.get(1).unwrap() == "value"
    }

    fn init(&mut self, key_list: &Nested<String>, select_value: &Yaml) -> Result<(), Vec<String>> {
        let mut tmp_key_list = Nested::<String>::new();
        tmp_key_list.extend(key_list.iter());
        self.key_list = tmp_key_list;
        if select_value.is_null() {
            return Ok(());
        }

        // Parse the pattern.
        let yaml_value = match select_value {
            Yaml::Boolean(b) => Some(b.to_string()),
            Yaml::Integer(i) => Some(i.to_string()),
            Yaml::Real(r) => Some(r.to_string()),
            Yaml::String(s) => Some(s.to_owned()),
            _ => None,
        };
        if yaml_value.is_none() {
            let errmsg = format!(
                "An unknown error occured. [key:{}]",
                utils::concat_selection_key(key_list)
            );
            return Err(vec![errmsg]);
        }
        let pattern = vec![yaml_value.unwrap()];
        // If pipes are specified, parse them.
        let empty_str = String::default();
        // The first element is just the field key; the second and subsequent elements are pipes.

        let mut keys_all: Vec<&str> = key_list.get(0).unwrap_or(&empty_str).split('|').collect(); // key_list cannot be empty.

        // `neq` (Sigma's SigmaNegateModifier) negates the whole comparison. Detect it among the
        // pipe modifiers (never the field name at index 0), strip it from the modifier chain, and
        // flag the matcher so the final result is inverted in `is_match`. Because it is handled as
        // a plain negation, it composes with any other modifier (plain value, contains, startswith,
        // endswith, re, fieldref, fieldref|contains, ...).
        if keys_all.len() >= 2 && keys_all[1..].contains(&"neq") {
            self.neg_match = true;
            let field = keys_all[0];
            let mut rest: Vec<&str> = keys_all[1..]
                .iter()
                .copied()
                .filter(|key| *key != "neq")
                .collect();
            keys_all = Vec::with_capacity(rest.len() + 1);
            keys_all.push(field);
            keys_all.append(&mut rest);
        }

        // `neq` has no field to negate on a keyless selection. The keyless `|all` whole-record path
        // (in parse_selection_recursively) only fires when the key is exactly `|all`, so `|all|neq`
        // would fall through to an empty-field match and, being negated, match every record. Reject
        // the combination so such a rule fails to load with a clear message rather than misbehaving.
        if self.neg_match && keys_all[0].is_empty() {
            return Err(vec![
                "The `neq` modifier cannot be combined with the keyless `|all` modifier."
                    .to_string(),
            ]);
        }

        // Detect the case where "|" is at the beginning of the key (no field name, e.g. "|all"),
        // and rename all -> allOnly, the internal name accepted by PipeElement::new().
        if keys_all[0].is_empty() && keys_all.len() == 2 && keys_all[1] == "all" {
            keys_all[1] = "allOnly";
        }
        // The `re` sub-modifiers `i`/`m`/`s` can follow `re` in any order and combination, e.g.
        // `|re|i|m` (Sigma allows chained modifiers, and pySigma adds each flag to one set).
        // Remove them from the modifier chain and attach them to the `re` pipe below as one
        // deduplicated flag set, so a regex counts as a single modifier however many flags it has.
        // A plain `re` stays in the chain, so `re|all` still matches each value as a regex.
        let mut regex_flags = String::new();
        if let Some(re_pos) = keys_all.iter().skip(1).position(|key| *key == "re") {
            let re_pos = re_pos + 1;
            let (flags, rest): (Vec<&str>, Vec<&str>) = keys_all[re_pos + 1..]
                .iter()
                .partition(|key| matches!(**key, "i" | "m" | "s"));
            regex_flags = ["i", "m", "s"]
                .into_iter()
                .filter(|flag| flags.contains(flag))
                .collect();
            keys_all.truncate(re_pos + 1);
            keys_all.extend(rest);
        }
        // Collapse two-part modifiers into a single pipe name so that each remaining element maps
        // to exactly one PipeElement: "fieldref|startswith" etc. become the dedicated fieldref pipes.
        if keys_all.len() >= 3 {
            if keys_all[1] == "fieldref" && keys_all[2] == "endswith" {
                keys_all[1] = "fieldrefendswith";
                keys_all.remove(2);
            } else if keys_all[1] == "fieldref" && keys_all[2] == "startswith" {
                keys_all[1] = "fieldrefstartswith";
                keys_all.remove(2);
            } else if keys_all[1] == "fieldref" && keys_all[2] == "contains" {
                keys_all[1] = "fieldrefcontains";
                keys_all.remove(2);
            }
        }

        // Explicit case-sensitive field equality uses the existing exact field comparator.
        // The selection tree already implements `all` across the list's leaves.
        let modifiers = &keys_all[1..];
        if modifiers.contains(&"fieldref")
            && modifiers.contains(&"cased")
            && modifiers
                .iter()
                .all(|k| matches!(*k, "fieldref" | "cased" | "all"))
        {
            keys_all.truncate(1);
            keys_all.push("equalsfield");
        }

        let keys_without_head = &keys_all[1..];

        let mut err_msgs = vec![];
        for key in keys_without_head.iter() {
            let pipe_element = PipeElement::new(key, &pattern[0], key_list);
            match pipe_element {
                Ok(PipeElement::Re(_)) => {
                    self.pipes.push(PipeElement::Re(regex_flags.clone()));
                }
                Ok(element) => {
                    self.pipes.push(element);
                }
                Err(e) => {
                    err_msgs.push(e);
                }
            }
        }
        if !err_msgs.is_empty() {
            return Err(err_msgs);
        }
        let plan = MatchPlan::for_pattern(&self.pipes, &pattern[0]).map_err(|reason| {
            vec![format!(
                "{reason} [key:{}]",
                utils::concat_selection_key(key_list)
            )]
        })?;
        self.fast_match = plan.and_then(|plan| plan.build_fast_match(&pattern, &mut err_msgs));
        if !err_msgs.is_empty() {
            return Err(err_msgs);
        }

        if matches!(
            self.fast_match.as_deref(),
            Some([FastMatch::Exact(_) | FastMatch::Contains(_), ..])
        ) && !self.key_list.is_empty()
            && !self.pipes.contains(&PipeElement::Windash)
        {
            // No regex needs to be compiled when the pattern was fully replaced with a
            // FastMatch::Exact/Contains search.
            // (Grep searches with an empty key list still need the regex, so they are excluded.)
            return Ok(());
        }
        let is_eqfield = self.pipes.iter().any(|pipe_element| {
            matches!(
                pipe_element,
                PipeElement::EqualsField(_)
                    | PipeElement::Endswithfield(_)
                    | PipeElement::FieldRef(_)
                    | PipeElement::FieldRefEndswith(_)
                    | PipeElement::FieldRefStartswith(_)
                    | PipeElement::FieldRefContains(_)
            )
        });
        if !is_eqfield {
            // If the pattern is not a regex (no |re pipe), it is interpreted as a wildcard
            // expression. Wildcards are matched using regex internally, so append a pipe that
            // converts the wildcard string into a regex.
            let is_re = self
                .pipes
                .iter()
                .any(|pipe_element| matches!(pipe_element, PipeElement::Re(_)));
            if !is_re {
                self.pipes.push(PipeElement::Wildcard);
            }

            // Two regex paths intentionally keep substring (not full-value) semantics, so their
            // wildcard regexes must stay unanchored: keyword (grep) searches, which have an empty
            // key list, and the keyless `|all` modifier, whose leaf is matched against the entire
            // record string rather than a single field (see selectionnodes.rs). Anchoring either
            // to the whole value would break their contains-style matching.
            let is_whole_record_search =
                self.key_list.is_empty() || self.key_list.get(0).is_some_and(|key| key == "|all");
            let mut re_result_vec = vec![];
            for pattern_str in pattern {
                let pattern = DefaultMatcher::from_pattern_to_regex_str(pattern_str, &self.pipes);
                // Wildcard-derived regexes must match the entire field value (Sigma full-value
                // semantics), but pipe_pattern_wildcard() produces an unanchored regex and
                // Regex::is_match() searches substrings, so anchor them here. The whole-record
                // searches above and |re-style user-supplied regexes are left untouched.
                let pattern = if !is_re && !is_whole_record_search {
                    format!("^(?:{pattern})$")
                } else {
                    pattern
                };
                // Compile the pipe-processed pattern into a regex.
                if let Ok(re_result) = Regex::new(&pattern) {
                    re_result_vec.push(re_result);
                } else {
                    let errmsg = format!(
                        "Cannot parse regex. [regex:{pattern}, key:{}]",
                        utils::concat_selection_key(key_list)
                    );
                    return Err(vec![errmsg]);
                }
            }
            self.re = Some(re_result_vec);
        }
        Ok(())
    }

    fn is_match(&self, event_value: Option<&String>, recinfo: &EvtxRecordInfo) -> bool {
        let result = self.is_match_inner(event_value, recinfo);
        // `neq` negates the whole comparison (Sigma's SigmaNegateModifier).
        result ^ self.neg_match
    }

    fn is_negated(&self) -> bool {
        self.neg_match
    }
}

impl DefaultMatcher {
    /// Performs the actual (non-negated) match. `is_match` inverts this result when the
    /// `neq` modifier is present.
    fn is_match_inner(&self, event_value: Option<&String>, recinfo: &EvtxRecordInfo) -> bool {
        let pipe: &PipeElement = self.pipes.first().unwrap_or(&PipeElement::Wildcard);
        // Pipes that implement their own matching (cidr, exists, field references and numeric
        // comparisons) match the value directly through their modifier category module via the
        // `ValueMatcher` trait; every other kind returns `None` here and falls through to the
        // fast-match/regex path below.
        if let Some(result) = pipe.value_match(event_value, recinfo) {
            return result;
        }

        // If null is set in the yaml and the key list is empty (i.e. a grep-style search over the
        // whole record), there is nothing to match against, so never detect.
        if self.key_list.is_empty() && self.re.is_none() && self.fast_match.is_none() {
            return false;
        }

        // If null is set in the yaml.
        if self.re.is_none() && self.fast_match.is_none() {
            // A null value matches when the target field does not exist in the record.
            for key in self.key_list.iter() {
                if recinfo.get_value(key).is_none() {
                    return true;
                }
            }
            return false;
        }

        if event_value.is_none() {
            return false;
        }

        let event_value_str = event_value.unwrap();
        if self.key_list.is_empty() {
            // In this case it is just a grep search, so simply check whether it matches the regex.
            return self
                .re
                .as_ref()
                .unwrap()
                .iter()
                .any(|regex| regex.is_match(event_value_str));
        } else if let Some(fast_matcher) = &self.fast_match {
            let fast_match_result = check_fast_match(&self.pipes, event_value_str, fast_matcher);
            if let Some(is_match) = fast_match_result {
                return is_match;
            }
        }
        // Fall back to a regex match when the pattern could not be handled by the fast match path
        // (exact/starts_with/ends_with/contains).
        self.is_regex_fullmatch(event_value_str)
    }
}
