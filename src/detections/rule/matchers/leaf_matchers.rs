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
use crate::detections::{detection::EvtxRecordInfo, utils};

/// Class that checks whether the value has at least the specified number of characters.
pub struct MinlengthMatcher {
    pub(super) min_len: i64,
}

impl MinlengthMatcher {
    pub fn new() -> MinlengthMatcher {
        MinlengthMatcher { min_len: 0 }
    }
}

impl LeafMatcher for MinlengthMatcher {
    fn is_target_key(&self, key_list: &Nested<String>) -> bool {
        if key_list.len() != 2 {
            return false;
        }

        key_list.get(1).unwrap() == "min_length"
    }

    fn init(&mut self, key_list: &Nested<String>, select_value: &Yaml) -> Result<(), Vec<String>> {
        let min_length = select_value.as_i64();
        if min_length.is_none() {
            let errmsg = format!(
                "min_length value should be an integer. [key:{}]",
                utils::concat_selection_key(key_list)
            );
            return Err(vec![errmsg]);
        }

        self.min_len = min_length.unwrap();
        Ok(())
    }

    fn is_match(&self, event_value: Option<&String>, _recinfo: &EvtxRecordInfo) -> bool {
        match event_value {
            Some(s) => s.len() as i64 >= self.min_len,
            None => false,
        }
    }
}

/// Class representing the logic of reading a file containing a list of regular expressions and comparing.
/// Similar processing was implemented in part of the check_cmd method of DeepBlueCLI.
pub struct RegexesFileMatcher {
    pub(super) regexes: Vec<Regex>,
}

impl RegexesFileMatcher {
    pub fn new() -> RegexesFileMatcher {
        RegexesFileMatcher { regexes: vec![] }
    }
}

impl LeafMatcher for RegexesFileMatcher {
    fn is_target_key(&self, key_list: &Nested<String>) -> bool {
        if key_list.len() != 2 {
            return false;
        }

        key_list.get(1).unwrap() == "regexes"
    }

    fn init(&mut self, key_list: &Nested<String>, select_value: &Yaml) -> Result<(), Vec<String>> {
        let value = match select_value {
            Yaml::String(_) | Yaml::Integer(_) | Yaml::Real(_) => select_value.as_str(),
            _ => None,
        };
        if value.is_none() {
            let errmsg = format!(
                "regexes value should be a string. [key:{}]",
                utils::concat_selection_key(key_list)
            );
            return Err(vec![errmsg]);
        }

        let path = value.unwrap();
        let regexes_strs = match utils::read_txt(path) {
            Ok(v) => v,
            Err(e) => return Err(vec![e]),
        };
        self.regexes = compile_regex_list(&regexes_strs, key_list, "regexes", path)?;

        Ok(())
    }

    fn is_match(&self, event_value: Option<&String>, _recinfo: &EvtxRecordInfo) -> bool {
        match event_value {
            Some(s) => utils::check_regex(s, &self.regexes),
            None => false,
        }
    }
}

/// Represents the logic to detect when the value matches a string enumerated in a file.
/// Similar processing was implemented in part of the check_cmd method of DeepBlueCLI.
pub struct AllowlistFileMatcher {
    pub(super) regexes: Vec<Regex>,
}

impl AllowlistFileMatcher {
    pub fn new() -> AllowlistFileMatcher {
        AllowlistFileMatcher { regexes: vec![] }
    }
}

impl LeafMatcher for AllowlistFileMatcher {
    fn is_target_key(&self, key_list: &Nested<String>) -> bool {
        if key_list.len() != 2 {
            return false;
        }

        key_list.get(1).unwrap() == "allowlist"
    }

    fn init(&mut self, key_list: &Nested<String>, select_value: &Yaml) -> Result<(), Vec<String>> {
        let value = match select_value {
            Yaml::String(s) => Some(s.to_owned()),
            Yaml::Integer(i) => Some(i.to_string()),
            Yaml::Real(r) => Some(r.to_owned()),
            _ => None,
        };
        if value.is_none() {
            let errmsg = format!(
                "allowlist value should be a string. [key:{}]",
                utils::concat_selection_key(key_list)
            );
            return Err(vec![errmsg]);
        }

        let path = value.unwrap();
        let regexes_strs = match utils::read_txt(&path) {
            Ok(v) => v,
            Err(e) => return Err(vec![e]),
        };
        self.regexes = compile_regex_list(&regexes_strs, key_list, "allowlist", &path)?;

        Ok(())
    }

    fn is_match(&self, event_value: Option<&String>, _recinfo: &EvtxRecordInfo) -> bool {
        match event_value {
            Some(s) => !utils::check_allowlist(s, &self.regexes),
            None => true,
        }
    }
}

fn compile_regex_list(
    patterns: &Nested<String>,
    key_list: &Nested<String>,
    label: &str,
    path: &str,
) -> Result<Vec<Regex>, Vec<String>> {
    let mut compiled = Vec::with_capacity(patterns.len());
    let mut errors = Vec::new();
    for (index, pattern) in patterns.iter().enumerate() {
        match Regex::new(pattern) {
            Ok(re) => compiled.push(re),
            Err(e) => errors.push(format!(
                "Invalid regex in {label} file '{path}' at line {}: '{pattern}' ({e}) [key:{}]",
                index + 1,
                utils::concat_selection_key(key_list)
            )),
        }
    }
    if errors.is_empty() {
        Ok(compiled)
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;
    use yaml_rust2::Yaml;

    fn make_key_list(field: &str, modifier: &str) -> Nested<String> {
        let mut keys = Nested::new();
        keys.push(field);
        keys.push(modifier);
        keys
    }

    #[test]
    fn test_regexes_file_matcher_returns_err_on_invalid_regex() {
        let mut tmp = NamedTempFile::new().unwrap();
        writeln!(tmp, "valid_pattern").unwrap();
        writeln!(tmp, "[unclosed").unwrap();
        writeln!(tmp, "(bad").unwrap();
        let path = Yaml::String(tmp.path().to_str().unwrap().to_string());
        let mut matcher = RegexesFileMatcher::new();
        let err = matcher
            .init(&make_key_list("CommandLine", "regexes"), &path)
            .unwrap_err();
        assert_eq!(err.len(), 2);
        assert!(err[0].contains("line 2") && err[0].contains("[unclosed"));
        assert!(err[1].contains("line 3") && err[1].contains("(bad"));
    }

    #[test]
    fn invalid_text_line_cannot_turn_into_a_match_all_pattern() {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(b"valid\n\xff\nafter\n").unwrap();
        let path = Yaml::String(tmp.path().to_str().unwrap().to_owned());
        let mut regexes = RegexesFileMatcher::new();
        let mut allowlist = AllowlistFileMatcher::new();
        for (modifier, matcher) in [
            ("regexes", &mut regexes as &mut dyn LeafMatcher),
            ("allowlist", &mut allowlist),
        ] {
            let err = matcher
                .init(&make_key_list("CommandLine", modifier), &path)
                .unwrap_err();
            assert!(err[0].contains("line 2"), "{err:?}");
            assert!(err[0].contains(tmp.path().to_str().unwrap()));
        }
    }

    #[test]
    fn test_allowlist_file_matcher_returns_err_on_invalid_regex() {
        let mut tmp = NamedTempFile::new().unwrap();
        writeln!(tmp, "valid_pattern").unwrap();
        writeln!(tmp, "(unclosed").unwrap();
        let path = Yaml::String(tmp.path().to_str().unwrap().to_string());
        let mut matcher = AllowlistFileMatcher::new();
        let err = matcher
            .init(&make_key_list("CommandLine", "allowlist"), &path)
            .unwrap_err();
        assert!(err.iter().any(|m| m.contains("(unclosed")));
    }
}
