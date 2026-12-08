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

use indexmap::{IndexMap, IndexSet};
use serde_json::Value;
use std::fmt::Write as _;
use std::sync::RwLock;
use termcolor::{BufferWriter, Color, ColorChoice};

use crate::detections::utils::{
    get_event_value, get_serde_number_to_string, get_writable_color, write_color_buffer,
};

use crate::detections::configs::{EventKeyAliasConfig, StoredStatic};

/// One pivot keyword category (e.g. "Ip Addresses" or "Users") defined in the pivot keywords
/// config file.
#[derive(Debug)]
pub struct PivotKeyword {
    /// Unique field values harvested from the scanned records.
    pub keywords: IndexSet<String>,
    /// Event field names (aliases, or EventData/UserData field names) whose values are collected
    /// for this category.
    pub fields: IndexSet<String>,
}

/// Map of pivot keyword category name -> PivotKeyword. The categories and their fields are loaded
/// from the pivot keywords config file, and the keyword values are filled in while scanning
/// records. Owned by `StoredStatic::pivot_keyword` (behind an `Arc<RwLock<..>>` so the per-record
/// parallel tasks can fill it in) rather than a process global.
pub type PivotKeywordMap = IndexMap<String, PivotKeyword>;

impl Default for PivotKeyword {
    fn default() -> Self {
        Self::new()
    }
}

impl PivotKeyword {
    pub fn new() -> PivotKeyword {
        PivotKeyword {
            keywords: IndexSet::new(),
            fields: IndexSet::new(),
        }
    }
}

/// For records with a level of low or higher, collects the values of every configured pivot
/// field found in the record into the `pivot_keyword` map's keyword sets.
pub fn insert_pivot_keyword(
    event_record: &Value,
    eventkey_alias: &EventKeyAliasConfig,
    pivot_keyword: &RwLock<PivotKeywordMap>,
) {
    if let Some(record_level) = get_event_value("Event.System.Level", event_record, eventkey_alias)
    {
        if let Some(event_record_str) = get_serde_number_to_string(record_level, false) {
            let exclude_check_str = event_record_str.as_str();
            // Skip low-value records: informational, undefined, or unknown ("-") level.
            // (Records of low or higher severity fall through and are processed below.)
            if exclude_check_str == "informational"
                || exclude_check_str == "undefined"
                || exclude_check_str == "-"
            {
                return;
            }
        }
    } else {
        return;
    }

    // For every pivot category, resolve each configured field against the record and collect its
    // value. Fields are resolved like rule fields: through eventkey_alias.txt when they have an
    // alias, otherwise in EventData and UserData, so pivot fields don't need an alias.
    let mut pivots = pivot_keyword.write().unwrap();
    pivots.iter_mut().for_each(|(_, pivot)| {
        for field in &pivot.fields {
            // Missing fields and JSON objects give None and are skipped.
            let Some(value) = get_event_value(field, event_record, eventkey_alias)
                .and_then(|value| get_serde_number_to_string(value, false))
            else {
                continue;
            };
            // Skip empty, placeholder ("-") and localhost values, which are useless as pivot
            // keywords.
            if value.trim().is_empty() || value == "-" || value == "127.0.0.1" || value == "::1" {
                continue;
            }
            pivot.keywords.insert(value.to_string());
        }
    });
}

/// Formats one pivot keyword section for output. When `place` is "standard" the section is
/// printed directly to stdout (with a colored header) and an empty string is returned; otherwise
/// ("file") the formatted section is appended to `output` and returned so the caller can write it
/// to a file.
pub fn create_output(
    mut output: String,
    key: &String,
    pivot_keyword: &PivotKeyword,
    place: &str,
    stored_static: &StoredStatic,
) -> String {
    if place == "standard" {
        // Print the section header (category name and its fields) in green.
        let output = String::default();
        write_color_buffer(
            &BufferWriter::stdout(ColorChoice::Always),
            get_writable_color(Some(Color::Green), stored_static.common_options.no_color),
            &fmt_headers(output, key, pivot_keyword),
            false,
        )
        .ok();

        // Print the collected keyword values.
        let output = String::default();
        write_color_buffer(
            &BufferWriter::stdout(ColorChoice::Always),
            None,
            &fmt_keywords_results(output, pivot_keyword),
            true,
        )
        .ok();
        "".to_string()
    } else {
        output = fmt_headers(output, key, pivot_keyword);
        fmt_keywords_results(output, pivot_keyword)
    }
}

/// Appends the section header, e.g. `Ip Addresses: ( %IpAddress% ):`, to `output`.
pub fn fmt_headers(mut output: String, key: &String, pivot_keyword: &PivotKeyword) -> String {
    write!(output, "{key}: ( ").ok();
    for field in pivot_keyword.fields.iter() {
        write!(output, "%{field}% ").ok();
    }

    // Only add a trailing newline when keyword values will follow the header.
    if pivot_keyword.keywords.is_empty() {
        write!(output, "):").ok();
    } else {
        writeln!(output, "):").ok();
    }

    output
}

/// Appends each collected keyword value on its own line to `output`.
pub fn fmt_keywords_results(mut output: String, pivot_keyword: &PivotKeyword) -> String {
    // `keywords` is an `IndexSet`, so it iterates in insertion order — and the values are inserted
    // from the per-record parallel tasks, which means that order differs on every run. Sort so the
    // emitted list is reproducible; both the file and the standard-output paths come through here.
    let mut keywords: Vec<&String> = pivot_keyword.keywords.iter().collect();
    keywords.sort_unstable();
    for keyword in keywords {
        writeln!(output, "{keyword}").ok();
    }
    output
}

#[cfg(test)]
mod tests {
    use crate::detections::configs::CURRENT_EXE_PATH;
    use crate::detections::configs::load_eventkey_alias;
    use crate::detections::configs::load_pivot_keywords;
    use crate::detections::utils;
    use crate::options::pivot::{
        PivotKeyword, PivotKeywordMap, fmt_keywords_results, insert_pivot_keyword,
    };
    use serde_json;
    use std::sync::RwLock;

    /// The keyword list must be emitted in sorted order, not `IndexSet` insertion order: the
    /// values are inserted from the per-record parallel tasks, so insertion order differs on every
    /// run and made `pivot-keywords-list` output impossible to diff between runs. Both the file
    /// and the standard-output paths render through this helper.
    #[test]
    fn fmt_keywords_results_sorts_keywords() {
        let mut pivot_keyword = PivotKeyword::default();
        // Deliberately inserted out of order, as the parallel scan tasks would.
        for keyword in ["z-host", "a-host", "m-host"] {
            pivot_keyword.keywords.insert(keyword.to_string());
        }

        assert_eq!(
            fmt_keywords_results(String::new(), &pivot_keyword),
            "a-host\nm-host\nz-host\n"
        );

        // The emitted order must not depend on the order the values happened to arrive in.
        let mut reversed = PivotKeyword::default();
        for keyword in ["m-host", "a-host", "z-host"] {
            reversed.keywords.insert(keyword.to_string());
        }
        assert_eq!(
            fmt_keywords_results(String::new(), &reversed),
            fmt_keywords_results(String::new(), &pivot_keyword)
        );
    }

    /// hayabusa-rules no longer lists aliases that only repeat an EventData field name, so pivot
    /// fields must resolve without an alias, from EventData and from UserData, like rule fields.
    #[test]
    fn insert_pivot_keyword_resolves_fields_without_aliases() {
        let pivot_keyword = RwLock::new(PivotKeywordMap::new());
        load_pivot_keywords("test_files/config/pivot_keywords.txt", &pivot_keyword);
        let records = [
            r#"{"Event": {"System": {"Level": 4},
                "EventData": {"IpAddress": "10.0.0.5", "SubjectUserName": "alice", "SubjectLogonId": "-"}}}"#,
            r#"{"Event": {"System": {"Level": 4},
                "UserData": {"LogFileCleared": {"SubjectUserName": "bob", "SubjectLogonId": "0x1234"}}}}"#,
        ];
        let no_aliases = crate::detections::configs::EventKeyAliasConfig::new();
        for record in records {
            insert_pivot_keyword(
                &serde_json::from_str(record).unwrap(),
                &no_aliases,
                &pivot_keyword,
            );
        }
        let pivots = pivot_keyword.read().unwrap();
        let keywords = |key: &str| {
            let mut keywords: Vec<_> = pivots[key].keywords.iter().cloned().collect();
            keywords.sort();
            keywords
        };
        assert_eq!(keywords("Ip Addresses"), ["10.0.0.5"]);
        assert_eq!(keywords("Users"), ["alice", "bob"]);
        assert_eq!(keywords("Logon IDs"), ["0x1234"]);
    }

    /// Empty fields, such as an empty TargetUserName, must not add a blank keyword line.
    #[test]
    fn insert_pivot_keyword_skips_empty_values() {
        let pivot_keyword = RwLock::new(PivotKeywordMap::new());
        load_pivot_keywords("test_files/config/pivot_keywords.txt", &pivot_keyword);
        let record = r#"{"Event": {"System": {"Level": 4},
            "EventData": {"SubjectUserName": "alice", "TargetUserName": "", "User": "  ", "IpAddress": ""}}}"#;
        insert_pivot_keyword(
            &serde_json::from_str(record).unwrap(),
            &crate::detections::configs::EventKeyAliasConfig::new(),
            &pivot_keyword,
        );
        let pivots = pivot_keyword.read().unwrap();
        assert_eq!(
            pivots["Users"].keywords.iter().collect::<Vec<_>>(),
            ["alice"]
        );
        assert!(pivots["Ip Addresses"].keywords.is_empty());
    }

    #[test]
    fn insert_pivot_keyword_local_ip4() {
        let pivot_keyword = RwLock::new(PivotKeywordMap::new());
        load_pivot_keywords("test_files/config/pivot_keywords.txt", &pivot_keyword);
        let record_json_str = r#"
        {
            "Event": {
                "System": {
                    "Level": "high"
                },
                "EventData": {
                    "IpAddress": "127.0.0.1"
                }
            }
        }"#;
        insert_pivot_keyword(
            &serde_json::from_str(record_json_str).unwrap(),
            &load_eventkey_alias(
                utils::check_setting_path(
                    &CURRENT_EXE_PATH.to_path_buf(),
                    "rules/config/eventkey_alias.txt",
                    true,
                )
                .unwrap()
                .to_str()
                .unwrap(),
            ),
            &pivot_keyword,
        );

        assert!(
            !pivot_keyword
                .write()
                .unwrap()
                .get_mut("Ip Addresses")
                .unwrap()
                .keywords
                .contains("127.0.0.1")
        );
    }

    #[test]
    fn insert_pivot_keyword_ip4() {
        let pivot_keyword = RwLock::new(PivotKeywordMap::new());
        load_pivot_keywords("test_files/config/pivot_keywords.txt", &pivot_keyword);
        let record_json_str = r#"
        {
            "Event": {
                "System": {
                    "Level": "high"
                },
                "EventData": {
                    "IpAddress": "10.0.0.1"
                }
            }
        }"#;
        insert_pivot_keyword(
            &serde_json::from_str(record_json_str).unwrap(),
            &load_eventkey_alias(
                utils::check_setting_path(
                    &CURRENT_EXE_PATH.to_path_buf(),
                    "rules/config/eventkey_alias.txt",
                    true,
                )
                .unwrap()
                .to_str()
                .unwrap(),
            ),
            &pivot_keyword,
        );

        assert!(
            pivot_keyword
                .write()
                .unwrap()
                .get_mut("Ip Addresses")
                .unwrap()
                .keywords
                .contains("10.0.0.1")
        );
    }

    #[test]
    fn insert_pivot_keyword_ip_empty() {
        let pivot_keyword = RwLock::new(PivotKeywordMap::new());
        load_pivot_keywords("test_files/config/pivot_keywords.txt", &pivot_keyword);
        let record_json_str = r#"
        {
            "Event": {
                "System": {
                    "Level": "high"
                },
                "EventData": {
                    "IpAddress": "-"
                }
            }
        }"#;
        insert_pivot_keyword(
            &serde_json::from_str(record_json_str).unwrap(),
            &load_eventkey_alias(
                utils::check_setting_path(
                    &CURRENT_EXE_PATH.to_path_buf(),
                    "rules/config/eventkey_alias.txt",
                    true,
                )
                .unwrap()
                .to_str()
                .unwrap(),
            ),
            &pivot_keyword,
        );

        assert!(
            !pivot_keyword
                .write()
                .unwrap()
                .get_mut("Ip Addresses")
                .unwrap()
                .keywords
                .contains("-")
        );
    }

    #[test]
    fn insert_pivot_keyword_local_ip6() {
        let pivot_keyword = RwLock::new(PivotKeywordMap::new());
        load_pivot_keywords("test_files/config/pivot_keywords.txt", &pivot_keyword);
        let record_json_str = r#"
        {
            "Event": {
                "System": {
                    "Level": "high"
                },
                "EventData": {
                    "IpAddress": "::1"
                }
            }
        }"#;
        insert_pivot_keyword(
            &serde_json::from_str(record_json_str).unwrap(),
            &load_eventkey_alias(
                utils::check_setting_path(
                    &CURRENT_EXE_PATH.to_path_buf(),
                    "rules/config/eventkey_alias.txt",
                    true,
                )
                .unwrap()
                .to_str()
                .unwrap(),
            ),
            &pivot_keyword,
        );

        assert!(
            !pivot_keyword
                .write()
                .unwrap()
                .get_mut("Ip Addresses")
                .unwrap()
                .keywords
                .contains("::1")
        );
    }

    #[test]
    fn insert_pivot_keyword_level_informational() {
        let pivot_keyword = RwLock::new(PivotKeywordMap::new());
        load_pivot_keywords("test_files/config/pivot_keywords.txt", &pivot_keyword);
        let record_json_str = r#"
        {
            "Event": {
                "System": {
                    "Level": "informational"
                },
                "EventData": {
                    "IpAddress": "10.0.0.2"
                }
            }
        }"#;
        insert_pivot_keyword(
            &serde_json::from_str(record_json_str).unwrap(),
            &load_eventkey_alias(
                utils::check_setting_path(
                    &CURRENT_EXE_PATH.to_path_buf(),
                    "rules/config/eventkey_alias.txt",
                    true,
                )
                .unwrap()
                .to_str()
                .unwrap(),
            ),
            &pivot_keyword,
        );

        assert!(
            !pivot_keyword
                .write()
                .unwrap()
                .get_mut("Ip Addresses")
                .unwrap()
                .keywords
                .contains("10.0.0.2")
        );
    }

    #[test]
    fn insert_pivot_keyword_level_low() {
        let pivot_keyword = RwLock::new(PivotKeywordMap::new());
        load_pivot_keywords("test_files/config/pivot_keywords.txt", &pivot_keyword);
        let record_json_str = r#"
        {
            "Event": {
                "System": {
                    "Level": "low"
                },
                "EventData": {
                    "IpAddress": "10.0.0.1"
                }
            }
        }"#;
        insert_pivot_keyword(
            &serde_json::from_str(record_json_str).unwrap(),
            &load_eventkey_alias(
                utils::check_setting_path(
                    &CURRENT_EXE_PATH.to_path_buf(),
                    "rules/config/eventkey_alias.txt",
                    true,
                )
                .unwrap()
                .to_str()
                .unwrap(),
            ),
            &pivot_keyword,
        );

        assert!(
            pivot_keyword
                .write()
                .unwrap()
                .get_mut("Ip Addresses")
                .unwrap()
                .keywords
                .contains("10.0.0.1")
        );
    }

    #[test]
    fn insert_pivot_keyword_level_none() {
        let pivot_keyword = RwLock::new(PivotKeywordMap::new());
        load_pivot_keywords("test_files/config/pivot_keywords.txt", &pivot_keyword);
        let record_json_str = r#"
        {
            "Event": {
                "System": {
                    "Level": "-"
                },
                "EventData": {
                    "IpAddress": "10.0.0.3"
                }
            }
        }"#;
        insert_pivot_keyword(
            &serde_json::from_str(record_json_str).unwrap(),
            &load_eventkey_alias(
                utils::check_setting_path(
                    &CURRENT_EXE_PATH.to_path_buf(),
                    "rules/config/eventkey_alias.txt",
                    true,
                )
                .unwrap()
                .to_str()
                .unwrap(),
            ),
            &pivot_keyword,
        );

        assert!(
            !pivot_keyword
                .write()
                .unwrap()
                .get_mut("Ip Addresses")
                .unwrap()
                .keywords
                .contains("10.0.0.3")
        );
    }
}
