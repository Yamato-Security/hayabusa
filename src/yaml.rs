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

extern crate serde_derive;
extern crate yaml_rust2;

use crate::detections::configs::{self, Action, CURRENT_EXE_PATH, StoredStatic};
use crate::detections::message::AlertMessage;
use crate::detections::rule::sacl::requires_sacl;
use crate::detections::utils;
use crate::filter::RuleExclude;
use crate::level::LEVEL;
use crate::yaml_expand::{process_yaml, read_expand_files};
use compact_str::CompactString;
use hashbrown::{HashMap, HashSet};
use itertools::Itertools;
use lazy_static::lazy_static;
use regex::Regex;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};
use yaml_rust2::{Yaml, YamlLoader};

lazy_static! {
    static ref DATE_REGEX: Regex = Regex::new(r"^\d{4}[-/]\d{1,2}[-/]\d{1,2}$").unwrap();
}

/// Rule ID used by hayabusa's own test rules; exempted from the excluded/noisy rule counts.
const TEST_RULE_ID: &str = "00000000-0000-0000-0000-000000000000";

/// Loads detection rule YAML files from disk, applies all rule filtering options
/// (level, status, category, tags, excluded/noisy rule IDs) and keeps the counters
/// shown in the rule loading summary at startup.
pub struct ParseYaml {
    /// Rules that survived filtering, as (rule file path, parsed YAML document) pairs.
    pub files: Vec<(String, Yaml)>,
    /// Number of loaded rules per `ruletype` value ("Other" when the key is missing).
    pub rule_type_cnt: HashMap<CompactString, u128>,
    /// Rule counts by filter ("excluded", "noisy" or "SACL").
    pub rule_load_cnt: HashMap<CompactString, u128>,
    /// Number of rules per `status` value, including deprecated/unsupported rules that were
    /// counted but then skipped.
    pub rule_status_cnt: HashMap<CompactString, u128>,
    /// Number of correlation rules encountered.
    pub rule_cor_cnt: HashMap<CompactString, u128>,
    /// For each rule ID referenced from a correlation rule's `rules` list, how many times it is
    /// referenced.
    pub rule_cor_ref_cnt: HashMap<CompactString, u128>,
    /// Number of rules that use the Sigma `|expand` field modifier.
    pub rule_expand_cnt: u128,
    /// Number of `|expand` rules whose placeholders had definitions in config/expand and thus
    /// remained enabled.
    pub rule_expand_enabled_cnt: u128,
    /// Number of rules that failed to be read, parsed as YAML, or validated against the
    /// Hayabusa rule format.
    pub error_rule_count: u128,
    /// Status values to exclude, from the --exclude-status option.
    pub exclude_status: HashSet<String>,
    pub loaded_rule_ids: HashSet<CompactString>,
}

impl ParseYaml {
    pub fn new(stored_static: &StoredStatic) -> ParseYaml {
        let exclude_status_vec = if let Some(output_option) = stored_static.output_option.as_ref() {
            &output_option.exclude_status
        } else {
            &None
        };
        ParseYaml {
            files: Vec::new(),
            rule_type_cnt: HashMap::new(),
            rule_load_cnt: HashMap::from([("excluded".into(), 0_u128), ("noisy".into(), 0_u128)]),
            rule_status_cnt: HashMap::from([
                ("deprecated".into(), 0_u128),
                ("unsupported".into(), 0_u128),
            ]),
            rule_cor_cnt: Default::default(),
            rule_cor_ref_cnt: Default::default(),
            rule_expand_cnt: Default::default(),
            rule_expand_enabled_cnt: Default::default(),
            error_rule_count: 0,
            exclude_status: configs::convert_option_vecs_to_hs(exclude_status_vec.as_ref()),
            loaded_rule_ids: HashSet::new(),
        }
    }

    /// Reads the entire file at `path` into a String.
    pub fn read_file(path: &PathBuf) -> Result<String, String> {
        let mut file_content = String::new();

        let mut file_reader = fs::File::open(path)
            .map(BufReader::new)
            .map_err(|e| e.to_string())?;

        file_reader
            .read_to_string(&mut file_content)
            .map_err(|e| e.to_string())?;

        Ok(file_content)
    }

    /// Reads an obfuscated rule file (encoded_rules.yml) and decodes it by XORing every byte
    /// with 0xAA.
    fn read_encoded_file(path: &PathBuf) -> Result<String, String> {
        let mut file_reader = fs::File::open(path)
            .map(BufReader::new)
            .map_err(|e| e.to_string())?;
        let mut encrypted_content = Vec::new();
        file_reader
            .read_to_end(&mut encrypted_content)
            .map_err(|e| e.to_string())?;
        let decode_content: Vec<u8> = encrypted_content.iter().map(|&byte| byte ^ 0xAA).collect(); // key: 0xAA
        let decode_string = String::from_utf8(decode_content).map_err(|e| e.to_string())?;
        Ok(decode_string)
    }

    /// Counts correlation rules and, for each rule ID listed under a correlation rule's `rules`
    /// key, how many correlation rules reference it.
    fn update_correlation_counts(&mut self, yaml_docs: &Vec<Yaml>) {
        for doc in yaml_docs {
            if let Some(correlation) = doc["correlation"].as_hash() {
                let entry = self
                    .rule_cor_cnt
                    .entry(CompactString::from("correlation"))
                    .or_insert(0);
                *entry += 1;
                if let Some(rules) = correlation.get(&Yaml::String("rules".to_string()))
                    && let Some(rules_list) = rules.as_vec()
                {
                    for rule in rules_list {
                        if let Some(rule_str) = rule.as_str() {
                            // Count how many correlation rules reference this rule ID.
                            let rule_entry = self
                                .rule_cor_ref_cnt
                                .entry(CompactString::from(rule_str))
                                .or_insert(0);
                            *rule_entry += 1;
                        }
                    }
                }
            }
        }
    }

    /// Recursively loads every .yml rule file under `path` (or the single file itself if `path`
    /// is a file), applies all rule filtering options (minimum/exact level, status, category,
    /// tags, excluded/noisy rule IDs) and appends the surviving rules to `self.files`.
    /// The returned String is always empty; only the io::Result part matters to callers.
    pub fn read_dir<P: AsRef<Path>>(
        &mut self,
        path: P,
        min_level: &str,
        target_level: &str,
        exclude_ids: &RuleExclude,
        stored_static: &StoredStatic,
    ) -> io::Result<String> {
        let metadata = fs::metadata(path.as_ref());
        let is_contained_include_status_all_allowed = stored_static.include_status.contains("*");
        if metadata.is_err() {
            let err_contents = if let Err(e) = metadata {
                e.to_string()
            } else {
                String::default()
            };
            let mut errmsg = format!(
                "fail to read metadata of file: {} {}",
                path.as_ref().to_path_buf().display(),
                err_contents
            );
            // "(os error 123)" is Windows ERROR_INVALID_NAME (invalid path syntax), which
            // typically happens when a quoted path ends with a backslash, which escapes the
            // closing quote and mangles the command-line argument.
            if err_contents.ends_with("123)") {
                errmsg = format!(
                    "{errmsg}. You may not be able to load evtx files when there are spaces in the directory path. Please enclose the path with double quotes and remove any trailing slash at the end of the path."
                );
            }
            if stored_static.verbose_flag {
                AlertMessage::alert(&errmsg)?;
            }
            if !stored_static.quiet_errors_flag {
                stored_static
                    .error_log_stack
                    .lock()
                    .unwrap()
                    .push(format!("[ERROR] {errmsg}"));
            }
            return io::Result::Ok(String::default());
        }
        let expand_map = read_expand_files(CURRENT_EXE_PATH.join("config/expand"));
        let mut yaml_docs = vec![];
        if metadata.unwrap().file_type().is_file() {
            // Ignore files with extensions other than yml
            if path
                .as_ref()
                .to_path_buf()
                .extension()
                .unwrap_or_else(|| OsStr::new(""))
                != "yml"
            {
                return io::Result::Ok(String::default());
            }
            // Do not abort the whole loading process when an individual rule file cannot be read;
            // just skip that file.
            let mut is_encoded = false;
            let read_content = if path
                .as_ref()
                .to_path_buf()
                .file_name()
                .unwrap_or_else(|| OsStr::new(""))
                == "encoded_rules.yml"
            {
                is_encoded = true;
                Self::read_encoded_file(&path.as_ref().to_path_buf())
            } else {
                Self::read_file(&path.as_ref().to_path_buf())
            };
            let read_content = match read_content {
                Ok(content) => content,
                Err(e) => {
                    let errmsg = format!(
                        "fail to read file: {}\n{} ",
                        path.as_ref().to_path_buf().display(),
                        e
                    );
                    if stored_static.verbose_flag {
                        AlertMessage::warn(&errmsg)?;
                    }
                    if !stored_static.quiet_errors_flag {
                        stored_static
                            .error_log_stack
                            .lock()
                            .unwrap()
                            .push(format!("[WARN] {errmsg}"));
                    }
                    self.error_rule_count += 1;
                    return io::Result::Ok(String::default());
                }
            };

            // Likewise, skip files that fail to parse as YAML instead of aborting the whole load.
            match YamlLoader::load_from_str(&read_content) {
                Ok(contents) => {
                    Self::update_correlation_counts(self, &contents);
                    yaml_docs.extend(contents.into_iter().map(|yaml_content| {
                        // encoded_rules.yml bundles many rules in one file; each document
                        // records its original file path in the `rulefile` key.
                        let filepath = if is_encoded {
                            yaml_content["rulefile"]
                                .as_str()
                                .unwrap_or_default()
                                .to_string()
                        } else {
                            format!("{}", path.as_ref().to_path_buf().display())
                        };
                        (filepath, yaml_content)
                    }));
                }
                Err(error) => {
                    let errmsg = format!(
                        "Failed to parse yml: {}\n{} ",
                        path.as_ref().to_path_buf().display(),
                        error
                    );
                    if stored_static.verbose_flag {
                        AlertMessage::warn(&errmsg)?;
                    }
                    if !stored_static.quiet_errors_flag {
                        stored_static
                            .error_log_stack
                            .lock()
                            .unwrap()
                            .push(format!("[WARN] {errmsg}"));
                    }
                    self.error_rule_count += 1;
                }
            }
        } else {
            // Visit the entries in sorted order. `read_dir` order depends on the filesystem, and
            // detections within a batch are written in rule load order, so without this the same
            // rules could produce a differently ordered timeline on another OS or filesystem.
            let mut entries = fs::read_dir(path)?.collect::<io::Result<Vec<_>>>()?;
            entries.sort_by_cached_key(|entry| entry.file_name());
            yaml_docs = entries.into_iter().try_fold(vec![], |mut ret, entry| {
                // Recurse into subdirectories.
                if entry.file_type()?.is_dir() {
                    self.read_dir(
                        entry.path(),
                        min_level,
                        target_level,
                        exclude_ids,
                        stored_static,
                    )?;
                    return io::Result::Ok(ret);
                }
                // Ignore non-file entries.
                if !entry.file_type()?.is_file() {
                    return io::Result::Ok(ret);
                }

                // Ignore files with extensions other than yml
                let path = entry.path();
                if path.extension().unwrap_or_else(|| OsStr::new("")) != "yml" {
                    return io::Result::Ok(ret);
                }

                let path_str = path.to_str().unwrap();
                // Ignore yml files inside a .git folder.
                if utils::contains_str(path_str, "/.git/")
                    || utils::contains_str(path_str, "\\.git\\")
                {
                    return io::Result::Ok(ret);
                }

                // Ignore the sigmac tool test yml files bundled in the hayabusa-rules repository.
                if utils::contains_str(path_str, "rules/tools/sigmac/test_files")
                    || utils::contains_str(path_str, "rules\\tools\\sigmac\\test_files")
                {
                    return io::Result::Ok(ret);
                }

                // Do not abort the whole loading process when an individual rule file cannot be read;
                // just skip that file.
                let read_content = match Self::read_file(&path) {
                    Ok(content) => content,
                    Err(e) => {
                        let errmsg =
                            format!("fail to read file: {}\n{} ", entry.path().display(), e);
                        if stored_static.verbose_flag {
                            AlertMessage::warn(&errmsg)?;
                        }
                        if !stored_static.quiet_errors_flag {
                            stored_static
                                .error_log_stack
                                .lock()
                                .unwrap()
                                .push(format!("[WARN] {errmsg}"));
                        }
                        self.error_rule_count += 1;
                        return io::Result::Ok(ret);
                    }
                };

                // Likewise, skip files that fail to parse as YAML instead of aborting the whole load.
                match YamlLoader::load_from_str(&read_content) {
                    Ok(contents) => {
                        Self::update_correlation_counts(self, &contents);
                        let pair = contents.into_iter().map(|yaml_content| {
                            let filepath = format!("{}", entry.path().display());
                            (filepath, yaml_content)
                        });
                        ret.extend(pair);
                        io::Result::Ok(ret)
                    }
                    Err(error) => {
                        let errmsg = format!(
                            "Failed to parse yml: {}\n{} ",
                            entry.path().display(),
                            error
                        );
                        if stored_static.verbose_flag {
                            AlertMessage::warn(&errmsg)?;
                        }
                        if !stored_static.quiet_errors_flag {
                            stored_static
                                .error_log_stack
                                .lock()
                                .unwrap()
                                .push(format!("[WARN] {errmsg}"));
                        }
                        self.error_rule_count += 1;
                        io::Result::Ok(ret)
                    }
                }
            })?;
        }
        let exist_output_opt = stored_static.output_option.is_some();
        let files = yaml_docs.into_iter().filter_map(|(filepath, yaml_doc)| {
            // Expand Sigma `|expand` field modifiers using the placeholder definitions found in
            // config/expand. `expand_found` is set when a rule uses `|expand`;
            // `expand_enabled_found` is additionally set when at least one placeholder was
            // actually replaced. Rules whose placeholders have no definitions are skipped.
            let mut expand_found = false;
            let mut expand_enabled_found = false;
            let place_holder_map = expand_map.as_ref().unwrap();
            let yaml_doc = process_yaml(
                &yaml_doc,
                place_holder_map,
                &mut expand_found,
                &mut expand_enabled_found,
            );
            if expand_found {
                self.rule_expand_cnt += 1;
                if expand_enabled_found {
                    self.rule_expand_enabled_cnt += 1;
                } else {
                    return Option::None;
                }
            };
            // Skip rules whose ID is listed in exclude_rules.txt or noisy_rules.txt.
            let rule_id = &yaml_doc["id"].as_str();
            if rule_id.is_some() {
                if let Some(source_path) = exclude_ids
                    .excluded_rule_sources
                    .get(&rule_id.unwrap_or(&String::default()).to_string())
                {
                    // `source_path` is the path of the list file that the rule ID came from
                    // (exclude_rules.txt or noisy_rules.txt).
                    let entry_key = if utils::contains_str(source_path, "exclude_rule") {
                        "excluded"
                    } else {
                        "noisy"
                    };
                    // Test rules (ID: 000...0) are exempted from the excluded/noisy rule counts.
                    if rule_id.unwrap_or_default() != TEST_RULE_ID {
                        let entry = self.rule_load_cnt.entry(entry_key.into()).or_insert(0);
                        *entry += 1;
                    }
                    let enable_noisy_rules =
                        if let Some(output_option) = stored_static.output_option.as_ref() {
                            output_option.enable_noisy_rules
                        } else {
                            false
                        };

                    if entry_key == "excluded" || (entry_key == "noisy" && !enable_noisy_rules) {
                        return Option::None;
                    }
                }
                // When the -P/--proven-rules option is used, only load rules whose IDs are
                // listed in proven_rules.txt.
                if let Some(id) = rule_id
                    && !stored_static.target_ruleids.is_target(id, true)
                {
                    let entry = self.rule_load_cnt.entry("excluded".into()).or_insert(0);
                    *entry += 1;
                    return Option::None;
                }
            }

            let mut bump_rule_status_cnt = |status: &str| {
                let status_cnt = self.rule_status_cnt.entry(status.into()).or_insert(0);
                *status_cnt += 1;
            };

            let mut bump_rule_load_cnt = |status: &str| {
                let entry = self.rule_load_cnt.entry(status.into()).or_insert(0);
                *entry += 1;
            };
            match check_hayabusa_rule_fmt(&yaml_doc) {
                Ok(_) => {}
                Err(errmsg) => {
                    if stored_static.verbose_flag {
                        AlertMessage::warn(&errmsg).ok();
                    }
                    if !stored_static.quiet_errors_flag {
                        stored_static
                            .error_log_stack
                            .lock()
                            .unwrap()
                            .push(format!("[WARN] Invalid rule. {errmsg} ({filepath})"));
                    }
                    self.error_rule_count += 1;
                    return Option::None;
                }
            }

            // Ignore rules below the minimum level and, when an exact target level is given
            // (--exact-level), rules at any other level.
            let doc_level = &yaml_doc["level"]
                .as_str()
                .unwrap_or("informational")
                .to_uppercase();
            let doc_level_num = LEVEL::from(doc_level).index();
            let args_level_num = LEVEL::from(min_level).index();
            let target_level_num = LEVEL::from(target_level).index();
            if doc_level_num < args_level_num
                || (target_level_num != 0 && doc_level_num != target_level_num)
            {
                bump_rule_load_cnt("excluded");
                return Option::None;
            }
            let status = yaml_doc["status"].as_str();
            if let Some(status_str) = yaml_doc["status"].as_str() {
                // Exclude rules whose status matches the --exclude-status option or does not
                // match the --include-status option.
                if self.exclude_status.contains(&status_str.to_string())
                    || !(is_contained_include_status_all_allowed
                        || stored_static.include_status.contains(status_str))
                {
                    bump_rule_load_cnt("excluded");
                    return Option::None;
                }

                if exist_output_opt
                    && ((status_str == "deprecated"
                        && !stored_static
                            .output_option
                            .as_ref()
                            .unwrap()
                            .enable_deprecated_rules)
                        || (status_str == "unsupported"
                            && !stored_static
                                .output_option
                                .as_ref()
                                .unwrap()
                                .enable_unsupported_rules))
                {
                    // Deprecated/unsupported rules are only counted, not loaded, unless the
                    // corresponding --enable-deprecated-rules / --enable-unsupported-rules
                    // option is given.
                    bump_rule_status_cnt(status_str);
                    return Option::None;
                }
            } else if !is_contained_include_status_all_allowed {
                // Rules without a status are excluded for the scan commands unless all statuses
                // are allowed with the wildcard "*".
                let need_rules = matches!(
                    stored_static.config.action.as_ref().unwrap(),
                    Action::DfirTimeline(_) | Action::PivotKeywordsList(_)
                );
                if need_rules {
                    bump_rule_load_cnt("excluded");
                    return Option::None;
                }
            }
            if exist_output_opt {
                let category_in_rule = yaml_doc["logsource"]["category"]
                    .as_str()
                    .unwrap_or_default();
                let mut include_category = &Vec::default();
                let mut exclude_category = &Vec::default();

                if let Some(tmp) = &stored_static
                    .output_option
                    .as_ref()
                    .unwrap()
                    .include_category
                {
                    include_category = tmp;
                }

                if let Some(tmp) = &stored_static
                    .output_option
                    .as_ref()
                    .unwrap()
                    .exclude_category
                {
                    exclude_category = tmp;
                }

                if !include_category.is_empty()
                    && !include_category.contains(&category_in_rule.to_string())
                {
                    bump_rule_load_cnt("excluded");
                    return Option::None;
                }
                if !exclude_category.is_empty()
                    && exclude_category.contains(&category_in_rule.to_string())
                {
                    bump_rule_load_cnt("excluded");
                    return Option::None;
                }
            }

            // Exclude rules that do not carry any of the tags given by the --include-tag option.
            if exist_output_opt
                && stored_static
                    .output_option
                    .as_ref()
                    .unwrap()
                    .include_tag
                    .is_some()
            {
                let target_tags = stored_static
                    .output_option
                    .as_ref()
                    .unwrap()
                    .include_tag
                    .as_ref()
                    .unwrap();
                let rule_tags_vec = yaml_doc["tags"].as_vec();
                if let Some(rule_tags) = rule_tags_vec {
                    let is_match = rule_tags.iter().any(|tag| {
                        target_tags.contains(&tag.as_str().unwrap_or_default().to_string())
                    });
                    if !is_match {
                        bump_rule_load_cnt("excluded");
                        return Option::None;
                    }
                } else {
                    bump_rule_load_cnt("excluded");
                    return Option::None;
                }
            }

            // Exclude rules that carry any of the tags given by the --exclude-tag option.
            if let Some(opt) = stored_static.output_option.as_ref()
                && let Some(exclude_tag) = opt.exclude_tag.as_ref()
            {
                let rule_tags_vec = yaml_doc["tags"].as_vec();
                if let Some(rule_tags) = rule_tags_vec {
                    let is_match = rule_tags.iter().any(|tag| {
                        exclude_tag.contains(&tag.as_str().unwrap_or_default().to_string())
                    });
                    if is_match {
                        bump_rule_load_cnt("excluded");
                        return Option::None;
                    }
                }
            }

            // Apply the opt-in only to scans, after the other filters. The number
            // reported here is the number of rules this switch can actually add.
            // Rule updates and level tuning must still see the entire pack.
            if matches!(
                stored_static.config.action.as_ref(),
                Some(Action::DfirTimeline(_) | Action::PivotKeywordsList(_))
            ) && let Some(options) = &stored_static.output_option
                && requires_sacl(&yaml_doc)
            {
                bump_rule_load_cnt("SACL");
                if !options.enable_sacl_rules {
                    return None;
                }
            }

            self.rule_type_cnt.insert(
                yaml_doc["ruletype"].as_str().unwrap_or("Other").into(),
                self.rule_type_cnt
                    .get(yaml_doc["ruletype"].as_str().unwrap_or("Other"))
                    .unwrap_or(&0)
                    + 1,
            );

            bump_rule_status_cnt(status.unwrap_or("undefined"));

            if stored_static.verbose_flag {
                crate::stdout::line(format_args!("Loaded rule: {filepath}"));
            }

            Option::Some((filepath, yaml_doc))
        });
        self.files.extend(files);
        io::Result::Ok(String::default())
    }
}

pub type RuleCounts = HashMap<CompactString, HashMap<CompactString, HashMap<CompactString, i128>>>;

/// The wizard chooses level, status, tags and noisy rules before offering the
/// SACL opt-in. Preserve only the metadata needed for that final count.
struct SaclCandidate {
    level: usize,
    status: CompactString,
    noisy: bool,
    tags: Vec<CompactString>,
}

#[derive(Default)]
pub struct WizardCounts {
    pub by_status: RuleCounts,
    sacl: Vec<SaclCandidate>,
    placeholders: Option<std::collections::HashMap<String, Vec<String>>>,
}

impl WizardCounts {
    // Match the loader's handling of |expand before counting a rule. Most
    // files have no placeholders, so avoid a second YAML traversal for them.
    fn parse_documents(&mut self, source: &str) -> Result<Vec<Yaml>, yaml_rust2::ScanError> {
        let mut docs = YamlLoader::load_from_str(source)?;
        if source.contains("|expand") {
            let values = self.placeholders.get_or_insert_with(|| {
                read_expand_files(CURRENT_EXE_PATH.join("config/expand")).unwrap_or_default()
            });
            docs.retain_mut(|doc| {
                let (mut found, mut enabled) = (false, false);
                let expanded = process_yaml(doc, values, &mut found, &mut enabled);
                if enabled {
                    *doc = expanded;
                }
                !found || enabled
            });
        }
        Ok(docs)
    }

    pub fn eligible_sacl_rules(&self, stored_static: &StoredStatic) -> usize {
        let Some(options) = &stored_static.output_option else {
            return 0;
        };
        let statuses = &stored_static.include_status;
        let min_level = LEVEL::from(&options.min_level).index();
        self.sacl
            .iter()
            .filter(|rule| {
                rule.level >= min_level
                    && (statuses.contains("*") || statuses.contains(&rule.status))
                    && (rule.status != "deprecated" || options.enable_deprecated_rules)
                    && (rule.status != "unsupported" || options.enable_unsupported_rules)
                    && (!rule.noisy || options.enable_noisy_rules)
                    && !options.exclude_tag.as_ref().is_some_and(|excluded| {
                        excluded
                            .iter()
                            .any(|tag| rule.tags.iter().any(|t| t == tag))
                    })
            })
            .count()
    }
}

/// Count rules hierarchically by status/level/tags for display in the scan wizard.
/// The returned map is keyed by status ("excluded"/"noisy" for filtered rules), then by
/// uppercased level, then by tag bucket ("detection.emerging_threats",
/// "detection.threat_hunting", "sysmon", "other", or the "duplicated" adjustment bucket).
/// Under the "excluded"/"noisy" keys the innermost key is instead the rule's lowercased
/// status (e.g. "test", "experimental", "undefined") rather than a tag bucket.
pub fn count_rules<P: AsRef<Path>>(
    path: P,
    exclude_ids: &RuleExclude,
    stored_static: &StoredStatic,
    result_container: &mut RuleCounts,
) -> RuleCounts {
    let mut counts = WizardCounts {
        by_status: std::mem::take(result_container),
        ..Default::default()
    };
    count_wizard_rules(path, exclude_ids, stored_static, &mut counts);
    *result_container = counts.by_status;
    result_container.clone()
}

/// Count the wizard options in a single pass, including overlapping SACL rules.
pub fn count_wizard_rules<P: AsRef<Path>>(
    path: P,
    exclude_ids: &RuleExclude,
    stored_static: &StoredStatic,
    counts: &mut WizardCounts,
) {
    let metadata = fs::metadata(path.as_ref());
    if metadata.is_err() {
        return;
    }
    let yaml_docs = if metadata.unwrap().file_type().is_file() {
        // Ignore files with extensions other than yml
        if path
            .as_ref()
            .to_path_buf()
            .extension()
            .unwrap_or_else(|| OsStr::new(""))
            != "yml"
        {
            return;
        }

        // Do not abort the whole loading process when an individual rule file cannot be read;
        // just skip that file.
        let read_content = if path
            .as_ref()
            .to_path_buf()
            .file_name()
            .unwrap_or_else(|| OsStr::new(""))
            == "encoded_rules.yml"
        {
            ParseYaml::read_encoded_file(&path.as_ref().to_path_buf())
        } else {
            ParseYaml::read_file(&path.as_ref().to_path_buf())
        };

        let read_content = match read_content {
            Ok(content) => content,
            Err(_) => return,
        };

        // Likewise, skip files that fail to parse as YAML instead of aborting the whole load.
        match counts.parse_documents(&read_content) {
            Ok(contents) => contents,
            Err(_) => return,
        }
    } else {
        let entries = fs::read_dir(path);
        if entries.is_err() {
            return;
        }
        entries
            .unwrap()
            .try_fold(vec![], |mut ret, entry| {
                let entry = entry?;
                // Recurse into subdirectories.
                if entry.file_type()?.is_dir() {
                    count_wizard_rules(entry.path(), exclude_ids, stored_static, counts);
                    return io::Result::Ok(ret);
                }
                // Ignore non-file entries.
                if !entry.file_type()?.is_file() {
                    return io::Result::Ok(ret);
                }

                // Ignore files with extensions other than yml
                let path = entry.path();
                if path.extension().unwrap_or_else(|| OsStr::new("")) != "yml" {
                    return io::Result::Ok(ret);
                }

                let path_str = path.to_str().unwrap();
                // Ignore yml files inside a .git folder.
                if utils::contains_str(path_str, "/.git/")
                    || utils::contains_str(path_str, "\\.git\\")
                {
                    return io::Result::Ok(ret);
                }

                // Ignore the sigmac tool test yml files bundled in the hayabusa-rules repository.
                if utils::contains_str(path_str, "rules/tools/sigmac/test_files")
                    || utils::contains_str(path_str, "rules\\tools\\sigmac\\test_files")
                {
                    return io::Result::Ok(ret);
                }

                // Do not abort the whole loading process when an individual rule file cannot be read;
                // just skip that file.
                let read_content = match ParseYaml::read_file(&path) {
                    Ok(content) => content,
                    Err(_) => return io::Result::Ok(ret),
                };

                // Likewise, skip files that fail to parse as YAML instead of aborting the whole load.
                let yaml_contents = match counts.parse_documents(&read_content) {
                    Ok(contents) => contents,
                    Err(e) => {
                        let errmsg =
                            format!("Failed to parse yml: {}\n{} ", entry.path().display(), e);
                        if stored_static.verbose_flag {
                            AlertMessage::warn(&errmsg)?;
                        }
                        if !stored_static.quiet_errors_flag {
                            stored_static
                                .error_log_stack
                                .lock()
                                .unwrap()
                                .push(format!("[WARN] {errmsg}"));
                        }
                        return io::Result::Ok(ret);
                    }
                };

                ret.extend(yaml_contents);
                io::Result::Ok(ret)
            })
            .unwrap_or_default()
    };
    yaml_docs.into_iter().for_each(|yaml_doc| {
        let empty = vec![];
        let rule_id = &yaml_doc["id"].as_str();
        let rule_tags_vec = yaml_doc["tags"].as_vec().unwrap_or(&empty);
        // Collect the wizard-relevant tags that this rule carries.
        let included_target_tag_vec = {
            let target_wizard_tags = [
                "detection.emerging_threats",
                "detection.threat_hunting",
                "sysmon",
            ];
            rule_tags_vec
                .iter()
                .filter(|tag| target_wizard_tags.contains(&tag.as_str().unwrap_or_default()))
                .filter_map(|tag| tag.as_str())
                .collect_vec()
        };
        // Rules whose ID is listed in exclude_rules.txt / noisy_rules.txt are counted under
        // "excluded"/"noisy" instead of their own status.
        let filter = rule_id
            .and_then(|id| exclude_ids.excluded_rule_sources.get(id))
            .map(|path| {
                if utils::contains_str(path, "exclude_rule") {
                    "excluded"
                } else {
                    "noisy"
                }
            });
        if filter != Some("excluded")
            && rule_id.is_some_and(|id| stored_static.target_ruleids.is_target(id, true))
            && requires_sacl(&yaml_doc)
            && check_hayabusa_rule_fmt(&yaml_doc).is_ok()
        {
            counts.sacl.push(SaclCandidate {
                level: LEVEL::from(yaml_doc["level"].as_str().unwrap_or_default()).index(),
                status: yaml_doc["status"].as_str().unwrap_or_default().into(),
                noisy: filter == Some("noisy"),
                tags: included_target_tag_vec
                    .iter()
                    .copied()
                    .map(CompactString::from)
                    .collect(),
            });
        }
        if let Some(entry_key) = filter {
            // Test rules (ID: 000...0) are exempted from the excluded/noisy rule counts.
            if rule_id.unwrap_or_default() != TEST_RULE_ID {
                let counter = counts
                    .by_status
                    .entry(entry_key.into())
                    .or_insert(HashMap::new());
                *counter
                    .entry(
                        yaml_doc["level"]
                            .as_str()
                            .unwrap_or("informational")
                            .to_uppercase()
                            .into(),
                    )
                    .or_insert(HashMap::new())
                    .entry(
                        yaml_doc["status"]
                            .as_str()
                            .unwrap_or("undefined")
                            .to_lowercase()
                            .into(),
                    )
                    .or_insert(0) += 1;
            }
            return;
        }

        if let Some(status) = yaml_doc["status"].as_str() {
            // The wizard's initial count only categorizes rules by status, level and wizard
            // tags; none of the other load-time filters are applied here.
            let counter = counts
                .by_status
                .entry(status.into())
                .or_insert(HashMap::new());
            if included_target_tag_vec.is_empty() {
                *counter
                    .entry(
                        yaml_doc["level"]
                            .as_str()
                            .unwrap_or("informational")
                            .to_uppercase()
                            .into(),
                    )
                    .or_insert(HashMap::new())
                    .entry("other".into())
                    .or_insert(0) += 1;
            } else {
                // A rule carrying more than one wizard tag is counted once per tag below, so
                // record a negative adjustment of -(n-1) in the "duplicated" bucket to keep the
                // grand total equal to the actual number of rules.
                if included_target_tag_vec.len() > 1 {
                    *counter
                        .entry(
                            yaml_doc["level"]
                                .as_str()
                                .unwrap_or("informational")
                                .to_uppercase()
                                .into(),
                        )
                        .or_insert(HashMap::new())
                        .entry("duplicated".into())
                        .or_insert(0) -= (included_target_tag_vec.len() - 1) as i128;
                }
                for tag in included_target_tag_vec {
                    *counter
                        .entry(
                            yaml_doc["level"]
                                .as_str()
                                .unwrap_or("informational")
                                .to_uppercase()
                                .into(),
                        )
                        .or_insert(HashMap::new())
                        .entry(tag.into())
                        .or_insert(0) += 1;
                }
            }
        }
    });
}

/// Validates that a rule contains every key required by the Hayabusa rule format (correlation
/// rules do not need `logsource`/`detection`) and that the `level`, `status` and `date` values
/// are valid. On failure, returns all problems joined with " ¦ ".
pub fn check_hayabusa_rule_fmt(yaml: &Yaml) -> Result<(), String> {
    let mut required_keys = vec![
        "author",
        "title",
        "logsource",
        "detection",
        "level",
        "status",
        "date",
        "id",
    ];

    if yaml["correlation"].is_hash() {
        required_keys.retain(|&key| key != "logsource" && key != "detection");
    }

    let mut errors = Vec::new();

    for &key in &required_keys {
        if !yaml[key].is_badvalue() {
            match key {
                "level" => {
                    let value = yaml[key].as_str().unwrap_or("");
                    if !["informational", "low", "medium", "high", "critical"].contains(&value) {
                        errors.push(format!("Invalid: {key}"));
                    }
                }
                "status" => {
                    let value = yaml[key].as_str().unwrap_or("");
                    if ![
                        "stable",
                        "test",
                        "experimental",
                        "deprecated",
                        "unsupported",
                    ]
                    .contains(&value)
                    {
                        errors.push(format!("Invalid: {key}"));
                    }
                }
                "date" if !DATE_REGEX.is_match(yaml[key].as_str().unwrap_or("")) => {
                    errors.push(format!("Invalid: {key}"));
                }
                _ => {}
            }
        } else {
            errors.push(format!("Missing: {key}"));
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join(" ¦ "))
    }
}

#[cfg(test)]
mod tests {
    use crate::detections::configs::Action;
    use crate::detections::configs::Config;
    use crate::detections::configs::DetectCommonOption;
    use crate::detections::configs::DfirTimelineOption;
    use crate::detections::configs::OutputOption;
    use crate::detections::configs::StoredStatic;
    use crate::filter;
    use crate::yaml;
    use crate::yaml::ParseYaml;
    use crate::yaml::RuleExclude;
    use compact_str::CompactString;
    use hashbrown::HashMap;
    use hashbrown::HashSet;
    use std::fs::File;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use yaml_rust2::YamlLoader;

    fn create_dummy_stored_static() -> StoredStatic {
        StoredStatic::create_static_data(Config {
            action: Some(Action::DfirTimeline(DfirTimelineOption {
                output_options: OutputOption {
                    min_level: "informational".to_string(),
                    include_status: Some(vec!["*".to_string()]),
                    detect_common_options: DetectCommonOption {
                        config: Path::new("./rules/config").to_path_buf(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            })),
            debug: false,
        })
    }

    #[test]
    fn test_read_file_yaml() {
        let exclude_ids = RuleExclude::new();
        let dummy_stored_static = create_dummy_stored_static();
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        let _ = &yaml.read_dir(
            "test_files/rules/yaml/1.yml",
            &String::default(),
            "",
            &exclude_ids,
            &dummy_stored_static,
        );
        assert_eq!(yaml.files.len(), 1);
    }

    #[test]
    fn test_read_dir_yaml() {
        let exclude_ids = RuleExclude {
            excluded_rule_sources: HashMap::new(),
        };
        let dummy_stored_static = create_dummy_stored_static();
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        let _ = &yaml.read_dir(
            "test_files/rules/yaml/",
            &String::default(),
            "",
            &exclude_ids,
            &dummy_stored_static,
        );
        assert_ne!(yaml.files.len(), 0);
    }

    #[test]
    /// Rules must load in the same order however `read_dir` lists the rules directory, because
    /// detections within a batch are written in rule load order. Each directory's subdirectories
    /// are loaded first (recursively, in sorted order), then its own files in sorted order.
    fn test_read_dir_loads_rules_in_sorted_order() {
        let rule = std::fs::read_to_string("test_files/rules/yaml/1.yml").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        // Created in an order that is neither sorted nor reverse-sorted, so the test cannot pass
        // by accident on a filesystem that lists entries in (reverse) creation order.
        for name in ["d.yml", "a.yml", "c.yml", "b.yml"] {
            std::fs::write(root.join(name), &rule).unwrap();
        }
        for subdir in ["sub2", "sub1", "sub3"] {
            std::fs::create_dir(root.join(subdir)).unwrap();
            for name in ["y.yml", "x.yml"] {
                std::fs::write(root.join(subdir).join(name), &rule).unwrap();
            }
        }

        let exclude_ids = RuleExclude {
            excluded_rule_sources: HashMap::new(),
        };
        let dummy_stored_static = create_dummy_stored_static();
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        yaml.read_dir(
            root,
            &String::default(),
            "",
            &exclude_ids,
            &dummy_stored_static,
        )
        .unwrap();

        let loaded: Vec<String> = yaml.files.iter().map(|(path, _)| path.clone()).collect();
        let expected: Vec<String> = [
            root.join("sub1").join("x.yml"),
            root.join("sub1").join("y.yml"),
            root.join("sub2").join("x.yml"),
            root.join("sub2").join("y.yml"),
            root.join("sub3").join("x.yml"),
            root.join("sub3").join("y.yml"),
            root.join("a.yml"),
            root.join("b.yml"),
            root.join("c.yml"),
            root.join("d.yml"),
        ]
        .iter()
        .map(|path| path.display().to_string())
        .collect();
        assert_eq!(loaded, expected);
    }

    #[test]
    fn test_read_yaml() {
        let path = Path::new("test_files/rules/yaml/1.yml");
        let ret = ParseYaml::read_file(&path.to_path_buf()).unwrap();
        let rule = YamlLoader::load_from_str(&ret).unwrap();
        for doc in rule {
            if doc["title"].as_str().unwrap() == "Sysmon Check command lines" {
                assert_eq!(
                    "*",
                    doc["detection"]["selection"]["CommandLine"]
                        .as_str()
                        .unwrap()
                );
                assert_eq!(
                    1,
                    doc["detection"]["selection"]["EventID"].as_i64().unwrap()
                );
            }
        }
    }

    #[test]
    fn test_failed_read_yaml() {
        let path = Path::new("test_files/rules/yaml/error.yml");
        let ret = ParseYaml::read_file(&(path.to_path_buf())).unwrap();
        let rule = YamlLoader::load_from_str(&ret);
        assert!(rule.is_err());
    }

    #[test]
    /// When no level argument is specified, the default level (informational) should be applied.
    fn test_default_level_read_yaml() {
        let path = Path::new("test_files/rules/level_yaml");
        let dummy_stored_static = create_dummy_stored_static();
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        yaml.read_dir(
            path,
            "",
            "",
            &filter::exclude_ids(&dummy_stored_static),
            &dummy_stored_static,
        )
        .unwrap();
        assert_eq!(yaml.files.len(), 5);
    }

    #[test]
    fn test_info_level_read_yaml() {
        let dummy_stored_static = create_dummy_stored_static();
        let path = Path::new("test_files/rules/level_yaml");
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        yaml.read_dir(
            path,
            "INFORMATIONAL",
            "",
            &filter::exclude_ids(&dummy_stored_static),
            &dummy_stored_static,
        )
        .unwrap();
        assert_eq!(yaml.files.len(), 5);
    }
    #[test]
    fn test_low_level_read_yaml() {
        let path = Path::new("test_files/rules/level_yaml");
        let dummy_stored_static = create_dummy_stored_static();
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        yaml.read_dir(
            path,
            "LOW",
            "",
            &filter::exclude_ids(&dummy_stored_static),
            &dummy_stored_static,
        )
        .unwrap();
        assert_eq!(yaml.files.len(), 4);
    }
    #[test]
    fn test_medium_level_read_yaml() {
        let path = Path::new("test_files/rules/level_yaml");
        let dummy_stored_static = create_dummy_stored_static();
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        yaml.read_dir(
            path,
            "MEDIUM",
            "",
            &filter::exclude_ids(&dummy_stored_static),
            &dummy_stored_static,
        )
        .unwrap();
        assert_eq!(yaml.files.len(), 3);
    }
    #[test]
    fn test_high_level_read_yaml() {
        let path = Path::new("test_files/rules/level_yaml");
        let dummy_stored_static = create_dummy_stored_static();
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        yaml.read_dir(
            path,
            "HIGH",
            "",
            &filter::exclude_ids(&dummy_stored_static),
            &dummy_stored_static,
        )
        .unwrap();
        assert_eq!(yaml.files.len(), 2);
    }
    #[test]
    fn test_critical_level_read_yaml() {
        let path = Path::new("test_files/rules/level_yaml");
        let dummy_stored_static = create_dummy_stored_static();
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        yaml.read_dir(
            path,
            "CRITICAL",
            "",
            &filter::exclude_ids(&dummy_stored_static),
            &dummy_stored_static,
        )
        .unwrap();
        assert_eq!(yaml.files.len(), 1);
    }
    #[test]
    fn test_all_exclude_rules_file() {
        let path = Path::new("test_files/rules/yaml");
        let dummy_stored_static = create_dummy_stored_static();
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        yaml.read_dir(
            path,
            "",
            "",
            &filter::exclude_ids(&dummy_stored_static),
            &dummy_stored_static,
        )
        .unwrap();
        // The excluded fixture rules all use the null-UUID test-rule ID
        // (00000000-0000-0000-0000-000000000000), which must be exempted from the
        // excluded rule count while still being excluded from loading.
        assert_eq!(yaml.rule_load_cnt.get("excluded").unwrap().to_owned(), 0);
        assert!(!yaml.files.is_empty());
        assert!(
            yaml.files
                .iter()
                .all(|(filepath, _)| !filepath.contains("exclude"))
        );
    }

    #[test]
    fn test_exclude_rules_file_real_uuid_still_counted() {
        let path = Path::new("test_files/rules/yaml");
        let mut dummy_stored_static = create_dummy_stored_static();
        dummy_stored_static.include_status = HashSet::from_iter(vec![CompactString::from("*")]);
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        let mut exclude_ids = RuleExclude::new();
        // The real (non-test) rule ID of test_files/rules/yaml/noisy1.yml; the value only
        // needs to contain "exclude_rule" to be classified under the "excluded" counter.
        exclude_ids.excluded_rule_sources.insert(
            "0090ea60-f4a2-43a8-8657-3a9a4ddcf547".to_string(),
            "exclude_rules.txt".to_string(),
        );
        yaml.read_dir(path, "", "", &exclude_ids, &dummy_stored_static)
            .unwrap();
        // A rule with a real UUID must still be counted as excluded and not loaded.
        assert_eq!(yaml.rule_load_cnt.get("excluded").unwrap().to_owned(), 1);
        assert!(
            yaml.files
                .iter()
                .all(|(filepath, _)| !filepath.contains("noisy1"))
        );
    }

    #[test]
    fn unresolved_placeholders_do_not_offer_unloadable_sacl_rules() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.yml");
        let rule = r#"title: Registry fixture
id: ed436b01-a7ee-4655-bf97-16b41ba8ce5c
ruletype: Sigma
level: high
status: test
date: 2026-12-17
author: Yamato Security
logsource: {service: security}
detection:
    selection:
        Channel: Security
        EventID: 4657
        ObjectName|expand: '%sacl_fixture_key%'
"#;
        std::fs::write(&path, rule).unwrap();
        let settings = create_dummy_stored_static();
        let mut counts = yaml::WizardCounts::default();
        yaml::count_wizard_rules(dir.path(), &RuleExclude::new(), &settings, &mut counts);
        assert_eq!(counts.eligible_sacl_rules(&settings), 0);

        let mut configured = yaml::WizardCounts {
            placeholders: Some(std::collections::HashMap::from([(
                "%sacl_fixture_key%".into(),
                vec![r"\REGISTRY\MACHINE\Software\Fixture".into()],
            )])),
            ..Default::default()
        };
        yaml::count_wizard_rules(&path, &RuleExclude::new(), &settings, &mut configured);
        assert_eq!(configured.eligible_sacl_rules(&settings), 1);
    }

    #[test]
    fn wizard_and_loader_apply_other_filters_before_the_sacl_opt_in() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("encoded_rules.yml");
        let mut exclude = RuleExclude::new();
        let mut rules = String::new();
        for (index, (level, status, tags, list)) in [
            ("high", "test", "[]", ""),
            ("high", "test", "[detection.threat_hunting]", ""),
            ("high", "test", "[]", "noisy_rules.txt"),
            ("high", "deprecated", "[]", ""),
            ("high", "unsupported", "[]", ""),
            ("high", "test", "[]", "exclude_rules.txt"),
            ("low", "test", "[]", ""),
        ]
        .into_iter()
        .enumerate()
        {
            let id = format!("b380a64e-3f64-4672-b58e-328a366c24d{index}");
            rules.push_str(&format!(
                r#"---
rulefile: fixture-{index}.yml
title: Fixture {index}
id: {id}
ruletype: Sigma
level: {level}
status: {status}
tags: {tags}
date: 2026-12-17
author: Yamato Security
logsource: {{service: security}}
detection:
    selection: {{Channel: Security, EventID: 4657}}
"#
            ));
            if !list.is_empty() {
                exclude.excluded_rule_sources.insert(id, list.into());
            }
        }
        std::fs::write(&path, rules.bytes().map(|b| b ^ 0xaa).collect::<Vec<_>>()).unwrap();
        let mut settings = create_dummy_stored_static();
        let mut counts = yaml::WizardCounts::default();
        yaml::count_wizard_rules(&path, &exclude, &settings, &mut counts);

        let check = |settings: &StoredStatic, expected: usize| {
            let options = settings.output_option.as_ref().unwrap();
            assert_eq!(counts.eligible_sacl_rules(settings), expected);
            let mut loader = ParseYaml::new(settings);
            loader
                .read_dir(&path, &options.min_level, "", &exclude, settings)
                .unwrap();
            assert_eq!(loader.rule_load_cnt["SACL"], expected as u128);
            assert_eq!(
                loader.files.len(),
                if options.enable_sacl_rules {
                    expected
                } else {
                    0
                }
            );
        };
        check(&settings, 3);
        let options = settings.output_option.as_mut().unwrap();
        options.min_level = "high".into();
        options.exclude_tag = Some(vec!["detection.threat_hunting".into()]);
        check(&settings, 1);
        let options = settings.output_option.as_mut().unwrap();
        options.enable_noisy_rules = true;
        options.enable_deprecated_rules = true;
        options.enable_unsupported_rules = true;
        check(&settings, 4);
        settings.output_option.as_mut().unwrap().enable_sacl_rules = true;
        check(&settings, 4);
        settings.include_status = HashSet::from_iter([CompactString::from("test")]);
        check(&settings, 2);

        // Rule maintenance should see these rules even without an opt-in.
        settings.config.action = Some(Action::UpdateRules(Default::default()));
        settings.output_option.as_mut().unwrap().enable_sacl_rules = false;
        let mut loader = ParseYaml::new(&settings);
        loader
            .read_dir(&path, "high", "", &exclude, &settings)
            .unwrap();
        assert_eq!(loader.files.len(), 2);
        assert!(!loader.rule_load_cnt.contains_key("SACL"));
    }

    #[test]
    fn test_count_rules_null_uuid_excluded_not_counted() {
        let dummy_stored_static = create_dummy_stored_static();
        let mut container = HashMap::new();
        let result = yaml::count_rules(
            Path::new("test_files/rules/yaml"),
            &filter::exclude_ids(&dummy_stored_static),
            &dummy_stored_static,
            &mut container,
        );
        // The only fixture rules matching exclude_rules.txt use the null-UUID test-rule ID,
        // which is exempted from the count, so no "excluded" entry is created.
        assert!(!result.contains_key("excluded"));

        // A rule with a real UUID in the exclude list is still counted.
        let mut exclude_ids = RuleExclude::new();
        exclude_ids.excluded_rule_sources.insert(
            "0090ea60-f4a2-43a8-8657-3a9a4ddcf547".to_string(),
            "exclude_rules.txt".to_string(),
        );
        let mut container = HashMap::new();
        let result = yaml::count_rules(
            Path::new("test_files/rules/yaml"),
            &exclude_ids,
            &dummy_stored_static,
            &mut container,
        );
        assert!(result.contains_key("excluded"));
    }
    #[test]
    fn test_all_noisy_rules_file() {
        let path = Path::new("test_files/rules/yaml");
        let dummy_stored_static = create_dummy_stored_static();
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        yaml.read_dir(
            path,
            "",
            "",
            &filter::exclude_ids(&dummy_stored_static),
            &dummy_stored_static,
        )
        .unwrap();
        assert_eq!(yaml.rule_load_cnt.get("noisy").unwrap().to_owned(), 5);
    }
    #[test]
    fn test_none_exclude_rules_file() {
        let path = Path::new("test_files/rules/yaml");
        let mut dummy_stored_static = create_dummy_stored_static();
        dummy_stored_static.include_status = HashSet::from_iter(vec![CompactString::from("*")]);
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        let exclude_ids = RuleExclude::new();
        yaml.read_dir(path, "", "", &exclude_ids, &dummy_stored_static)
            .unwrap();
        assert_eq!(yaml.rule_load_cnt.get("excluded").unwrap().to_owned(), 0);
    }
    #[test]
    fn test_exclude_deprecated_rules_file() {
        let path = Path::new("test_files/rules/deprecated");
        let mut dummy_stored_static = create_dummy_stored_static();
        dummy_stored_static.include_status = HashSet::from_iter(vec![CompactString::from("*")]);
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        let exclude_ids = RuleExclude::new();
        yaml.read_dir(path, "", "", &exclude_ids, &dummy_stored_static)
            .unwrap();
        assert_eq!(
            yaml.rule_status_cnt.get("deprecated").unwrap().to_owned(),
            1
        );
    }

    #[test]
    fn test_exclude_unsupported_rules_file() {
        let path = Path::new("test_files/rules/unsupported");
        let mut dummy_stored_static = create_dummy_stored_static();
        dummy_stored_static.include_status = HashSet::from_iter(vec![CompactString::from("*")]);
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        let exclude_ids = RuleExclude::new();
        yaml.read_dir(path, "", "", &exclude_ids, &dummy_stored_static)
            .unwrap();
        assert_eq!(
            yaml.rule_status_cnt.get("unsupported").unwrap().to_owned(),
            1
        );
    }

    #[test]
    fn test_info_exact_level_read_yaml() {
        let dummy_stored_static = create_dummy_stored_static();
        let path = Path::new("test_files/rules/level_yaml");
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        yaml.read_dir(
            path,
            "",
            "INFORMATIONAL",
            &filter::exclude_ids(&dummy_stored_static),
            &dummy_stored_static,
        )
        .unwrap();
        assert_eq!(yaml.files.len(), 1);
    }

    #[test]
    fn test_low_exact_level_read_yaml() {
        let path = Path::new("test_files/rules/level_yaml");
        let dummy_stored_static = create_dummy_stored_static();
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        yaml.read_dir(
            path,
            "",
            "LOW",
            &filter::exclude_ids(&dummy_stored_static),
            &dummy_stored_static,
        )
        .unwrap();
        assert_eq!(yaml.files.len(), 1);
    }

    #[test]
    fn test_medium_exact_level_read_yaml() {
        let path = Path::new("test_files/rules/level_yaml");
        let dummy_stored_static = create_dummy_stored_static();
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        yaml.read_dir(
            path,
            "",
            "MEDIUM",
            &filter::exclude_ids(&dummy_stored_static),
            &dummy_stored_static,
        )
        .unwrap();
        assert_eq!(yaml.files.len(), 1);
    }

    #[test]
    fn test_high_exact_level_read_yaml() {
        let path = Path::new("test_files/rules/level_yaml");
        let dummy_stored_static = create_dummy_stored_static();
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        yaml.read_dir(
            path,
            "",
            "HIGH",
            &filter::exclude_ids(&dummy_stored_static),
            &dummy_stored_static,
        )
        .unwrap();
        assert_eq!(yaml.files.len(), 1);
    }

    #[test]
    fn test_critical_exact_level_read_yaml() {
        let path = Path::new("test_files/rules/level_yaml");
        let dummy_stored_static = create_dummy_stored_static();
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        yaml.read_dir(
            path,
            "",
            "CRITICAL",
            &filter::exclude_ids(&dummy_stored_static),
            &dummy_stored_static,
        )
        .unwrap();
        assert_eq!(yaml.files.len(), 1);
    }

    #[test]
    fn test_specified_tags_option() {
        let path = Path::new("test_files/rules/level_yaml");
        let mut dummy_stored_static = create_dummy_stored_static();
        dummy_stored_static
            .output_option
            .as_mut()
            .unwrap()
            .include_tag = Some(vec!["tag1".to_string(), "tag2".to_string()]);
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        yaml.read_dir(
            path,
            "",
            "",
            &filter::exclude_ids(&dummy_stored_static),
            &dummy_stored_static,
        )
        .unwrap();
        assert_eq!(yaml.files.len(), 3);
    }

    #[test]
    fn test_include_category_option_1opt() {
        let path = Path::new("test_files/rules/level_yaml");
        let mut dummy_stored_static = create_dummy_stored_static();
        dummy_stored_static
            .output_option
            .as_mut()
            .unwrap()
            .include_category = Some(vec!["test_category1".to_string()]);
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        yaml.read_dir(
            path,
            "",
            "",
            &filter::exclude_ids(&dummy_stored_static),
            &dummy_stored_static,
        )
        .unwrap();
        assert_eq!(yaml.files.len(), 1);
    }

    #[test]
    fn test_include_category_option_multi_opt() {
        let path = Path::new("test_files/rules/level_yaml");
        let mut dummy_stored_static = create_dummy_stored_static();
        dummy_stored_static
            .output_option
            .as_mut()
            .unwrap()
            .include_category = Some(vec![
            "test_category1".to_string(),
            "test_category2".to_string(),
        ]);
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        yaml.read_dir(
            path,
            "",
            "",
            &filter::exclude_ids(&dummy_stored_static),
            &dummy_stored_static,
        )
        .unwrap();
        assert_eq!(yaml.files.len(), 2);
    }

    #[test]
    fn test_include_category_option_not_found() {
        let path = Path::new("test_files/rules/level_yaml");
        let mut dummy_stored_static = create_dummy_stored_static();
        dummy_stored_static
            .output_option
            .as_mut()
            .unwrap()
            .include_category = Some(vec!["not found".to_string()]);
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        yaml.read_dir(
            path,
            "",
            "",
            &filter::exclude_ids(&dummy_stored_static),
            &dummy_stored_static,
        )
        .unwrap();
        assert_eq!(yaml.files.len(), 0);
    }

    #[test]
    fn test_exclude_category_option_1opt() {
        let path = Path::new("test_files/rules/level_yaml");
        let mut dummy_stored_static = create_dummy_stored_static();
        dummy_stored_static
            .output_option
            .as_mut()
            .unwrap()
            .exclude_category = Some(vec!["test_category1".to_string()]);
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        yaml.read_dir(
            path,
            "",
            "",
            &filter::exclude_ids(&dummy_stored_static),
            &dummy_stored_static,
        )
        .unwrap();
        assert_eq!(yaml.files.len(), 4);
    }

    #[test]
    fn test_exclude_category_option_multi_opt() {
        let path = Path::new("test_files/rules/level_yaml");
        let mut dummy_stored_static = create_dummy_stored_static();
        dummy_stored_static
            .output_option
            .as_mut()
            .unwrap()
            .exclude_category = Some(vec![
            "test_category1".to_string(),
            "test_category2".to_string(),
        ]);
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        yaml.read_dir(
            path,
            "",
            "",
            &filter::exclude_ids(&dummy_stored_static),
            &dummy_stored_static,
        )
        .unwrap();
        assert_eq!(yaml.files.len(), 3);
    }

    #[test]
    fn test_exclude_category_option_notfound() {
        let path = Path::new("test_files/rules/level_yaml");
        let mut dummy_stored_static = create_dummy_stored_static();
        dummy_stored_static
            .output_option
            .as_mut()
            .unwrap()
            .exclude_category = Some(vec!["not found".to_string()]);
        let mut yaml = yaml::ParseYaml::new(&dummy_stored_static);
        yaml.read_dir(
            path,
            "",
            "",
            &filter::exclude_ids(&dummy_stored_static),
            &dummy_stored_static,
        )
        .unwrap();
        assert_eq!(yaml.files.len(), 5);
    }

    #[test]
    fn test_read_encoded_file() {
        let test_path = PathBuf::from("test_encoded_file");
        let encoded_content: Vec<u8> = vec![
            b'H' ^ 0xAA,
            b'e' ^ 0xAA,
            b'l' ^ 0xAA,
            b'l' ^ 0xAA,
            b'o' ^ 0xAA,
        ];
        let mut file = File::create(&test_path).expect("Failed to create test file");
        file.write_all(&encoded_content)
            .expect("Failed to write to test file");
        let result = ParseYaml::read_encoded_file(&test_path);
        std::fs::remove_file(&test_path).expect("Failed to delete test file");
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "Hello");
    }

    #[test]
    fn test_read_encoded_file_invalid_utf8_returns_err() {
        // A byte that XOR-decodes (^0xAA) to 0xFF, which is not valid UTF-8. The function must
        // return Err rather than panicking (regression test for #1831).
        let test_path = PathBuf::from("test_encoded_file_invalid_utf8");
        let encoded_content: Vec<u8> = vec![0xFF ^ 0xAA]; // decodes to 0xFF
        let mut file = File::create(&test_path).expect("Failed to create test file");
        file.write_all(&encoded_content)
            .expect("Failed to write to test file");
        let result = ParseYaml::read_encoded_file(&test_path);
        std::fs::remove_file(&test_path).expect("Failed to delete test file");
        assert!(result.is_err());
    }

    #[test]
    fn test_hayabusa_rule_fmt() {
        let dir = Path::new("test_files/rules/level_yaml/");
        let entries = std::fs::read_dir(dir).unwrap();
        for entry in entries {
            let entry = entry.unwrap();
            let path = entry.path();
            let read_content = ParseYaml::read_file(&path).ok();
            let yaml_contents = YamlLoader::load_from_str(&read_content.unwrap()).ok();
            for yaml_content in yaml_contents.unwrap() {
                let result = yaml::check_hayabusa_rule_fmt(&yaml_content);
                assert!(result.is_ok());
            }
        }
    }
}
