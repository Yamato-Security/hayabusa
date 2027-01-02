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

extern crate base64;
extern crate csv;
extern crate regex;

use std::cmp::Ordering;
use std::fs::{File, read_to_string};
use std::io::prelude::*;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::str;
use std::string::String;
use std::sync::Mutex;
use std::thread::available_parallelism;
use std::vec;
use std::{fs, io};

use chrono::Local;
use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use compact_str::{CompactString, ToCompactString, format_compact};
use hashbrown::{HashMap, HashSet};
use itertools::Itertools;
use memchr::memmem;
use nested::Nested;
use regex::Regex;
use serde_json::{Error, Map, Value, json};
use termcolor::{BufferWriter, ColorSpec, WriteColor};
use termcolor::{Color, ColorChoice};
use tokio::runtime::{Builder, Runtime};

use crate::detections::configs::{CURRENT_EXE_PATH, ONE_CONFIG_MAP, TimeFormatOptions};
use crate::detections::field_data_map::{FieldDataMap, FieldDataMapKey, convert_field_data};
use crate::detections::field_extract::extract_fields;
use crate::options::htmlreport;

use super::configs::{EventKeyAliasConfig, OutputOption};
use super::detection::{EvtxRecordInfo, RecordTimestamps};
use super::message::AlertMessage;
use rust_embed::Embed;

/// Embedded copy of config/default_profile_name.txt, used as a fallback when the file does not
/// exist on disk.
#[derive(Embed)]
#[folder = "config"]
#[include = "default_profile_name.txt"]
pub struct DefaultProfileName;

/// Builds a human-readable path into a rule's detection section, e.g.
/// "detection -> selection -> key1 -> key2", for use in rule parse error messages.
pub fn concat_selection_key(key_list: &Nested<String>) -> String {
    key_list
        .iter()
        .fold("detection -> selection".to_string(), |mut acc, cur| {
            acc = acc + " -> " + cur;
            acc
        })
}

/// Returns true if the string matches any of the given regexes.
pub fn check_regex(string: &str, regex_list: &[Regex]) -> bool {
    for regex in regex_list {
        if !regex.is_match(string) {
            continue;
        }

        return true;
    }

    false
}

/// Returns true if the target matches any of the allowlist regexes.
pub fn check_allowlist(target: &str, regexes: &[Regex]) -> bool {
    for regex in regexes {
        if regex.is_match(target) {
            return true;
        }
    }

    false
}

/// Renders the original arguments for reports and diagnostics, including non-Unicode paths.
pub fn command_line_for_display() -> String {
    std::env::args_os()
        .map(|arg| arg.display().to_string())
        .join(" ")
}

/// Converts a scalar JSON value (bool/number/string) to a string. Returns None for null, arrays
/// and objects. Trailing whitespace (e.g. `"NtLmSsp "`) and leading `\r`, `\n`, `\t` left by the
/// XML rendering are removed; leading spaces are kept, as they can be part of the value
/// (`" /s C:\x.dll"` must still contain `' /s '`).
pub fn value_to_string(value: &Value) -> Option<String> {
    match value {
        Value::Null => Option::None,
        Value::Bool(b) => Option::Some(b.to_string()),
        Value::Number(n) => Option::Some(n.to_string()),
        Value::String(s) => Option::Some(
            s.trim_end()
                .trim_start_matches(['\r', '\n', '\t'])
                .to_string(),
        ),
        Value::Array(_) => Option::None,
        Value::Object(_) => Option::None,
    }
}

/// Parses an evtx event `SystemTime` string into a UTC instant. Handles the standard evtx UTC
/// format ("2021-12-23T00:00:00.000Z") and the Splunk JSON export format, which carries an explicit
/// UTC offset ("2021-12-23T00:00:00.000+09:00"). The offset is applied via `with_timezone(&Utc)`;
/// parsing that second form as a `NaiveDateTime` (as several timeline aggregators used to) silently
/// discards the offset, so the local wall-clock time was stored as if it were UTC and skewed
/// First/Last Timestamp summaries and logon-summary times. (#1820)
pub fn parse_evtx_timestamp(evttime: &str) -> Result<DateTime<Utc>, chrono::ParseError> {
    match NaiveDateTime::parse_from_str(evttime, "%Y-%m-%dT%H:%M:%S%.fZ") {
        Ok(naive) => Ok(DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc)),
        Err(_) => DateTime::parse_from_str(evttime, "%Y-%m-%dT%H:%M:%S%.3f%:z")
            .map(|dt| dt.with_timezone(&Utc)),
    }
}

/// Reads a text file into its lines. If the file is part of the all-in-one config bundle
/// (ONE_CONFIG_MAP), the embedded content is used instead of reading from disk.
pub fn read_txt(filename: &str) -> Result<Nested<String>, String> {
    let filepath = if filename.starts_with("./") {
        check_setting_path(&CURRENT_EXE_PATH.to_path_buf(), filename, true)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string()
    } else {
        filename.to_string()
    };
    let re = Regex::new(r".*/").unwrap();
    let one_config_path = &re.replace(filename, "").to_string();
    if ONE_CONFIG_MAP.contains_key(one_config_path) {
        return Ok(Nested::from_iter(
            ONE_CONFIG_MAP
                .get(one_config_path)
                .unwrap()
                .lines()
                .map(|s| s.to_string()),
        ));
    }
    let file = File::open(filepath);
    if file.is_err() {
        let errmsg = format!("Cannot open file. [file:{filename}]");
        return Err(errmsg);
    }
    let reader = BufReader::new(file.unwrap());
    Ok(Nested::from_iter(
        reader.lines().map(|line| line.unwrap_or_default()),
    ))
}

/// Converts a JSONL-format file into an iterator of serde_json Values, wrapping each line's
/// object in {"Event": {"EventData": ...}} so that it has the same shape as an evtx-derived
/// record.
pub fn read_jsonl_to_value(path: &str) -> Result<Box<dyn Iterator<Item = Value>>, String> {
    let file = File::open(path);
    if file.is_err() {
        return Err(format!("Cannot open file. [file:{path}]"));
    }
    read_jsonl_reader_to_value(file.unwrap())
}

/// Parse JSONL from an owned reader, including a native image file stream.
pub fn read_jsonl_reader_to_value(
    input: impl std::io::Read + 'static,
) -> Result<Box<dyn Iterator<Item = Value>>, String> {
    let reader = BufReader::new(input);
    let mut peekable_lines = reader.lines().peekable();
    let first_line = peekable_lines
        .peek()
        .ok_or_else(|| "The JSON input is empty.".to_string())?;
    let is_jsonl = match first_line {
        Ok(s) => serde_json::from_str::<Value>(s).is_ok(),
        Err(_) => false,
    };
    if is_jsonl {
        let ret = peekable_lines
            .filter_map(|s| s.ok())
            .filter(|s| !s.trim().is_empty())
            .map(|line| {
                let value: Value = serde_json::from_str(&line).unwrap();
                json!({"Event":{"EventData": value}})
            });
        return Ok(Box::new(ret));
    }
    Err("Conversion failed because it is not in JSONL format.".to_string())
}

/// Converts a JSON-format file (either a JSON array, or concatenated objects as produced by
/// `jq -c`) into an iterator of serde_json Values, wrapping each record in
/// {"Event": {"EventData": ...}} so that it has the same shape as an evtx-derived record.
pub fn read_json_to_value(path: &str) -> Result<Box<dyn Iterator<Item = Value>>, String> {
    let read_result = fs::read_to_string(path);
    if read_result.is_err() {
        return Err(format!("Cannot open file. [file:{path}]"));
    }
    json_contents_to_value(read_result.unwrap())
}

/// Parse a JSON array or jq output from an owned file or native image reader.
pub fn read_json_reader_to_value(
    mut reader: impl std::io::Read,
) -> Result<Box<dyn Iterator<Item = Value>>, String> {
    let mut contents = String::new();
    reader
        .read_to_string(&mut contents)
        .map_err(|e| e.to_string())?;
    json_contents_to_value(contents)
}

fn json_contents_to_value(contents: String) -> Result<Box<dyn Iterator<Item = Value>>, String> {
    let json_values: Result<Vec<Value>, Error> = serde_json::from_str(&contents);
    let value_converter = |record: Value| json!({"Event":{"EventData": record}});
    match json_values {
        Ok(values) => {
            // For JSON (Array) format.
            let ret = values.into_iter().map(value_converter);
            Ok(Box::new(ret))
        }
        Err(_) => {
            // For jq format.
            let newline_replaced_contents = contents.replace(['\n', '\r'], "");
            let json = format!(
                "[{}]",
                newline_replaced_contents
                    .split("}{")
                    .filter(|s| !s.trim().is_empty())
                    .join("},{")
            );
            let all_values_res: Result<Value, Error> = serde_json::from_str(&json);
            if let Err(err_msg) = all_values_res {
                return Err(err_msg.to_string());
            }
            let values = all_values_res.unwrap().as_array().unwrap().clone();
            let ret = values.into_iter().map(value_converter);
            Ok(Box::new(ret))
        }
    }
}

/// Reads a CSV config file into rows, preferring the all-in-one config bundle (ONE_CONFIG_MAP)
/// over the file on disk.
pub fn read_csv(filename: &str) -> Result<Nested<Vec<String>>, String> {
    let re = Regex::new(r".*/").unwrap();
    let one_config_path = &re.replace(filename, "").to_string();
    if ONE_CONFIG_MAP.contains_key(one_config_path) {
        let csv_res = parse_csv(ONE_CONFIG_MAP.get(one_config_path).unwrap());
        return Ok(csv_res);
    }
    let file = File::open(filename);
    if file.is_err() {
        return Err(format!("Cannot open file. [file:{filename}]"));
    }
    let mut contents: String = String::new();
    let read_res = file.unwrap().read_to_string(&mut contents);
    if let Err(e) = read_res {
        return Err(e.to_string());
    }

    let csv_res = parse_csv(&contents);
    Ok(csv_res)
}

/// Parses CSV contents into rows of column strings. The first row is treated as a header and is
/// not included in the result; unparsable rows are skipped silently.
pub fn parse_csv(file_contents: &str) -> Nested<Vec<String>> {
    let mut ret = Nested::<Vec<String>>::new();
    let mut rdr = csv::ReaderBuilder::new().from_reader(file_contents.as_bytes());
    rdr.records().for_each(|record| {
        if record.is_err() {
            return;
        }

        let line = record.unwrap();
        let mut row = vec![];
        line.iter().for_each(|field| row.push(field.to_string()));
        ret.push(row);
    });

    ret
}

pub fn get_event_id_key() -> String {
    "Event.System.EventID".to_string()
}

/// Parses an RFC 3339 timestamp string (e.g. an evtx SystemTime value) into a UTC DateTime.
/// Returns None for empty or unparsable input.
pub fn str_time_to_datetime(system_time_str: &str) -> Option<DateTime<Utc>> {
    if system_time_str.is_empty() {
        return Option::None;
    }

    let rfc3339_time = DateTime::parse_from_rfc3339(system_time_str);
    if rfc3339_time.is_err() {
        return Option::None;
    }
    Utc.from_local_datetime(&rfc3339_time.unwrap().naive_utc())
        .single()
}

/// Converts a serde_json Value to a string regardless of its underlying type (string, number,
/// bool). When search_flag is true, objects are also flattened into "key:value ¦ key:value"
/// form so that the search feature can match against them; otherwise objects and null return
/// None.
pub fn get_serde_number_to_string(
    value: &serde_json::Value,
    search_flag: bool,
) -> Option<CompactString> {
    if value.is_string() {
        let val_str = value.as_str().unwrap_or("");
        Some(CompactString::from(val_str))
    } else if value.is_object() && search_flag {
        let map: Map<String, Value> = Map::new();
        let val_obj = value.as_object().unwrap_or(&map);
        let val = val_obj
            .iter()
            .map(|(k, v)| format!("{k}:{v}").replace('\"', ""))
            .collect::<Nested<String>>()
            .iter()
            .join(" ¦ ");
        Some(CompactString::from(val))
    } else if value.is_null() || (value.is_object() && !search_flag) {
        // Objects are not expected as record values (they are only stringified for the search
        // feature above), so return None.
        Option::None
    } else {
        Some(CompactString::from(value.to_string()))
    }
}

/// Recursively finds a field below an event data container. A second field with the same name is
/// treated as ambiguous even if its value is identical, so callers never depend on object order.
fn find_unique_nested_field<'a>(
    value: &'a Value,
    key: &str,
    found: &mut Option<&'a Value>,
) -> bool {
    match value {
        Value::Object(fields) => {
            if let Some(candidate) = fields.get(key) {
                if found.is_some() {
                    return false;
                }
                *found = Some(candidate);
            }

            for (child_key, child_value) in fields {
                // The value has already been recorded. Do not recurse into it looking for another
                // field with the same name.
                if child_key != key && !find_unique_nested_field(child_value, key, found) {
                    return false;
                }
            }
        }
        Value::Array(values) => {
            for child_value in values {
                if !find_unique_nested_field(child_value, key, found) {
                    return false;
                }
            }
        }
        _ => {}
    }

    true
}

/// Looks up an unaliased, non-path key in the event's data containers. Direct `EventData` lookup
/// remains first for backward compatibility and performance, followed by direct `UserData` lookup.
/// If neither exists, both containers are searched recursively. Ambiguous recursive matches return
/// `None` rather than selecting an arbitrary value. A missing field in an existing `EventData`
/// object returns `Some(Null)` to preserve the resolver's pre-fallback contract, which aggregation
/// rules rely on when grouping and counting missing fields.
fn get_unaliased_event_value<'a>(key: &str, event_value: &'a Value) -> Option<&'a Value> {
    static MISSING_EVENT_VALUE: Value = Value::Null;

    let event = event_value.get("Event")?;
    let event_data = event.get("EventData");
    let user_data = event.get("UserData");

    if let Some(value) = event_data
        .and_then(Value::as_object)
        .and_then(|fields| fields.get(key))
    {
        return Some(value);
    }
    if let Some(value) = user_data
        .and_then(Value::as_object)
        .and_then(|fields| fields.get(key))
    {
        return Some(value);
    }

    let mut found = None;
    for container in [event_data, user_data].into_iter().flatten() {
        if !find_unique_nested_field(container, key, &mut found) {
            return None;
        }
    }
    found.or_else(|| {
        event_data
            .filter(|data| data.is_object())
            .map(|_| &MISSING_EVENT_VALUE)
    })
}

/// Looks up a value in the event record by key. The key is first resolved through
/// eventkey_alias.txt (e.g. "Computer" -> "Event.System.Computer"). Unaliased dot-separated keys
/// are treated as exact JSON paths. Other unaliased keys are looked up in `EventData` and
/// `UserData`, including nested structures when the field name is unambiguous.
pub fn get_event_value<'a>(
    key: &str,
    event_value: &'a Value,
    eventkey_alias: &EventKeyAliasConfig,
) -> Option<&'a Value> {
    if key.is_empty() {
        return Option::None;
    }

    let event_key = eventkey_alias.get_event_key(key);
    let mut ret: &Value = event_value;
    if let Some(event_key) = event_key {
        // get_event_key_split always has an entry whenever get_event_key succeeded, so the
        // unwrap below is not checked.
        let splits = eventkey_alias.get_event_key_split(key);
        let mut start_idx = 0;
        // splits holds the length of each dot-separated segment of the resolved event key, so
        // the JSON path can be walked by slicing the key string instead of re-splitting it.
        for key in splits.unwrap() {
            if !ret.is_object() {
                return Option::None;
            }

            let val = &event_key[start_idx..(*key + start_idx)];
            ret = &ret[val];
            start_idx += *key;
            start_idx += 1;
        }

        Option::Some(ret)
    } else if !contains_str(key, ".") {
        get_unaliased_event_value(key, event_value)
    } else {
        for key in key.split('.') {
            if !ret.is_object() {
                return Option::None;
            }
            ret = &ret[key];
        }

        Option::Some(ret)
    }
}

/// Returns the number of worker threads to use: the user-specified value if given, otherwise
/// the number of available CPU cores.
pub fn get_thread_num(thread_number: Option<usize>) -> usize {
    let cpu_num = available_parallelism().unwrap();
    thread_number.unwrap_or(cpu_num.into())
}

pub fn create_tokio_runtime(thread_number: Option<usize>) -> Runtime {
    Builder::new_multi_thread()
        .worker_threads(get_thread_num(thread_number))
        .thread_name("hayabusa-thread")
        .build()
        .unwrap()
}

/// The rule field names that `create_rec_info` stores for every record, sorted once by how
/// `get_event_value` resolves them.
pub struct RecordKeys {
    /// Aliased and dot-separated names, resolved by their JSON path.
    path_keys: Vec<String>,
    /// Plain names, resolved from the fields under the record's `EventData` and `UserData`.
    plain_keys: HashSet<String>,
}

impl RecordKeys {
    pub fn new(keys: &Nested<String>, eventkey_alias: &EventKeyAliasConfig) -> Self {
        let mut path_keys = Vec::new();
        let mut plain_keys = HashSet::new();
        for key in keys.iter() {
            if key.is_empty() {
                // get_event_value never returns a value for an empty key.
                continue;
            }
            if eventkey_alias.get_event_key(key).is_some() || contains_str(key, ".") {
                path_keys.push(key.to_string());
            } else {
                plain_keys.insert(key.to_string());
            }
        }
        RecordKeys {
            path_keys,
            plain_keys,
        }
    }
}

/// Counts every field below `value` whose name is in `plain_keys` and keeps the first value of
/// each. Unlike `find_unique_nested_field`, this also counts fields below a field of the same
/// name; see `plain_event_values` for why the result is the same.
fn count_plain_fields<'a>(
    value: &'a Value,
    plain_keys: &HashSet<String>,
    found: &mut HashMap<&'a str, (usize, &'a Value)>,
) {
    match value {
        Value::Object(fields) => {
            for (name, child_value) in fields {
                if plain_keys.contains(name.as_str()) {
                    found
                        .entry(name.as_str())
                        .and_modify(|(count, _)| *count += 1)
                        .or_insert((1, child_value));
                }
                count_plain_fields(child_value, plain_keys, found);
            }
        }
        Value::Array(values) => {
            for child_value in values {
                count_plain_fields(child_value, plain_keys, found);
            }
        }
        _ => {}
    }
}

/// Resolves every plain rule field name that occurs in the record, giving the same strings as
/// `value_to_string(get_unaliased_event_value(key))` would for each key, in one walk of the
/// record's `EventData` and `UserData` instead of a lookup (and often a recursive search) per key.
///
/// The order of precedence is the same: a field directly under `EventData`, then directly under
/// `UserData`, then the only occurrence anywhere below them. A name that occurs nowhere is left out,
/// as `get_unaliased_event_value` returns `None` or `Null` for it. A name that occurs twice is left
/// out too. `find_unique_nested_field` does not search below a field with the searched name, so it
/// can see one occurrence where the walk sees more. That only happens when the field it finds has
/// another field of the same name below it, so its value is an object or array, which
/// `value_to_string` drops anyway.
fn plain_event_values<'a>(
    event_value: &'a Value,
    plain_keys: &HashSet<String>,
) -> Vec<(&'a str, &'a Value)> {
    // Metrics, search, and rules that use only aliases or paths need no field walk.
    if plain_keys.is_empty() {
        return Vec::new();
    }
    let Some(event) = event_value.get("Event") else {
        return vec![];
    };
    let event_data = event.get("EventData");
    let user_data = event.get("UserData");

    let mut found = HashMap::new();
    for container in [event_data, user_data].into_iter().flatten() {
        count_plain_fields(container, plain_keys, &mut found);
    }

    found
        .into_iter()
        .filter_map(|(name, (count, first_value))| {
            let value = event_data
                .and_then(Value::as_object)
                .and_then(|fields| fields.get(name))
                .or_else(|| {
                    user_data
                        .and_then(Value::as_object)
                        .and_then(|fields| fields.get(name))
                })
                .or((count == 1).then_some(first_value))?;
            Some((name, value))
        })
        .collect()
}

/// Creates an EvtxRecordInfo from a parsed event record.
pub fn create_rec_info(
    data: Value,
    path: String,
    keys: &Nested<String>,
    recovered_record: &bool,
    no_pwsh_field_extraction: &bool,
    eventkey_alias: &EventKeyAliasConfig,
) -> EvtxRecordInfo {
    create_rec_info_with_keys(
        data,
        path,
        &RecordKeys::new(keys, eventkey_alias),
        recovered_record,
        no_pwsh_field_extraction,
        eventkey_alias,
    )
}

/// Creates an EvtxRecordInfo from a parsed event record, with the rule field names already sorted
/// by `RecordKeys::new` so a scan does it once instead of for every record.
pub fn create_rec_info_with_keys(
    mut data: Value,
    path: String,
    keys: &RecordKeys,
    recovered_record: &bool,
    no_pwsh_field_extraction: &bool,
    eventkey_alias: &EventKeyAliasConfig,
) -> EvtxRecordInfo {
    // Processing for performance optimization.

    // For example, getting the value of "Event.System.EventID" from a serde_json Value requires
    // three accesses: value["Event"]["System"]["EventID"]. To speed this up, the value is stored
    // in the rec.key_to_value hashmap under the flat key "Event.System.EventID", so it can later
    // be retrieved with a single lookup, which should improve performance. Also, retrieving
    // values from a serde_json Value like value["Event"] is somehow slow, so this might help
    // there too. In addition, serde_json internally uses the standard library hashmap, but using
    // hashbrown is reportedly faster; since the standard library adopted hashbrown, serde_json
    // has also been sped up.
    let mut flat_key_to_value = HashMap::new();

    let mut event_id = None;
    let mut channel = None;
    let path_values = keys
        .path_keys
        .iter()
        .filter_map(|key| Some((key.as_str(), get_event_value(key, &data, eventkey_alias)?)));
    for (key, val) in path_values.chain(plain_event_values(&data, &keys.plain_keys)) {
        let val = value_to_string(val);
        if val.is_none() {
            continue;
        }

        if !*no_pwsh_field_extraction {
            if key == "EventID" {
                event_id.clone_from(&val);
            }
            if key == "Channel" {
                channel.clone_from(&val);
            }
        }
        flat_key_to_value.insert(key.to_string(), val.unwrap());
    }
    if !*no_pwsh_field_extraction {
        extract_fields(channel, event_id, &mut data, &mut flat_key_to_value);
    }

    // Create EvtxRecordInfo.
    let data_str = data.to_string();

    EvtxRecordInfo {
        evtx_filepath: path,
        record: data,
        data_string: data_str,
        key_to_value: flat_key_to_value,
        recovered_record: *recovered_record,
        timestamps: None,
    }
}

/// Print colored stdout and remember failures even when the caller ignores the result.
pub fn write_color_buffer(
    wtr: &BufferWriter,
    color: Option<Color>,
    output_str: &str,
    newline_flag: bool,
) -> io::Result<()> {
    write_buffer(wtr, color, output_str, newline_flag).inspect_err(crate::stdout::record)
}

/// Stderr diagnostics use the same formatting, but must never cancel stdout.
pub(super) fn write_buffer(
    wtr: &BufferWriter,
    color: Option<Color>,
    output_str: &str,
    newline_flag: bool,
) -> io::Result<()> {
    let mut buf = wtr.buffer();
    buf.set_color(ColorSpec::new().set_fg(color)).ok();
    if newline_flag {
        writeln!(buf, "{output_str}").ok();
    } else {
        write!(buf, "{output_str}").ok();
    }
    wtr.print(&buf)
}

/// Checks whether the no-color option is specified: returns None if it is, otherwise the color
/// given as an argument.
pub fn get_writable_color(color: Option<Color>, no_color: bool) -> Option<Color> {
    if no_color { None } else { color }
}

/**
 * Creates the string to output in the record info column of CSV.
 */
pub fn create_recordinfos(
    record: &Value,
    field_data_map_key: &FieldDataMapKey,
    field_data_map: &Option<FieldDataMap>,
) -> Vec<CompactString> {
    let mut output = HashSet::new();
    _collect_recordinfo(
        &mut vec![],
        "",
        -1,
        record,
        record,
        &mut output,
        (field_data_map, field_data_map_key),
    );

    let mut output_vec: Vec<&(String, String)> = output.iter().collect();
    // Sort so that the output is the same every time for the same record.
    output_vec.sort_by(|(left, left_data), (right, right_data)| {
        let ord = left.cmp(right);
        if ord == Ordering::Equal {
            left_data.cmp(right_data)
        } else {
            ord
        }
    });

    output_vec
        .iter()
        .map(|(key, value)| {
            if let Some(map) = field_data_map.as_ref()
                && let Some(converted_str) =
                    convert_field_data(map, field_data_map_key, &key.to_lowercase(), value, record)
            {
                let val = remove_sp_char(converted_str);
                return format!("{key}: {val}",).into();
            }
            let val = remove_sp_char(value.into());
            format!("{key}: {val}").into()
        })
        .collect()
}

/**
 * Collects all elements to output in the fields column of CSV.
 */
fn _collect_recordinfo<'a>(
    keys: &mut Vec<&'a str>,
    parent_key: &'a str,
    arr_index: i64,
    org_value: &'a Value,
    cur_value: &'a Value,
    output: &mut HashSet<(String, String)>,
    field_data_converter: (&Option<FieldDataMap>, &FieldDataMapKey),
) {
    match cur_value {
        Value::Array(ary) => {
            for (i, sub_value) in ary.iter().enumerate() {
                _collect_recordinfo(
                    keys,
                    parent_key,
                    i as i64,
                    org_value,
                    sub_value,
                    output,
                    field_data_converter,
                );
            }
        }
        Value::Object(obj) => {
            // The implementation is a bit unusual due to lifetime constraints: parent keys are
            // pushed/popped on a shared Vec of borrowed &strs instead of building owned path
            // strings.
            if !parent_key.is_empty() {
                keys.push(parent_key);
            }
            for (key, value) in obj {
                if key.eq("xmlns") {
                    continue;
                }
                // Do not output Event.System.
                if key.eq("System") && keys.first().unwrap_or(&"").eq(&"Event") {
                    continue;
                }

                _collect_recordinfo(
                    keys,
                    key,
                    -1,
                    org_value,
                    value,
                    output,
                    field_data_converter,
                );
            }
            if !parent_key.is_empty() {
                keys.pop();
            }
        }
        Value::Null => (),
        _ => {
            // Only collect the values of the innermost child elements.
            let strval = value_to_string(cur_value);
            if let Some(strval) = strval {
                // Replace control characters and whitespace with plain spaces, except for
                // \r, \n and \t, which are handled later by remove_sp_char.
                let mut strval = strval.chars().fold(String::default(), |mut acc, ch| {
                    if (ch.is_control() || ch.is_ascii_whitespace())
                        && !['\r', '\n', '\t'].contains(&ch)
                    {
                        acc.push(' ');
                    } else {
                        acc.push(ch);
                    };
                    acc
                });
                // Array elements are output with 1-based indices, e.g. "Data[1]", "Data[2]".
                let key = if arr_index >= 0 {
                    let (field_data_map, field_data_map_key) = field_data_converter;
                    let i = arr_index + 1;
                    let field = format!("{parent_key}[{i}]").to_lowercase();
                    if let Some(map) = field_data_map {
                        let converted_str = convert_field_data(
                            map,
                            field_data_map_key,
                            field.as_str(),
                            strval.as_str(),
                            org_value,
                        );
                        if let Some(converted_str) = converted_str {
                            strval = converted_str.to_string();
                        }
                    }
                    format!("{parent_key}[{i}]")
                } else {
                    parent_key.to_string()
                };
                output.insert((key, strval));
            }
        }
    }
}

/**
 * Function to capitalize the first character.
 */
pub fn make_ascii_titlecase(input: &str) -> CompactString {
    let mut chars = input.trim().chars();
    match chars.next() {
        None => CompactString::default(),
        Some(f) => {
            if !f.is_ascii() {
                CompactString::from(input)
            } else {
                f.to_uppercase().collect::<CompactString>() + chars.as_str()
            }
        }
    }
}

/// Resolves a config file path: returns the path as-is if it is part of the all-in-one config
/// bundle (ONE_CONFIG_MAP), otherwise base_path/path if that exists. If neither applies, returns
/// the path unchanged (interpreted relative to the current directory) when ignore_err is set,
/// or None otherwise.
pub fn check_setting_path(base_path: &Path, path: &str, ignore_err: bool) -> Option<PathBuf> {
    let re = Regex::new(r".*/").unwrap();
    if ONE_CONFIG_MAP.contains_key(&re.replace(path, "").to_string()) {
        Some(path.into())
    } else if base_path.join(path).exists() {
        Some(base_path.join(path))
    } else if ignore_err {
        Some(Path::new(path).to_path_buf())
    } else {
        None
    }
}

/// Appended to every "not found" message for the rules folder and the rules config files.
pub const UPDATE_RULES_HINT: &str =
    "Please run the update-rules command to download the required rules and config files.";

/// Verifies that the rules folder exists and contains at least one rule file, or that the path
/// is a file (`encoded_rules.yml` of the live-response package, or a single rule). A source
/// checkout has an empty `rules` folder (the submodule is not checked out) or none at all until
/// the first `update-rules`, and a command that loads rules would otherwise run with none.
pub fn check_rules_dir(rules_path: &Path) -> Result<(), String> {
    if rules_path.is_file() || contains_rule_file(rules_path, true) {
        Ok(())
    } else {
        Err(format!(
            "The rules folder {} does not exist or contains no rules. {UPDATE_RULES_HINT}",
            rules_path.display()
        ))
    }
}

/// True when `dir` holds a `.yml`/`.yaml` file at any depth. Stops at the first one, so a
/// populated rules folder is answered after a few entries. The top-level `config` folder holds
/// the rules config files, not rules, and hidden entries such as `.git` are skipped.
fn contains_rule_file(dir: &Path, top_level: bool) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') || (top_level && name == "config") {
            return false;
        }
        let path = entry.path();
        if path.is_dir() {
            contains_rule_file(&path, false)
        } else {
            matches!(
                path.extension().and_then(|e| e.to_str()),
                Some("yml" | "yaml")
            )
        }
    })
}

/// Every config file Hayabusa reads from the rules config folder, except the two optional
/// opening/closing message files. `data_mapping` is a folder. All of them must exist in the
/// selected folder, whether it is the default `rules/config` or a folder given with `-c`.
const REQUIRED_RULE_CONFIG_FILES: [&str; 16] = [
    "channel_abbreviations.txt",
    "channel_eid_info.txt",
    "data_mapping",
    "default_details.txt",
    "eventkey_alias.txt",
    "exclude_rules.txt",
    "generic_abbreviations.txt",
    "geoip_field_mapping.yaml",
    "level_tuning.txt",
    "noisy_rules.txt",
    "pivot_keywords.txt",
    "proven_rules.txt",
    "provider_abbreviations.txt",
    "target_event_IDs.txt",
    "windash_characters.txt",
    "windows_versions.csv",
];

/// Verifies that every required config file exists in `config_path`, or is supplied by the
/// all-in-one bundle of the live-response package (`rules_config_files.txt`). The check is the
/// same with and without `-c`: a folder given with `-c` is checked on its own and nothing is
/// taken from the bundled `rules/config` to complete it. `StoredStatic` loads the config files
/// only when this passes, so a problem gives one message instead of one error per file.
pub fn check_rule_config(config_path: &Path) -> Result<(), String> {
    let default = check_setting_path(&CURRENT_EXE_PATH.to_path_buf(), "rules/config", true)
        .unwrap_or_default();
    let custom = config_path != default;
    check_rule_config_with(config_path, custom, |name| {
        if name == "data_mapping" {
            ONE_CONFIG_MAP
                .keys()
                .any(|key| key.starts_with("data_mapping/"))
                || config_path.join(name).is_dir()
        } else {
            ONE_CONFIG_MAP.contains_key(name) || config_path.join(name).is_file()
        }
    })
}

/// An explicit availability probe lets tests exercise missing/partial folders without changing
/// process-global working directories, executable paths or the lazy live-response bundle.
/// `custom` selects the advice: a `-c` folder is the user's to fix, the default one is
/// downloaded by `update-rules`.
fn check_rule_config_with(
    config_path: &Path,
    custom: bool,
    available: impl Fn(&str) -> bool,
) -> Result<(), String> {
    let missing: Vec<_> = REQUIRED_RULE_CONFIG_FILES
        .iter()
        .filter(|name| !available(name))
        .copied()
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let hint = if custom {
        "Specify a complete rules config folder with -c, or omit -c to use rules/config."
    } else {
        UPDATE_RULES_HINT
    };
    if !config_path.is_dir() {
        Err(format!(
            "The rules config folder {} was not found. {hint}",
            config_path.display()
        ))
    } else {
        Err(format!(
            "The rules config folder {} is missing the required config files: {}. {hint}",
            config_path.display(),
            missing.join(", ")
        ))
    }
}

/// Formats a UTC timestamp for output. UTC/ISO 8601 modes stay in UTC, `--timezone` converts to
/// its explicit fixed offset, and the default converts to the system-local timezone.
pub fn format_time(
    time: &DateTime<Utc>,
    date_only: bool,
    output_option: &TimeFormatOptions,
) -> CompactString {
    if output_option.is_utc_output() {
        format_rfc(time, date_only, output_option)
    } else if let Some(timezone) = output_option.timezone.as_ref() {
        format_rfc(&time.with_timezone(timezone), date_only, output_option)
    } else {
        format_rfc(&time.with_timezone(&Local), date_only, output_option)
    }
}

/// Compare the original EVTX times before rounding the magnitude up to seconds.
/// A missing, zero or out-of-range FILETIME makes the comparison unavailable.
pub fn check_header_timestamp(
    times: Option<RecordTimestamps>,
    time_format_options: &TimeFormatOptions,
) -> (&'static str, CompactString, CompactString) {
    const WINDOWS_TO_UNIX_SECONDS: i128 = 11_644_473_600;
    const NANOS_PER_SECOND: i128 = 1_000_000_000;
    // FileTimeToSystemTime requires fewer than 2^63 ticks of 100 ns since 1601.
    // The EVTX parser can represent larger values, and zero denotes an unset time.
    const FILETIME_LIMIT_NS: i128 = (1_i128 << 63) * 100;
    let filetime_ns = |time: DateTime<Utc>| {
        let ns = (i128::from(time.timestamp()) + WINDOWS_TO_UNIX_SECONDS) * NANOS_PER_SECOND
            + i128::from(time.timestamp_subsec_nanos());
        (0 < ns && ns < FILETIME_LIMIT_NS).then_some(ns)
    };
    let Some((header, gap)) = times.and_then(|t| {
        let gap = filetime_ns(t.header)? - filetime_ns(t.event)?;
        Some((t.header, gap))
    }) else {
        return ("-", "-".into(), "-".into());
    };

    if gap.abs() < NANOS_PER_SECOND {
        return ("Y", CompactString::default(), CompactString::default());
    }
    let sign = if gap < 0 { "-" } else { "" };
    let seconds = gap.unsigned_abs().div_ceil(NANOS_PER_SECOND as u128);
    (
        "N",
        format_time(&header, false, time_format_options),
        format_compact!("{sign}{}", format_duration(seconds)),
    )
}

/// Writes a number of seconds as days, hours, minutes and seconds, leaving out the units that
/// are zero: `59s`, `10m`, `1h10m3s`, `3d4h`.
fn format_duration(seconds: u128) -> CompactString {
    let mut out = CompactString::default();
    let mut rest = seconds;
    for (unit, size) in [("d", 86_400), ("h", 3_600), ("m", 60), ("s", 1)] {
        let count = rest / size;
        rest %= size;
        if count > 0 {
            out.push_str(&format_compact!("{count}{unit}"));
        }
    }
    if out.is_empty() {
        out.push_str("0s");
    }
    out
}

/// Formats the time according to the selected time format option (RFC 2822, RFC 3339, US,
/// US military, European or ISO 8601 style, defaulting to "YYYY-MM-DD hh:mm:ss.fff +-hh:mm").
fn format_rfc<Tz: TimeZone>(
    time: &DateTime<Tz>,
    date_only: bool,
    time_args: &TimeFormatOptions,
) -> CompactString
where
    Tz::Offset: std::fmt::Display,
{
    if time_args.rfc_2822 {
        if date_only {
            time.format("%a, %e %b %Y").to_compact_string()
        } else {
            time.format("%a, %e %b %Y %H:%M:%S %:z").to_compact_string()
        }
    } else if time_args.rfc_3339 {
        if date_only {
            time.format("%Y-%m-%d").to_compact_string()
        } else {
            time.format("%Y-%m-%d %H:%M:%S%.6f%:z").to_compact_string()
        }
    } else if time_args.us_time {
        if date_only {
            time.format("%m-%d-%Y").to_compact_string()
        } else {
            time.format("%m-%d-%Y %I:%M:%S%.3f %p %:z")
                .to_compact_string()
        }
    } else if time_args.us_military_time {
        if date_only {
            time.format("%m-%d-%Y").to_compact_string()
        } else {
            time.format("%m-%d-%Y %H:%M:%S%.3f %:z").to_compact_string()
        }
    } else if time_args.european_time {
        if date_only {
            time.format("%d-%m-%Y").to_compact_string()
        } else {
            time.format("%d-%m-%Y %H:%M:%S%.3f %:z").to_compact_string()
        }
    } else if time_args.iso_8601 {
        if date_only {
            time.format("%Y-%m-%d").to_compact_string()
        } else {
            time.format("%Y-%m-%dT%H:%M:%S%.fZ").to_compact_string()
        }
    } else if date_only {
        time.format("%Y-%m-%d").to_compact_string()
    } else {
        time.format("%Y-%m-%d %H:%M:%S%.3f %:z").to_compact_string()
    }
}

/// Checks whether the file path already exists; if it does, prints the given alert message and
/// returns true.
pub fn check_file_expect_not_exist(path: &Path, exist_alert_str: String) -> bool {
    let ret = path.exists();
    if ret {
        AlertMessage::alert(&exist_alert_str).ok();
    }
    ret
}

/// Accumulates the given output line into the specified section of the HTML report when the
/// --html-report option is enabled.
pub fn output_and_data_stack_for_html(
    output_str: &str,
    section_name: &str,
    html_report_flag: &bool,
    html_reporter: &mut htmlreport::HtmlReporter,
) {
    if *html_report_flag {
        let mut output_data = Nested::<String>::new();
        // The lines include output paths and other user-supplied text.
        output_data.extend(vec![format!(
            "- {}",
            crate::results::html_escape_value(output_str)
        )]);
        html_reporter.add_md_data(section_name, output_data);
    }
}

/// Returns true if `input` contains `check` as a substring. Uses memchr::memmem, which is
/// faster than the standard str::contains.
pub fn contains_str(input: &str, check: &str) -> bool {
    memmem::find(input.as_bytes(), check.as_bytes()).is_some()
}

/// Outputs the active output profile name, either to the terminal or to the HTML report
/// depending on the stdout argument.
pub fn output_profile_name(
    output_option: &Option<OutputOption>,
    stdout: bool,
    no_color: bool,
    html_reporter: &mut htmlreport::HtmlReporter,
) {
    // output profile name
    if let Some(profile_opt) = output_option {
        // Determine the default profile name, preferring config/default_profile_name.txt on
        // disk and falling back to the embedded copy.
        let default_profile_name = if let Ok(name) = read_to_string(
            check_setting_path(
                &CURRENT_EXE_PATH.to_path_buf(),
                "config/default_profile_name.txt",
                true,
            )
            .unwrap()
            .to_str()
            .unwrap(),
        ) {
            name.trim().to_string()
        } else {
            let default_profile_name = DefaultProfileName::get("default_profile_name.txt").unwrap();
            str::from_utf8(default_profile_name.data.as_ref())
                .unwrap_or("n/a")
                .to_string()
        };

        // Use the profile specified by the user, or the default profile name.
        let profile_name = profile_opt
            .profile
            .as_ref()
            .unwrap_or(&default_profile_name);
        if stdout {
            write_color_buffer(
                &BufferWriter::stdout(ColorChoice::Always),
                get_writable_color(Some(Color::Rgb(0, 255, 0)), no_color),
                "Output profile: ",
                false,
            )
            .ok();
            write_color_buffer(
                &BufferWriter::stdout(ColorChoice::Always),
                None,
                profile_name,
                true,
            )
            .ok();
        }
        let output_saved_str = format!("Output profile: {profile_name}");
        // The profile name appears at a different position in the terminal output than in the
        // HTML report, so the stdout argument controls which of the two this call produces (the
        // function is called once for each).
        if !stdout && profile_opt.html_report.is_some() {
            html_reporter.add_md_data(
                htmlreport::GENERAL_OVERVIEW_SECTION,
                Nested::from_iter(vec![format!(
                    "- {}",
                    crate::results::html_escape_value(&output_saved_str)
                )]),
            );
        }
    }
}

/// Determines whether a record should be filtered out based on its Computer field and the
/// include_computer/exclude_computer options. Returns true when the record should be skipped.
pub fn is_filtered_by_computer_name(
    record: Option<&Value>,
    (include_computer, exclude_computer): (&HashSet<CompactString>, &HashSet<CompactString>),
) -> bool {
    if let Some(computer_name) = record {
        let computer_str = computer_name.as_str().unwrap_or_default().replace('\"', "");
        if (!include_computer.is_empty() && !include_computer.contains(computer_str.as_str()))
            || (!exclude_computer.is_empty() && exclude_computer.contains(computer_str.as_str()))
        {
            return true;
        }
    }
    false
}

/// Creates an output string in hh:mm:ss.fff format from the given seconds and milliseconds.
/// The two parts are combined before formatting, so a milliseconds value of 1000 or more is
/// carried into the seconds: the elapsed-time totals add up per-lap milliseconds without
/// carrying, and 113 s + 1,393 ms must print as `00:01:54.393`, not `00:01:53.1393`. A negative
/// duration (both parts negative, as from a reversed `chrono` subtraction) prints as its
/// absolute value.
pub fn output_duration((seconds, ms): (i64, i64)) -> String {
    let total_ms = seconds
        .saturating_mul(1000)
        .saturating_add(ms)
        .unsigned_abs();
    let (total_seconds, ms) = (total_ms / 1000, total_ms % 1000);
    let hours = total_seconds / 3600;
    let minutes = total_seconds % 3600 / 60;
    let seconds = total_seconds % 60;
    format!("{hours:02}:{minutes:02}:{seconds:02}.{ms:03}")
}

/// Sanitizes a field value for single-line output: runs of spaces are collapsed into one, all
/// control characters except `\n`/`\r`/`\t` are removed, and leading/trailing spaces are trimmed.
/// The kept `\n`/`\r`/`\t` are escaped or flattened per output format later — serde_json escapes
/// them in JSON, while the CSV and `search` output paths collapse them to spaces.
///
/// NOTE (#1849): previously `\n`/`\r`/`\t` were replaced here with the `🛂n`/`🛂r`/`🛂t` placeholder
/// sequences and restored/re-escaped by the output code. Keeping them as real characters removed
/// that round-trip, but it is a deliberate BEHAVIOR CHANGE with two effects on JSON output —
/// verified against the full sample-evtx corpus, where CSV output stays byte-identical and JSON
/// differs only by these two things:
///
///   1. An interior newline/tab/CR inside a value now serializes as a proper `\n`/`\t`/`\r` JSON
///      escape (a real newline when the JSON is parsed) instead of the old visible `\\n`/`\\t`/`\\r`
///      two-character text.
///   2. Leading/trailing `\n`/`\r`/`\t` (with the spaces next to them) in a value are now trimmed
///      away: this function preserves them, but the downstream `.trim()` calls in the JSON
///      `Details` grouping now see real whitespace instead of the opaque `🛂` placeholders that
///      used to survive them. No interior content is lost.
///
/// CSV/`search` output is unchanged (control characters are still collapsed to a space). If either
/// effect was actually relied on — e.g. a downstream consumer expected the visible `\\n` text, or
/// expected leading/trailing newlines to be preserved — this will need to be reverted to the
/// placeholder approach; see issue #1849.
pub fn remove_sp_char(record_value: CompactString) -> CompactString {
    let mut cleaned: String = record_value.into();
    let mut prev = 'a';
    cleaned.retain(|ch| {
        // Collapse runs of spaces and drop every control character except `\n`/`\r`/`\t`, which
        // are kept and handled per output format later.
        let drop = (prev == ' ' && ch == ' ')
            || (ch.is_control() && ch != '\n' && ch != '\r' && ch != '\t');
        if !drop {
            prev = ch;
        }
        !drop
    });
    // Trim only spaces so any leading/trailing `\n`/`\r`/`\t` are preserved (the previous code
    // kept them because they were opaque `🛂` placeholders at that point).
    cleaned.trim_matches(' ').into()
}

/// Returns the size of the file in bytes, or 0 if its metadata cannot be read (in which case a
/// warning is shown and/or stacked depending on the verbose and quiet-errors flags).
pub fn get_file_size(
    file_path: &Path,
    verbose_flag: bool,
    quiet_errors_flag: bool,
    error_log_stack: &Mutex<Nested<String>>,
) -> u64 {
    match fs::metadata(file_path) {
        Ok(res) => res.len(),
        Err(err) => {
            if verbose_flag {
                AlertMessage::warn(&err.to_string()).ok();
            }
            if !quiet_errors_flag {
                error_log_stack
                    .lock()
                    .unwrap()
                    .push(format!("[WARN] {err}"));
            }
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use chrono::{DateTime, FixedOffset, NaiveDate, Utc};
    use compact_str::CompactString;
    use hashbrown::{HashMap, HashSet};
    use nested::Nested;
    use regex::Regex;
    use serde_json::{Value, json};

    use super::{
        check_rule_config, check_rule_config_with, check_rules_dir, format_time, output_duration,
        output_profile_name,
    };
    use crate::detections::field_data_map::FieldDataMapKey;
    use crate::{
        detections::{
            configs::{
                Action, Config, DfirTimelineOption, EventKeyAliasConfig, OutputOption,
                StoredStatic, TimeFormatOptions,
            },
            utils::{self, check_setting_path, make_ascii_titlecase},
        },
        options::htmlreport::{GENERAL_OVERVIEW_SECTION, HtmlReporter, RESULTS_SUMMARY_SECTION},
    };

    #[test]
    fn get_event_value_prefers_direct_event_data() {
        let event = json!({
            "Event": {
                "EventData": {"User": "event-data-user"},
                "UserData": {"User": "user-data-user"}
            }
        });

        assert_eq!(
            utils::get_event_value("User", &event, &EventKeyAliasConfig::new()),
            Some(&json!("event-data-user"))
        );
    }

    #[test]
    fn get_event_value_falls_back_to_direct_user_data() {
        let event = json!({
            "Event": {
                "EventData": {},
                "UserData": {"User": "user-data-user"}
            }
        });

        assert_eq!(
            utils::get_event_value("User", &event, &EventKeyAliasConfig::new()),
            Some(&json!("user-data-user"))
        );
    }

    #[test]
    fn get_event_value_recurses_into_wmi_user_data() {
        let event = json!({
            "Event": {
                "EventData": {},
                "UserData": {
                    "Operation_EssStarted": {
                        "Query": "select * from MSFT_SCMEventLogEvent",
                        "User": "S-1-5-32-544",
                        "Provider": "SCM Event Provider",
                        "PossibleCause": "Permanent"
                    }
                }
            }
        });
        let aliases = EventKeyAliasConfig::new();

        for (key, expected) in [
            ("Query", "select * from MSFT_SCMEventLogEvent"),
            ("User", "S-1-5-32-544"),
            ("Provider", "SCM Event Provider"),
            ("PossibleCause", "Permanent"),
        ] {
            assert_eq!(
                utils::get_event_value(key, &event, &aliases),
                Some(&json!(expected))
            );
        }
    }

    #[test]
    fn get_event_value_rejects_ambiguous_recursive_fields() {
        let event = json!({
            "Event": {
                "EventData": {"First": {"Query": "one"}},
                "UserData": {"Second": {"Query": "two"}}
            }
        });

        assert_eq!(
            utils::get_event_value("Query", &event, &EventKeyAliasConfig::new()),
            None
        );
    }

    #[test]
    fn get_event_value_preserves_null_for_missing_unaliased_event_data_field() {
        let event = json!({
            "Event": {
                "EventData": {"Present": "value"}
            }
        });

        assert_eq!(
            utils::get_event_value("Missing", &event, &EventKeyAliasConfig::new()),
            Some(&Value::Null)
        );
    }

    #[test]
    fn get_event_value_returns_none_for_missing_unaliased_user_data_only_field() {
        let event = json!({
            "Event": {
                "UserData": {"Wrapper": {"Present": "value"}}
            }
        });

        assert_eq!(
            utils::get_event_value("Missing", &event, &EventKeyAliasConfig::new()),
            None
        );
    }

    /// The field table as `create_rec_info` built it before #1982: one `get_event_value` lookup
    /// per rule key.
    fn rec_info_table_by_key_lookup(
        event: &Value,
        keys: &Nested<String>,
        eventkey_alias: &EventKeyAliasConfig,
    ) -> HashMap<String, String> {
        keys.iter()
            .filter_map(|key| {
                let value = utils::get_event_value(key, event, eventkey_alias)?;
                Some((key.to_string(), utils::value_to_string(value)?))
            })
            .collect()
    }

    fn test_eventkey_alias() -> EventKeyAliasConfig {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eventkey_alias.txt");
        std::fs::write(
            &path,
            "alias,event_key\n\
             Channel,Event.System.Channel\n\
             EventID,Event.System.EventID\n\
             AccountName,Event.EventData.AccountName\n",
        )
        .unwrap();
        crate::detections::configs::load_eventkey_alias(path.to_str().unwrap())
    }

    #[test]
    fn create_rec_info_builds_the_same_table_as_a_lookup_per_key() {
        let keys: Nested<String> = [
            "Channel",
            "EventID",
            "AccountName",
            "Event.System.Computer",
            "Event.EventData.Missing",
            "",
            "Query",
            "Item",
            "Single",
            "Number",
            "Flag",
            "Nothing",
            "Nested",
            "Missing",
            "EventData",
            "Data",
        ]
        .into_iter()
        .collect();
        let eventkey_alias = test_eventkey_alias();
        let events = [
            // Direct EventData wins over a nested and a UserData field with the same name.
            json!({"Event": {
                "System": {"Channel": "Security", "EventID": 4624, "Computer": "host"},
                "EventData": {"Query": "top", "Wrapper": {"Query": "nested"}, "AccountName": "user"},
                "UserData": {"Query": "user-data"}
            }}),
            // Direct UserData wins over a nested EventData field.
            json!({"Event": {
                "EventData": {"Wrapper": {"Query": "nested"}},
                "UserData": {"Query": "user-data"}
            }}),
            // A direct non-scalar EventData value is dropped, even with a unique scalar elsewhere.
            json!({"Event": {
                "EventData": {"Query": {"Inner": "x"}},
                "UserData": {"Wrapper": {"Single": "s"}}
            }}),
            // A unique nested field is found; one in each container is ambiguous.
            json!({"Event": {
                "EventData": {"A": {"Query": "one"}},
                "UserData": {"Operation": {"Single": "only", "Query": "two"}}
            }}),
            // A field below a field of the same name: one occurrence for the recursive search
            // (an object, which is dropped), two for the walk.
            json!({"Event": {
                "EventData": {},
                "UserData": {"A": {"Nested": {"Nested": "inner"}}, "B": {"Query": {"Query": 1}}}
            }}),
            json!({"Event": {
                "EventData": {},
                "UserData": {"A": {"Nested": [{"Nested": "inner"}]}}
            }}),
            // Fields inside arrays, unique and repeated.
            json!({"Event": {
                "UserData": {"List": [{"Item": "1"}, {"Item": "2"}], "One": [{"Single": "x"}]}
            }}),
            // Scalar types and null.
            json!({"Event": {
                "EventData": {"Number": 5, "Flag": true, "Nothing": null, "Query": "q\r\n  "}
            }}),
            // EventData as an array, a string, and an unnamed Data list.
            json!({"Event": {"EventData": [{"Query": "in-array"}], "UserData": {"Single": "u"}}}),
            json!({"Event": {"EventData": "text", "UserData": {"Wrapper": {"Query": "q"}}}}),
            json!({"Event": {"EventData": {"Data": ["a", "b"], "EventData": "inner"}}}),
            // No Event, and an Event without data containers.
            json!({"NotEvent": {"EventData": {"Query": "q"}}}),
            json!({"Event": {"System": {"Channel": "System"}}}),
        ];

        for event in events {
            let expected = rec_info_table_by_key_lookup(&event, &keys, &eventkey_alias);
            let record = utils::create_rec_info(
                event.clone(),
                "test.evtx".to_string(),
                &keys,
                &false,
                &true,
                &eventkey_alias,
            );
            assert_eq!(record.key_to_value, expected, "event: {event}");
        }
    }

    #[test]
    fn create_rec_info_resolves_plain_keys_like_get_event_value() {
        let keys: Nested<String> = ["Channel", "Query", "Single", "Item", "Nested"]
            .into_iter()
            .collect();
        let event = json!({"Event": {
            "System": {"Channel": "Microsoft-Windows-WMI-Activity/Operational"},
            "EventData": {"Wrapper": {"Query": "nested"}},
            "UserData": {
                "Query": "user-data",
                "Operation": {"Single": "only", "Nested": {"Nested": "inner"}},
                "List": [{"Item": "1"}, {"Item": "2"}]
            }
        }});
        let record = utils::create_rec_info(
            event,
            "test.evtx".to_string(),
            &keys,
            &false,
            &true,
            &test_eventkey_alias(),
        );

        let expected: HashMap<String, String> = [
            ("Channel", "Microsoft-Windows-WMI-Activity/Operational"),
            ("Query", "user-data"),
            ("Single", "only"),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect();
        assert_eq!(record.key_to_value, expected);
    }

    #[test]
    fn format_time_uses_the_requested_fixed_offset() {
        let time = DateTime::parse_from_rfc3339("2026-10-20T23:45:30.123Z")
            .unwrap()
            .with_timezone(&Utc);

        for (seconds, expected) in [
            (9 * 3600, "2026-10-21 08:45:30.123 +09:00"),
            (-3600, "2026-10-20 22:45:30.123 -01:00"),
            (2 * 3600 + 30 * 60, "2026-10-21 02:15:30.123 +02:30"),
        ] {
            let options = TimeFormatOptions {
                timezone: Some(FixedOffset::east_opt(seconds).unwrap()),
                ..Default::default()
            };
            assert_eq!(format_time(&time, false, &options), expected);
        }
    }

    #[test]
    fn format_time_applies_the_fixed_offset_before_date_only_output() {
        let time = DateTime::parse_from_rfc3339("2026-10-20T23:45:30Z")
            .unwrap()
            .with_timezone(&Utc);
        let options = TimeFormatOptions {
            timezone: Some(FixedOffset::east_opt(9 * 3600).unwrap()),
            ..Default::default()
        };
        assert_eq!(format_time(&time, true, &options), "2026-10-21");
    }

    #[test]
    /// #1698: the record header and event data timestamps match when they are less than a second
    /// apart, and the header timestamp and the gap are only returned when they do not.
    fn test_check_header_timestamp() {
        use super::{RecordTimestamps, check_header_timestamp};

        let utc_time = |time: &str| {
            DateTime::parse_from_rfc3339(time)
                .unwrap()
                .with_timezone(&Utc)
        };
        let options = TimeFormatOptions {
            utc: true,
            ..Default::default()
        };
        let event_time = utc_time("2026-10-20T23:45:30.123456Z");
        let times = |header: &str| {
            Some(RecordTimestamps {
                header: utc_time(header),
                event: event_time,
            })
        };

        // Windows often writes the header some milliseconds later, so this is not a mismatch.
        for header_time in [
            "2026-10-20T23:45:30.123456Z",
            "2026-10-20T23:45:30.1234569Z",
            "2026-10-20T23:45:30.139081Z",
            "2026-10-20T23:45:31.123455Z",
            "2026-10-20T23:45:29.123457Z",
            "2026-10-20T23:45:31.1234559Z",
            "2026-10-20T23:45:29.1234561Z",
        ] {
            assert_eq!(
                check_header_timestamp(times(header_time), &options),
                ("Y", "".into(), "".into()),
                "{header_time}"
            );
        }

        // A second or more is a mismatch. The gap is the header timestamp minus the event data
        // timestamp, rounded up to whole seconds, with `-` when the header is earlier.
        for (header_time, expected_time, expected_gap) in [
            (
                "2026-10-20T23:45:31.123456Z",
                "2026-10-20 23:45:31.123 +00:00",
                "1s",
            ),
            (
                "2026-10-20T23:45:31.139081Z",
                "2026-10-20 23:45:31.139 +00:00",
                "2s",
            ),
            (
                "2026-10-20T23:45:29.123456Z",
                "2026-10-20 23:45:29.123 +00:00",
                "-1s",
            ),
            (
                "2026-10-20T23:55:30.123456Z",
                "2026-10-20 23:55:30.123 +00:00",
                "10m",
            ),
            (
                "2026-10-21T00:55:33.123456Z",
                "2026-10-21 00:55:33.123 +00:00",
                "1h10m3s",
            ),
            (
                "2026-10-20T22:45:30.123456Z",
                "2026-10-20 22:45:30.123 +00:00",
                "-1h",
            ),
            (
                "2026-10-24T03:45:30.123456Z",
                "2026-10-24 03:45:30.123 +00:00",
                "3d4h",
            ),
        ] {
            assert_eq!(
                check_header_timestamp(times(header_time), &options),
                ("N", expected_time.into(), expected_gap.into()),
                "{header_time}"
            );
        }

        // The header timestamp follows the selected time format and time zone.
        let iso_8601 = TimeFormatOptions {
            iso_8601: true,
            ..Default::default()
        };
        assert_eq!(
            check_header_timestamp(times("2026-10-20T23:45:31.1234567Z"), &iso_8601),
            ("N", "2026-10-20T23:45:31.123456700Z".into(), "2s".into())
        );

        // The seventh digit can change the comparison and rounding in either direction.
        let event = utc_time("2026-10-20T23:45:30.1234567Z");
        for (ticks, expected) in [
            (9_999_999, ""),
            (-9_999_999, ""),
            (10_000_000, "1s"),
            (-10_000_000, "-1s"),
            (10_000_001, "2s"),
            (-10_000_001, "-2s"),
        ] {
            let header = event + chrono::Duration::nanoseconds(ticks * 100);
            let (flag, _, gap) =
                check_header_timestamp(Some(RecordTimestamps { header, event }), &options);
            assert_eq!(flag, if expected.is_empty() { "Y" } else { "N" });
            assert_eq!(gap, expected, "{ticks} ticks");
        }

        for unavailable in [
            None,
            times("1600-12-31T23:59:59.9999999Z"),
            times("1601-01-01T00:00:00Z"),
            Some(RecordTimestamps {
                header: event_time,
                event: utc_time("1601-01-01T00:00:00Z"),
            }),
        ] {
            assert_eq!(
                check_header_timestamp(unavailable, &options),
                ("-", "-".into(), "-".into()),
            );
        }
    }

    #[test]
    /// #1816: the "Cannot open file" error from the JSON/JSONL readers must interpolate the path,
    /// not print the literal placeholder `{path}`.
    fn test_read_json_open_error_includes_path() {
        // `.err().unwrap()` rather than `.unwrap_err()`: the Ok type is a boxed iterator that does
        // not implement Debug.
        let bogus_jsonl = "/nonexistent/hayabusa_test_does_not_exist.jsonl";
        let err = super::read_jsonl_to_value(bogus_jsonl).err().unwrap();
        assert!(
            err.contains(bogus_jsonl),
            "jsonl error should include the path: {err}"
        );
        assert!(
            !err.contains("{path}"),
            "jsonl error still has the placeholder: {err}"
        );

        let bogus_json = "/nonexistent/hayabusa_test_does_not_exist.json";
        let err = super::read_json_to_value(bogus_json).err().unwrap();
        assert!(
            err.contains(bogus_json),
            "json error should include the path: {err}"
        );
        assert!(
            !err.contains("{path}"),
            "json error still has the placeholder: {err}"
        );
    }

    #[test]
    /// #1825: check_setting_path must locate geoip_field_mapping.yaml in a custom (`-c`) config
    /// dir. The previous extensionless lookup ("geoip_field_mapping") never matched the real file.
    fn test_check_setting_path_geoip_yaml_extension() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("geoip_field_mapping.yaml"),
            "example: mapping\n",
        )
        .unwrap();
        // The corrected lookup (with the .yaml extension) finds the file in the custom dir.
        assert!(check_setting_path(dir.path(), "geoip_field_mapping.yaml", false).is_some());
        // The old extensionless lookup did not — this was the bug.
        assert!(check_setting_path(dir.path(), "geoip_field_mapping", false).is_none());
    }

    #[test]
    /// #1820: `parse_evtx_timestamp` must apply the Splunk-JSON UTC offset instead of discarding it
    /// (used by log-metrics and the eid-metrics/logon-summary time-range aggregators).
    fn test_parse_evtx_timestamp_applies_offset() {
        use chrono::{TimeZone, Utc};
        // evtx UTC format ("...Z") is stored as-is.
        assert_eq!(
            super::parse_evtx_timestamp("2021-12-23T00:00:00.000Z").unwrap(),
            Utc.with_ymd_and_hms(2021, 12, 23, 0, 0, 0).unwrap()
        );
        // Splunk JSON "+09:00": the same instant is 9 hours earlier in UTC (previously stored as
        // 00:00:00Z, skewing First/Last Timestamp by 9 hours).
        assert_eq!(
            super::parse_evtx_timestamp("2021-12-23T00:00:00.000+09:00").unwrap(),
            Utc.with_ymd_and_hms(2021, 12, 22, 15, 0, 0).unwrap()
        );
        // A negative offset is applied too.
        assert_eq!(
            super::parse_evtx_timestamp("2021-12-23T00:00:00.000-05:00").unwrap(),
            Utc.with_ymd_and_hms(2021, 12, 23, 5, 0, 0).unwrap()
        );
        assert!(super::parse_evtx_timestamp("not a timestamp").is_err());
    }

    #[test]
    fn test_create_recordinfos() {
        let record_json_str = r#"
        {
            "Event": {
                "System": {"EventID": 4103, "Channel": "PowerShell", "Computer":"DESKTOP-ICHIICHI"},
                "UserData": {"User": "u1", "AccessMask": "%%1369", "Process":"lsass.exe"},
                "UserData_attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}
            },
            "Event_attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}
        }"#;

        match serde_json::from_str(record_json_str) {
            Ok(record) => {
                let ret = utils::create_recordinfos(&record, &FieldDataMapKey::default(), &None);
                // Event.System is excluded, xmlns keys are excluded (which removes the
                // *_attributes objects here), and the output is sorted by key.
                let expected = "AccessMask: %%1369 ¦ Process: lsass.exe ¦ User: u1".to_string();
                assert_eq!(ret.join(" ¦ "), expected);
            }
            Err(_) => {
                panic!("Failed to parse json record.");
            }
        }
    }

    #[test]
    fn test_create_recordinfos2() {
        // Special case for EventData.
        let record_json_str = r#"
        {
            "Event": {
                "System": {"EventID": 4103, "Channel": "PowerShell", "Computer":"DESKTOP-ICHIICHI"},
                "EventData": {
                    "Binary": "hogehoge",
                    "Data":[
                        "Data1",
                        "DataData2",
                        "",
                        "DataDataData3"
                    ]
                },
                "EventData_attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}
            },
            "Event_attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}
        }"#;

        match serde_json::from_str(record_json_str) {
            Ok(record) => {
                let ret = utils::create_recordinfos(&record, &FieldDataMapKey::default(), &None);
                // Event.System is excluded, xmlns keys are excluded (which removes the
                // *_attributes objects here), and the output is sorted by key.
                let expected = "Binary: hogehoge ¦ Data[1]: Data1 ¦ Data[2]: DataData2 ¦ Data[3]:  ¦ Data[4]: DataDataData3"
                    .to_string();
                assert_eq!(ret.join(" ¦ "), expected);
            }
            Err(_) => {
                panic!("Failed to parse json record.");
            }
        }
    }

    #[test]
    /// #1970: every element of a long array keeps its own 1-based index. With an `i8`
    /// index, the 128th element was output as `Data[-128]`, the 129th to 256th as plain `Data`,
    /// and the 257th onward as `Data[1]`, `Data[2]`, ... again.
    fn test_create_recordinfos_array_index_over_127() {
        let data: Vec<String> = (1..=300).map(|i| format!("v{i}")).collect();
        let record = json!({"Event": {"EventData": {"Data": data}}});
        let ret = utils::create_recordinfos(&record, &FieldDataMapKey::default(), &None);
        let mut expected: Vec<String> = (1..=300).map(|i| format!("Data[{i}]: v{i}")).collect();
        expected.sort();
        assert_eq!(ret, expected);
    }

    #[test]
    fn test_check_regex() {
        let regexes: Vec<Regex> =
            utils::read_txt("test_files/config/regex/detectlist_suspicous_services.txt")
                .unwrap()
                .iter()
                .map(|regex_str| Regex::new(regex_str).unwrap())
                .collect();
        let regextext = utils::check_regex("\\cvtres.exe", &regexes);
        assert!(regextext);

        let regextext = utils::check_regex("\\hogehoge.exe", &regexes);
        assert!(!regextext);
    }

    #[test]
    fn test_check_allowlist() {
        let commandline = "\"C:\\Program Files\\Google\\Update\\GoogleUpdate.exe\"";
        let allowlist: Vec<Regex> =
            utils::read_txt("test_files/config/regex/allowlist_legitimate_services.txt")
                .unwrap()
                .iter()
                .map(|allow_str| Regex::new(allow_str).unwrap())
                .collect();
        assert!(utils::check_allowlist(commandline, &allowlist));

        let commandline = "\"C:\\Program Files\\Google\\Update\\GoogleUpdate2.exe\"";
        assert!(!utils::check_allowlist(commandline, &allowlist));
    }

    #[test]
    /// Test to verify that numeric type values of Serde::Value are returned as strings.
    fn test_get_serde_number_to_string() {
        let json_str = r#"
        {
            "Event": {
                "System": {
                    "EventID": 11111
                }
            }
        }
        "#;
        let event_record: Value = serde_json::from_str(json_str).unwrap();

        assert_eq!(
            utils::get_serde_number_to_string(&event_record["Event"]["System"]["EventID"], false),
            Some(CompactString::from("11111"))
        );
    }

    #[test]
    /// Test to verify that string type values of Serde::Value are returned as strings.
    fn test_get_serde_number_serde_string_to_string() {
        let json_str = r#"
        {
            "Event": {
                "EventData": {
                    "ComputerName": "HayabusaComputer1"
                }
            }
        }
        "#;
        let event_record: Value = serde_json::from_str(json_str).unwrap();

        assert_eq!(
            utils::get_serde_number_to_string(
                &event_record["Event"]["EventData"]["ComputerName"],
                false
            )
            .unwrap(),
            "HayabusaComputer1".to_owned()
        );
    }

    #[test]
    /// Test to verify that None is returned when object type contents of Serde::Value are incorrectly passed.
    fn test_get_serde_number_serde_object_ret_none() {
        let json_str = r#"
        {
            "Event": {
                "EventData": {
                    "ComputerName": "HayabusaComputer1"
                }
            }
        }
        "#;
        let event_record: Value = serde_json::from_str(json_str).unwrap();

        assert!(
            utils::get_serde_number_to_string(&event_record["Event"]["EventData"], false).is_none()
        );
    }

    #[test]
    /// Test for the function that capitalizes ASCII characters when given a string.
    fn test_make_ascii_titlecase() {
        assert_eq!(make_ascii_titlecase("aaaa".to_string().as_mut()), "Aaaa");
        assert_eq!(
            make_ascii_titlecase("i am Test".to_string().as_mut()),
            "I am Test"
        );
        assert_eq!(make_ascii_titlecase("β".to_string().as_mut()), "β");
    }

    #[test]
    fn test_check_rules_dir_requires_a_non_empty_folder_or_encoded_rules() {
        let dir = tempfile::tempdir().unwrap();
        let rules = dir.path().join("rules");
        let err = check_rules_dir(&rules).unwrap_err();
        assert!(
            err.contains("does not exist or contains no rules") && err.contains("update-rules"),
            "{err}"
        );
        std::fs::create_dir(&rules).unwrap();
        assert!(
            check_rules_dir(&rules)
                .unwrap_err()
                .contains("update-rules")
        );
        // The rules config folder, hidden folders and non-rule files do not count as rules.
        std::fs::create_dir_all(rules.join("config/data_mapping")).unwrap();
        std::fs::write(rules.join("config/data_mapping/x.yaml"), "").unwrap();
        std::fs::create_dir(rules.join(".git")).unwrap();
        std::fs::write(rules.join(".git/rule.yml"), "").unwrap();
        std::fs::create_dir(rules.join(".hidden")).unwrap();
        std::fs::write(rules.join(".hidden/private.yml"), "title: hidden").unwrap();
        std::fs::write(rules.join("CHANGELOG.md"), "").unwrap();
        assert!(check_rules_dir(&rules).is_err());
        std::fs::create_dir_all(rules.join("hayabusa/builtin")).unwrap();
        std::fs::write(rules.join("hayabusa/builtin/test.yml"), "title: test").unwrap();
        assert!(check_rules_dir(&rules).is_ok());
        assert!(check_rules_dir(Path::new("rules")).is_ok());
        assert!(check_rules_dir(&rules.join("hayabusa/builtin/test.yml")).is_ok());
        let encoded = dir.path().join("encoded_rules.yml");
        std::fs::write(&encoded, "").unwrap();
        assert!(check_rules_dir(&encoded).is_ok());
    }

    #[test]
    fn test_check_rule_config_reports_missing_folder_and_files() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config");
        let local = |name: &str| {
            if name == "data_mapping" {
                config.join(name).is_dir()
            } else {
                config.join(name).is_file()
            }
        };
        let err = check_rule_config_with(&config, false, local).unwrap_err();
        assert!(
            err.contains("was not found") && err.contains("update-rules"),
            "{err}"
        );
        std::fs::create_dir(&config).unwrap();
        for name in super::REQUIRED_RULE_CONFIG_FILES {
            if name == "data_mapping" {
                std::fs::create_dir(config.join(name)).unwrap();
            } else if name != "eventkey_alias.txt" {
                std::fs::write(config.join(name), "").unwrap();
            }
        }
        let err = check_rule_config_with(&config, false, local).unwrap_err();
        assert!(
            err.contains("missing the required config files: eventkey_alias.txt.")
                && err.contains("update-rules"),
            "{err}"
        );
        std::fs::write(config.join("eventkey_alias.txt"), "").unwrap();
        assert!(check_rule_config_with(&config, false, local).is_ok());
        assert!(check_rule_config(Path::new("rules/config")).is_ok());
        // A -c folder is checked on its own: a complete copy passes, a file it lacks is not
        // taken from the bundled copies, and a folder that does not exist is an error.
        assert!(check_rule_config(&config).is_ok());
        std::fs::remove_file(config.join("eventkey_alias.txt")).unwrap();
        std::fs::remove_dir(config.join("data_mapping")).unwrap();
        let err = check_rule_config(&config).unwrap_err();
        assert!(
            err.contains("data_mapping, eventkey_alias.txt.") && err.contains("-c"),
            "{err}"
        );
        let err = check_rule_config(&dir.path().join("typo")).unwrap_err();
        assert!(err.contains("was not found") && err.contains("-c"), "{err}");
    }

    #[test]
    fn test_rule_config_checks_abbreviation_files_and_embedded_disk_combinations() {
        let dir = tempfile::tempdir().unwrap();
        let err = check_rule_config_with(dir.path(), false, |name| {
            !matches!(
                name,
                "generic_abbreviations.txt" | "provider_abbreviations.txt"
            )
        })
        .unwrap_err();
        assert!(
            err.contains("generic_abbreviations.txt") && err.contains("provider_abbreviations.txt")
        );
        // The live-response bundle supplies every file without an on-disk folder.
        assert!(check_rule_config_with(&dir.path().join("absent"), false, |_| true).is_ok());
    }

    #[test]
    /// Test to verify that file existence can be confirmed from the given path.
    fn test_check_setting_path() {
        let exist_path = Path::new("./test_files").to_path_buf();
        let not_exist_path = Path::new("not_exist_path").to_path_buf();
        assert_eq!(
            check_setting_path(&not_exist_path, "rules", true)
                .unwrap()
                .to_str()
                .unwrap(),
            "rules"
        );
        assert_eq!(
            check_setting_path(&not_exist_path, "fake", true)
                .unwrap()
                .to_str()
                .unwrap(),
            "fake"
        );
        assert_eq!(
            check_setting_path(&exist_path, "rules", true)
                .unwrap()
                .to_str()
                .unwrap(),
            exist_path.join("rules").to_str().unwrap()
        );
        assert_eq!(
            check_setting_path(&exist_path, "fake", true)
                .unwrap()
                .to_str()
                .unwrap(),
            "fake"
        );
    }

    #[test]
    fn test_json_array_file_to_serde_json_value() {
        // Non-existent paths return Err.
        let result = utils::read_json_to_value("invalid path");
        assert!(result.is_err());

        // Verify that JSON (Array) format can be converted.
        let path = "test_files/evtx/test.json";
        let records = utils::read_json_to_value(path).unwrap();
        let records: Vec<Value> = records.into_iter().collect();
        assert_eq!(records.len(), 2);
        assert_eq!(
            records[0]["Event"]["EventData"]["@timestamp"],
            "2020-05-02T02:55:26.493Z"
        );
        assert_eq!(
            records[1]["Event"]["EventData"]["@timestamp"],
            "2020-05-02T02:55:30.540Z"
        );
    }

    #[test]
    fn test_jsonl_file_to_serde_json_value() {
        // Non-existent paths return Err.
        let result = utils::read_jsonl_to_value("invalid path");
        assert!(result.is_err());
        // JSON (Array) format formatted with newlines also returns Err.
        let result = utils::read_jsonl_to_value("test_files/evtx/test.json");
        assert!(result.is_err());

        // Verify that JSONL format can be converted.
        let path = "test_files/evtx/test.jsonl";
        let records = utils::read_jsonl_to_value(path).unwrap();
        let records: Vec<Value> = records.into_iter().collect();
        assert_eq!(records.len(), 2);
        assert_eq!(
            records[0]["Event"]["EventData"]["@timestamp"],
            "2020-05-02T02:55:26.493Z"
        );
        assert_eq!(
            records[1]["Event"]["EventData"]["@timestamp"],
            "2020-05-02T02:55:30.540Z"
        );
    }

    #[test]
    fn test_jq_c_file_to_serde_json_value() {
        // Non-existent paths return Err.
        let result = utils::read_json_to_value("invalid path");
        assert!(result.is_err());

        // Verify that the JSON format of jq command output can be converted.
        let path = "test_files/evtx/test-jq-output.json";
        let records = utils::read_json_to_value(path).unwrap();
        let records: Vec<Value> = records.into_iter().collect();
        assert_eq!(records.len(), 2);
        assert_eq!(
            records[0]["Event"]["EventData"]["@timestamp"],
            "2020-05-02T02:55:26.493Z"
        );
        assert_eq!(
            records[1]["Event"]["EventData"]["@timestamp"],
            "2020-05-02T02:55:30.540Z"
        );
    }

    #[test]
    fn test_output_profile() {
        let mut html_reporter = HtmlReporter::default();
        let stored_static = StoredStatic::create_static_data(Config {
            action: Some(Action::DfirTimeline(DfirTimelineOption {
                output_options: OutputOption {
                    profile: Some("super-verbose".to_string()),
                    min_level: "informational".to_string(),
                    html_report: Some(Path::new("dummy.html").to_path_buf()),
                    no_wizard: true,
                    ..Default::default()
                },
                ..Default::default()
            })),
            ..Default::default()
        });
        output_profile_name(
            &stored_static.output_option,
            true,
            false,
            &mut html_reporter,
        );
        output_profile_name(
            &stored_static.output_option,
            false,
            false,
            &mut html_reporter,
        );
        let expect: HashMap<&str, Nested<String>> = HashMap::from_iter(vec![
            (RESULTS_SUMMARY_SECTION, Nested::new()),
            (
                GENERAL_OVERVIEW_SECTION,
                Nested::from_iter(vec!["- Output profile: super-verbose"]),
            ),
        ]);
        for (key, value) in html_reporter.section_markdown.iter() {
            assert!(expect.keys().any(|x| x == key));
            assert!(expect.values().any(|y| y == value));
        }
    }

    #[test]
    /// Test to verify that filtering is performed based on the Computer value.
    fn test_is_filtered_by_computer_name() {
        let json_str = r#"
        {
            "Event": {
                "System": {
                    "Computer": "HayabusaComputer1"
                }
            }
        }
        "#;
        let event_record: Value = serde_json::from_str(json_str).unwrap();

        // If include_computer and exclude_computer are not specified, filtering is not performed.
        assert!(!utils::is_filtered_by_computer_name(
            Some(&event_record["Event"]["System"]["Computer"]),
            (&HashSet::new(), &HashSet::new()),
        ));

        // If there is no computer name information in the record, filtering is not performed.
        assert!(!utils::is_filtered_by_computer_name(
            None,
            (&HashSet::new(), &HashSet::new()),
        ));

        // If there is no match with include_computer, filtering is performed.
        assert!(utils::is_filtered_by_computer_name(
            Some(&event_record["Event"]["System"]["Computer"]),
            (
                &HashSet::from_iter(vec!["Hayabusa".into()]),
                &HashSet::new()
            ),
        ));

        // If there is a match with include_computer, filtering is not performed.
        assert!(!utils::is_filtered_by_computer_name(
            Some(&event_record["Event"]["System"]["Computer"]),
            (
                &HashSet::from_iter(vec!["HayabusaComputer1".into()]),
                &HashSet::new()
            ),
        ));

        // If there is a match with exclude_computer, filtering is performed.
        assert!(utils::is_filtered_by_computer_name(
            Some(&event_record["Event"]["System"]["Computer"]),
            (
                &HashSet::new(),
                &HashSet::from_iter(vec!["HayabusaComputer1".into()]),
            ),
        ));
    }

    #[test]
    /// Test for the function that creates an output string from a Duration.
    fn test_output_duration() {
        let time1 = NaiveDate::from_ymd_opt(2021, 12, 26)
            .unwrap()
            .and_hms_milli_opt(2, 34, 49, 0)
            .unwrap();
        let time2 = NaiveDate::from_ymd_opt(2021, 12, 25)
            .unwrap()
            .and_hms_milli_opt(1, 23, 45, 678)
            .unwrap();
        let duration = time1 - time2;
        let seconds = duration.num_seconds();
        let ms = duration.num_milliseconds() - 1000 * seconds;

        assert_eq!(output_duration((seconds, ms)), "25:11:03.322".to_string());

        let duration = time2 - time1;
        let seconds = duration.num_seconds();
        let ms = duration.num_milliseconds() - 1000 * seconds;
        assert_eq!(output_duration((seconds, ms)), "25:11:03.322".to_string());

        // Milliseconds of 1000 or more carry into the seconds (and on up into minutes/hours)
        // instead of being printed as a four-digit fraction.
        assert_eq!(output_duration((113, 1393)), "00:01:54.393");
        assert_eq!(output_duration((59, 1000)), "00:01:00.000");
        assert_eq!(output_duration((3599, 2500)), "01:00:01.500");
        assert_eq!(output_duration((-113, -1393)), "00:01:54.393");
        // A negative milliseconds part with zero seconds is printed as its absolute value.
        assert_eq!(output_duration((0, -500)), "00:00:00.500");
    }
}
