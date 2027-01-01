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

use crate::detections::configs::TimeFormatOptions;
use crate::detections::detection::EvtxRecordInfo;
use crate::detections::message::get_event_time;
use crate::detections::utils::{format_time, get_writable_color, write_color_buffer};
use base64::Engine;
use base64::prelude::{BASE64_STANDARD, BASE64_STANDARD_NO_PAD};
use chrono::{TimeZone, Utc};
use comfy_table::presets::UTF8_FULL;
use comfy_table::{Cell, CellAlignment, ContentArrangement, Table};
use csv::Writer;
use encoding_rs::{UTF_8, UTF_16BE, UTF_16LE};
use infer::Type;
use regex::Regex;
use serde_json::Value;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::string::FromUtf16Error;
use std::sync::LazyLock;
use std::{fmt, str};
use termcolor::{BufferWriter, Color, ColorChoice};

// Matches runs of characters that can appear in a base64 token. \w also allows '_', which is not
// valid base64, but every candidate token is verified by actually decoding it. Note that the '='
// padding is not part of the token; see BASE64_PAD below.
static TOKEN_REGEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\w+/]+").unwrap());
// Matches the <Base64String> placeholder followed by leftover '=' padding so that the padding can
// be folded into the placeholder.
static BASE64_PAD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<Base64String>(=*)").unwrap());

/// Metadata of the event record that a candidate base64 string was extracted from.
struct EvtxInfo {
    ts: String,
    computer: String,
    rec_id: String,
    file_name: String,
    event: String,
}

impl EvtxInfo {
    fn new(val: &Value, file_name: String, event: Event, ts_fmt_opt: &TimeFormatOptions) -> Self {
        let default_time = Utc.with_ymd_and_hms(1970, 1, 1, 0, 0, 0).unwrap();
        let ts = get_event_time(val, false).unwrap_or(default_time);
        let ts = format_time(&ts, false, ts_fmt_opt);
        let system = &val["Event"]["System"];
        let computer = system["Computer"].as_str().unwrap_or_default().to_string();
        // Missing or non-integer EventRecordID must not panic and abort extraction.
        let rec_id = system["EventRecordID"]
            .as_i64()
            .map(|id| id.to_string())
            .unwrap_or_else(|| {
                system["EventRecordID"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string()
            });
        Self {
            ts: ts.to_string(),
            computer,
            rec_id,
            file_name,
            event: event.to_string(),
        }
    }
}

/// The channel/event ID combinations whose fields are scanned for base64-encoded payloads.
#[derive(Clone)]
enum Event {
    Sec4688,
    Sysmon1,
    System7045,
    PwSh4104,
    PwSh4103,
    PwSh4102,
    PwSh4100,
    PwShClassic400,
    PwShClassic403,
    PwShClassic600,
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Event::Sec4688 => write!(f, "Sec 4688"),
            Event::Sysmon1 => write!(f, "Sysmon 1"),
            Event::System7045 => write!(f, "Sys 7045"),
            Event::PwSh4104 => write!(f, "PwSh 4104"),
            Event::PwSh4103 => write!(f, "PwSh 4103"),
            Event::PwSh4102 => write!(f, "PwSh 4102"),
            Event::PwSh4100 => write!(f, "PwSh 4100"),
            Event::PwShClassic400 => write!(f, "PwShClassic 400"),
            Event::PwShClassic403 => write!(f, "PwShClassic 403"),
            Event::PwShClassic600 => write!(f, "PwShClassic 600"),
        }
    }
}

/// A successfully decoded base64 token, classified by the encoding of its payload. Every variant
/// carries the original base64 token; the text variants also carry the decoded string, and Binary
/// carries the raw bytes together with the inferred file type.
enum Base64Data {
    Utf8(String, String),
    Utf16Le(String, String),
    Utf16Be(String, String),
    Binary(String, Vec<u8>, Option<Type>),
    Unknown(String),
}

impl Base64Data {
    fn new(token: &str, payload: &[u8]) -> Self {
        // Check UTF-16 before UTF-8: ASCII text encoded as UTF-16 contains NUL bytes that would
        // still pass the ASCII-oriented UTF-8 check, so testing UTF-8 first would misclassify it.
        if is_utf16_le(payload) {
            let decoded = utf16_le_to_string(payload).unwrap();
            return Base64Data::Utf16Le(token.to_string(), decoded);
        } else if is_utf16_be(payload) {
            let decoded = utf16_be_to_string(payload).unwrap();
            return Base64Data::Utf16Be(token.to_string(), decoded);
        } else if is_utf8(payload) {
            let decoded = str::from_utf8(payload).unwrap();
            return Base64Data::Utf8(token.to_string(), decoded.to_string());
        } else {
            let kind = infer::get(payload);
            if let Some(file_type) = kind {
                return Base64Data::Binary(token.to_string(), payload.to_vec(), Some(file_type));
            }
        }
        Base64Data::Unknown(token.to_string())
    }

    fn base64_str(&self) -> String {
        match self {
            Base64Data::Utf8(s, _)
            | Base64Data::Utf16Le(s, _)
            | Base64Data::Utf16Be(s, _)
            | Base64Data::Binary(s, _, _)
            | Base64Data::Unknown(s) => s.to_string(),
        }
    }

    /// Returns the decoded text with control characters removed (so that multi-line payloads stay
    /// on a single line in the output); empty for binary/unknown payloads.
    fn decoded_str(&self) -> String {
        match self {
            Base64Data::Utf8(_, s) | Base64Data::Utf16Le(_, s) | Base64Data::Utf16Be(_, s) => {
                s.chars().filter(|&c| !c.is_control()).collect()
            }
            Base64Data::Binary(_, _, _) | Base64Data::Unknown(_) => "".to_string(),
        }
    }

    fn file_type(&self) -> String {
        match self {
            Base64Data::Utf8(_, _) | Base64Data::Utf16Le(_, _) | Base64Data::Utf16Be(_, _) => {
                "text".to_string()
            }
            Base64Data::Binary(_, _, kind) => {
                if let Some(kind) = kind {
                    kind.to_string()
                } else {
                    "Unknown".to_string()
                }
            }
            Base64Data::Unknown(_) => "Unknown".to_string(),
        }
    }

    fn len(&self) -> usize {
        match self {
            Base64Data::Utf8(_, s) | Base64Data::Utf16Le(_, s) | Base64Data::Utf16Be(_, s) => {
                s.len()
            }
            Base64Data::Binary(_, bytes, _) => bytes.len(),
            Base64Data::Unknown(s) => s.len(),
        }
    }
    fn is_binary(&self) -> String {
        match self {
            Base64Data::Binary(_, _, _) | Base64Data::Unknown(_) => "Y".to_string(),
            _ => "N".to_string(),
        }
    }

    /// Returns "Y" if the decoded text itself contains another plausible base64 token (i.e. the
    /// payload was base64-encoded twice), using the same skip heuristics as
    /// create_base64_extracted_record().
    fn is_double_encoding(&self) -> String {
        for token in tokenize(self.decoded_str().as_str()) {
            if is_base64(token) {
                if token.len() < 10 || token.chars().all(|c| c.is_alphabetic()) {
                    continue;
                }
                let payload = match BASE64_STANDARD_NO_PAD.decode(token) {
                    Ok(payload) => payload,
                    Err(_) => BASE64_STANDARD.decode(token).unwrap(),
                };
                let b64 = Base64Data::new(token, &payload);
                if matches!(b64, Base64Data::Unknown(_)) {
                    continue;
                }
                return "Y".to_string();
            }
        }
        "N".to_string()
    }
}

impl fmt::Display for Base64Data {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Base64Data::Utf8(_, _) => write!(f, "UTF-8"),
            Base64Data::Utf16Le(_, _) => write!(f, "UTF-16 LE"),
            Base64Data::Utf16Be(_, _) => write!(f, "UTF-16 BE"),
            Base64Data::Binary(_, _, _) => write!(f, "Binary"),
            Base64Data::Unknown(_) => write!(f, "Unknown"),
        }
    }
}

fn is_base64(token: &str) -> bool {
    if BASE64_STANDARD_NO_PAD.decode(token).is_ok() {
        true
    } else {
        BASE64_STANDARD.decode(token).is_ok()
    }
}

// The three checks below classify a decoded payload as text. They are heuristics: payloads
// shorter than 5 bytes are considered too ambiguous to classify, and only byte sequences that
// decode to pure ASCII are accepted (so despite its name, is_utf8() rejects non-ASCII UTF-8 text
// such as Japanese).
fn is_utf8(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    if bytes.len() < 5 {
        return false;
    }
    UTF_8.decode_without_bom_handling(bytes).0.is_ascii()
}

fn is_utf16_le(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    if bytes.len() < 5 {
        return false;
    }
    UTF_16LE.decode_without_bom_handling(bytes).0.is_ascii()
}

fn is_utf16_be(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    if bytes.len() < 5 {
        return false;
    }
    UTF_16BE.decode_without_bom_handling(bytes).0.is_ascii()
}

/// Returns the field values (paired with their event type) that commonly carry base64-encoded
/// payloads: process creation command lines (Security 4688, Sysmon 1), service image paths
/// (System 7045) and PowerShell script/payload fields (4100, 4102, 4103, 4104 and classic
/// 400/403/600).
fn extract_payload(data: &Value) -> Vec<(Value, Event)> {
    let ch = data["Event"]["System"]["Channel"].as_str();
    let id = data["Event"]["System"]["EventID"].as_i64();
    let mut values = vec![];
    if let Some(ch) = ch
        && let Some(id) = id
    {
        if ch == "Security" && id == 4688 {
            let command_line = data["Event"]["EventData"]["CommandLine"].clone();
            values.push((command_line, Event::Sec4688));
        } else if ch == "Microsoft-Windows-Sysmon/Operational" && id == 1 {
            let command_line = data["Event"]["EventData"]["CommandLine"].clone();
            values.push((command_line, Event::Sysmon1));
            let parent_command_line = data["Event"]["EventData"]["ParentCommandLine"].clone();
            values.push((parent_command_line, Event::Sysmon1));
        } else if (ch == "Microsoft-Windows-PowerShell/Operational"
            || ch == "PowerShellCore/Operational")
            && id == 4104
        {
            let script_block_text = data["Event"]["EventData"]["ScriptBlockText"].clone();
            values.push((script_block_text, Event::PwSh4104));
        } else if (ch == "Microsoft-Windows-PowerShell/Operational"
            || ch == "PowerShellCore/Operational")
            && id == 4103
        {
            let payload = data["Event"]["EventData"]["Payload"].clone();
            values.push((payload, Event::PwSh4103));
        } else if (ch == "Microsoft-Windows-PowerShell/Operational"
            || ch == "PowerShellCore/Operational")
            && (id == 4100 || id == 4102)
        {
            // 4100 (executing pipeline) and 4102 (execution error) record the invoked command in
            // ContextInfo ("Host Application = powershell -encodedcommand ...") and the error text
            // in Payload; scan both.
            let event = if id == 4100 {
                Event::PwSh4100
            } else {
                Event::PwSh4102
            };
            let context_info = data["Event"]["EventData"]["ContextInfo"].clone();
            values.push((context_info, event.clone()));
            let payload = data["Event"]["EventData"]["Payload"].clone();
            values.push((payload, event));
        } else if ch == "Windows PowerShell" && id == 400 {
            let data_element = data["Event"]["EventData"]["Data"][2].clone();
            values.push((data_element, Event::PwShClassic400));
        } else if ch == "Windows PowerShell" && id == 403 {
            // Classic engine/provider lifecycle events pack "HostApplication=..." into the third
            // Data element, the same source as event ID 400.
            let data_element = data["Event"]["EventData"]["Data"][2].clone();
            values.push((data_element, Event::PwShClassic403));
        } else if ch == "Windows PowerShell" && id == 600 {
            let data_element = data["Event"]["EventData"]["Data"][2].clone();
            values.push((data_element, Event::PwShClassic600));
        } else if ch == "System" && id == 7045 {
            let image_path = data["Event"]["EventData"]["ImagePath"].clone();
            values.push((image_path, Event::System7045));
        }
    }
    values
        .iter()
        .filter(|(value, _)| !value.is_null())
        .cloned()
        .collect()
}

/// Splits a field value into candidate base64 tokens.
fn tokenize(payload_str: &str) -> Vec<&str> {
    TOKEN_REGEX
        .find_iter(payload_str)
        .map(|mat| mat.as_str())
        .collect()
}

// Note: chunks(2) assumes an even byte count; an odd-length slice would panic on chunk[1]. In
// practice is_utf16_le()/is_utf16_be() reject odd-length data because the trailing lone byte
// decodes to a non-ASCII replacement character.
fn utf16_le_to_string(bytes: &[u8]) -> Result<String, FromUtf16Error> {
    let utf16_data: Vec<u16> = bytes
        .chunks(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect();
    String::from_utf16(&utf16_data)
}

fn utf16_be_to_string(bytes: &[u8]) -> Result<String, FromUtf16Error> {
    let utf16_data: Vec<u16> = bytes
        .chunks(2)
        .map(|chunk| u16::from_be_bytes([chunk[0], chunk[1]]))
        .collect();
    String::from_utf16(&utf16_data)
}

/// Builds one output row per valid base64 token found in the given field value, containing the
/// record metadata, the token, its decoded form, the field value with the token replaced by a
/// <Base64String> placeholder, and the classification columns.
fn create_base64_extracted_record(
    file: &Path,
    possible_base64: &str,
    data: &Value,
    event: Event,
    ts_fmt_opt: &TimeFormatOptions,
) -> Vec<Vec<String>> {
    let evtx = EvtxInfo::new(data, file.to_string_lossy().to_string(), event, ts_fmt_opt);
    let mut records = Vec::new();
    for token in tokenize(possible_base64) {
        if is_base64(token) {
            if token.len() < 10 || token.chars().all(|c| c.is_alphabetic()) {
                // Skip tokens that are too short or purely alphabetic: they are usually ordinary
                // words that merely happen to decode as base64.
                continue;
            }
            // is_base64() already verified that one of the two decoders succeeds.
            let payload = match BASE64_STANDARD_NO_PAD.decode(token) {
                Ok(payload) => payload,
                Err(_) => BASE64_STANDARD.decode(token).unwrap(),
            };
            let b64 = Base64Data::new(token, &payload);
            if matches!(b64, Base64Data::Unknown(_)) {
                continue;
            }
            // Replace the token with a placeholder in the original field value, then fold any
            // trailing '=' padding (which TOKEN_REGEX cannot capture) into the placeholder.
            let original = possible_base64
                .replace(b64.base64_str().as_str(), "<Base64String>")
                .to_string();
            let no_pad_original = BASE64_PAD.replace_all(original.as_str(), "<Base64String>");
            // A token directly preceded by '-' is most likely a fragment of a hyphenated string
            // (e.g. a GUID) rather than standalone base64, so skip it to avoid false positives.
            if no_pad_original.contains("-<Base64String>") {
                continue;
            }
            let row = vec![
                evtx.ts.to_string(),
                evtx.computer.clone(),
                b64.base64_str(),
                b64.decoded_str(),
                no_pad_original.to_string(),
                b64.len().to_string(),
                b64.is_binary(),
                b64.is_double_encoding(),
                b64.to_string(),
                b64.file_type(),
                evtx.event.clone(),
                evtx.rec_id.clone(),
                evtx.file_name.clone(),
            ];
            records.push(row);
        }
    }
    records
}

fn process_record(data: &Value, file: &Path, opt: &TimeFormatOptions) -> Vec<Vec<String>> {
    let mut records = Vec::new();
    let payloads = extract_payload(data);
    for (payload, event) in payloads {
        let possible_base64 = payload.as_str().unwrap_or_default();
        let extracted = create_base64_extracted_record(file, possible_base64, data, event, opt);
        records.extend(extracted);
    }
    records
}

/// Called for each batch of loaded event records when the extract-base64 command runs; returns
/// the base64 rows extracted from the batch.
pub fn process_evtx_record_infos(
    records: &[EvtxRecordInfo],
    opt: &TimeFormatOptions,
) -> Vec<Vec<String>> {
    let mut all_records = Vec::new();
    for record in records {
        let file = PathBuf::from(&record.evtx_filepath);
        let extracted = process_record(&record.record, &file, opt);
        all_records.extend(extracted);
    }
    all_records
}

/// Outputs the extracted rows as CSV when an output path is given, otherwise prints the first
/// four columns as a table on the terminal. In both cases the decoded string of binary payloads
/// is masked with "(Binary Data)".
pub fn output_all(
    all_records: Vec<Vec<String>>,
    out_path: Option<&PathBuf>,
    no_color: bool,
) -> Result<(), Box<dyn Error>> {
    if all_records.is_empty() {
        write_color_buffer(
            &BufferWriter::stdout(ColorChoice::Always),
            get_writable_color(Some(Color::Rgb(255, 175, 0)), no_color),
            "No matches found.",
            true,
        )
        .ok();
        crate::stdout::newline();
        return Ok(());
    }
    if let Some(out_path) = out_path {
        let mut wtr = Writer::from_path(out_path)?;
        let csv_header = vec![
            "Timestamp",
            "Computer",
            "Base64 String",
            "Decoded String",
            "Original Field",
            "Length",
            "Binary",
            "Double Encoding",
            "Encoding",
            "File Type",
            "Event",
            "Record ID",
            "File Name",
        ];
        wtr.write_record(csv_header)?;
        for row in all_records.clone().iter_mut() {
            // row[6] is the Binary column; row[3] (the decoded string) is not printable then.
            let binary = row[6].as_str();
            if binary == "Y" {
                row[3] = "(Binary Data)".to_string();
            }
            wtr.write_record(row)?;
        }
        wtr.flush()?;
    } else {
        let term_header = ["Timestamp", "Computer", "Base64 String", "Decoded String"];
        let term_header_cells: Vec<Cell> = term_header
            .iter()
            .map(|header| Cell::new(header).set_alignment(CellAlignment::Center))
            .collect();
        let mut table = Table::new();
        table
            .load_style(UTF8_FULL.with_rounded_corners())
            .set_content_arrangement(ContentArrangement::DynamicFullWidth)
            .set_header(term_header_cells);
        for row in all_records.clone().iter_mut() {
            let binary = row[6].as_str();
            if binary == "Y" {
                row[3] = "(Binary Data)".to_string();
            }
            table.add_row(&row[0..4]);
        }
        crate::stdout::line(&table);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_is_base64() {
        assert!(is_base64("SGVsbG8sIHdvcmxkIQ"));
        assert!(is_base64("SGVsbG8sIHdvcmxkIQ=="));
        assert!(!is_base64("Hello, world!"));
    }

    #[test]
    fn test_is_utf8() {
        assert!(is_utf8("Hello, world!".as_bytes()));
        assert!(!is_utf8("こんにちは、世界！".as_bytes()));
    }

    #[test]
    fn test_is_utf16() {
        let utf16le_bytes = vec![0x48, 0x00, 0x65, 0x00, 0x6C, 0x00, 0x6C, 0x00, 0x6F, 0x00];
        let utf16be_bytes = vec![0x00, 0x48, 0x00, 0x65, 0x00, 0x6C, 0x00, 0x6C, 0x00, 0x6F];
        assert!(is_utf16_le(utf16le_bytes.as_slice()));
        assert!(!is_utf16_le(utf16be_bytes.as_slice()));
        assert!(is_utf16_be(utf16be_bytes.as_slice()));
        assert!(!is_utf16_be(utf16le_bytes.as_slice()));
    }

    #[test]
    fn utf16_le_to_string_with_valid_utf16le_bytes() {
        let bytes = vec![0x48, 0x00, 0x65, 0x00, 0x6C, 0x00, 0x6C, 0x00, 0x6F, 0x00];
        let result = utf16_le_to_string(&bytes).unwrap();
        assert_eq!(result, "Hello");
    }

    #[test]
    fn utf16_be_to_string_with_valid_utf16be_bytes() {
        let bytes = vec![0x00, 0x48, 0x00, 0x65, 0x00, 0x6C, 0x00, 0x6C, 0x00, 0x6F];
        let result = utf16_be_to_string(&bytes).unwrap();
        assert_eq!(result, "Hello");
    }

    #[test]
    fn test_process_record() {
        let data = json!({
            "Event": {
                "System": {
                    "Channel": "Security",
                    "EventID": 4688,
                    "TimeCreated_attributes": {
                        "SystemTime": "2021-12-23T00:00:00.000Z"
                    },
                    "Computer": "HAYABUSA-DESKTOP",
                    "EventRecordID": 12345
                },
                "EventData": {
                    "CommandLine": "dGVzdCBjb21tYW5k" // base64 for "test command"
                }
            }
        });

        let expected = vec![vec![
            "2021-12-23T00:00:00Z".to_string(),
            "HAYABUSA-DESKTOP".to_string(),
            "dGVzdCBjb21tYW5k".to_string(),
            "test command".to_string(),
            "dGVzdCBjb21tYW5k"
                .to_string()
                .replace("dGVzdCBjb21tYW5k", "<Base64String>"),
            "12".to_string(),
            "N".to_string(),
            "N".to_string(),
            "UTF-8".to_string(),
            "text".to_string(),
            "Sec 4688".to_string(),
            "12345".to_string(),
            "test.evtx".to_string(),
        ]];

        let result = process_record(
            &data,
            Path::new("test.evtx"),
            &TimeFormatOptions {
                iso_8601: true,
                ..Default::default()
            },
        );
        assert_eq!(result, expected);
    }

    /// Builds a record with the given channel/event ID and `EventData`, then runs the extractor.
    /// `EventData` is written in hayabusa's real evtx serialization: named `<Data Name="X">`
    /// elements become flat `EventData.X` string keys, and unnamed `<Data>` elements become a flat
    /// `EventData.Data` string array.
    fn ps_extract(channel: &str, event_id: i64, event_data: Value) -> Vec<Vec<String>> {
        let data = json!({
            "Event": {
                "System": {
                    "Channel": channel,
                    "EventID": event_id,
                    "TimeCreated_attributes": {"SystemTime": "2021-12-23T00:00:00.000Z"},
                    "Computer": "HAYABUSA-DESKTOP",
                    "EventRecordID": 12345
                },
                "EventData": event_data
            }
        });
        process_record(
            &data,
            Path::new("test.evtx"),
            &TimeFormatOptions {
                iso_8601: true,
                ..Default::default()
            },
        )
    }

    #[test]
    fn powershell_operational_4100_extracts_base64_from_flat_context_info() {
        // Real 4100 events carry the invoked command in a flat EventData.ContextInfo string
        // ("Host Application = powershell -encodedcommand <b64>"); Payload has no base64 here.
        let result = ps_extract(
            "Microsoft-Windows-PowerShell/Operational",
            4100,
            json!({
                "ContextInfo": "        Host Application = powershell -encodedcommand dGVzdCBjb21tYW5k\r\n",
                "UserData": "",
                "Payload": "Error Message = the operation failed"
            }),
        );
        assert_eq!(result.len(), 1);
        assert_eq!(result[0][2], "dGVzdCBjb21tYW5k");
        assert_eq!(result[0][3], "test command");
        assert_eq!(result[0][10], "PwSh 4100");
        assert!(result[0][4].contains("-encodedcommand <Base64String>"));
    }

    #[test]
    fn powershell_operational_4102_extracts_base64_from_flat_payload() {
        // 4102 events can carry base64 in the flat EventData.Payload (error text); ContextInfo
        // here has none, proving both flat fields are scanned.
        let result = ps_extract(
            "Microsoft-Windows-PowerShell/Operational",
            4102,
            json!({
                "ContextInfo": "        Host Application = powershell\r\n",
                "Payload": "Error Message = dGVzdCBjb21tYW5k"
            }),
        );
        assert_eq!(result.len(), 1);
        assert_eq!(result[0][2], "dGVzdCBjb21tYW5k");
        assert_eq!(result[0][3], "test command");
        assert_eq!(result[0][10], "PwSh 4102");
    }

    #[test]
    fn powershell_operational_4100_scans_both_context_info_and_payload() {
        // base64 in BOTH flat fields yields two hits.
        let result = ps_extract(
            "Microsoft-Windows-PowerShell/Operational",
            4100,
            json!({
                "ContextInfo": "Host Application = powershell -encodedcommand dGVzdCBjb21tYW5k",
                "Payload": "Error Message = aGVsbG8gd29ybGQ="
            }),
        );
        assert_eq!(result.len(), 2);
        let decoded: Vec<&str> = result.iter().map(|row| row[3].as_str()).collect();
        assert!(decoded.contains(&"test command"));
        assert!(decoded.contains(&"hello world"));
        assert!(result.iter().all(|row| row[10] == "PwSh 4100"));
    }

    #[test]
    fn powershell_core_operational_4100_is_also_scanned() {
        let result = ps_extract(
            "PowerShellCore/Operational",
            4100,
            json!({
                "ContextInfo": "Host Application = pwsh -encodedcommand dGVzdCBjb21tYW5k",
                "Payload": ""
            }),
        );
        assert_eq!(result.len(), 1);
        assert_eq!(result[0][2], "dGVzdCBjb21tYW5k");
        assert_eq!(result[0][10], "PwSh 4100");
    }

    #[test]
    fn powershell_classic_403_and_600_extract_from_data_index_2() {
        // Real classic events serialize their unnamed <Data> elements as a flat string array; the
        // "Key=Value" detail blob (with HostApplication) is the third element (index 2), the same
        // source used by the existing event ID 400 handler.
        for (event_id, event_name) in [(403, "PwShClassic 403"), (600, "PwShClassic 600")] {
            let result = ps_extract(
                "Windows PowerShell",
                event_id,
                json!({
                    "Data": [
                        "Stopped",
                        "Available",
                        "\tNewEngineState=Stopped\r\n\tHostApplication=powershell -encodedcommand dGVzdCBjb21tYW5k\r\n\tEngineVersion=5.1"
                    ]
                }),
            );
            assert_eq!(result.len(), 1, "event {event_id}");
            assert_eq!(result[0][2], "dGVzdCBjb21tYW5k");
            assert_eq!(result[0][3], "test command");
            assert_eq!(result[0][10], event_name);
        }
    }

    #[test]
    fn powershell_operational_4100_without_base64_yields_nothing() {
        // A real, benign 4100 (plain powershell.exe path, no encoded command) produces no rows.
        let result = ps_extract(
            "Microsoft-Windows-PowerShell/Operational",
            4100,
            json!({
                "ContextInfo": "        Host Application = C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\r\n",
                "UserData": "",
                "Payload": "Error Message = the requested operation failed"
            }),
        );
        assert!(result.is_empty());
    }

    #[test]
    fn missing_or_string_event_record_id_does_not_panic() {
        for (event_data_id, want) in [(json!(null), ""), (json!("987"), "987")] {
            let mut data = json!({
                "Event": {
                    "System": {
                        "Channel": "Security",
                        "EventID": 4688,
                        "TimeCreated_attributes": {"SystemTime": "2021-12-23T00:00:00.000Z"},
                        "Computer": "HAYABUSA-DESKTOP"
                    },
                    "EventData": {
                        "CommandLine": "dGVzdCBjb21tYW5k"
                    }
                }
            });
            if !event_data_id.is_null() {
                data["Event"]["System"]["EventRecordID"] = event_data_id;
            }
            let result = process_record(
                &data,
                Path::new("test.evtx"),
                &TimeFormatOptions {
                    iso_8601: true,
                    ..Default::default()
                },
            );
            assert_eq!(result.len(), 1);
            assert_eq!(result[0][11], want);
        }
    }
}
