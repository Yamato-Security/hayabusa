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

use hashbrown::HashMap;
use serde_json::Value;

/// Extracts extra fields from classic PowerShell events (channel "Windows PowerShell", event IDs
/// 400/403/600/800). These events pack most of their useful information into one element of the
/// EventData "Data" array as "Key=Value" lines, which rules cannot reference as fields. This
/// parses that element and inserts each pair as a regular field of the record. Event ID 800
/// stores the pairs in the second Data element (array index 1); the other event IDs store them
/// in the third element (array index 2).
pub fn extract_fields(
    channel: Option<String>,
    event_id: Option<String>,
    data: &mut Value,
    flat_key_to_value: &mut HashMap<String, String>,
) {
    if let Some(ch) = channel
        && let Some(eid) = event_id
        && ch == "Windows PowerShell"
        && (eid == "400" || eid == "403" || eid == "600" || eid == "800")
    {
        let target_data_index = if eid == "800" { 1 } else { 2 };
        extract_powershell_classic_fields(data, target_data_index, flat_key_to_value);
    }
}

/// Recursively searches `data` for an array node (the EventData "Data" array), parses its
/// `data_index` element as "Key=Value" lines, and inserts the parsed pairs into the object that
/// directly contains the array (i.e. as siblings of "Data" inside EventData), also recording the
/// string values in `flat_key_to_value`. The Some return value is only used internally to hand the
/// parsed fields up one level to the containing object; the outermost call always returns None.
fn extract_powershell_classic_fields(
    data: &mut Value,
    data_index: usize,
    flat_key_to_value: &mut HashMap<String, String>,
) -> Option<Value> {
    match data {
        Value::Object(map) => {
            let mut extracted_fields = None;
            for (_, val) in &mut *map {
                extracted_fields =
                    extract_powershell_classic_fields(val, data_index, flat_key_to_value);
                if extracted_fields.is_some() {
                    break;
                }
            }
            // A direct child array yielded fields: merge them into this object so they sit
            // alongside the original "Data" array.
            if let Some(Value::Object(fields)) = extracted_fields {
                for (key, val) in fields {
                    map.insert(key.clone(), val.clone());
                    if let Value::String(value_str) = val {
                        flat_key_to_value.insert(key, value_str.to_string());
                    }
                }
            }
        }
        Value::Array(vec) => {
            if let Some(val) = vec.get(data_index)
                && let Some(powershell_data_str) = val.as_str()
            {
                // Each "Key=Value" pair sits on its own line separated by "\n\t"; trailing
                // CR/CRLF is trimmed and lines without '=' are ignored.
                let fields_data: std::collections::HashMap<&str, &str> = powershell_data_str
                    .trim()
                    .split("\n\t")
                    .map(|line| line.trim_end_matches("\r\n").trim_end_matches('\r'))
                    .filter_map(|line| line.split_once('='))
                    .collect();
                if let Ok(extracted_fields) = serde_json::to_value(fields_data) {
                    return Some(extracted_fields);
                }
            }
        }
        _ => {}
    }
    None
}

#[cfg(test)]
mod tests {
    use crate::detections::field_extract::extract_fields;
    use hashbrown::HashMap;
    use serde_json::Value;

    #[test]
    fn test_powershell_classic_data_fields_extraction_400() {
        let record_json_str = r#"
{
    "Event": {
        "System": {
            "EventID": 400,
            "Channel": "Windows PowerShell"
        },
        "EventData": {
            "Data": [
                "Available",
                "None",
                "NewEngineState=Available"
            ]
        }
    }
}"#;

        let mut val = serde_json::from_str(record_json_str).unwrap();
        let mut key2values: HashMap<String, String> = HashMap::new();
        extract_fields(
            Some("Windows PowerShell".to_string()),
            Some("400".to_string()),
            &mut val,
            &mut key2values,
        );
        let extracted_fields = val
            .get("Event")
            .unwrap()
            .get("EventData")
            .unwrap()
            .get("NewEngineState")
            .unwrap();
        assert_eq!(extracted_fields, &Value::String("Available".to_string()));
    }

    #[test]
    fn test_powershell_classic_data_fields_extraction_800() {
        let record_json_str = r#"
{
    "Event": {
        "System": {
            "EventID": 800,
            "Channel": "Windows PowerShell"
        },
        "EventData": {
            "Data": [
                "Available",
                "NewEngineState=Available",
                "None"
            ]
        }
    }
}"#;

        let mut val = serde_json::from_str(record_json_str).unwrap();
        let mut key2values: HashMap<String, String> = HashMap::new();
        extract_fields(
            Some("Windows PowerShell".to_string()),
            Some("800".to_string()),
            &mut val,
            &mut key2values,
        );
        let extracted_fields = val
            .get("Event")
            .unwrap()
            .get("EventData")
            .unwrap()
            .get("NewEngineState")
            .unwrap();
        assert_eq!(extracted_fields, &Value::String("Available".to_string()));
    }

    #[test]
    fn test_powershell_classic_data_fields_extraction_400_data_2_missing() {
        let record_json_str = r#"
{
    "Event": {
        "System": {
            "EventID": 400,
            "Channel": "Windows PowerShell"
        },
        "EventData": {
            "Data": [
                "Available",
                "None"
            ]
        }
    }
}"#;

        let original_val: Value = serde_json::from_str(record_json_str).unwrap();
        let mut val = serde_json::from_str(record_json_str).unwrap();
        let mut key2values: HashMap<String, String> = HashMap::new();
        extract_fields(
            Some("Windows PowerShell".to_string()),
            Some("400".to_string()),
            &mut val,
            &mut key2values,
        );
        assert_eq!(original_val, val);
    }
}
