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

use crate::detections::configs::{EventKeyAliasConfig, WIN_VERSIONS};
use crate::detections::message::AlertMessage;
use crate::detections::utils;
use crate::timeline::timelines::Timeline;
use chrono::DateTime;
use comfy_table::{Table, presets::UTF8_FULL};
use compact_str::CompactString;
use csv::{QuoteStyle, WriterBuilder};
use downcast_rs::__std::process;
use hashbrown::HashMap;
use itertools::Itertools;
use num::FromPrimitive;
use num_format::{Locale, ToFormattedString};
use serde_json::Value;
use std::cmp::Ordering;
use std::fs::File;
use std::io::BufWriter;
use std::path::PathBuf;

/// Aggregates a single record into the per-computer statistics used by the computer-metrics
/// command. Every record increments the event count for its `Computer` name. In addition,
/// System-channel events are mined for host details:
/// - EID 6009 (logged at every boot): OS version and build number, resolved to a product name.
/// - EID 6013 (system uptime): the host's timezone.
/// - EID 12 / 6005 / 6009 (all logged at startup): the most recent boot time, from which the
///   uptime is later derived as (newest event timestamp - boot time).
pub fn countup_event_by_computer(
    record: &Value,
    eventkey_alias: &EventKeyAliasConfig,
    timeline: &mut Timeline,
) {
    if let Some(computer_name) =
        utils::get_event_value("Event.System.Computer", record, eventkey_alias)
    {
        // Tuple fields: (OS info, boot time, timezone, last event timestamp, event count).
        let val = timeline
            .stats
            .stats_computer
            .entry(computer_name.to_string().replace('\"', "").into())
            .or_insert((
                CompactString::default(),
                CompactString::default(),
                CompactString::default(),
                CompactString::default(),
                0,
            ));
        if let Some(ch) = record["Event"]["System"]["Channel"].as_str()
            && ch == "System"
            && let Some(id) = record["Event"]["System"]["EventID"].as_i64()
        {
            let os_name = &mut val.0;
            if id == 6009 && os_name.is_empty() {
                if let Some(arr) = record["Event"]["EventData"]["Data"].as_array()
                    && let [version, build, ..] = arr.as_slice()
                    && let Some(ver) = version
                        .as_str()
                        .map(|s| s.trim().trim_matches('.'))
                        .filter(|s| !s.is_empty())
                    && let Some(build_number) =
                        build.as_str().map(str::trim).filter(|s| !s.is_empty())
                {
                    // EID 6009 stores the OS version in the first Data element (e.g. "6.01.")
                    // and the build number in the second (arr[0]/arr[1]). Zero-padded minor
                    // versions are normalized (e.g. "6.01"
                    // -> "6.1") to match the (version, build) keys loaded from
                    // windows_versions.csv into WIN_VERSIONS.
                    let ver = ver.replace(".01", ".1").replace(".00", ".0");
                    let build_number = build_number.to_string();
                    if let Some((win, data)) =
                        WIN_VERSIONS.get(&(ver.clone(), build_number.clone()))
                    {
                        *os_name = format!("Windows {win} ({data})").into();
                    } else {
                        // Unknown combination: fall back to showing the raw version and build.
                        *os_name = format!("Version: {ver} Build: {build_number}").into();
                    }
                }
            } else if id == 6013 {
                let timezone = &mut val.2;
                if let Some(arr) = record["Event"]["EventData"]["Data"].as_array()
                    && let Some(tz) = arr.get(6).and_then(Value::as_str)
                {
                    // EID 6013 stores the timezone in the seventh Data element (arr[6]) as
                    // "<UTC offset in minutes> <timezone name>" (e.g. "540 Tokyo Standard Time");
                    // drop the numeric offset prefix and keep only the name.
                    let name = match tz.trim_start().split_once(' ') {
                        Some((offset, name)) if offset.parse::<i32>().is_ok() => name.trim(),
                        _ => tz.trim(),
                    };
                    if !name.is_empty() && name.parse::<i32>().is_err() {
                        *timezone = name.into();
                    }
                }
            }
            let evt_time =
                record["Event"]["System"]["TimeCreated_attributes"]["SystemTime"].to_string();
            let evt_time = evt_time.trim_matches('"').to_string();
            // EIDs 12 (the OS started), 6005 (the event log service started) and 6009 are all
            // logged at boot, so the newest of their timestamps is the last boot time. Timestamps
            // are ISO 8601 strings in a common format, so lexicographic comparison matches
            // chronological order.
            if id == 12 || id == 6005 || id == 6009 {
                let uptime = &mut val.1;
                let evt_time = evt_time.as_str();
                if evt_time > uptime.as_str() {
                    *uptime = evt_time.into();
                }
            }
            // Also track the newest System-channel event timestamp; the uptime shown to the user
            // is calculated later as (last timestamp - boot time).
            let last_timestamp = &mut val.3;
            let evt_time = evt_time.as_str();
            if evt_time > last_timestamp.as_str() {
                *last_timestamp = evt_time.into();
            }
        }
        let count = &mut val.4;
        *count += 1;
    }
}

/// Returns the elapsed time between the last boot (`uptime`) and the newest event
/// (`last_timestamp`) as a human-readable string, or an empty string if either timestamp is
/// missing or unparsable, or the difference is not positive.
fn calc_elapsed_seconds(uptime: &str, last_timestamp: &str) -> String {
    if uptime.is_empty() || last_timestamp.is_empty() {
        return "".to_string();
    }
    match DateTime::parse_from_rfc3339(uptime) {
        Ok(uptime_dt) => match DateTime::parse_from_rfc3339(last_timestamp) {
            Ok(last) => {
                let elapsed = last.timestamp() - uptime_dt.timestamp();
                if elapsed <= 0 {
                    return "".to_string();
                }
                format_uptime(elapsed)
            }
            Err(_) => "".to_string(),
        },
        Err(_) => "".to_string(),
    }
}

/// Formats a duration in seconds as "1Y 2M 3d 4h 5m 6s", approximating a year as 365 days and a
/// month as 30 days.
fn format_uptime(seconds: i64) -> String {
    let years = seconds / 31_536_000;
    let months = (seconds % 31_536_000) / 2_592_000;
    let days = (seconds % 31_536_000 % 2_592_000) / 86_400;
    let hours = (seconds % 86_400) / 3_600;
    let minutes = (seconds % 3_600) / 60;
    let seconds = seconds % 60;
    format!("{years}Y {months}M {days}d {hours}h {minutes}m {seconds}s")
}

/// Outputs the per-computer metrics (OS information, uptime, timezone and event count) sorted by
/// event count in descending order, either as a table on the terminal or to a CSV file when an
/// output path is given.
pub fn computer_metrics_dsp_msg(
    result_list: &HashMap<
        CompactString,
        (
            CompactString,
            CompactString,
            CompactString,
            CompactString,
            usize,
        ),
    >,
    output: &Option<PathBuf>,
) {
    let mut file_wtr = None;
    if let Some(path) = output {
        match File::create(path) {
            Ok(file) => {
                file_wtr = Some(
                    WriterBuilder::new()
                        .delimiter(b',')
                        .quote_style(QuoteStyle::NonNumeric)
                        .from_writer(BufWriter::new(file)),
                )
            }
            Err(err) => {
                AlertMessage::alert(&format!("Failed to open file. {err}")).ok();
                process::exit(1)
            }
        }
    };

    // Write header
    let header = vec!["Computer", "OS information", "UpTime", "Timezone", "Events"];
    let mut stats_tb = Table::new();
    stats_tb.load_style(UTF8_FULL.with_rounded_corners());
    if output.is_some() {
        file_wtr.as_mut().unwrap().write_record(&header).ok();
    } else if output.is_none() && !result_list.is_empty() {
        stats_tb.set_header(&header);
    }

    // Write contents
    for (computer_name, (os_info, uptime, timezone, last_timestamp, count)) in
        result_list.into_iter().sorted_unstable_by(|a, b| {
            // Sort by event count in descending order (compare negated counts), breaking ties by
            // computer name in ascending order.
            let count_cmp = Ord::cmp(
                &-i64::from_usize(a.1.4).unwrap_or_default(),
                &-i64::from_usize(b.1.4).unwrap_or_default(),
            );
            if count_cmp != Ordering::Equal {
                return count_cmp;
            }

            a.0.cmp(b.0)
        })
    {
        // CSV output gets the plain number; terminal output gets thousands separators.
        let count_str = if output.is_some() {
            format!("{count}")
        } else {
            count.to_formatted_string(&Locale::en)
        };
        let elapsed_time = calc_elapsed_seconds(uptime.as_str(), last_timestamp.as_str());
        let record_data = vec![
            computer_name.as_str(),
            os_info,
            &elapsed_time,
            timezone,
            &count_str,
        ];
        if output.is_some() {
            file_wtr.as_mut().unwrap().write_record(&record_data).ok();
        } else {
            stats_tb.add_row(record_data);
        }
    }
    if output.is_none() {
        crate::stdout::line(&stats_tb);
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs::{read_to_string, remove_file},
        path::Path,
    };

    use crate::{
        detections::configs::{
            Action, ClobberOption, CommonOptions, ComputerMetricsOption, Config, InputOption,
            StoredStatic,
        },
        timeline::{
            computer_metrics::{
                computer_metrics_dsp_msg, countup_event_by_computer, format_uptime,
            },
            timelines::Timeline,
        },
    };

    #[test]
    fn test_format_uptime() {
        // A year is 365 days and a month is 30 days.
        assert_eq!(format_uptime(59), "0Y 0M 0d 0h 0m 59s");
        assert_eq!(format_uptime(2_775_845), "0Y 1M 2d 3h 4m 5s");
        // Days are what is left after whole years and months: 365 days is exactly one year.
        assert_eq!(format_uptime(365 * 86_400), "1Y 0M 0d 0h 0m 0s");
        assert_eq!(format_uptime(400 * 86_400), "1Y 1M 5d 0h 0m 0s");
        assert_eq!(format_uptime(730 * 86_400 + 3_661), "2Y 0M 0d 1h 1m 1s");
    }

    #[test]
    pub fn test_computer_metrics_dsp_msg() {
        let output_tmp_dir = tempfile::tempdir().unwrap();
        let out_test_computer_metrics_csv = output_tmp_dir.path().join("test_computer_metrics.csv");
        fn create_dummy_stored_static(action: Action) -> StoredStatic {
            StoredStatic::create_static_data(Config {
                action: Some(action),
                debug: false,
            })
        }
        let output = Some(out_test_computer_metrics_csv.clone());
        let dummy_stored_static =
            create_dummy_stored_static(Action::ComputerMetrics(ComputerMetricsOption {
                input_args: InputOption {
                    directory: None,
                    filepath: Some(Path::new("./dummy.evtx").to_path_buf()),
                    live_analysis: false,
                    recover_records: false,
                    time_offset: None,
                    vhdx: false,
                    e01: false,
                },
                common_options: CommonOptions {
                    no_color: false,
                    quiet: false,
                    help: None,
                },
                json_input: false,
                evtx_file_ext: None,
                quiet_errors: false,
                config: Path::new("./rules/config").to_path_buf(),
                verbose: false,
                output: output.clone(),
                clobber_opt: ClobberOption { clobber: true },
                validate_checksums: false,
            }));
        let mut timeline = Timeline::default();
        let first_test_record_str = r#"{
            "Event": {
                "System": {
                    "EventID": "4624",
                    "Channel": "Security",
                    "Computer":"HAYABUSA-DESKTOP",
                    "TimeCreated_attributes": {
                        "SystemTime": "2021-12-23T00:00:00.000Z"
                    }
                },
                "EventData": {
                    "WorkstationName": "HAYABUSA",
                    "IpAddress": "192.168.100.200",
                    "TargetUserName": "testuser",
                    "LogonType": "3"
                }
            },
            "Event_attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}
        }"#;
        let first_test_record = serde_json::from_str(first_test_record_str).unwrap();
        countup_event_by_computer(
            &first_test_record,
            &dummy_stored_static.eventkey_alias,
            &mut timeline,
        );

        let second_test_record_str = r#"{
            "Event": {
                "System": {
                    "EventID": 4625,
                    "Channel": "Security",
                    "Computer":"FALCON",
                    "@timestamp": "2022-12-23T00:00:00.000Z"
                },
                "EventData": {
                    "TargetUserName": "testuser",
                    "LogonType": "0"
                }
            },
            "Event_attributes": {"xmlns": "http://schemas.microsoft.com/win/2004/08/events/event"}
        }"#;
        let second_test_record = serde_json::from_str(second_test_record_str).unwrap();
        countup_event_by_computer(
            &second_test_record,
            &dummy_stored_static.eventkey_alias,
            &mut timeline,
        );

        computer_metrics_dsp_msg(&timeline.stats.stats_computer, &output);

        let header = [
            "\"Computer\"",
            "\"OS information\"",
            "\"UpTime\",\"Timezone\"",
            "\"Events\"",
        ];

        let expect = [
            vec!["\"FALCON\"", "\"\"", "\"\"", "\"\"", "1"],
            vec!["\"HAYABUSA-DESKTOP\"", "\"\"", "\"\"", "\"\"", "1"],
        ];
        let expect_str =
            header.join(",") + "\n" + &expect.join(&"\n").join(",").replace(",\n,", "\n") + "\n";
        match read_to_string(&out_test_computer_metrics_csv) {
            Err(_) => panic!("Failed to open file."),
            Ok(s) => {
                assert_eq!(s, expect_str);
            }
        };

        // Delete the file after the test.
        assert!(remove_file(&out_test_computer_metrics_csv).is_ok());
    }

    #[test]
    fn short_event_data_arrays_do_not_panic() {
        let alias = crate::detections::configs::EventKeyAliasConfig::default();
        let mut timeline = Timeline::default();
        for rec in [
            serde_json::json!({
                "Event": {
                    "System": {"Channel": "System", "EventID": 6009, "Computer": "HOST-A", "TimeCreated_attributes": {"SystemTime": "2025-01-01T00:00:00Z"}},
                    "EventData": {"Data": ["10.0"]}
                }
            }),
            serde_json::json!({
                "Event": {
                    "System": {"Channel": "System", "EventID": 6013, "Computer": "HOST-A", "TimeCreated_attributes": {"SystemTime": "2025-01-01T00:00:05Z"}},
                    "EventData": {"Data": ["", "", "", "", "42"]}
                }
            }),
        ] {
            countup_event_by_computer(&rec, &alias, &mut timeline);
        }
        assert_eq!(timeline.stats.stats_computer["HOST-A"].4, 2);
        assert_eq!(timeline.stats.stats_computer["HOST-A"].2, "");
    }

    #[test]
    fn incomplete_system_events_preserve_known_host_details() {
        let alias = crate::detections::configs::EventKeyAliasConfig::default();
        let mut timeline = Timeline::default();
        for (id, data) in [
            (6009, serde_json::json!([null, ""])),
            (6009, serde_json::json!(["99.99", "12345"])),
            (
                6013,
                serde_json::json!(["", "", "", "", "", "", "540 Tokyo Standard Time"]),
            ),
            (6013, serde_json::json!(["", "", "", "", "", "", null])),
            (6013, serde_json::json!(["", "", "", "", "", "", ""])),
            (6013, serde_json::json!(["", "", "", "", "", "", "540 "])),
        ] {
            let record = serde_json::json!({"Event": {
                "System": {"Computer":"HOST", "Channel":"System", "EventID":id},
                "EventData": {"Data":data}
            }});
            countup_event_by_computer(&record, &alias, &mut timeline);
        }
        let stats = &timeline.stats.stats_computer["HOST"];
        assert_eq!(stats.0, "Version: 99.99 Build: 12345");
        assert_eq!(stats.2, "Tokyo Standard Time");
        assert_eq!(stats.4, 6);
    }
}
