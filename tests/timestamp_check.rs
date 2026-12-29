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

//! Exercise the record parser, profile loader and timeline writers together.
mod common;

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;

fn timeline(binary: &Path, evtx: &Path, out: &Path) -> Command {
    let mut cmd = Command::new(binary);
    cmd.current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "dfir-timeline",
            "-w",
            "-K",
            "-q",
            "-Q",
            "-A",
            "-a",
            "-O",
            "--threads",
            "1",
        ])
        .args(["-r", "test_files/vhdx/events.yml", "-f"])
        .arg(evtx)
        .arg("-o")
        .arg(out);
    cmd
}

fn read_json(cmd: &mut Command, out: &Path) -> Value {
    let result = cmd.output().unwrap();
    assert!(
        result.status.success(),
        "{cmd:?}\n{}",
        String::from_utf8_lossy(&result.stderr)
    );
    serde_json::from_slice(&fs::read(out).unwrap()).unwrap()
}

#[test]
fn timestamp_check_uses_original_ticks_and_preserves_the_event_fields() {
    let dir = tempfile::tempdir().unwrap();
    let binary = Path::new(env!("CARGO_BIN_EXE_hayabusa"));
    let input = dir.path().join("times.evtx");
    let mut data = fs::read("test_files/vhdx/Security.evtx").unwrap();
    // Security 4698 is the second record in the public fixture. Only modify
    // the in-memory copy. Validate the offsets against its signature and FILETIME.
    const HEADER: usize = 7640 + 16;
    const BODY: usize = 7768;
    const EVENT: u64 = 132_634_854_005_894_609;
    assert_eq!(&data[HEADER - 16..HEADER - 12], b"\x2a\x2a\0\0");
    assert_eq!(data[BODY..BODY + 8], EVENT.to_le_bytes());
    fs::write(&input, &data).unwrap();
    let base = dir.path().join("normal.jsonl");
    let plain = read_json(timeline(binary, &input, &base).args(["-t", "jsonl"]), &base);
    assert_eq!(plain["EventID"], 4698);
    for key in ["TimestampMatch", "HeaderTimestamp", "TimestampGap"] {
        assert!(plain.get(key).is_none());
    }
    for (name, header, event, flag, gap) in [
        ("under", EVENT + 9_999_999, EVENT, "Y", None),
        ("exact", EVENT + 10_000_000, EVENT, "N", Some("1s")),
        ("earlier", EVENT - 10_000_001, EVENT, "N", Some("-2s")),
        ("no_header", 0, EVENT, "-", Some("-")),
        ("no_body", EVENT, 0, "-", Some("-")),
        ("first_tick", 1, 1, "Y", None),
        ("last_tick", i64::MAX as u64, i64::MAX as u64, "Y", None),
        ("invalid_header", 1 << 63, EVENT, "-", Some("-")),
        ("invalid_body", EVENT, 1 << 63, "-", Some("-")),
        ("invalid_both", u64::MAX, u64::MAX, "-", Some("-")),
    ] {
        data[HEADER..HEADER + 8].copy_from_slice(&header.to_le_bytes());
        data[BODY..BODY + 8].copy_from_slice(&event.to_le_bytes());
        fs::write(&input, &data).unwrap();
        // Changing the event time can change the normal Timestamp. Compare with
        // the same input without -y, including when SystemTime is invalid.
        let expected = if event == EVENT {
            plain.clone()
        } else {
            let out = dir.path().join(format!("{name}-plain.jsonl"));
            read_json(timeline(binary, &input, &out).args(["-t", "jsonl"]), &out)
        };
        for format in ["json", "jsonl"] {
            let out = dir.path().join(format!("{name}.{format}"));
            let row = read_json(
                timeline(binary, &input, &out).args(["-t", format, "-y"]),
                &out,
            );
            assert_eq!(row["TimestampMatch"], flag, "{name}");
            assert_eq!(row.get("TimestampGap").map(|v| v.as_str().unwrap()), gap);
            match flag {
                "Y" => assert!(row.get("HeaderTimestamp").is_none()),
                "-" => assert_eq!(row["HeaderTimestamp"], "-"),
                _ if name == "exact" => {
                    assert_eq!(row["HeaderTimestamp"], "2021-04-21T13:30:01.589460900Z")
                }
                _ => assert_eq!(row["HeaderTimestamp"], "2021-04-21T13:29:59.589460800Z"),
            }
            for (key, value) in expected.as_object().unwrap() {
                assert_eq!(&row[key], value, "{name}: {key}");
            }
        }
    }

    // A missing SystemTime is distinct from a present zero FILETIME. Hide the
    // attribute name in a copy of the template and keep the original times.
    let mut missing = fs::read("test_files/vhdx/Security.evtx").unwrap();
    let key = b"S\0y\0s\0t\0e\0m\0T\0i\0m\0e\0";
    let pos = missing.windows(key.len()).position(|w| w == key).unwrap();
    missing[pos] = b'X';
    fs::write(&input, missing).unwrap();
    let out = dir.path().join("missing.jsonl");
    let row = read_json(
        timeline(binary, &input, &out).args(["-t", "jsonl", "-y"]),
        &out,
    );
    for key in ["TimestampMatch", "HeaderTimestamp", "TimestampGap"] {
        assert_eq!(row[key], "-");
    }
}

/// The public Security fixture with the chunk header describing only the first record, as
/// after Windows reuses a chunk buffer. Security 4698, the second record, is then left in the
/// chunk slack.
fn security_4698_in_slack() -> Vec<u8> {
    let mut data = fs::read("test_files/vhdx/Security.evtx").unwrap();
    const CHUNK: usize = 4096;
    const SECOND: usize = 0xdd8;
    assert_eq!(&data[CHUNK + SECOND..CHUNK + SECOND + 4], b"\x2a\x2a\0\0");
    // Last record number and ID, last record offset and free space offset.
    data[CHUNK + 16..CHUNK + 24].copy_from_slice(&1u64.to_le_bytes());
    data[CHUNK + 32..CHUNK + 40].copy_from_slice(&1u64.to_le_bytes());
    data[CHUNK + 44..CHUNK + 48].copy_from_slice(&0x200u32.to_le_bytes());
    data[CHUNK + 48..CHUNK + 52].copy_from_slice(&(SECOND as u32).to_le_bytes());
    data
}

#[test]
fn recover_records_flags_a_record_in_chunk_slack() {
    let dir = tempfile::tempdir().unwrap();
    let binary = Path::new(env!("CARGO_BIN_EXE_hayabusa"));
    let input = dir.path().join("slack.evtx");
    fs::write(&input, security_4698_in_slack()).unwrap();

    let live = dir.path().join("live.jsonl");
    let result = timeline(binary, &input, &live)
        .args(["-t", "jsonl"])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    assert!(
        fs::read_to_string(&live)
            .unwrap_or_default()
            .trim()
            .is_empty()
    );

    let recovered = dir.path().join("recovered.jsonl");
    let row = read_json(
        timeline(binary, &input, &recovered).args(["-t", "jsonl", "-x"]),
        &recovered,
    );
    assert_eq!(row["EventID"], 4698);
    assert_eq!(row["RecoveredRecord"], "Y");
}

#[test]
fn remove_duplicates_keeps_a_live_record_over_a_recovered_copy() {
    let dir = tempfile::tempdir().unwrap();
    let binary = Path::new(env!("CARGO_BIN_EXE_hayabusa"));
    // a.evtx has Security 4698 in its chunk slack and b.evtx still holds it as a live record.
    let logs = dir.path().join("logs");
    fs::create_dir(&logs).unwrap();
    fs::write(logs.join("a.evtx"), security_4698_in_slack()).unwrap();
    fs::copy("test_files/vhdx/Security.evtx", logs.join("b.evtx")).unwrap();
    for (name, extra, expected) in [
        ("both", &["-x"][..], &["", "Y"][..]),
        ("live", &["-x", "-s", "-X"], &[""]),
    ] {
        let out = dir.path().join(format!("{name}.jsonl"));
        let result = Command::new(binary)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args(["dfir-timeline", "-w", "-K", "-q", "-Q", "-O", "-t", "jsonl"])
            .args(["--threads", "1", "-r", "test_files/vhdx/events.yml", "-d"])
            .arg(&logs)
            .arg("-o")
            .arg(&out)
            .args(extra)
            .output()
            .unwrap();
        assert!(result.status.success(), "{name}: {result:?}");
        let mut flags: Vec<String> = fs::read_to_string(&out)
            .unwrap()
            .lines()
            .map(|line| {
                let row: Value = serde_json::from_str(line).unwrap();
                assert_eq!(row["EventID"], 4698, "{name}");
                row["RecoveredRecord"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string()
            })
            .collect();
        flags.sort();
        assert_eq!(flags, expected, "{name}");
    }
}

#[test]
fn comparison_columns_respect_custom_names_and_reject_collisions() {
    let (dir, binary) = common::isolated_package();
    let profiles = binary.parent().unwrap().join("config/profiles.yaml");
    let input = Path::new("test_files/vhdx/Security.evtx");
    fs::write(&profiles, "renamed:\n    Header: '%HeaderTimestamp%'\n").unwrap();
    let out = dir.path().join("renamed.jsonl");
    let row = read_json(
        timeline(&binary, input, &out).args(["-t", "jsonl", "-p", "renamed"]),
        &out,
    );
    assert_eq!(
        row,
        serde_json::json!({"Header":"2021-04-21T13:30:03.012767700Z"})
    );
    let csv = dir.path().join("renamed.csv");
    let result = timeline(&binary, input, &csv)
        .args(["--timestamp-check", "-p", "renamed"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let mut reader = csv::Reader::from_path(csv).unwrap();
    assert!(
        reader
            .headers()
            .unwrap()
            .iter()
            .eq(["Header", "TimestampMatch", "TimestampGap"])
    );
    assert!(reader.records().next().unwrap().unwrap().iter().eq([
        "2021-04-21T13:30:03.012767700Z",
        "N",
        "3s"
    ]));
    for key in [
        "TimestampMatch",
        "HeaderTimestamp",
        "TimestampGap",
        " HeaderTimestamp ",
    ] {
        fs::write(&profiles, format!("conflict:\n    '{key}': '%RecordID%'\n")).unwrap();
        let out = dir.path().join("collision.csv");
        let result = timeline(&binary, input, &out)
            .args(["-y", "-p", "conflict"])
            .output()
            .unwrap();
        let message = String::from_utf8_lossy(&result.stderr);
        assert!(!result.status.success() && !out.exists(), "{key}");
        assert!(
            message.contains(key.trim()) && message.contains("--timestamp-check"),
            "{message}"
        );
    }
}
