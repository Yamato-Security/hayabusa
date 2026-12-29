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

//! Verify search output formats and JSONL record framing across input files.
mod common;

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn search_command(input: &Path) -> (tempfile::TempDir, Command) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let (temp, binary) = common::isolated_package();
    for profile in ["config/default_profile.yaml", "config/profiles.yaml"] {
        fs::copy(root.join(profile), binary.parent().unwrap().join(profile)).unwrap();
    }
    let mut command = Command::new(binary);
    command
        .current_dir(temp.path())
        .args(["search", "-q", "-K"])
        .args(["--threads", "2", "-c"])
        .arg(root.join("rules/config"))
        .arg(if input.is_dir() { "-d" } else { "-f" })
        .arg(input);
    (temp, command)
}

fn search(input: &Path, output: &Path, args: &[&str]) -> Output {
    let (_temp, mut command) = search_command(input);
    command
        .args(["-Q", "-r", ".*", "-o"])
        .arg(output)
        .args(args)
        .output()
        .unwrap()
}

fn search_jsonl(input: &Path, output: &Path, args: &[&str], count: usize) -> Vec<Value> {
    let result = search(input, output, args);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let data = fs::read_to_string(output).unwrap();
    let records: Vec<Value> = data
        .lines()
        .map(|line| serde_json::from_str(line).expect("each line must be a JSON object"))
        .collect();
    assert_eq!(records.len(), count);
    assert!(records.iter().all(Value::is_object));
    assert_eq!(data.ends_with('\n'), count != 0);
    records
}

#[test]
fn search_jsonl_records() {
    let input = Path::new(env!("CARGO_MANIFEST_DIR")).join("test_files/vhdx/Security.evtx");
    let temp = tempfile::tempdir().unwrap();
    for (name, args, count) in [
        ("unsorted.jsonl", &["-L"][..], 4),
        ("sorted.jsonl", &["-L", "--sort"][..], 4),
        ("empty.jsonl", &["-L", "-F", "EventID:999999"][..], 0),
    ] {
        search_jsonl(&input, &temp.path().join(name), args, count);
    }
}

#[test]
fn search_jsonl_across_input_files() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("test_files/vhdx/Security.evtx");
    let temp = tempfile::tempdir().unwrap();
    let inputs = temp.path().join("inputs");
    fs::create_dir(&inputs).unwrap();
    for name in ["a.evtx", "b.evtx"] {
        fs::copy(&fixture, inputs.join(name)).unwrap();
    }
    let output = temp.path().join("out.jsonl");
    let records = search_jsonl(&inputs, &output, &["-L", "-F", "EventID:4698"], 2);
    for (record, name) in records.iter().zip(["a.evtx", "b.evtx"]) {
        assert_eq!(record["Record ID"], 352964);
        let file = Path::new(record["EvtxFile"].as_str().unwrap());
        assert_eq!(file.file_name().unwrap(), name);
    }
}

#[test]
fn search_rejects_tab_separated_json_before_clobbering_output() {
    let input = Path::new(env!("CARGO_MANIFEST_DIR")).join("test_files/vhdx/Security.evtx");
    let temp = tempfile::tempdir().unwrap();
    let output = temp.path().join("existing.txt");
    fs::write(&output, "keep this export").unwrap();

    for (short, long) in [("-J", "--json-output"), ("-L", "--jsonl-output")] {
        for args in [["-C", "-S", short], ["--clobber", long, "--tab-separator"]] {
            let result = search(&input, &output, &args);
            let error = String::from_utf8_lossy(&result.stderr);
            assert_eq!(result.status.code(), Some(2), "{args:?}: {error}");
            assert!(
                error.contains("--tab-separator") && error.contains(long),
                "{error}"
            );
            assert_eq!(fs::read_to_string(&output).unwrap(), "keep this export");
        }
    }
}

#[test]
fn search_csv_still_separates_fields_with_tabs() {
    let input = Path::new(env!("CARGO_MANIFEST_DIR")).join("test_files/vhdx/Security.evtx");
    let temp = tempfile::tempdir().unwrap();
    let output = temp.path().join("results.csv");
    let result = search(&input, &output, &["-S", "-F", "TokenElevationType: %%1937"]);
    assert!(result.status.success(), "{result:?}");
    let mut csv = csv::Reader::from_path(output).unwrap();
    let fields = csv
        .headers()
        .unwrap()
        .iter()
        .position(|name| name == "AllFieldInfo")
        .unwrap();
    let first = csv.records().next().unwrap().unwrap();
    assert!(first[fields].contains("TokenElevationType: ELEVATED_TOKEN"));
    assert!(first[fields].contains('\t'));
    assert!(!first[fields].contains(" ¦ "));
}

#[test]
fn search_maps_output_after_matching_raw_keyword_and_filter() {
    let input = Path::new(env!("CARGO_MANIFEST_DIR")).join("test_files/vhdx/Security.evtx");
    let (_temp, mut command) = search_command(&input);
    let result = command
        .args(["-Q", "-k", "%%1937", "-F", "TokenElevationType: %%1937"])
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    let stdout = String::from_utf8(result.stdout).unwrap();
    assert!(stdout.contains("ELEVATED_TOKEN"));
    assert!(!stdout.contains("%%1937"));
}

#[test]
fn search_field_mapping_is_optional_and_independent_of_abbreviations() {
    let input = Path::new(env!("CARGO_MANIFEST_DIR")).join("test_files/vhdx/Security.evtx");
    let temp = tempfile::tempdir().unwrap();
    let mut args = vec!["-L", "--sort", "-F", "TokenElevationType: %%1937"];
    let mapped = search_jsonl(&input, &temp.path().join("mapped.jsonl"), &args, 1);
    let fields = &mapped[0]["AllFieldInfo"];
    assert_eq!(fields["TokenElevationType"], "ELEVATED_TOKEN");
    assert_eq!(fields["PID"], 5556);

    args.push("--no-field-data-mapping");
    let raw = search_jsonl(&input, &temp.path().join("raw.jsonl"), &args, 1);
    assert_eq!(raw[0]["Record ID"], mapped[0]["Record ID"]);
    assert_eq!(raw[0]["AllFieldInfo"]["TokenElevationType"], "%%1937");
    assert_eq!(raw[0]["AllFieldInfo"]["PID"], "0x15b4");

    let json = temp.path().join("unabbreviated.json");
    let result = search(
        &input,
        &json,
        &["-J", "-b", "-F", "TokenElevationType: %%1937"],
    );
    assert!(result.status.success(), "{result:?}");
    let record: Value = serde_json::from_slice(&fs::read(json).unwrap()).unwrap();
    assert_eq!(record["AllFieldInfo"]["NewProcessId"], 5556);
    assert_eq!(
        record["AllFieldInfo"]["TokenElevationType"],
        "ELEVATED_TOKEN"
    );
}

#[test]
fn pretty_json_separates_records_across_input_files() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("test_files/vhdx/Security.evtx");
    let temp = tempfile::tempdir().unwrap();
    for name in ["a.evtx", "b.evtx"] {
        fs::copy(&fixture, temp.path().join(name)).unwrap();
    }
    let output = temp.path().join("results.json");
    let result = search(temp.path(), &output, &["-J", "-F", "EventID:4698"]);
    assert!(result.status.success(), "{result:?}");
    let data = fs::read_to_string(output).unwrap();
    assert_eq!(data.matches("\n}\n{\n").count(), 1);
    let rows = serde_json::Deserializer::from_str(&data)
        .into_iter::<Value>()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert_ne!(rows[0]["EvtxFile"], rows[1]["EvtxFile"]);
}

#[test]
fn search_open_failure_identifies_the_destination() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("test_files/vhdx/Security.evtx");
    let temp = tempfile::tempdir().unwrap();
    let output = temp.path().join("missing").join("results.csv");
    let result = search(&fixture, &output, &[]);
    assert_eq!(result.status.code(), Some(1));
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(error.contains(output.to_str().unwrap()), "{error}");
    assert!(!String::from_utf8_lossy(&result.stdout).contains("Saved results"));
}

// Even a single small record fails on /dev/full, but only when the buffers drain.
// Exercise the CLI paths that write during scanning and those that write after sorting.
#[cfg(target_os = "linux")]
#[test]
fn full_destination_never_reports_success() {
    use std::os::unix::fs::FileTypeExt;

    let full = Path::new("/dev/full");
    if !full
        .metadata()
        .is_ok_and(|m| m.file_type().is_char_device())
    {
        return;
    }
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("test_files/vhdx/Security.evtx");
    for args in [
        &["-k", "Security"][..],
        &["-r", ".*", "-J"],
        &["-k", "Security", "-L"],
        &["-r", ".*", "--sort"],
        &["-k", "Security", "-J", "--sort"],
        &["-r", ".*", "-L", "--sort"],
    ] {
        let (_temp, mut command) = search_command(&fixture);
        let result = command
            .args(args)
            .args(["-C", "-o"])
            .arg(full)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&result.stdout);
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.code(), Some(1), "{args:?} {stdout} {stderr}");
        assert!(stderr.contains("/dev/full"), "{stderr}");
        assert!(stderr.contains("os error 28"), "{stderr}");
        assert!(stderr.contains("incomplete"), "{stderr}");
        assert!(!stdout.contains("Saved results"), "{stdout}");
        assert!(!stdout.contains("Total findings"), "{stdout}");
    }
}

#[test]
fn search_only_replaces_existing_output_with_clobber() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("test_files/vhdx/Security.evtx");
    let temp = tempfile::tempdir().unwrap();
    let output = temp.path().join("results.jsonl");
    fs::write(&output, "keep this export").unwrap();

    let refused = search(&fixture, &output, &["-L"]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&refused.stdout).contains("Saved results"));
    assert_eq!(fs::read_to_string(&output).unwrap(), "keep this export");

    search_jsonl(&fixture, &output, &["-L", "--clobber"], 4);
    search_jsonl(&fixture, &output, &["-L", "-C", "-F", "EventID:999999"], 0);
}

#[test]
fn search_keeps_complete_records_and_logs_a_truncated_last_record() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("test_files/vhdx/Security.evtx");
    let data = fs::read(fixture).unwrap();
    // Leave all three complete records plus the beginning of the fourth in a short chunk.
    let last = 4096 + u32::from_le_bytes(data[4096 + 44..4096 + 48].try_into().unwrap()) as usize;
    assert_eq!(&data[last..last + 4], b"**\0\0");
    let temp = tempfile::tempdir().unwrap();
    let input = temp.path().join("short.evtx");
    fs::write(&input, &data[..last + 56]).unwrap();
    let output = temp.path().join("short.csv");
    let (package, mut command) = search_command(&input);
    let run = command
        .args(["-r", ".*", "-o"])
        .arg(&output)
        .output()
        .unwrap();
    assert!(run.status.success(), "{run:?}");
    let mut csv = csv::Reader::from_path(output).unwrap();
    let ids: Vec<_> = csv
        .deserialize::<std::collections::HashMap<String, String>>()
        .map(|row| row.unwrap()["Record ID"].clone())
        .collect();
    assert_eq!(ids, ["352963", "352964", "352965"]);
    let logs: Vec<_> = fs::read_dir(package.path().join("logs"))
        .unwrap()
        .map(|entry| fs::read_to_string(entry.unwrap().path()).unwrap())
        .collect();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].matches("chunk offset 8512").count(), 1);
}
