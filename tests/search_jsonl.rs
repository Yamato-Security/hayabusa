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

fn search(input: &Path, output: &Path, args: &[&str]) -> Output {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let (temp, binary) = common::isolated_package();
    for profile in ["config/default_profile.yaml", "config/profiles.yaml"] {
        fs::copy(root.join(profile), binary.parent().unwrap().join(profile)).unwrap();
    }
    Command::new(binary)
        .current_dir(temp.path())
        .args(["search", "-r", ".*", "-q", "-K", "-Q"])
        .args(["--threads", "2", "-c"])
        .arg(root.join("rules/config"))
        .arg(if input.is_dir() { "-d" } else { "-f" })
        .arg(input)
        .arg("-o")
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
    let result = search(&input, &output, &["-S"]);
    assert!(result.status.success(), "{result:?}");
    let mut csv = csv::Reader::from_path(output).unwrap();
    let fields = csv
        .headers()
        .unwrap()
        .iter()
        .position(|name| name == "AllFieldInfo")
        .unwrap();
    let first = csv.records().next().unwrap().unwrap();
    assert!(first[fields].contains('\t'));
    assert!(!first[fields].contains(" ¦ "));
}
