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

//! Verify search JSONL record framing, including across input files.
mod common;

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;

fn search_jsonl(input: &Path, output: &Path, args: &[&str], count: usize) -> Vec<Value> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let (temp, binary) = common::isolated_package();
    for profile in ["config/default_profile.yaml", "config/profiles.yaml"] {
        fs::copy(root.join(profile), binary.parent().unwrap().join(profile)).unwrap();
    }
    let result = Command::new(binary)
        .current_dir(temp.path())
        .args(["search", "-r", ".*", "-L", "-q", "-K", "-Q"])
        .args(["--threads", "2", "-c"])
        .arg(root.join("rules/config"))
        .arg(if input.is_dir() { "-d" } else { "-f" })
        .arg(input)
        .arg("-o")
        .arg(output)
        .args(args)
        .output()
        .unwrap();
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
        ("unsorted.jsonl", &[][..], 4),
        ("sorted.jsonl", &["--sort"][..], 4),
        ("empty.jsonl", &["-F", "EventID:999999"][..], 0),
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
    let records = search_jsonl(&inputs, &output, &["-F", "EventID:4698"], 2);
    for (record, name) in records.iter().zip(["a.evtx", "b.evtx"]) {
        assert_eq!(record["Record ID"], 352964);
        let file = Path::new(record["EvtxFile"].as_str().unwrap());
        assert_eq!(file.file_name().unwrap(), name);
    }
}
