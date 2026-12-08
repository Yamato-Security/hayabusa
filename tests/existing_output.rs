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

//! Verify the process status when an output is rejected before a scan starts.
mod common;

use std::fs;
use std::path::Path;
use std::process::Command;

const SENTINEL: &[u8] = b"preserved output\n";

fn assert_collision(args: &[&str], existing: &[&str], diagnostics: &[&str]) {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"));
    let (temp, binary) = common::isolated_package();
    let package = binary.parent().unwrap();
    for profile in ["config/default_profile.yaml", "config/profiles.yaml"] {
        fs::copy(source.join(profile), package.join(profile)).unwrap();
    }
    fs::create_dir(package.join("rules")).unwrap();
    fs::copy(
        source.join("test_files/rules/yaml/1.yml"),
        package.join("rules/1.yml"),
    )
    .unwrap();

    let cwd = temp.path().join("working-directory");
    fs::create_dir(&cwd).unwrap();
    for name in existing {
        fs::write(cwd.join(name), SENTINEL).unwrap();
    }

    let output = Command::new(binary)
        .current_dir(&cwd)
        .args(args)
        .args(["-q", "-K", "--threads", "2", "-c"])
        .arg(source.join("rules/config"))
        .arg("-f")
        .arg(source.join("test_files/vhdx/Security.evtx"))
        .output()
        .unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("[ERROR]"), "{stderr}");
    for diagnostic in diagnostics {
        assert!(stderr.contains(diagnostic), "{stderr}");
    }
    for name in existing {
        assert_eq!(fs::read(cwd.join(name)).unwrap(), SENTINEL, "{name}");
    }
    assert_eq!(fs::read_dir(&cwd).unwrap().count(), existing.len());
    assert_eq!(output.status.code(), Some(1), "{stderr}");
}

#[test]
fn rejects_existing_timeline_html_report() {
    assert_collision(
        &["dfir-timeline", "-w", "-o", "out.csv", "-H", "report.html"],
        &["report.html"],
        &["The file report.html already exists."],
    );
}

#[test]
fn rejects_existing_timeline_output() {
    assert_collision(
        &["dfir-timeline", "-w", "-o", "out.csv", "-H", "report.html"],
        &["out.csv"],
        &["The file out.csv already exists."],
    );
}

#[test]
fn rejects_existing_logon_summary_output() {
    assert_collision(
        &["logon-summary", "-o", "summary"],
        &["summary-failed.csv"],
        &["The files with a base name of summary already exist."],
    );
}

#[test]
fn rejects_existing_search_output() {
    assert_collision(
        &["search", "-r", ".*", "-o", "out.csv"],
        &["out.csv"],
        &["The file out.csv already exists."],
    );
}

#[test]
fn rejects_existing_pivot_outputs() {
    assert_collision(
        &["pivot-keywords-list", "-w", "-o", "pivot"],
        &["pivot-Processes.txt", "pivot-Users.txt"],
        &[
            "The file pivot-Processes.txt already exists.",
            "The file pivot-Users.txt already exists.",
        ],
    );
}
