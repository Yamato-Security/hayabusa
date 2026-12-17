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

//! Exercise the actual command line, loader and matching on the same Security records.
mod common;

use std::{fs, path::Path, process::Command};

#[test]
fn timeline_and_pivot_require_opt_in_for_sacl_dependent_sigma_rules() {
    let (temp, binary) = common::isolated_package();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let package = binary.parent().unwrap();
    for name in ["default_profile.yaml", "profiles.yaml"] {
        fs::copy(
            root.join("config").join(name),
            package.join("config").join(name),
        )
        .unwrap();
    }
    let rules = package.join("rules");
    fs::create_dir(&rules).unwrap();
    for (i, (name, selector)) in [
        ("Registry", "EventID: 4657"),
        ("File", "EventID: 4663, ObjectType: File"),
        ("Process", "EventID: 4663, ObjectType: Process"),
    ]
    .into_iter()
    .enumerate()
    {
        fs::write(
            rules.join(format!("{name}.yml")),
            format!(
                r#"title: {name} fixture
id: f47efc86-6df8-463b-9bd4-683d848db06{i}
ruletype: Sigma
status: test
level: high
author: Yamato Security
date: 2026-12-17
logsource: {{product: windows, service: security}}
detection:
    selection: {{Channel: Security, {selector}}}
    condition: selection
"#
            ),
        )
        .unwrap();
    }
    let cwd = temp.path();
    fs::write(
        cwd.join("events.jsonl"),
        r#"{"@timestamp":"2026-12-17T00:00:01.000Z","Hostname":"host","Channel":"Security","EventID":4657,"Level":4,"SubjectUserName":"registry-user"}
{"@timestamp":"2026-12-17T00:00:02.000Z","Hostname":"host","Channel":"Security","EventID":4663,"Level":4,"SubjectUserName":"file-user","ObjectType":"File"}
{"@timestamp":"2026-12-17T00:00:03.000Z","Hostname":"host","Channel":"Security","EventID":4663,"Level":4,"SubjectUserName":"process-user","ObjectType":"Process"}
"#,
    )
    .unwrap();

    let scan = |command: &str| {
        let mut cmd = Command::new(&binary);
        cmd.current_dir(cwd)
            .args([
                command,
                "-w",
                "-J",
                "-f",
                "events.jsonl",
                "-K",
                "-q",
                "-Q",
                "--threads",
                "1",
                "-c",
            ])
            .arg(root.join("rules/config"));
        cmd
    };

    // Selecting only a SACL-dependent rule should explain how to enable it.
    let filtered = scan("dfir-timeline")
        .arg("-r")
        .arg(rules.join("Registry.yml"))
        .output()
        .unwrap();
    assert!(!filtered.status.success());
    let output = format!(
        "{}\n{}",
        String::from_utf8_lossy(&filtered.stdout),
        String::from_utf8_lossy(&filtered.stderr)
    );
    let output = console::strip_ansi_codes(&output);
    assert!(
        output.contains("SACL rules: 1 (Disabled, enable with -w -L)"),
        "{output}"
    );
    assert!(
        output.contains("No rules were loaded. Check your rule filters"),
        "{output}"
    );

    for (command, flag) in [
        ("dfir-timeline", "--enable-sacl-rules"),
        ("pivot-keywords-list", "-L"),
    ] {
        for enabled in [false, true] {
            let mut cmd = scan(command);
            if enabled {
                cmd.arg(flag);
            }
            let timeline = command == "dfir-timeline";
            if timeline {
                cmd.args(["-C", "-o", "out.csv", "-H", "report.html"]);
            }
            let out = cmd.output().unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stdout = console::strip_ansi_codes(&stdout);
            assert!(
                out.status.success(),
                "{stdout}\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let message = "SACL rules: 2";
            assert!(stdout.contains(message), "{stdout}");
            assert_eq!(stdout.contains("Disabled, enable with -w -L"), !enabled);
            if timeline {
                let html = fs::read_to_string(cwd.join("report.html")).unwrap();
                assert!(html.contains(message));
                assert_eq!(html.contains("Disabled, enable with -w -L"), !enabled);
                let csv = fs::read_to_string(cwd.join("out.csv")).unwrap();
                assert!(csv.contains("Process fixture"), "{csv}");
                assert_eq!(csv.contains("Registry fixture"), enabled);
                assert_eq!(csv.contains("File fixture"), enabled);
            } else {
                assert!(stdout.contains("process-user"), "{stdout}");
                assert_eq!(stdout.contains("registry-user"), enabled);
                assert_eq!(stdout.contains("file-user"), enabled);
            }
        }
    }
}
