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

//! Check the generated report against a real public EVTX fixture.
mod common;

use std::{fs, path::Path, process::Command};

#[test]
fn report_keeps_rule_labels_literal_and_links_back_to_the_scanned_rule() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"));
    let (temp, binary) = common::isolated_package();
    let config = binary.parent().unwrap().join("config");
    for name in ["default_profile.yaml", "profiles.yaml"] {
        fs::copy(source.join("config").join(name), config.join(name)).unwrap();
    }
    let cwd = temp.path();
    let output = cwd.join("reports");
    fs::create_dir(&output).unwrap();
    // Linux accepts report paths containing arbitrary non-NUL bytes.
    #[cfg(target_os = "linux")]
    let report = {
        use std::os::unix::ffi::OsStrExt;
        output.join(std::ffi::OsStr::from_bytes(b"results-\xff.html"))
    };
    #[cfg(not(target_os = "linux"))]
    let report = output.join("results.html");
    let rules = cwd.join("Review rules");
    fs::create_dir(&rules).unwrap();
    let rule = rules.join("日本語 (one &copy; #1%.yml");
    let original = fs::read_to_string(source.join("test_files/vhdx/events.yml")).unwrap();
    fs::write(
        &rule,
        format!("{original}\nruletype: 'Review <branch> & *QA*'\n"),
    )
    .unwrap();
    let result = Command::new(binary)
        .current_dir(cwd)
        .args(["dfir-timeline", "-w", "-q", "-K", "--threads", "2", "-f"])
        .arg(source.join("test_files/vhdx/Security.evtx"))
        .arg("-c")
        .arg(source.join("rules/config"))
        .args(["-r", "Review rules", "--exclude-tag", "QA & review", "-H"])
        .arg(&report)
        .args(["-o", "reports/events.csv"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let html = fs::read_to_string(&report).unwrap();
    assert!(html.contains("<li>Review &lt;branch&gt; &amp; *QA* rules: 1</li>"));
    assert!(html.contains("<li>Excluded tags: QA &amp; review</li>"));
    let link = html
        .lines()
        .find(|line| line.contains(">VHDX Fixture Scheduled Task Creation</a>"))
        .unwrap();
    let href = link
        .split_once("href=\"")
        .unwrap()
        .1
        .split_once('"')
        .unwrap()
        .0;
    let target = url::Url::parse(href).unwrap().to_file_path().unwrap();
    assert_eq!(
        fs::canonicalize(target).unwrap(),
        fs::canonicalize(rule).unwrap()
    );
}

#[test]
fn unwritable_report_exits_non_zero_and_keeps_the_timeline() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"));
    let (temp, binary) = common::isolated_package();
    let config = binary.parent().unwrap().join("config");
    for name in ["default_profile.yaml", "profiles.yaml"] {
        fs::copy(source.join("config").join(name), config.join(name)).unwrap();
    }
    let cwd = temp.path();
    // An existing folder cannot be opened as the report file, even with --clobber.
    fs::create_dir(cwd.join("report-folder")).unwrap();
    let result = Command::new(binary)
        .current_dir(cwd)
        .args([
            "dfir-timeline",
            "-w",
            "-q",
            "-K",
            "-C",
            "--threads",
            "2",
            "-f",
        ])
        .arg(source.join("test_files/vhdx/Security.evtx"))
        .arg("-c")
        .arg(source.join("rules/config"))
        .arg("-r")
        .arg(source.join("test_files/vhdx/events.yml"))
        .args(["-H", "report-folder", "-o", "events.csv"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&result.stderr);
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert_eq!(result.status.code(), Some(1), "{stdout}\n{stderr}");
    assert!(
        stderr.contains("Failed to write HTML report")
            || stdout.contains("Failed to write HTML report"),
        "{stdout}\n{stderr}"
    );
    assert!(!stdout.contains("HTML report: "), "{stdout}");
    assert!(
        fs::read_to_string(cwd.join("events.csv"))
            .unwrap()
            .contains("VHDX Fixture Scheduled Task Creation")
    );
}

#[test]
fn report_cannot_overwrite_its_timeline() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"));
    let (temp, binary) = common::isolated_package();
    let config = binary.parent().unwrap().join("config");
    for name in ["default_profile.yaml", "profiles.yaml"] {
        fs::copy(source.join("config").join(name), config.join(name)).unwrap();
    }
    let timeline = temp.path().join("result.csv");
    let alias = temp.path().join("report.html");
    for (report, clobber) in [(&timeline, false), (&alias, true)] {
        if clobber {
            fs::write(&timeline, b"existing timeline").unwrap();
            fs::hard_link(&timeline, report).unwrap();
        }
        let mut command = Command::new(&binary);
        if clobber {
            command.args(["dfir-timeline", "-C"]);
        } else {
            command.arg("dfir-timeline");
        }
        let result = command
            .current_dir(temp.path())
            .args(["-w", "-q", "-K", "-f"])
            .arg(source.join("test_files/vhdx/Security.evtx"))
            .arg("-c")
            .arg(source.join("rules/config"))
            .arg("-r")
            .arg(source.join("test_files/vhdx/events.yml"))
            .arg("-H")
            .arg(report)
            .arg("-o")
            .arg(&timeline)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&result.stderr).contains("must use different files"));
        if clobber {
            assert_eq!(fs::read(&timeline).unwrap(), b"existing timeline");
        } else {
            assert!(!timeline.exists());
        }
    }
}
