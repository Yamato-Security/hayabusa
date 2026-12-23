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

//! Exercise the binary with real OS pipes on both Windows and Unix.
mod common;

use std::fs;
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const ROOT: &str = env!("CARGO_MANIFEST_DIR");

fn package() -> (tempfile::TempDir, PathBuf) {
    let (temp, binary) = common::isolated_package();
    let dir = binary.parent().unwrap();
    for profile in ["config/default_profile.yaml", "config/profiles.yaml"] {
        fs::copy(Path::new(ROOT).join(profile), dir.join(profile)).unwrap();
    }
    fs::create_dir(dir.join("rules")).unwrap();
    fs::copy(
        Path::new(ROOT).join("test_files/vhdx/events.yml"),
        dir.join("rules/events.yml"),
    )
    .unwrap();
    (temp, binary)
}

fn command(binary: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(binary);
    cmd.current_dir(binary.parent().unwrap())
        .args(args)
        .arg("-q");
    cmd
}

fn scan(binary: &Path, args: &[&str]) -> Command {
    let mut cmd = command(binary, args);
    cmd.args(["-K", "-Q", "-c"])
        .arg(Path::new(ROOT).join("rules/config"));
    if matches!(args[0], "dfir-timeline" | "pivot-keywords-list") {
        cmd.arg("-w");
    }
    cmd
}

// Closing the reader before spawn is deterministic even for short commands
// that would otherwise have finished by the time head exits.
fn closed_stdout(cmd: &mut Command) -> Output {
    let (reader, writer) = io::pipe().unwrap();
    drop(reader);
    cmd.stdout(writer).output().unwrap()
}

fn assert_quiet_success(output: Output) {
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
}

#[test]
fn closed_stdout_is_a_normal_stop_for_listings_and_scans() {
    let (_temp, binary) = package();
    for args in [&[][..], &["search", "-h"]] {
        let mut help = Command::new(&binary);
        help.current_dir(binary.parent().unwrap()).args(args);
        assert_quiet_success(closed_stdout(&mut help));
    }
    for name in ["list-profiles", "list-contributors"] {
        assert_quiet_success(closed_stdout(&mut command(&binary, &[name])));
    }
    for args in [
        &["search", "-r", ".*"][..],
        &["search", "-r", ".*", "-s"],
        &["dfir-timeline"],
        &["dfir-timeline", "-s", "-T", "-t", "json"],
        &["eid-metrics"],
        &["log-metrics"],
        &["computer-metrics"],
        &["logon-summary"],
        &["extract-base64"],
        &["pivot-keywords-list"],
    ] {
        let mut cmd = scan(&binary, args);
        cmd.arg("-f")
            .arg(Path::new(ROOT).join("test_files/vhdx/Security.evtx"));
        // An open pipe must still get the complete output, including the final summary.
        let normal = cmd.output().unwrap();
        assert!(
            normal.status.success()
                && String::from_utf8_lossy(&normal.stdout).contains("Elapsed time:"),
            "{args:?} {normal:?}"
        );
        let output = closed_stdout(&mut cmd);
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{args:?} {output:?}"
        );
    }
}

#[test]
fn closing_the_reader_while_printing_hits_is_quiet() {
    let (temp, binary) = package();
    let inputs = temp.path().join("inputs");
    fs::create_dir(&inputs).unwrap();
    // Produce more than a pipe buffer of results even when the child runs first.
    for i in 0..64 {
        fs::copy(
            Path::new(ROOT).join("test_files/vhdx/Security.evtx"),
            inputs.join(format!("{i}.evtx")),
        )
        .unwrap();
    }
    for args in [
        &["search", "-r", ".*"][..],
        &["search", "-r", ".*", "-s"],
        &["dfir-timeline"],
        &["dfir-timeline", "-s", "-t", "jsonl"],
    ] {
        let marker = if args[0] == "search" {
            "AllFieldInfo"
        } else {
            "VHDX Fixture Scheduled Task Creation"
        };
        let mut child = scan(&binary, args)
            .args(["--threads", "2", "-d"])
            .arg(&inputs)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let reader = BufReader::new(child.stdout.take().unwrap());
        let saw_marker = reader.lines().any(|line| line.unwrap().contains(marker));
        let output = child.wait_with_output().unwrap();
        assert!(saw_marker, "{args:?} {output:?}");
        assert_quiet_success(output);
    }
}

#[test]
fn closing_stdout_does_not_truncate_an_export_or_hide_its_failure() {
    let (temp, binary) = package();
    let input = Path::new(ROOT).join("test_files/vhdx/Security.evtx");
    let mut cmd = scan(&binary, &["search", "-r", ".*", "-L"]);
    cmd.arg("-f").arg(&input).arg("-o").arg("hits.jsonl");
    assert_quiet_success(closed_stdout(&mut cmd));
    let export = fs::read_to_string(binary.parent().unwrap().join("hits.jsonl")).unwrap();
    assert_eq!(export.lines().count(), 4);
    for row in export.lines() {
        serde_json::from_str::<serde_json::Value>(row).unwrap();
    }
    let mut cmd = scan(&binary, &["search", "-r", ".*"]);
    cmd.arg("-f")
        .arg(input)
        .arg("-o")
        .arg(temp.path().join("missing/results.csv"));
    let output = closed_stdout(&mut cmd);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("results.csv"),
        "{output:?}"
    );
}

#[test]
fn closed_stdout_preserves_the_timeline_and_html_report() {
    let (_temp, binary) = package();
    let mut cmd = scan(&binary, &["dfir-timeline"]);
    cmd.args(["-o", "events.csv", "-H", "report.html", "-f"])
        .arg(Path::new(ROOT).join("test_files/vhdx/Security.evtx"));
    assert_quiet_success(closed_stdout(&mut cmd));
    for file in ["events.csv", "report.html"] {
        let text = fs::read_to_string(binary.parent().unwrap().join(file)).unwrap();
        assert!(
            text.contains("VHDX Fixture Scheduled Task Creation"),
            "{file}"
        );
    }
}

#[test]
fn sort_csv_handles_closed_stdout_during_writes_and_final_flush() {
    let (temp, binary) = package();
    let path = temp.path().join("input.csv");
    for size in [8, 64 * 1024] {
        fs::write(
            &path,
            format!("Timestamp,Details\n2026-01-01,{}\n", "x".repeat(size)),
        )
        .unwrap();
        assert_quiet_success(closed_stdout(
            command(&binary, &["sort-csv"]).arg("-f").arg(&path),
        ));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn other_stdout_errors_are_still_failures() {
    use std::os::unix::fs::FileTypeExt;

    let full = Path::new("/dev/full");
    if !full
        .metadata()
        .is_ok_and(|m| m.file_type().is_char_device())
    {
        return;
    }
    let (_temp, binary) = package();
    let full = fs::File::options().write(true).open(full).unwrap();
    let output = command(&binary, &["list-profiles"])
        .stdout(full)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("Failed to write to stdout"),
        "{output:?}"
    );
}
