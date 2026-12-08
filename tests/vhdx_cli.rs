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

//! End-to-end tests use public CC0 EVTX data; no private evidence is embedded.

mod common;

use flate2::read::GzDecoder;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}
fn unpack(dir: &Path, fixture: &str, filename: &str) -> PathBuf {
    let path = dir.join(filename);
    let mut reader =
        GzDecoder::new(fs::File::open(root().join("test_files/vhdx").join(fixture)).unwrap());
    std::io::copy(&mut reader, &mut fs::File::create(&path).unwrap()).unwrap();
    path
}
fn command(binary: &Path, mounts: &Path, subcommand: &str, input: &Path, image: bool) -> Command {
    let mut cmd = Command::new(binary);
    cmd.current_dir(root())
        .env("TMPDIR", mounts)
        .env("TEMP", mounts)
        .env("TMP", mounts)
        .arg(subcommand)
        .args(["-q", "-K"]);
    if image {
        cmd.arg("--vhdx");
    }
    cmd.arg(if input.is_dir() { "-d" } else { "-f" }).arg(input);
    cmd
}
fn success(cmd: &mut Command) -> Output {
    let output = cmd.output().unwrap();
    assert!(
        output.status.success(),
        "{cmd:?}\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}
fn normalized(path: &Path, source: &Path, image: bool) -> String {
    let source = format!(
        "{}{}",
        source.display(),
        if image { "!/Security.evtx" } else { "" }
    );
    // JSON escapes Windows backslashes; CSV contains the literal path.
    let encoded = serde_json::to_string(&source).unwrap();
    fs::read_to_string(path)
        .unwrap()
        .replace(&encoded[1..encoded.len() - 1], "<SOURCE>/Security.evtx")
        .replace(&source, "<SOURCE>/Security.evtx")
}
fn empty_work_dir(path: &Path) {
    assert_eq!(
        fs::read_dir(path).unwrap().count(),
        0,
        "mount points were not cleaned up: {}",
        path.display()
    );
}
fn work_dir(temp: &TempDir) -> PathBuf {
    let dir = temp.path().join("mounts");
    fs::create_dir(&dir).unwrap();
    dir
}

#[test]
fn all_profiles_and_formats_match_extracted_evtx() {
    let temp = tempfile::tempdir().unwrap();
    let mounts = work_dir(&temp);
    let image = unpack(temp.path(), "logs.vhdx.gz", "logs.vhdx");
    let original = fs::read(&image).unwrap();
    let baseline = root().join("test_files/vhdx/Security.evtx");
    for profile in [
        "minimal",
        "standard",
        "verbose",
        "all-field-info",
        "all-field-info-verbose",
        "super-verbose",
        "timesketch-minimal",
        "timesketch-verbose",
    ] {
        for format in ["csv", "json", "jsonl"] {
            let mut outputs = Vec::new();
            for (input, vhdx) in [(&baseline, false), (&image, true)] {
                let out = temp
                    .path()
                    .join(format!("{profile}-{format}-{vhdx}.{format}"));
                success(
                    command(
                        Path::new(env!("CARGO_BIN_EXE_hayabusa")),
                        &mounts,
                        "dfir-timeline",
                        input,
                        vhdx,
                    )
                    .args([
                        "-w",
                        "-A",
                        "-a",
                        "-U",
                        "-s",
                        "-r",
                        "test_files/vhdx/events.yml",
                        "-p",
                        profile,
                        "-t",
                        format,
                        "-o",
                    ])
                    .arg(&out),
                );
                let data = normalized(&out, input, vhdx);
                if format == "csv" {
                    let rows: Vec<_> = csv::Reader::from_reader(data.as_bytes())
                        .records()
                        .collect::<Result<_, _>>()
                        .unwrap();
                    assert!(!rows.is_empty(), "no detections for {profile}");
                } else {
                    let values: Vec<_> = serde_json::Deserializer::from_str(&data)
                        .into_iter::<serde_json::Value>()
                        .collect::<Result<_, _>>()
                        .unwrap();
                    assert!(!values.is_empty(), "no JSON detections for {profile}");
                }
                outputs.push(data);
                empty_work_dir(&mounts);
            }
            assert_eq!(outputs[0], outputs[1], "{profile}/{format}");
        }
    }
    assert_eq!(original, fs::read(&image).unwrap(), "source image changed");
}

#[test]
fn scanning_commands_match_extracted_logs() {
    let temp = tempfile::tempdir().unwrap();
    let mounts = work_dir(&temp);
    let image = unpack(temp.path(), "logs.vhdx.gz", "logs.vhdx");
    let baseline = root().join("test_files/vhdx/Security.evtx");
    let (_package, critical_binary) = common::isolated_package();
    let critical_config = critical_binary
        .with_file_name("config")
        .join("critical_systems.txt");
    for subcommand in [
        "eid-metrics",
        "log-metrics",
        "logon-summary",
        "computer-metrics",
        "extract-base64",
        "search",
        "pivot-keywords-list",
        "config-critical-systems",
    ] {
        let mut results = Vec::new();
        for (input, vhdx) in [(&baseline, false), (&image, true)] {
            let out = temp.path().join(format!("{subcommand}-{vhdx}.csv"));
            // Only this command writes beside its executable; isolate that config.
            let binary = if subcommand == "config-critical-systems" {
                fs::write(&critical_config, "").unwrap();
                critical_binary.as_path()
            } else {
                Path::new(env!("CARGO_BIN_EXE_hayabusa"))
            };
            let mut cmd = command(binary, &mounts, subcommand, input, vhdx);
            if subcommand != "config-critical-systems" {
                cmd.arg("-o").arg(&out);
            }
            if subcommand == "search" {
                cmd.args(["-r", ".*"]);
            }
            if subcommand == "pivot-keywords-list" {
                cmd.arg("-w");
            }
            let output = success(&mut cmd);
            assert!(
                String::from_utf8_lossy(&output.stdout)
                    .replace("\x1b[0m", "")
                    .contains("Total event log files: 1"),
                "{subcommand} did not scan one log: {}",
                String::from_utf8_lossy(&output.stdout)
            );
            let mut files: Vec<_> = fs::read_dir(temp.path())
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| {
                    p.is_file()
                        && p.file_name()
                            .unwrap()
                            .to_string_lossy()
                            .starts_with(&format!("{subcommand}-{vhdx}.csv"))
                })
                .collect();
            files.sort();
            results.push(
                files
                    .iter()
                    .map(|p| normalized(p, input, vhdx))
                    .collect::<Vec<_>>(),
            );
            empty_work_dir(&mounts);
        }
        assert_eq!(results[0], results[1], "{subcommand}");
    }
    // JSON event input inside the image uses the same reader as an extracted JSON file.
    let mut results = Vec::new();
    for (input, vhdx) in [
        (&root().join("test_files/evtx/test.json"), false),
        (&image, true),
    ] {
        let out = temp.path().join(format!("json-input-{vhdx}.csv"));
        success(
            command(
                Path::new(env!("CARGO_BIN_EXE_hayabusa")),
                &mounts,
                "eid-metrics",
                input,
                vhdx,
            )
            .args(["-J", "-o"])
            .arg(&out),
        );
        results.push(fs::read_to_string(out).unwrap());
        empty_work_dir(&mounts);
    }
    assert_eq!(results[0], results[1]);
}

#[test]
fn directory_depth_multiple_volumes_and_partial_failure() {
    let temp = tempfile::tempdir().unwrap();
    let mounts = work_dir(&temp);
    let inputs = temp.path().join("inputs");
    fs::create_dir_all(inputs.join("a/b/c/d")).unwrap();
    let first = unpack(&inputs, "logs.vhdx.gz", "one.vhdx");
    unpack(&inputs.join("a/b/c"), "logs.vhdx.gz", "two.VHDX");
    // Deliberately invalid image below the depth limit must not be opened.
    fs::write(inputs.join("a/b/c/d/ignored.vhdx"), b"not an image").unwrap();
    let out = temp.path().join("depth.csv");
    success(
        command(
            Path::new(env!("CARGO_BIN_EXE_hayabusa")),
            &mounts,
            "log-metrics",
            &inputs,
            true,
        )
        .arg("-o")
        .arg(&out),
    );
    assert_eq!(csv::Reader::from_path(&out).unwrap().records().count(), 2);
    empty_work_dir(&mounts);
    let multi = unpack(temp.path(), "two-volumes.vhdx.gz", "multi.vhdx");
    let multiout = temp.path().join("volumes.csv");
    success(
        command(
            Path::new(env!("CARGO_BIN_EXE_hayabusa")),
            &mounts,
            "search",
            &multi,
            true,
        )
        .args(["-r", ".*", "-o"])
        .arg(&multiout),
    );
    let data = fs::read_to_string(multiout).unwrap();
    assert!(data.contains("multi.vhdx!/Volume1/Security.evtx"));
    assert!(data.contains("multi.vhdx!/Volume2/Security.evtx"));
    empty_work_dir(&mounts);
    fs::write(inputs.join("broken.vhdx"), b"not an image").unwrap();
    let out = temp.path().join("partial.csv");
    let output = command(
        Path::new(env!("CARGO_BIN_EXE_hayabusa")),
        &mounts,
        "log-metrics",
        &inputs,
        true,
    )
    .arg("-o")
    .arg(&out)
    .output()
    .unwrap();
    assert!(
        !output.status.success(),
        "partial failures must have a failing exit status"
    );
    assert_eq!(csv::Reader::from_path(out).unwrap().records().count(), 2);
    empty_work_dir(&mounts);
    let output = command(
        Path::new(env!("CARGO_BIN_EXE_hayabusa")),
        &mounts,
        "log-metrics",
        &inputs.join("broken.vhdx"),
        true,
    )
    .arg("-o")
    .arg(temp.path().join("all-invalid.csv"))
    .output()
    .unwrap();
    assert!(!output.status.success());
    empty_work_dir(&mounts);
    assert!(first.is_file());
}

#[test]
fn output_aliases_cannot_overwrite_an_image() {
    let temp = tempfile::tempdir().unwrap();
    let mounts = work_dir(&temp);
    let image = unpack(temp.path(), "logs.vhdx.gz", "logs.vhdx");
    let original = fs::read(&image).unwrap();
    let link = temp.path().join("alias.csv");
    fs::hard_link(&image, &link).unwrap();
    for out in [&image, &link] {
        let output = command(
            Path::new(env!("CARGO_BIN_EXE_hayabusa")),
            &mounts,
            "log-metrics",
            &image,
            true,
        )
        .args(["-C", "-o"])
        .arg(out)
        .output()
        .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("cannot be overwritten"));
        assert_eq!(original, fs::read(&image).unwrap());
    }
    let output = command(
        Path::new(env!("CARGO_BIN_EXE_hayabusa")),
        &mounts,
        "dfir-timeline",
        &image,
        true,
    )
    .args(["-w", "-C", "-r", "test_files/vhdx/events.yml", "-H"])
    .arg(&link)
    .arg("-o")
    .arg(temp.path().join("safe.csv"))
    .output()
    .unwrap();
    assert!(!output.status.success());
    assert_eq!(original, fs::read(&image).unwrap());
    let prefix = temp.path().join("summary");
    fs::hard_link(&image, temp.path().join("summary-successful.csv")).unwrap();
    let output = command(
        Path::new(env!("CARGO_BIN_EXE_hayabusa")),
        &mounts,
        "logon-summary",
        &image,
        true,
    )
    .args(["-C", "-o"])
    .arg(prefix)
    .output()
    .unwrap();
    assert!(!output.status.success());
    assert_eq!(original, fs::read(&image).unwrap());
    // Even a mixed good/bad input must not finalize pivot output after a fatal
    // derived-filename collision. The category is loaded before the second preflight.
    // Choose a category from the same config the CLI will load.
    let config = root().join("rules/config");
    let keywords = fs::read_to_string(config.join("pivot_keywords.txt")).unwrap();
    let (category, _) = keywords
        .lines()
        .find_map(|line| line.split_once('.'))
        .expect("the test needs at least one configured pivot category");
    let pivot_prefix = temp.path().join("pivot");
    let protected_name = format!("pivot-{category}.txt");
    let protected = temp.path().join(&protected_name);
    fs::hard_link(&image, &protected).unwrap();
    fs::write(temp.path().join("broken.vhdx"), b"not a VHDX").unwrap();
    let output = command(
        Path::new(env!("CARGO_BIN_EXE_hayabusa")),
        &mounts,
        "pivot-keywords-list",
        temp.path(),
        true,
    )
    .args(["-w", "-C", "-c"])
    .arg(&config)
    .arg("-o")
    .arg(&pivot_prefix)
    .output()
    .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cannot be overwritten") && stderr.contains(&protected_name),
        "{stderr}"
    );
    assert_eq!(original, fs::read(&image).unwrap());
    assert_eq!(
        fs::read_dir(temp.path())
            .unwrap()
            .filter(|e| e
                .as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("pivot-"))
            .count(),
        1
    );
    empty_work_dir(&mounts);
}

#[test]
fn native_scan_uses_no_mount_helper_or_temporary_extraction() {
    let temp = tempfile::tempdir().unwrap();
    let scratch = work_dir(&temp);
    let image = unpack(temp.path(), "logs.vhdx.gz", "logs.vhdx");
    let original = fs::read(&image).unwrap();
    let out = temp.path().join("native.csv");
    success(
        command(
            Path::new(env!("CARGO_BIN_EXE_hayabusa")),
            &scratch,
            "log-metrics",
            &image,
            true,
        )
        .env("PATH", "")
        .env("FUSERMOUNT_PATH", "this-helper-must-not-be-used")
        .arg("-o")
        .arg(&out),
    );
    assert_eq!(csv::Reader::from_path(out).unwrap().records().count(), 1);
    empty_work_dir(&scratch);
    assert_eq!(original, fs::read(image).unwrap());
}

#[test]
fn native_inputs_work_with_default_channel_filtering() {
    let temp = tempfile::tempdir().unwrap();
    let scratch = work_dir(&temp);
    let image = unpack(temp.path(), "logs.vhdx.gz", "logs.vhdx");
    let baseline = root().join("test_files/vhdx/Security.evtx");
    let mut results = Vec::new();
    for (input, native) in [(&baseline, false), (&image, true)] {
        let out = temp.path().join(format!("filtered-{native}.csv"));
        success(
            command(
                Path::new(env!("CARGO_BIN_EXE_hayabusa")),
                &scratch,
                "dfir-timeline",
                input,
                native,
            )
            .args([
                "-w",
                "-U",
                "-s",
                "-r",
                "test_files/vhdx/events.yml",
                "-p",
                "verbose",
                "-o",
            ])
            .arg(&out),
        );
        let data = normalized(&out, input, native);
        assert!(csv::Reader::from_reader(data.as_bytes()).records().count() > 0);
        results.push(data);
    }
    assert_eq!(results[0], results[1]);
    let out = temp.path().join("security-only.csv");
    success(
        command(
            Path::new(env!("CARGO_BIN_EXE_hayabusa")),
            &scratch,
            "log-metrics",
            &image,
            true,
        )
        .args(["--include-channel", "Security", "-o"])
        .arg(&out),
    );
    assert_eq!(csv::Reader::from_path(out).unwrap().records().count(), 1);
    empty_work_dir(&scratch);
}

fn result_files(directory: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    fs::read_dir(directory)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("result")
        })
        .map(|p| {
            (
                p.file_name().unwrap().to_string_lossy().into_owned(),
                fs::read(p).unwrap(),
            )
        })
        .collect()
}

#[test]
fn partial_timeline_scans_preserve_each_format_and_html_report() {
    let temp = tempfile::tempdir().unwrap();
    let scratch = work_dir(&temp);
    let inputs = temp.path().join("inputs");
    fs::create_dir(&inputs).unwrap();
    let image = unpack(&inputs, "logs.vhdx.gz", "good.vhdx");
    fs::write(inputs.join("broken.vhdx"), b"not a VHDX").unwrap();
    for format in ["csv", "json", "jsonl"] {
        let mut results = Vec::new();
        for partial in [false, true] {
            let directory = temp.path().join(format!("{format}-{partial}"));
            fs::create_dir(&directory).unwrap();
            let report = directory.join("report.html");
            let output = command(
                Path::new(env!("CARGO_BIN_EXE_hayabusa")),
                &scratch,
                "dfir-timeline",
                if partial { &inputs } else { &image },
                true,
            )
            .args([
                "-w",
                "-A",
                "-a",
                "-U",
                "-s",
                "-p",
                "verbose",
                "-r",
                "test_files/vhdx/events.yml",
                "-t",
                format,
                "-o",
            ])
            .arg(directory.join(format!("result.{format}")))
            .arg("-H")
            .arg(&report)
            .output()
            .unwrap();
            assert_eq!(
                output.status.success(),
                !partial,
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                report.is_file(),
                "the readable input's HTML report was lost for {format}, partial={partial}"
            );
            let html = fs::read_to_string(report).unwrap();
            assert!(html.contains("General Overview") && html.contains("Results Summary"));
            assert_eq!(html.contains("Incomplete VHDX input"), partial);
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(stdout.contains("Saved file"), "{stdout}");
            assert!(stdout.contains("Elapsed time:"), "{stdout}");
            let files = result_files(&directory);
            assert!(!files.is_empty());
            results.push(files);
        }
        assert_eq!(
            results[0], results[1],
            "valid detections changed in the partial {format} scan"
        );
    }
    empty_work_dir(&scratch);
}

#[test]
fn partial_non_timeline_scans_finalize_outputs_and_keep_failure_status() {
    let temp = tempfile::tempdir().unwrap();
    let scratch = work_dir(&temp);
    let inputs = temp.path().join("inputs");
    fs::create_dir(&inputs).unwrap();
    let image = unpack(&inputs, "logs.vhdx.gz", "good.vhdx");
    fs::write(inputs.join("broken.vhdx"), b"not a VHDX").unwrap();
    let (_package, critical_binary) = common::isolated_package();
    let critical_config = critical_binary
        .with_file_name("config")
        .join("critical_systems.txt");
    for action in [
        "pivot-keywords-list",
        "logon-summary",
        "eid-metrics",
        "computer-metrics",
        "log-metrics",
        "search",
        "extract-base64",
        "config-critical-systems",
    ] {
        let mut results = Vec::new();
        for partial in [false, true] {
            let directory = temp.path().join(format!("{action}-{partial}"));
            fs::create_dir(&directory).unwrap();
            let input = if partial { &inputs } else { &image };
            let mut cmd = if action == "config-critical-systems" {
                fs::write(&critical_config, "").unwrap();
                let mut cmd = Command::new(&critical_binary);
                cmd.current_dir(root())
                    .args([action, "-K", "--vhdx", if partial { "-d" } else { "-f" }])
                    .arg(input);
                cmd
            } else {
                command(
                    Path::new(env!("CARGO_BIN_EXE_hayabusa")),
                    &scratch,
                    action,
                    input,
                    true,
                )
            };
            if action != "config-critical-systems" {
                cmd.arg("-o").arg(directory.join("result.csv"));
            }
            if action == "pivot-keywords-list" {
                cmd.arg("-w");
            }
            if action == "search" {
                cmd.args(["-r", ".*"]);
            }
            let output = cmd.output().unwrap();
            assert_eq!(
                output.status.success(),
                !partial,
                "{action}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let files = result_files(&directory);
            let stdout = String::from_utf8_lossy(&output.stdout).replace("\x1b[0m", "");
            if action == "config-critical-systems" {
                let last = stdout
                    .lines()
                    .rev()
                    .find(|l| !l.trim().is_empty())
                    .unwrap()
                    .trim();
                let closings =
                    fs::read_to_string(root().join("rules/config/closing_messages.txt")).unwrap();
                assert!(
                    closings.lines().any(|l| l.trim() == last),
                    "missing closing message: {stdout}"
                );
            } else {
                assert!(stdout.contains("Elapsed time:"), "{action}: {stdout}");
                if action == "pivot-keywords-list" {
                    assert!(!files.is_empty(), "readable input's pivot files were lost");
                    assert!(
                        stdout.contains("Pivot keyword results were saved"),
                        "{stdout}"
                    );
                } else if action == "logon-summary" {
                    assert!(
                        stdout.contains("logon results")
                            || stdout.contains("No logon events were detected"),
                        "{stdout}"
                    );
                } else if !files.is_empty() {
                    assert!(stdout.contains("Saved results"), "{action}: {stdout}");
                }
            }
            results.push(files);
        }
        assert_eq!(
            results[0], results[1],
            "{action}: valid output changed in a partial scan"
        );
    }
    empty_work_dir(&scratch);
}

#[test]
fn wholly_invalid_images_do_not_finalize_reports_or_pivot_files() {
    let temp = tempfile::tempdir().unwrap();
    let scratch = work_dir(&temp);
    let image = temp.path().join("broken.vhdx");
    fs::write(&image, b"not a VHDX").unwrap();
    for action in ["dfir-timeline", "pivot-keywords-list"] {
        let directory = temp.path().join(action);
        fs::create_dir(&directory).unwrap();
        let mut cmd = command(
            Path::new(env!("CARGO_BIN_EXE_hayabusa")),
            &scratch,
            action,
            &image,
            true,
        );
        cmd.args(["-w", "-o"]).arg(directory.join("result.csv"));
        if action == "dfir-timeline" {
            cmd.args(["-r", "test_files/vhdx/events.yml", "-H"])
                .arg(directory.join("report.html"));
        }
        let output = cmd.output().unwrap();
        assert!(!output.status.success());
        assert!(result_files(&directory).is_empty());
        assert!(!directory.join("report.html").exists());
    }
    empty_work_dir(&scratch);
}
