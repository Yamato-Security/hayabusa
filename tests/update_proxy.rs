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

//! Reject HTTPS tunnels locally, without contacting GitHub or changing the caller's Git config.
mod common;

use git2::{Repository, Signature};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::Duration;

fn command(binary: &Path) -> Command {
    let dir = binary.parent().unwrap();
    let mut cmd = Command::new(binary);
    cmd.current_dir(dir)
        .args(["update-rules", "-q", "-K"])
        .env("HOME", dir)
        .env("USERPROFILE", dir)
        .env("XDG_CONFIG_HOME", dir)
        .env("GIT_CONFIG_NOSYSTEM", "1");
    for name in ["http_proxy", "https_proxy", "all_proxy", "no_proxy"] {
        cmd.env_remove(name).env_remove(name.to_uppercase());
    }
    cmd
}

// Record only CONNECT destinations. Do not log or retain any authentication headers.
fn denied_update(binary: &Path, configure: impl FnOnce(&mut Command, &str), target: &str) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut requests = Vec::new();
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(&stream);
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap() == 0 {
                break; // the final, empty connection shuts down the listener
            }
            assert!(line.starts_with("CONNECT "), "{line}");
            requests.push(line.split_whitespace().nth(1).unwrap().to_lowercase());
            for header in reader.lines() {
                if header.unwrap().is_empty() {
                    break;
                }
            }
            stream
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
        }
        requests
    });
    let mut cmd = command(binary);
    configure(&mut cmd, &format!("http://{address}"));
    let output = cmd.output().unwrap();
    drop(TcpStream::connect(address).unwrap());
    let requests = server.join().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let messages = String::from_utf8_lossy(&output.stderr);
    assert!(messages.contains("Failed to update"), "{output:?}");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("updated successfully"));
    for host in ["api.github.com:443", target] {
        assert!(
            requests.iter().any(|r| r == host),
            "{host} missing from {requests:?}"
        );
    }
}

#[test]
fn explicit_proxy_overrides_the_environment_for_version_check_and_clone() {
    let (_temp, binary) = common::isolated_package();
    denied_update(
        &binary,
        |cmd, proxy| {
            cmd.env("HTTPS_PROXY", "http://127.0.0.1:1")
                .args(["-P", proxy, "-r", "./new-rules"]);
        },
        "github.com:443",
    );
}

fn commit(repo: &Repository, file: &str, text: &str, submodule: Option<git2::Oid>) -> git2::Oid {
    fs::write(repo.workdir().unwrap().join(file), text).unwrap();
    let head = repo.head().ok().map(|head| head.peel_to_commit().unwrap());
    let mut builder = repo.treebuilder(None).unwrap();
    builder
        .insert(file, repo.blob(text.as_bytes()).unwrap(), 0o100644)
        .unwrap();
    if let Some(commit_id) = submodule {
        // A gitlink in the parent repository points at a commit in a different object store.
        builder.insert("rules", commit_id, 0o160000).unwrap();
    }
    let tree = repo.find_tree(builder.write().unwrap()).unwrap();
    let mut index = repo.index().unwrap();
    index.read_tree(&tree).unwrap();
    index.write().unwrap();
    let sig = Signature::now("Test", "test@example.invalid").unwrap();
    repo.commit(
        Some("HEAD"),
        &sig,
        &sig,
        "main",
        &tree,
        &head.iter().collect::<Vec<_>>(),
    )
    .unwrap()
}

#[test]
fn uninitialized_rules_submodule_uses_explicit_proxy() {
    let (_temp, binary) = common::isolated_package();
    let repo = Repository::init(binary.parent().unwrap()).unwrap();
    commit(
        &repo,
        ".gitmodules",
        "[submodule \"rules\"]\n\tpath = rules\n\turl = https://example.invalid/rules.git\n",
        Some(git2::Oid::from_bytes(&[1; 20]).unwrap()),
    );
    denied_update(
        &binary,
        |cmd, proxy| {
            cmd.env("HTTPS_PROXY", "http://127.0.0.1:1")
                .args(["--proxy", proxy]);
        },
        "example.invalid:443",
    );
}

#[test]
fn initialized_submodule_fetches_updates_beyond_the_pinned_commit() {
    let (temp, binary) = common::isolated_package();
    let source = temp.path().join("local-repository");
    let origin = Repository::init(&source).unwrap();
    origin.set_head("refs/heads/main").unwrap();
    let first = commit(&origin, "local.yml", "title: Original\n", None);
    let latest = commit(&origin, "local.yml", "title: Updated\n", None);
    let package = binary.parent().unwrap();
    let repo = Repository::init(package).unwrap();
    let url = url::Url::from_directory_path(&source).unwrap();
    commit(
        &repo,
        ".gitmodules",
        &format!("[submodule \"rules\"]\n\tpath = rules\n\turl = {url}\n"),
        Some(first),
    );
    let output = command(&binary)
        .args(["--proxy", "http://127.0.0.1:1"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        Repository::open(package.join("rules"))
            .unwrap()
            .head()
            .unwrap()
            .target(),
        Some(latest)
    );
}

#[test]
fn failed_version_check_does_not_block_a_successful_fetch() {
    let (temp, binary) = common::isolated_package();
    let source = temp.path().join("local-repository");
    let origin = Repository::init(&source).unwrap();
    origin.set_head("refs/heads/main").unwrap();
    let original = include_str!("../test_files/rules/level_yaml/high.yml");
    commit(&origin, "local.yml", original, None);
    let rules = binary.parent().unwrap().join("rules");
    Repository::clone(
        url::Url::from_directory_path(source).unwrap().as_str(),
        &rules,
    )
    .unwrap();
    let updated = original.replace("Sysmon Check command lines", "Updated rule");
    let new_head = commit(&origin, "local.yml", &updated, None);
    let output = command(&binary)
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        Repository::open(&rules).unwrap().head().unwrap().target(),
        Some(new_head)
    );
    assert!(
        fs::read_to_string(rules.join("local.yml"))
            .unwrap()
            .contains("title: Updated rule")
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("Rules updated successfully."),
        "{output:?}"
    );
}

#[test]
fn rejected_fetch_uses_https_proxy_and_preserves_local_edits() {
    let (_temp, binary) = common::isolated_package();
    let rules = binary.parent().unwrap().join("rules");
    let file = rules.join("local.yml");
    let repo = Repository::init(&rules).unwrap();
    repo.remote("origin", "https://example.invalid/rules.git")
        .unwrap();
    repo.set_head("refs/heads/main").unwrap();
    commit(&repo, "local.yml", "title: Original\n", None);
    fs::write(&file, "title: Local edit\n").unwrap();
    denied_update(
        &binary,
        |cmd, proxy| {
            cmd.env("HTTPS_PROXY", proxy);
        },
        "example.invalid:443",
    );
    assert_eq!(fs::read_to_string(file).unwrap(), "title: Local edit\n");
}

#[test]
fn rejected_live_response_download_leaves_rules_and_config_intact() {
    let (_temp, binary) = common::isolated_package();
    let package = binary.parent().unwrap();
    let rules = package.join("encoded_rules.yml");
    let config = package.join("rules_config_files.txt");
    let bundle = "---FILE_START---\npath: demo.txt\n---CONTENT---\ntest\n---FILE_END---\n";
    fs::write(&rules, "original rules").unwrap();
    fs::write(&config, bundle).unwrap();
    denied_update(
        &binary,
        |cmd, proxy| {
            cmd.env("HTTPS_PROXY", "http://127.0.0.1:1")
                .args(["--proxy", proxy]);
        },
        "raw.githubusercontent.com:443",
    );
    assert_eq!(fs::read_to_string(rules).unwrap(), "original rules");
    assert_eq!(fs::read_to_string(config).unwrap(), bundle);
}

#[test]
fn rejects_conflicting_flags_and_never_echoes_proxy_credentials() {
    let (_temp, binary) = common::isolated_package();
    let output = command(&binary)
        .args(["--proxy", "http://tester:private-value@127.0.0.1:1"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let text = format!("{output:?}");
    assert!(text.contains("HTTPS_PROXY"), "{text}");
    assert!(!text.contains("private-value"));
    let conflict = command(&binary)
        .args(["-P", "http://127.0.0.1:1", "--no-proxy"])
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(2));
}

// The update fails without any proxy rejecting it, so these check the exit code itself (#2011).
// A closed local port stands in for GitHub, and the version check fails at once as well.
const UNREACHABLE: &str = "http://127.0.0.1:1";

fn assert_failed(output: &std::process::Output, message: &str) {
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains(message), "{text}");
    assert!(!text.contains("updated successfully"), "{text}");
}

#[test]
fn a_failed_clone_exits_with_an_error() {
    let (_temp, binary) = common::isolated_package();
    // A folder that has files but is not a git repository cannot be cloned into.
    let rules = binary.parent().unwrap().join("rules-folder");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("rule.yml"), "title: Kept\n").unwrap();
    let output = command(&binary)
        .env("HTTPS_PROXY", UNREACHABLE)
        .args(["-r", "./rules-folder"])
        .output()
        .unwrap();
    assert_failed(&output, "You need to update the rules");
    assert_eq!(
        fs::read_to_string(rules.join("rule.yml")).unwrap(),
        "title: Kept\n"
    );
}

#[test]
fn an_unreachable_remote_exits_with_an_error() {
    let (_temp, binary) = common::isolated_package();
    let repo = Repository::init(binary.parent().unwrap().join("rules")).unwrap();
    repo.remote("origin", "https://127.0.0.1:1/hayabusa-rules.git")
        .unwrap();
    repo.set_head("refs/heads/main").unwrap();
    commit(&repo, "local.yml", "title: Original\n", None);
    let output = command(&binary)
        .env("HTTPS_PROXY", UNREACHABLE)
        .output()
        .unwrap();
    assert_failed(&output, "Failed to update rules.");
}

#[test]
fn a_failed_download_of_a_rules_only_package_exits_with_an_error() {
    let (_temp, binary) = common::isolated_package();
    // A live response package without rules_config_files.txt downloads only the rules.
    let rules = binary.parent().unwrap().join("encoded_rules.yml");
    fs::write(&rules, "original rules").unwrap();
    let output = command(&binary)
        .env("HTTPS_PROXY", UNREACHABLE)
        .output()
        .unwrap();
    assert_failed(&output, "Failed to update encoded_rules.yml.");
    assert_eq!(fs::read_to_string(rules).unwrap(), "original rules");
}
