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

//! A failed `update-rules` must exit with 1 so scripts do not go on with old rules (#2011).
//! The tests stay offline: nothing listens on port 9 on the loopback address, so the Hayabusa
//! version check and the rules downloads fail at once instead of reaching GitHub.
mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

const UNREACHABLE: &str = "http://127.0.0.1:9";

struct Package {
    _temp: TempDir,
    directory: PathBuf,
    cwd: PathBuf,
    binary: PathBuf,
}

impl Package {
    fn new() -> Self {
        let (temp, binary) = common::isolated_package();
        let directory = binary.parent().unwrap().to_path_buf();
        let cwd = temp.path().join("working-directory");
        fs::create_dir(&cwd).unwrap();
        Self {
            _temp: temp,
            directory,
            cwd,
            binary,
        }
    }

    fn update_rules(&self, rules: &Path) -> Output {
        let mut command = Command::new(&self.binary);
        for name in ["ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"] {
            command.env_remove(name);
        }
        command
            .current_dir(&self.cwd)
            .env("HTTPS_PROXY", UNREACHABLE)
            .env("https_proxy", UNREACHABLE)
            .args(["update-rules", "-q", "-K", "-r"])
            .arg(rules)
            .output()
            .unwrap()
    }
}

fn text(output: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn assert_failed(output: &Output, message: &str) {
    assert_eq!(output.status.code(), Some(1), "{}", text(output));
    assert!(text(output).contains(message), "{}", text(output));
    assert!(
        !text(output).contains("Rules updated successfully"),
        "{}",
        text(output)
    );
}

#[test]
fn a_failed_clone_exits_with_an_error() {
    let package = Package::new();
    // A folder that already has files and is not a git repository cannot be cloned into.
    let rules = package.cwd.join("rules-folder");
    fs::create_dir(&rules).unwrap();
    fs::write(rules.join("rule.yml"), "title: kept\n").unwrap();

    let output = package.update_rules(&rules);

    assert_failed(&output, "You need to update the rules");
    assert_eq!(
        fs::read_to_string(rules.join("rule.yml")).unwrap(),
        "title: kept\n"
    );
}

#[test]
fn a_failed_fetch_exits_with_an_error() {
    let package = Package::new();
    let rules = package.cwd.join("rules");
    let mut options = git2::RepositoryInitOptions::new();
    options.initial_head("main");
    let repo = git2::Repository::init_opts(&rules, &options).unwrap();
    let tree = repo
        .find_tree(repo.index().unwrap().write_tree().unwrap())
        .unwrap();
    let signature = git2::Signature::now("test", "test@example.com").unwrap();
    repo.commit(Some("HEAD"), &signature, &signature, "rules", &tree, &[])
        .unwrap();
    // The remote cannot be reached, as when the network or a proxy is down.
    repo.remote("origin", "https://127.0.0.1:9/hayabusa-rules.git")
        .unwrap();

    let output = package.update_rules(&rules);

    assert_failed(&output, "Failed git fetch to rules folder");
}

#[test]
fn a_failed_encoded_rules_download_exits_with_an_error() {
    let package = Package::new();
    // Hayabusa downloads encoded_rules.yml instead of the rules folder when this file is next
    // to the binary.
    fs::write(package.directory.join("encoded_rules.yml"), "").unwrap();

    let output = package.update_rules(&package.cwd.join("rules"));

    assert_failed(&output, "Failed to update rules.");
    assert!(
        !text(&output).contains("updated successfully"),
        "{}",
        text(&output)
    );
}
