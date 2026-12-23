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

use crate::detections::configs::CURRENT_EXE_PATH;
use crate::detections::detection::EvtxRecordInfo;
use crate::detections::utils::{check_setting_path, get_writable_color, write_color_buffer};
use console::{Style, style};
use dialoguer::Confirm;
use dialoguer::theme::ColorfulTheme;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::{fs, io};
use strum::{EnumIter, IntoEnumIterator};
use termcolor::{BufferWriter, Color, ColorChoice};

static CONFIG_CRITICAL_SYSTEMS: &str = "config/critical_systems.txt";

// Categories of critical systems that can be detected from event logs.
#[derive(Eq, Hash, PartialEq, Debug, Clone, EnumIter)]
enum ComputerType {
    DomainController,
    FileServer,
}

impl ComputerType {
    fn to_str(&self) -> &str {
        match self {
            ComputerType::DomainController => "Domain Controllers",
            ComputerType::FileServer => "File Servers",
        }
    }
}

/// Implements the config-critical-systems command: scans Security-channel events for computers
/// that appear to be domain controllers or file servers, and interactively offers to append their
/// names to config/critical_systems.txt. Alerts for hosts listed in that file later get their
/// severity level raised by one (see level.rs).
#[derive(Clone, Debug)]
pub struct ConfigCriticalSystems {
    computers: HashMap<ComputerType, HashSet<String>>,
    config_txt_path: PathBuf,
}

impl Default for ConfigCriticalSystems {
    fn default() -> Self {
        Self::new()
    }
}

impl ConfigCriticalSystems {
    pub fn new() -> Self {
        Self {
            computers: HashMap::new(),
            config_txt_path: check_setting_path(
                &CURRENT_EXE_PATH.to_path_buf(),
                CONFIG_CRITICAL_SYSTEMS,
                true,
            )
            .unwrap_or(PathBuf::from(CONFIG_CRITICAL_SYSTEMS)),
        }
    }

    pub fn process(&mut self, records: &[EvtxRecordInfo]) {
        for record in records {
            self.find_critical_computers(&record.record);
        }
    }

    /// Classifies the computer that recorded the event as a domain controller or file server
    /// based on Security-channel event IDs that only those roles log.
    fn find_critical_computers(&mut self, data: &Value) {
        if let Some(ch) = data["Event"]["System"]["Channel"].as_str()
            && let Some(id) = data["Event"]["System"]["EventID"].as_i64()
            && ch == "Security"
        {
            if id == 4768 {
                // EID 4768 (a Kerberos authentication ticket (TGT) was requested) is only logged
                // on domain controllers, so the recording computer must be a DC.
                let computer = data["Event"]["System"]["Computer"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                self.computers
                    .entry(ComputerType::DomainController)
                    .or_default()
                    .insert(computer);
            } else if id == 5145 {
                // EID 5145 (a network share object was checked for access) indicates the
                // recording computer is serving file shares. Ignore accesses to the IPC$
                // named-pipe share, since every Windows host exposes it and it does not mean the
                // host is a file server.
                let share = data["Event"]["EventData"]["ShareName"]
                    .as_str()
                    .unwrap_or_default();
                if share == r"\\*\IPC$" {
                    return;
                }
                let computer = data["Event"]["System"]["Computer"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                self.computers
                    .entry(ComputerType::FileServer)
                    .or_default()
                    .insert(computer);
            }
        }
    }

    /// For each computer type, prints the discovered host names and interactively asks the user
    /// whether to append them to the critical systems config file. Appended entries are then
    /// deduplicated and sorted together with any pre-existing ones.
    pub fn output_computers(&mut self, no_color: bool) {
        for computer_type in ComputerType::iter() {
            match self.computers.get(&computer_type) {
                Some(names) => {
                    write_color_buffer(
                        &BufferWriter::stdout(ColorChoice::Always),
                        get_writable_color(Some(Color::Rgb(0, 255, 0)), no_color),
                        &format!("{} found ({}):", computer_type.to_str(), names.len()),
                        true,
                    )
                    .ok();
                    let mut names: Vec<_> = names.iter().collect();
                    names.sort();
                    for name in &names {
                        write_color_buffer(
                            &BufferWriter::stdout(ColorChoice::Always),
                            None,
                            name,
                            true,
                        )
                        .ok();
                    }
                    crate::stdout::newline();
                    // Theme for the dialoguer confirmation prompt: plain styles when --no-color
                    // is set, otherwise Hayabusa's usual color scheme.
                    let color_theme = if no_color {
                        ColorfulTheme {
                            defaults_style: Style::new().for_stderr(),
                            prompt_style: Style::new().for_stderr().bold(),
                            prompt_prefix: style("?".to_string()).for_stderr(),
                            prompt_suffix: style("›".to_string()).for_stderr(),
                            success_prefix: style("✔".to_string()).for_stderr(),
                            success_suffix: style("·".to_string()).for_stderr(),
                            error_prefix: style("✘".to_string()).for_stderr(),
                            error_style: Style::new().for_stderr(),
                            hint_style: Style::new().for_stderr(),
                            values_style: Style::new().for_stderr(),
                            active_item_style: Style::new().for_stderr(),
                            inactive_item_style: Style::new().for_stderr(),
                            active_item_prefix: style("❯".to_string()).for_stderr(),
                            inactive_item_prefix: style(" ".to_string()).for_stderr(),
                            checked_item_prefix: style("✔".to_string()).for_stderr(),
                            unchecked_item_prefix: style("⬚".to_string()).for_stderr(),
                            picked_item_prefix: style("❯".to_string()).for_stderr(),
                            unpicked_item_prefix: style(" ".to_string()).for_stderr(),
                        }
                    } else {
                        ColorfulTheme {
                            active_item_prefix: Style::new()
                                .color256(214)
                                .apply_to("❯".to_string()), // orange
                            checked_item_prefix: Style::new()
                                .color256(46)
                                .apply_to("✔".to_string()), // green
                            picked_item_prefix: Style::new()
                                .color256(214)
                                .apply_to("❯".to_string()), // orange
                            active_item_style: Style::new().color256(51), // cyan
                            values_style: Style::new().color256(46),      // green
                            prompt_prefix: Style::new().color256(214).apply_to("?".to_string()), // orange
                            prompt_suffix: Style::new().color256(15).apply_to("›".to_string()), // white
                            defaults_style: Style::new().color256(51), // cyan
                            hint_style: Style::new().color256(214),    // orange
                            success_prefix: Style::new().color256(46).apply_to("✔".to_string()), // green
                            success_suffix: Style::new().color256(15).apply_to("·".to_string()), // white
                            error_prefix: Style::new().color256(9).apply_to("✘".to_string()), // red
                            ..Default::default()
                        }
                    };
                    let prompt_fmt = format!(
                        "Would you like to add them to the {CONFIG_CRITICAL_SYSTEMS} file?:"
                    );
                    let config_append = Confirm::with_theme(&color_theme)
                        .with_prompt(prompt_fmt)
                        .default(true)
                        .show_default(true)
                        .interact()
                        .unwrap();
                    if config_append {
                        let mut file = fs::OpenOptions::new()
                            .append(true)
                            .create(true)
                            .open(&self.config_txt_path)
                            .expect("Failed to open file");
                        names.iter().for_each(|name| {
                            file.write_all(format!("{name}\n").as_bytes()).ok();
                        });
                        file.flush().ok();
                        sort_and_dedup_file(&self.config_txt_path).ok();
                        write_color_buffer(
                            &BufferWriter::stdout(ColorChoice::Always),
                            get_writable_color(Some(Color::Rgb(255, 175, 0)), no_color),
                            &format!("Added to the {CONFIG_CRITICAL_SYSTEMS} file."),
                            true,
                        )
                        .ok();
                        crate::stdout::newline();
                    }
                }
                None => {
                    let msg = format!("No {computer_type:?} found.");
                    write_color_buffer(
                        &BufferWriter::stdout(ColorChoice::Always),
                        get_writable_color(Some(Color::Rgb(215, 0, 0)), no_color),
                        msg.as_str(),
                        true,
                    )
                    .ok();
                    crate::stdout::newline();
                }
            }
        }
    }
}

/// Rewrites the given file with its lines deduplicated and sorted alphabetically.
fn sort_and_dedup_file(file_path: &Path) -> io::Result<()> {
    let file = fs::File::open(file_path)?;
    let reader = BufReader::new(file);

    // Read lines, remove duplicates, and sort.
    let mut lines: HashSet<String> = HashSet::new();
    for line in reader.lines() {
        lines.insert(line?);
    }
    let mut sorted_lines: Vec<String> = lines.into_iter().collect();
    sorted_lines.sort();

    // Overwrite the file.
    let mut file = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(file_path)?;
    for line in sorted_lines {
        writeln!(file, "{line}")?;
    }
    file.flush().ok();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_get_critical_computers() {
        let mut config = ConfigCriticalSystems::new();
        let data = json!({
            "Event": {
                "System": {
                    "Channel": "Security",
                    "EventID": 4768,
                    "Computer": "DC1"
                }
            }
        });
        config.find_critical_computers(&data);
        assert!(
            config
                .computers
                .get(&ComputerType::DomainController)
                .unwrap()
                .contains("DC1")
        );

        let data = json!({
            "Event": {
                "System": {
                    "Channel": "Security",
                    "EventID": 5145,
                    "Computer": "FileServer1"
                },
                "EventData": {
                    "ShareName": r"\\*\IPC$"
                }
            }
        });
        config.find_critical_computers(&data);
        assert!(!config.computers.contains_key(&ComputerType::FileServer));

        let data = json!({
            "Event": {
                "System": {
                    "Channel": "Security",
                    "EventID": 5145,
                    "Computer": "FileServer2"
                },
                "EventData": {
                    "ShareName": r"\\*\Share$"
                }
            }
        });
        config.find_critical_computers(&data);
        assert!(
            config
                .computers
                .get(&ComputerType::FileServer)
                .unwrap()
                .contains("FileServer2")
        );
    }
}
