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

use itertools::Itertools;
use nested::Nested;

use crate::detections::configs::StoredStatic;

use super::html_escape_value;

/// Appends to `html_output_stock` a Markdown table of computer names and the MITRE ATT&CK
/// tactics detected on them (with unique and total counts), for the HTML report.
pub(crate) fn _output_html_computer_by_mitre_attck(
    html_output_stock: &mut Nested<String>,
    stored_static: &StoredStatic,
) {
    html_output_stock.push("### MITRE ATT&CK Tactics:{#computers_with_mitre_attck_detections}");
    if stored_static.computer_mitre_attck_map.is_empty() {
        html_output_stock.push("- No computers were detected with MITRE ATT&CK Tactics.<br>Make sure you run Hayabusa with a profile that includes %MitreTactics% in order to get this info.<br>");
    }
    for (idx, sorted_output_map) in stored_static
        .computer_mitre_attck_map
        .iter()
        .sorted_by(|a, b| {
            Ord::cmp(
                &format!("{}-{}", b.value()[b.value().len() - 1].0, b.key()),
                &format!("{}-{}", a.value()[a.value().len() - 1].0, a.key()),
            )
        })
        .enumerate()
    {
        if idx == 0 {
            html_output_stock.push("|Computer| MITRE ATT&CK Tactics|");
            html_output_stock.push("|---|---|");
        }
        html_output_stock.push(format!(
            "|{}|{}|",
            html_escape_value(sorted_output_map.key()),
            sorted_output_map
                .value()
                .iter()
                .map(|(tactic, unique, total)| format!(
                    "{} ({} &#124; {})",
                    html_escape_value(tactic),
                    unique,
                    total
                ))
                .join("<br>")
        ));
    }
    // Scope the accumulated counts to this single report: clear both accumulators after the table is
    // emitted so a subsequent report generated in the same process (e.g. across tests) starts clean
    // instead of leaking keys and undercounting `unique`.
    stored_static.computer_mitre_attck_map.clear();
    stored_static.computer_mitre_attck_unique_keys.clear();
}
