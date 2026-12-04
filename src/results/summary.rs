use std::cmp;
use std::io::Write;
use std::str::FromStr;

use chrono::{DateTime, Local, TimeZone};
use comfy_table::presets::UTF8_FULL;
use comfy_table::*;
use compact_str::CompactString;
use hashbrown::{HashMap, HashSet};
use itertools::Itertools;
use krapslog::build_sparkline;
use nested::Nested;
use num_format::{Locale, ToFormattedString};
use strum::IntoEnumIterator;
use termcolor::{BufferWriter, Color, ColorChoice, ColorSpec, WriteColor};
use terminal_size::Width;
use terminal_size::terminal_size;

use crate::detections::configs::{CURRENT_EXE_PATH, StoredStatic, TimeFormatOptions};
use crate::detections::message::DetectInfo;
use crate::detections::utils::{
    self, check_setting_path, format_time, get_writable_color, output_and_data_stack_for_html,
    write_color_buffer,
};
use crate::level::{_get_output_color, LEVEL, create_output_color_map};
use crate::options::htmlreport::{self, RESULTS_SUMMARY_SECTION};

use super::html_stock::_output_html_computer_by_mitre_attck;
use super::{
    Colors, OutputWriter, ResultOutputState, get_histogram_marker_timestamps, html_escape_value,
};

/// Folds a batch of detections into `result_state`: records the detection timestamps and the
/// IDs of detected records, and (unless no-summary is set) updates the per-level counts by
/// date, computer, and rule, plus the rule author statistics used by the results summary.
///
/// The collected timestamps are raw UTC epoch seconds. Only the axis markers of the detection
/// frequency timeline are drawn in the display timezone, and they are shifted where they are
/// rendered; see [`get_histogram_marker_timestamps`].
pub(crate) fn calc_statistic_info(
    detect_infos: &[DetectInfo],
    duplicate_indices: &HashSet<usize>,
    result_state: &mut ResultOutputState,
    stored_static: &StoredStatic,
) {
    let output_option = stored_static.output_option.as_ref().unwrap();
    for (i, detect_info) in detect_infos.iter().enumerate() {
        if duplicate_indices.contains(&i) {
            continue;
        }
        result_state
            .timestamps
            .push(detect_info.detected_time.timestamp());
        match &detect_info.agg_result {
            None => {
                result_state
                    .detected_record_idset
                    .insert(CompactString::from(format!(
                        "{}_{}",
                        detect_info.detected_time, detect_info.eventid
                    )));
            }
            Some(agg_result) => {
                agg_result
                    .agg_record_time_info
                    .iter()
                    .for_each(|record_time_info| {
                        result_state
                            .detected_record_idset
                            .insert(CompactString::from(format!(
                                "{}_{}",
                                record_time_info.time, record_time_info.event_id
                            )));
                    });
            }
        }
        if !output_option.no_summary {
            let level_index = detect_info.level.index();
            let author_list = extract_author_name(&detect_info.ruleauthor);
            let author_str = author_list.iter().join(", ");
            result_state.detect_rule_authors.insert(
                detect_info.rule_path.to_owned(),
                author_str.to_string().into(),
            );

            if author_str != "-"
                && !result_state
                    .detected_rule_files
                    .contains(&detect_info.rule_path)
            {
                result_state
                    .detected_rule_files
                    .insert(detect_info.rule_path.to_owned());
                for author in author_list.iter() {
                    *result_state
                        .rule_author_counter
                        .entry(CompactString::from(author))
                        .or_insert(0) += 1;
                }
            }
            if !result_state.detected_rule_ids.contains(&detect_info.ruleid) {
                result_state
                    .detected_rule_ids
                    .insert(detect_info.ruleid.to_owned());
                result_state.unique_detect_counts_by_level[level_index] += 1;
            }
            let computer_names = match &detect_info.agg_result {
                None => vec![detect_info.computername.clone()],
                Some(agg) => agg
                    .agg_record_time_info
                    .iter()
                    .map(|record_time_info| CompactString::from(record_time_info.computer.clone()))
                    .collect::<std::collections::HashSet<_>>() // Convert to HashSet to remove duplicates
                    .into_iter()
                    .sorted()
                    .collect(),
            };
            for computername in &computer_names {
                let computer_rule_check_key =
                    CompactString::from(format!("{}|{}", computername, detect_info.rule_path));
                if !result_state
                    .detected_computer_and_rule_names
                    .contains(&computer_rule_check_key)
                {
                    result_state
                        .detected_computer_and_rule_names
                        .insert(computer_rule_check_key);
                    countup_aggregation(
                        &mut result_state.detect_counts_by_computer_and_level,
                        &detect_info.level,
                        computername,
                    );
                }
            }
            result_state.rule_title_path_map.insert(
                detect_info.ruletitle.to_owned(),
                detect_info.rule_path.to_owned(),
            );

            countup_aggregation(
                &mut result_state.detect_counts_by_date_and_level,
                &detect_info.level,
                &format_time(
                    &detect_info.detected_time,
                    true,
                    &output_option.time_format_options,
                ),
            );
            countup_aggregation(
                &mut result_state.detect_counts_by_rule_and_level,
                &detect_info.level,
                &detect_info.ruletitle,
            );
            let level_index = detect_info.level.index();
            result_state.total_detect_counts_by_level[level_index] += 1;
        }
    }
}
/// Prints everything that follows the timeline itself: the rule author table, the detection
/// frequency timeline (if requested), and the results summary (event counts, detection counts
/// per level/date/computer/rule). Also accumulates the same content for the HTML report if enabled.
pub fn output_result_summary(
    stored_static: &StoredStatic,
    output_writer: &mut OutputWriter,
    result_state: &ResultOutputState,
    html_reporter: &mut htmlreport::HtmlReporter,
) {
    if output_writer.display_flag {
        println!();
    }

    let terminal_width = match terminal_size() {
        Some((Width(w), _)) => w as usize,
        None => 100,
    };

    let output_option = stored_static.output_option.as_ref().unwrap();
    if !output_option.no_summary && !result_state.rule_author_counter.is_empty() {
        write_color_buffer(
            &output_writer.display_writer,
            get_writable_color(
                Some(Color::Rgb(0, 255, 0)),
                stored_static.common_options.no_color,
            ),
            "Rule Authors:",
            false,
        )
        .ok();
        write_color_buffer(
            &output_writer.display_writer,
            get_writable_color(None, stored_static.common_options.no_color),
            " ",
            true,
        )
        .ok();

        println!();
        let table_column_num = if terminal_width <= 72 {
            // A 2-column authors table is up to ~73 chars wide (a 27-char author + " (NNN)" count
            // + comfy_table padding/borders), so on a narrower terminal fall back to a single
            // column instead of letting the table overflow/wrap.
            1
        } else if terminal_width <= 105 {
            2
        } else if terminal_width < 140 {
            3
        } else if terminal_width < 175 {
            4
        } else if terminal_width <= 210 {
            5
        } else {
            6
        };
        output_detected_rule_authors(&result_state.rule_author_counter, table_column_num);
    }

    println!();
    if output_option.visualize_timeline {
        _print_timeline_hist(
            &result_state.timestamps,
            terminal_width,
            3,
            &output_option.time_format_options,
            &Local,
        );
        println!();
    }

    let mut html_output_stock = Nested::<String>::new();
    if !output_option.no_summary {
        output_writer.disp_wtr_buf.clear();
        write_color_buffer(
            &output_writer.display_writer,
            get_writable_color(
                Some(Color::Rgb(0, 255, 0)),
                stored_static.common_options.no_color,
            ),
            "Results Summary:",
            false,
        )
        .ok();

        if let Some(timeline_start_time) = result_state.timeline_start_time {
            output_and_data_stack_for_html(
                &format!(
                    "First timestamp: {}",
                    utils::format_time(
                        &timeline_start_time,
                        false,
                        &stored_static
                            .output_option
                            .as_ref()
                            .unwrap()
                            .time_format_options
                    )
                ),
                RESULTS_SUMMARY_SECTION,
                &stored_static.html_report_flag,
                html_reporter,
            );
        }
        if let Some(timeline_end_time) = result_state.timeline_end_time {
            output_and_data_stack_for_html(
                &format!(
                    "Last timestamp: {}",
                    utils::format_time(
                        &timeline_end_time,
                        false,
                        &stored_static
                            .output_option
                            .as_ref()
                            .unwrap()
                            .time_format_options
                    )
                ),
                RESULTS_SUMMARY_SECTION,
                &stored_static.html_report_flag,
                html_reporter,
            );
            println!();
        }
        if let Some(detect_starttime) = result_state.detect_starttime {
            output_and_data_stack_for_html(
                &format!(
                    "First detection: {}",
                    utils::format_time(
                        &detect_starttime,
                        false,
                        &stored_static
                            .output_option
                            .as_ref()
                            .unwrap()
                            .time_format_options
                    )
                ),
                RESULTS_SUMMARY_SECTION,
                &stored_static.html_report_flag,
                html_reporter,
            );
        }
        if let Some(detect_endtime) = result_state.detect_endtime {
            output_and_data_stack_for_html(
                &format!(
                    "Last detection: {}",
                    utils::format_time(
                        &detect_endtime,
                        false,
                        &stored_static
                            .output_option
                            .as_ref()
                            .unwrap()
                            .time_format_options
                    )
                ),
                RESULTS_SUMMARY_SECTION,
                &stored_static.html_report_flag,
                html_reporter,
            );
            println!();
        }

        let reduced_record_cnt: u128 =
            result_state.record_cnt - result_state.detected_record_idset.len() as u128;
        let reduced_percent = if result_state.record_cnt == 0 {
            0 as f64
        } else {
            (reduced_record_cnt as f64) / (result_state.record_cnt as f64) * 100.0
        };
        write_color_buffer(
            &output_writer.display_writer,
            get_writable_color(
                Some(Color::Rgb(255, 255, 0)),
                stored_static.common_options.no_color,
            ),
            "Events with hits",
            false,
        )
        .ok();
        write_color_buffer(
            &output_writer.display_writer,
            get_writable_color(None, stored_static.common_options.no_color),
            " / ",
            false,
        )
        .ok();
        write_color_buffer(
            &output_writer.display_writer,
            get_writable_color(
                Some(Color::Rgb(0, 255, 255)),
                stored_static.common_options.no_color,
            ),
            "Total events",
            false,
        )
        .ok();
        write_color_buffer(
            &output_writer.display_writer,
            get_writable_color(None, stored_static.common_options.no_color),
            ": ",
            false,
        )
        .ok();
        let saved_alerts_output =
            (result_state.record_cnt - reduced_record_cnt).to_formatted_string(&Locale::en);
        write_color_buffer(
            &output_writer.display_writer,
            get_writable_color(
                Some(Color::Rgb(255, 255, 0)),
                stored_static.common_options.no_color,
            ),
            &saved_alerts_output,
            false,
        )
        .ok();
        write_color_buffer(
            &output_writer.display_writer,
            get_writable_color(None, stored_static.common_options.no_color),
            " / ",
            false,
        )
        .ok();

        let all_record_output = result_state.record_cnt.to_formatted_string(&Locale::en);
        write_color_buffer(
            &output_writer.display_writer,
            get_writable_color(
                Some(Color::Rgb(0, 255, 255)),
                stored_static.common_options.no_color,
            ),
            &all_record_output,
            false,
        )
        .ok();
        write_color_buffer(
            &output_writer.display_writer,
            get_writable_color(None, stored_static.common_options.no_color),
            " (",
            false,
        )
        .ok();
        let reduction_output = format!(
            "Data reduction: {} events ({:.2}%)",
            reduced_record_cnt.to_formatted_string(&Locale::en),
            reduced_percent
        );
        write_color_buffer(
            &output_writer.display_writer,
            get_writable_color(
                Some(Color::Rgb(0, 255, 0)),
                stored_static.common_options.no_color,
            ),
            &reduction_output,
            false,
        )
        .ok();

        write_color_buffer(
            &output_writer.display_writer,
            get_writable_color(None, stored_static.common_options.no_color),
            ")",
            true,
        )
        .ok();
        if stored_static.enable_recover_records {
            write_color_buffer(
                &output_writer.display_writer,
                get_writable_color(
                    Some(Color::Rgb(0, 255, 255)),
                    stored_static.common_options.no_color,
                ),
                "Recovered records",
                false,
            )
            .ok();
            write_color_buffer(
                &output_writer.display_writer,
                get_writable_color(None, stored_static.common_options.no_color),
                ": ",
                false,
            )
            .ok();
            let recovered_record_output = result_state
                .recover_record_cnt
                .to_formatted_string(&Locale::en);
            write_color_buffer(
                &output_writer.display_writer,
                get_writable_color(
                    Some(Color::Rgb(0, 255, 255)),
                    stored_static.common_options.no_color,
                ),
                &recovered_record_output,
                true,
            )
            .ok();
        }
        println!();

        if stored_static.html_report_flag {
            html_output_stock.push(format!("- Events with hits: {}", saved_alerts_output));
            html_output_stock.push(format!("- Total events analyzed: {}", all_record_output));
            html_output_stock.push(format!("- {reduction_output}"));
            html_output_stock.push(format!(
                "- Recovered events analyzed: {}",
                result_state
                    .recover_record_cnt
                    .to_formatted_string(&Locale::en)
            ));
        }

        let color_map = create_output_color_map(stored_static.common_options.no_color);
        _print_unique_results(
            &result_state.total_detect_counts_by_level,
            &result_state.unique_detect_counts_by_level,
            (
                CompactString::from("Total | Unique"),
                CompactString::from("detections"),
            ),
            &color_map,
            &mut html_output_stock,
            stored_static.html_report_flag,
        );
        println!();
        if let Some(timeline_start_time) = result_state.timeline_start_time {
            let ts = format!(
                "First timestamp: {}",
                format_time(
                    &timeline_start_time,
                    false,
                    &stored_static
                        .output_option
                        .as_ref()
                        .unwrap()
                        .time_format_options
                )
            );
            write_color_buffer(
                &BufferWriter::stdout(ColorChoice::Always),
                None,
                ts.as_str(),
                true,
            )
            .ok();
        }
        if let Some(timeline_end_time) = result_state.timeline_end_time {
            let ts = format!(
                "Last timestamp: {}",
                format_time(
                    &timeline_end_time,
                    false,
                    &stored_static
                        .output_option
                        .as_ref()
                        .unwrap()
                        .time_format_options
                )
            );
            write_color_buffer(
                &BufferWriter::stdout(ColorChoice::Always),
                None,
                ts.as_str(),
                true,
            )
            .ok();
            println!();
        }
        if let Some(detect_starttime) = result_state.detect_starttime {
            let ts = format!(
                "First detection: {}",
                format_time(
                    &detect_starttime,
                    false,
                    &stored_static
                        .output_option
                        .as_ref()
                        .unwrap()
                        .time_format_options
                )
            );
            write_color_buffer(
                &BufferWriter::stdout(ColorChoice::Always),
                None,
                ts.as_str(),
                true,
            )
            .ok();
        }
        if let Some(detect_endtime) = result_state.detect_endtime {
            let ts = format!(
                "Last detection: {}",
                format_time(
                    &detect_endtime,
                    false,
                    &stored_static
                        .output_option
                        .as_ref()
                        .unwrap()
                        .time_format_options
                )
            );
            write_color_buffer(
                &BufferWriter::stdout(ColorChoice::Always),
                None,
                ts.as_str(),
                true,
            )
            .ok();
            println!();
        }

        _print_detection_summary_by_date(
            &result_state.detect_counts_by_date_and_level,
            &color_map,
            &mut html_output_stock,
            stored_static,
        );
        println!();
        println!();
        if stored_static.html_report_flag {
            html_output_stock.push("");
        }

        _print_detection_summary_by_computer(
            &result_state.detect_counts_by_computer_and_level,
            &color_map,
            &mut html_output_stock,
            stored_static,
        );
        println!();
        if stored_static.html_report_flag {
            html_output_stock.push("");
        }

        _print_detection_summary_tables(
            &result_state.detect_counts_by_rule_and_level,
            &color_map,
            (
                &result_state.rule_title_path_map,
                &result_state.detect_rule_authors,
            ),
            &mut html_output_stock,
            stored_static,
            cmp::min((terminal_width / 2).saturating_sub(15), 200),
        );
        println!();
        if stored_static.html_report_flag {
            html_output_stock.push("");
        }
    }
    if stored_static.html_report_flag {
        _output_html_computer_by_mitre_attck(&mut html_output_stock, stored_static);
        html_reporter.add_md_data(RESULTS_SUMMARY_SECTION, html_output_stock);
    }
}
fn _get_table_color(
    color_map: &HashMap<LEVEL, Colors>,
    level: &LEVEL,
) -> Option<comfy_table::Color> {
    let mut color = None;
    if let Some(colors) = color_map.get(level) {
        color = Some(colors.table_color);
    }
    color
}

/// Draw the upper and lower axis labels and their stems using krapslog's layout. Each
/// label must fit at its own column before it can be written. A chart that does
/// not fit is omitted as a whole; a label starting at column zero is valid.
fn timeline_markers<Tz: TimeZone>(
    timestamps: &[i64],
    width: usize,
    time_format: &TimeFormatOptions,
    display_tz: &Tz,
) -> Option<(Vec<String>, Vec<String>)> {
    let count = timestamps.len().saturating_sub(2).min(18);
    if count < 3 || width < 2 {
        return None;
    }
    let intervals = count - 1;
    let bottom_count = (count / 2).next_multiple_of(2);
    // Bottom labels use the start of a sample and top labels use the preceding
    // event. Only these (at most 18) timestamps need display-timezone conversion.
    let samples: Vec<_> = (0..count)
        .map(|i| {
            let boundary =
                (i as u128 * timestamps.len() as u128).div_ceil(intervals as u128) as usize;
            timestamps[boundary - usize::from(i >= bottom_count)]
        })
        .collect();
    let labels = get_histogram_marker_timestamps(time_format, &samples, display_tz);
    let mut top = vec![" ".repeat(width); count - bottom_count + 1];
    let mut bottom = vec![" ".repeat(width); bottom_count + 1];
    // Use the same accumulated spacing as krapslog so marker stems stay in the
    // same columns even when floating-point rounding affects an interior column.
    let step = (width - 2) as f64 / intervals as f64;
    let mut offset: f64 = 0.0;
    for (i, &ts) in labels.iter().enumerate() {
        let col = if i == intervals {
            width - 1
        } else {
            offset.ceil() as usize
        };
        offset += step;
        let label = DateTime::from_timestamp(ts, 0)?.naive_utc().to_string();
        let (rows, label_row, stems, start) = if i < bottom_count {
            let row = bottom_count - i;
            (&mut bottom, row, 0..row, col)
        } else {
            let row = intervals - i;
            let start = (col + 1).checked_sub(label.len())?;
            let height = top.len();
            (&mut top, row, row + 1..height, start)
        };
        if label.len() > width - start {
            return None;
        }
        rows[label_row].replace_range(start..start + label.len(), &label);
        for row in &mut rows[stems] {
            row.replace_range(col..col + 1, "|");
        }
    }
    Some((top, bottom))
}

/// Prints the detection frequency timeline (a sparkline histogram of detection timestamps with
/// time markers) to stdout. Requires at least 5 events to render.
///
/// `timestamps` are the raw UTC epoch seconds collected by [`calc_statistic_info`]. The
/// sparkline is binned from them as they are, so its bins stay a faithful picture of the real
/// instants; only the axis markers, which the marker builder formats as UTC without a timezone,
/// are shifted into `display_tz` -- see [`get_histogram_marker_timestamps`]. The markers carry no
/// offset either way, so `time_format` names the timezone in the title.
fn _print_timeline_hist<Tz: TimeZone>(
    timestamps: &[i64],
    length: usize,
    side_margin_size: usize,
    time_format: &TimeFormatOptions,
    display_tz: &Tz,
) {
    if timestamps.is_empty() {
        return;
    }

    let buf_wtr = BufferWriter::stdout(ColorChoice::Always);
    let mut wtr = buf_wtr.buffer();
    wtr.set_color(ColorSpec::new().set_fg(None)).ok();

    if timestamps.len() < 5 {
        writeln!(
            wtr,
            "Detection Frequency Timeline requires at least 5 events.",
        )
        .ok();
        buf_wtr.print(&wtr).ok();
        return;
    }

    // "local time" rather than a concrete offset for the default mode: a dataset can span a DST
    // transition and so have no single offset. An explicitly requested fixed offset is stable and
    // can be shown directly.
    let title = format!(
        "Detection Frequency Timeline ({})",
        timeline_timezone_label(time_format)
    );
    // On a very narrow terminal there is not enough room to draw the histogram. Skip it rather
    // than underflow the `usize` width math below — an underflow would make `" ".repeat(...)`
    // attempt an enormous allocation and pass a huge width to the sparkline/marker builders.
    let inner_width = length.saturating_sub(side_margin_size.saturating_mul(2));
    if length < title.len() || inner_width == 0 {
        buf_wtr.print(&wtr).ok();
        return;
    }
    let Some((header, footer)) = timeline_markers(timestamps, inner_width, time_format, display_tz)
    else {
        return;
    };

    let header_row_space = (length - title.len()) / 2;
    writeln!(wtr, "{}{}", " ".repeat(header_row_space), title).ok();
    println!();

    let sparkline = build_sparkline(timestamps, inner_width, 5_usize);
    for header_str in header {
        writeln!(
            wtr,
            "{}{}",
            " ".repeat(side_margin_size.saturating_sub(1)),
            header_str
        )
        .ok();
    }
    for line in sparkline.lines() {
        writeln!(
            wtr,
            "{}{}",
            " ".repeat(side_margin_size.saturating_sub(1)),
            line
        )
        .ok();
    }
    for footer_str in footer {
        writeln!(
            wtr,
            "{}{}",
            " ".repeat(side_margin_size.saturating_sub(1)),
            footer_str
        )
        .ok();
    }

    buf_wtr.print(&wtr).ok();
}

/// Describes the timezone used by the detection-frequency timeline's axis markers.
fn timeline_timezone_label(time_format: &TimeFormatOptions) -> String {
    if time_format.is_utc_output() {
        "UTC".to_string()
    } else if let Some(timezone) = time_format.timezone.as_ref() {
        format!("UTC{timezone}")
    } else {
        "local time".to_string()
    }
}

/// Increments the counter for `entry_key` in the inner map for `level`, falling back to the
/// UNDEFINED level's map if the level has no entry.
fn countup_aggregation(
    count_map: &mut HashMap<LEVEL, HashMap<CompactString, i128>>,
    level: &LEVEL,
    entry_key: &str,
) {
    let mut detect_counts_by_rules = count_map
        .get(level)
        .unwrap_or_else(|| count_map.get(&LEVEL::UNDEFINED).unwrap())
        .to_owned();
    *detect_counts_by_rules.entry(entry_key.into()).or_insert(0) += 1;
    count_map.insert(level.clone(), detect_counts_by_rules);
}
/// Prints the total and unique detection counts (overall and per level, with percentages) to
/// stdout, and accumulates the same information for the HTML report when enabled.
pub(crate) fn _print_unique_results(
    counts_by_level: &[u128],
    unique_counts_by_level: &[u128],
    head_and_tail_word: (CompactString, CompactString),
    color_map: &HashMap<LEVEL, Colors>,
    html_output_stock: &mut Nested<String>,
    html_output_flag: bool,
) {
    // The counts are stored in ascending level order, but levels are displayed from highest to
    // lowest, so iterate over them in reverse.
    let mut counts_by_level_rev = counts_by_level.iter().rev();
    let mut unique_counts_by_level_rev = unique_counts_by_level.iter().rev();

    let total_count = counts_by_level.iter().sum::<u128>();
    let unique_total_count = unique_counts_by_level.iter().sum::<u128>();
    // Output the totals across all levels first.
    write_color_buffer(
        &BufferWriter::stdout(ColorChoice::Always),
        None,
        &format!(
            "{} {}: {} | {}",
            head_and_tail_word.0,
            head_and_tail_word.1,
            total_count.to_formatted_string(&Locale::en),
            unique_total_count.to_formatted_string(&Locale::en)
        ),
        true,
    )
    .ok();

    let mut total_detect_md = vec!["- Total detections:".to_string()];
    let mut unique_detect_md = vec!["- Unique detections:".to_string()];

    for level_name in LEVEL::iter().rev() {
        if level_name == LEVEL::UNDEFINED {
            continue;
        }
        let count_by_level = *counts_by_level_rev.next().unwrap();
        let unique_count_by_level = *unique_counts_by_level_rev.next().unwrap();
        let percent = if total_count == 0 {
            0 as f64
        } else {
            (count_by_level as f64) / (total_count as f64) * 100.0
        };
        let unique_percent = if unique_total_count == 0 {
            0 as f64
        } else {
            (unique_count_by_level as f64) / (unique_total_count as f64) * 100.0
        };
        if html_output_flag {
            total_detect_md.push(format!(
                "    - {}: {} ({:.2}%)",
                level_name.to_full(),
                count_by_level.to_formatted_string(&Locale::en),
                percent
            ));
            unique_detect_md.push(format!(
                "    - {}: {} ({:.2}%)",
                level_name.to_full(),
                unique_count_by_level.to_formatted_string(&Locale::en),
                unique_percent
            ));
        }
        let output_raw_str = format!(
            "{} {} {}: {} ({:.2}%) | {} ({:.2}%)",
            head_and_tail_word.0,
            level_name.to_full(),
            head_and_tail_word.1,
            count_by_level.to_formatted_string(&Locale::en),
            percent,
            unique_count_by_level.to_formatted_string(&Locale::en),
            unique_percent
        );
        write_color_buffer(
            &BufferWriter::stdout(ColorChoice::Always),
            _get_output_color(color_map, &level_name),
            &output_raw_str,
            true,
        )
        .ok();
    }
    if html_output_flag {
        html_output_stock.extend(total_detect_md.iter());
        html_output_stock.extend(unique_detect_md.iter());
    }
}
/// Output the date with the highest detection count for each level.
fn _print_detection_summary_by_date(
    detect_counts_by_date: &HashMap<LEVEL, HashMap<CompactString, i128>>,
    color_map: &HashMap<LEVEL, Colors>,
    html_output_stock: &mut Nested<String>,
    stored_static: &StoredStatic,
) {
    let buf_wtr = BufferWriter::stdout(ColorChoice::Always);
    let mut wtr = buf_wtr.buffer();
    wtr.set_color(ColorSpec::new().set_fg(None)).ok();
    let output_header = "Dates with most total detections:";
    write_color_buffer(&buf_wtr, None, output_header, true).ok();

    if stored_static.html_report_flag {
        html_output_stock.push(format!("- {output_header}"));
    }
    for (i, level) in LEVEL::iter().rev().enumerate() {
        if level == LEVEL::UNDEFINED {
            continue;
        }
        // An inner map was inserted for every level when ResultOutputState was initialized, so the
        // lookup is guaranteed to be Some and unwrap is called directly.
        let detections_by_day = detect_counts_by_date.get(&level).unwrap();
        let mut max_detect_str = CompactString::default();
        let mut max_date: Option<&CompactString> = None;
        let mut tmp_cnt: i128 = 0;
        let mut exist_max_data = false;
        for (date, cnt) in detections_by_day {
            // On a tie, pick the lexicographically-smallest date string so the
            // choice is deterministic rather than HashMap-iteration-dependent.
            // (The key is the already-formatted date, so this is lexical, not
            // necessarily chronological under non-ISO date formats — fine, since
            // only determinism matters here.)
            if *cnt > tmp_cnt || (*cnt == tmp_cnt && exist_max_data && Some(date) < max_date) {
                exist_max_data = true;
                max_date = Some(date);
                tmp_cnt = *cnt;
            }
        }
        if let Some(date) = max_date {
            max_detect_str =
                format!("{} ({})", date, tmp_cnt.to_formatted_string(&Locale::en)).into();
        }
        wtr.set_color(ColorSpec::new().set_fg(_get_output_color(color_map, &level)))
            .ok();
        if !exist_max_data {
            max_detect_str = "n/a".into();
        }
        let output_str = format!("{}: {}", level.to_full(), max_detect_str);
        write!(wtr, "{output_str}").ok();
        // Print a ", " separator after every level except the last displayed one (count() - 2
        // because UNDEFINED, the final item of the reversed iteration, is skipped).
        if i != LEVEL::iter().count() - 2 {
            wtr.set_color(ColorSpec::new().set_fg(None)).ok();
            write!(wtr, ", ").ok();
        }
        if stored_static.html_report_flag {
            html_output_stock.push(format!("    - {output_str}"));
        }
    }
    buf_wtr.print(&wtr).ok();
}
/// Output the top 5 computers with the most unique detections for each level (the HTML report
/// gets the full list).
fn _print_detection_summary_by_computer(
    detect_counts_by_computer: &HashMap<LEVEL, HashMap<CompactString, i128>>,
    color_map: &HashMap<LEVEL, Colors>,
    html_output_stock: &mut Nested<String>,
    stored_static: &StoredStatic,
) {
    let buf_wtr = BufferWriter::stdout(ColorChoice::Always);
    let mut wtr = buf_wtr.buffer();
    wtr.set_color(ColorSpec::new().set_fg(None)).ok();

    writeln!(wtr, "Top 5 computers with most unique detections:").ok();
    for level in LEVEL::iter().rev() {
        if level == LEVEL::UNDEFINED {
            continue;
        }
        // An inner map was inserted for every level when ResultOutputState was initialized, so the
        // lookup is guaranteed to be Some and unwrap is called directly.
        let detections_by_computer = detect_counts_by_computer.get(&level).unwrap();
        let mut result_vec = Nested::<String>::new();
        // Exclude entries where the computer name is "-" from the aggregation.
        let mut sorted_detections: Vec<(&CompactString, &i128)> = detections_by_computer
            .iter()
            .filter(|detection| detection.0.as_str() != "-")
            .collect();

        // Sort by count descending, then by name ascending so equal-count
        // entries have a deterministic (rather than HashMap-iteration-dependent)
        // order.
        sorted_detections.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));

        // For HTML output, display all computer names.
        if stored_static.html_report_flag {
            html_output_stock.push(format!(
                "### Computers with most unique {} detections: {{#computers_with_most_unique_{}_detections}}",
                level.to_full(),
                level.to_full(),
            ));
            for detection in sorted_detections.iter() {
                html_output_stock.push(format!(
                    "- {} ({})",
                    html_escape_value(detection.0),
                    detection.1.to_formatted_string(&Locale::en)
                ));
            }
            html_output_stock.push("");
        }
        for detection in sorted_detections.iter().take(5) {
            result_vec.push(format!(
                "{} ({})",
                detection.0,
                detection.1.to_formatted_string(&Locale::en)
            ));
        }
        let result_str = if result_vec.is_empty() {
            "n/a".to_string()
        } else {
            result_vec.iter().collect::<Vec<_>>().join(", ")
        };

        wtr.set_color(ColorSpec::new().set_fg(_get_output_color(color_map, &level)))
            .ok();
        writeln!(wtr, "{}: {}", level.to_full(), result_str).ok();
    }
    buf_wtr.print(&wtr).ok();
}

/// Returns the prefix of `s` containing at most `max` characters, cut at a UTF-8 char boundary.
///
/// Rule titles and Sigma author names are arbitrary user-supplied UTF-8 (Hayabusa is used heavily
/// with Japanese rules), so a raw byte slice like `&s[..n]` panics with "byte index N is not a
/// char boundary" whenever `n` lands inside a multi-byte character. Slicing by character index
/// avoids that and also matches the display-width intent better than a byte count.
fn truncate_chars(s: &str, max: usize) -> &str {
    match s.char_indices().nth(max) {
        Some((byte_idx, _)) => &s[..byte_idx],
        None => s, // fewer than (or exactly) `max` chars: nothing to truncate
    }
}

/// Output the rules with the most detections for each level in table format (top 5 per level;
/// the HTML report gets the full list). Rule titles longer than `limit_num` characters are
/// truncated with "...".
fn _print_detection_summary_tables(
    detect_counts_by_rule_and_level: &HashMap<LEVEL, HashMap<CompactString, i128>>,
    color_map: &HashMap<LEVEL, Colors>,
    (rule_title_path_map, rule_detect_author_map): (
        &HashMap<CompactString, CompactString>,
        &HashMap<CompactString, CompactString>,
    ),
    html_output_stock: &mut Nested<String>,
    stored_static: &StoredStatic,
    limit_num: usize,
) {
    let buf_wtr = BufferWriter::stdout(ColorChoice::Always);
    let mut wtr = buf_wtr.buffer();
    wtr.set_color(ColorSpec::new().set_fg(None)).ok();
    let mut output = vec![];
    let mut col_color = vec![];
    for level in LEVEL::iter().rev() {
        if level == LEVEL::UNDEFINED {
            continue;
        }

        let mut col_output: Nested<String> = Nested::<String>::new();
        col_output.push(format!("Top {} alerts:", level.to_full()));

        col_color.push(_get_table_color(color_map, &level));

        // An inner map was inserted for every level when ResultOutputState was initialized, so the
        // lookup is guaranteed to be Some and unwrap is called directly.
        let detections_by_computer = detect_counts_by_rule_and_level.get(&level).unwrap();
        let mut sorted_detections: Vec<(&CompactString, &i128)> =
            detections_by_computer.iter().collect();

        // Sort by count descending, then by name ascending so equal-count
        // entries have a deterministic (rather than HashMap-iteration-dependent)
        // order.
        sorted_detections.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));

        // For HTML output, list every rule rather than only the top five.
        if stored_static.html_report_flag {
            html_output_stock.push(format!(
                "### All {} alerts: {{#all_{}_alerts}}",
                level.to_full(),
                level.to_full()
            ));
            let rule_path = stored_static.output_option.as_ref().unwrap().rules.clone();
            let rule_encoded =
                check_setting_path(&CURRENT_EXE_PATH.to_path_buf(), "encoded_rules.yml", true)
                    .unwrap();
            let is_encoded_rule = rule_encoded.exists() && rule_encoded.to_path_buf() == rule_path;
            for detection in sorted_detections.iter() {
                let not_found_str = CompactString::from_str("<Not Found Path>").unwrap();
                let rule_path = rule_title_path_map
                    .get(detection.0)
                    .unwrap_or(&not_found_str);
                if is_encoded_rule {
                    html_output_stock.push(format!(
                        "- {} ({}) - {}",
                        html_escape_value(detection.0),
                        detection.1.to_formatted_string(&Locale::en),
                        html_escape_value(
                            rule_detect_author_map
                                .get(rule_path)
                                .unwrap_or(&not_found_str)
                        )
                    ));
                } else {
                    html_output_stock.push(format!(
                        "- [{}]({}) ({}) - {}",
                        html_escape_value(detection.0),
                        rule_path.replace('\\', "/"),
                        detection.1.to_formatted_string(&Locale::en),
                        html_escape_value(
                            rule_detect_author_map
                                .get(rule_path)
                                .unwrap_or(&not_found_str)
                        )
                    ));
                }
            }
            html_output_stock.push("");
        }

        let take_cnt = 5;
        for detection in sorted_detections.iter().take(take_cnt) {
            // Truncate by character (not byte) count so a multi-byte title never slices mid-char,
            // and `saturating_sub` so a very narrow terminal degrades instead of underflowing.
            let title_limit = limit_num.saturating_sub(3).max(1);
            let output_title = if detection.0.chars().count() > title_limit {
                format!("{}...", truncate_chars(detection.0.as_str(), title_limit))
            } else {
                detection.0.to_string()
            };
            col_output.push(format!(
                "{output_title} ({})",
                detection.1.to_formatted_string(&Locale::en)
            ));
        }
        let na_cnt = if sorted_detections.len() > take_cnt {
            0
        } else {
            take_cnt - sorted_detections.len()
        };
        for _x in 0..na_cnt {
            col_output.push("n/a");
        }
        output.push(col_output);
    }

    let mut tb = Table::new();
    tb.load_style(UTF8_FULL.with_rounded_corners());
    tb.style_mut().header_lines.junction = Some(' ');
    tb.style_mut().content_lines.junction = Some(' ');
    let horizontal_line_char = tb.style().row_separator.fill;
    let top_border_char = tb.style().top_border.fill;
    for x in 0..output.len() / 2 {
        tb.add_row(vec![
            Cell::new(&output[2 * x][0]).fg(col_color[2 * x].unwrap_or(comfy_table::Color::Reset)),
            Cell::new(&output[2 * x + 1][0])
                .fg(col_color[2 * x + 1].unwrap_or(comfy_table::Color::Reset)),
        ]);
        tb.style_mut().row_separator.junction = horizontal_line_char;
        tb.style_mut().top_border.junction = top_border_char;
        tb.style_mut().bottom_border.junction = horizontal_line_char;
        tb.add_row(vec![
            Cell::new(output[2 * x].iter().skip(1).join("\n"))
                .fg(col_color[2 * x].unwrap_or(comfy_table::Color::Reset)),
            Cell::new(output[2 * x + 1].iter().skip(1).join("\n"))
                .fg(col_color[2 * x + 1].unwrap_or(comfy_table::Color::Reset)),
        ]);
    }
    println!("{tb}");
}
/// Prints a table of the detected rule authors and the number of their rules that produced
/// detections, laid out over `table_column_num` columns.
fn output_detected_rule_authors(
    rule_author_counter: &HashMap<CompactString, i128>,
    table_column_num: usize,
) {
    let mut sorted_authors: Vec<(&CompactString, &i128)> = rule_author_counter.iter().collect();

    // Count descending, then author name ascending for a deterministic order
    // among equal-count authors.
    sorted_authors.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    let authors_num = sorted_authors.len();
    // Ceiling division to fill `table_column_num` columns. (Previously this used a hard-coded
    // `is_multiple_of(4)`, which only matched the real column count at terminal widths where
    // table_column_num == 4 — at other widths it over-/under-counted rows, giving uneven tables.)
    let div = authors_num.div_ceil(table_column_num);
    let mut tb = Table::new();
    tb.load_style(UTF8_FULL.with_rounded_corners());
    tb.style_mut().header_lines.junction = Some(' ');
    tb.style_mut().content_lines.junction = Some(' ');
    let mut stored_by_column = vec![];
    let horizontal_line_char = tb.style().row_separator.fill;
    let top_border_char = tb.style().top_border.fill;
    for x in 0..table_column_num {
        let mut tmp = Vec::new();
        for y in 0..div {
            if y * table_column_num + x < sorted_authors.len() {
                // Limit length to 27 characters to prevent the table from wrapping. Count/slice
                // by character (not byte) so a non-ASCII author name (e.g. "Ömer Günal") is never
                // sliced mid-character.
                let author = &sorted_authors[y * table_column_num + x].0;
                let filter_author = if author.chars().count() <= 27 {
                    author.to_string()
                } else {
                    format!("{}...", truncate_chars(author, 24))
                };
                tmp.push(format!(
                    "{} ({})",
                    filter_author,
                    sorted_authors[y * table_column_num + x].1
                ));
            }
        }
        if !tmp.is_empty() {
            stored_by_column.push(tmp);
        }
    }
    let mut output = vec![];
    for col_data in stored_by_column {
        output.push(col_data.join("\n"));
    }
    if !output.is_empty() {
        tb.add_row(output);
        tb.style_mut().row_separator.junction = horizontal_line_char;
        tb.style_mut().top_border.junction = top_border_char;
        tb.style_mut().bottom_border.junction = horizontal_line_char;
    }
    println!("{tb}");
}
/// Extracts the individual author names from a rule's author string and returns them as an
/// array.
fn extract_author_name(author: &str) -> Nested<String> {
    let mut ret = Nested::<String>::new();
    for author in author.split(',').map(|author_segment| {
        // Keep only the part before '(': a parenthesized remark after a name is a description,
        // not part of the name. Double and single quotes are stripped from the names below.
        author_segment
            .split('(')
            .next()
            .unwrap_or_default()
            .to_string()
    }) {
        ret.extend(author.split(';'));
    }

    ret.iter()
        .map(|author_name| {
            author_name
                .split('/')
                .map(|p| p.trim().replace(['"', '\''], ""))
                .collect::<String>()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use chrono::{DateTime, FixedOffset, TimeZone, Utc};
    use hashbrown::HashSet;

    use super::{
        _print_timeline_hist, calc_statistic_info, timeline_markers, timeline_timezone_label,
        truncate_chars,
    };
    use crate::detections::configs::{
        Action, Config, DfirTimelineOption, OutputOption, StoredStatic, TimeFormatOptions,
    };
    use crate::detections::message::DetectInfo;
    use crate::results::ResultOutputState;

    fn stored_static_with(time_format_options: TimeFormatOptions) -> StoredStatic {
        StoredStatic::create_static_data(Config {
            action: Some(Action::DfirTimeline(DfirTimelineOption {
                output_options: OutputOption {
                    min_level: "informational".to_string(),
                    no_summary: true,
                    no_wizard: true,
                    time_format_options,
                    ..Default::default()
                },
                ..Default::default()
            })),
            debug: false,
        })
    }

    #[test]
    fn calc_statistic_info_collects_raw_utc_histogram_timestamps() {
        // The sparkline of the -T timeline bins these by value, so they have to stay the real UTC
        // instants regardless of the output timezone: folding the display offset in here (as the
        // first cut of the -T timezone fix did) lets a DST fall-back merge two distinct hours into
        // one bin. The display offset belongs to the axis markers alone and is applied where they
        // are rendered -- see the `get_histogram_marker_timestamps` tests in `results::tests`.
        let detected_time = DateTime::parse_from_rfc3339("2021-12-23T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let detect_infos = [DetectInfo {
            detected_time,
            ..Default::default()
        }];

        // Both the local and the -U output modes: neither may touch the collected value.
        for time_format_options in [
            TimeFormatOptions::default(),
            TimeFormatOptions {
                timezone: Some(FixedOffset::east_opt(9 * 3600).unwrap()),
                ..Default::default()
            },
            TimeFormatOptions {
                utc: true,
                ..Default::default()
            },
        ] {
            let mut result_state = ResultOutputState::default();
            calc_statistic_info(
                &detect_infos,
                &HashSet::new(),
                &mut result_state,
                &stored_static_with(time_format_options),
            );
            assert_eq!(result_state.timestamps, vec![detected_time.timestamp()]);
        }
    }

    #[test]
    fn timeline_timezone_label_describes_the_selected_output_zone() {
        assert_eq!(
            timeline_timezone_label(&TimeFormatOptions::default()),
            "local time"
        );
        assert_eq!(
            timeline_timezone_label(&TimeFormatOptions {
                timezone: Some(FixedOffset::east_opt(9 * 3600).unwrap()),
                ..Default::default()
            }),
            "UTC+09:00"
        );
        assert_eq!(
            timeline_timezone_label(&TimeFormatOptions {
                timezone: Some(FixedOffset::west_opt(3600).unwrap()),
                ..Default::default()
            }),
            "UTC-01:00"
        );
        assert_eq!(
            timeline_timezone_label(&TimeFormatOptions {
                utc: true,
                ..Default::default()
            }),
            "UTC"
        );
    }

    #[test]
    fn narrow_histogram_skips_both_overflow_edges_but_draws_exact_fits() {
        let format = TimeFormatOptions {
            utc: true,
            ..Default::default()
        };
        for (events, columns) in [(19, 40), (8, 40), (20, 44)] {
            let ts: Vec<_> = (0..events).map(|i| i * 100).collect();
            assert!(timeline_markers(&ts, columns - 6, &format, &Utc).is_none());
            _print_timeline_hist(&ts, columns, 3, &format, &Utc);
        }
        let ts = [0, 60, 120, 180, 240, 300];
        // At 34 terminal columns, the first top label is flush with column zero.
        let (top, _) = timeline_markers(&ts, 28, &format, &Utc).unwrap();
        assert!(top.iter().any(|row| row.starts_with("1970-01-01 00:03:00")));
        assert!(timeline_markers(&ts, 27, &format, &Utc).is_none());
    }

    #[test]
    fn mixed_year_labels_fit_at_their_own_positions() {
        let format = TimeFormatOptions {
            utc: true,
            ..Default::default()
        };
        let extended_year = Utc
            .with_ymd_and_hms(10000, 1, 1, 0, 0, 0)
            .unwrap()
            .timestamp();
        let ts = [0, 60, 120, 180, 240, extended_year];
        let (top, bottom) = timeline_markers(&ts, 30, &format, &Utc).unwrap();
        assert!(top[0].ends_with("+10000-01-01 00:00:00"));
        assert_eq!(
            krapslog::build_time_markers(&ts, 4, 30),
            (top.join("\n") + "\n", bottom.join("\n") + "\n")
        );
        // Moving the long label to a constrained position changes whether it fits.
        let ts = [0, 60, 120, extended_year, extended_year, extended_year];
        assert!(timeline_markers(&ts, 29, &format, &Utc).is_none());
    }

    #[test]
    fn wide_histogram_markers_match_krapslog() {
        let format = TimeFormatOptions {
            utc: true,
            ..Default::default()
        };
        for events in (5..=20).chain([67, 101]) {
            let ts: Vec<_> = (0..events)
                .map(|i| 1_563_500_000 + i as i64 * 3600)
                .collect();
            for width in 60..=120 {
                let (top, bottom) = timeline_markers(&ts, width, &format, &Utc).unwrap();
                let actual = (top.join("\n") + "\n", bottom.join("\n") + "\n");
                assert_eq!(
                    actual,
                    krapslog::build_time_markers(&ts, (events - 2).min(18), width),
                    "{events} timestamps, {width} columns"
                );
            }
        }
    }

    #[test]
    fn truncate_chars_never_splits_a_multibyte_char() {
        // A Japanese title byte-sliced at 32 (`&s[..32]`) would panic: byte 32 is mid-character.
        let title = "PowerShell 実行ポリシー変更の検出テスト";
        let out = truncate_chars(title, 20);
        assert_eq!(out.chars().count(), 20);
        assert!(title.starts_with(out));
        // The helper must be boundary-safe for every possible max up to the char count.
        let char_count = title.chars().count();
        for max in 0..=char_count + 2 {
            let truncated = truncate_chars(title, max);
            assert!(title.is_char_boundary(truncated.len()));
            assert_eq!(truncated.chars().count(), max.min(char_count));
        }
    }

    #[test]
    fn truncate_chars_returns_whole_string_when_short_enough() {
        let author = "Ömer Günal"; // non-ASCII, 10 chars / 12 bytes
        assert_eq!(truncate_chars(author, 27), author);
        assert_eq!(truncate_chars(author, 10), author);
        assert_eq!(truncate_chars("", 5), "");
    }
}
