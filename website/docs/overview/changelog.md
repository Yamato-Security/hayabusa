# Changelog

!!! info
    This page mirrors the project [`CHANGELOG.md`](https://github.com/Yamato-Security/hayabusa/blob/main/CHANGELOG.md). See the [Releases page](https://github.com/Yamato-Security/hayabusa/releases) for downloads.

## x.x.x [xxxx/xx/xx]

**Enhancements:**

- Rules can now combine the `re` flags `i`, `m` and `s` in any order, such as `|re|i|m`, as the Sigma specification allows. Previously, a rule with more than one flag failed to load. (#2034) (@YamatoSecurity)

**Bug Fixes:**

- Hayabusa now rejects count rules with an invalid, negative, or overflowing timeframe. When the rule omits the timeframe, the count includes every matching event, including events with fractional-second timestamps. (#2023) (@h4sec) (@YamatoSecurity)
- Fixed a crash when the HTML report (`-H, --html-report`) could not be written, such as when the path is a folder. Hayabusa now creates missing parent folders, reports the error and exits with code 1 if the report still cannot be written. The HTML report and timeline must use different files. (#2031) (@h4sec) (@YamatoSecurity)
- Fixed a rule parsing error for count rules whose group-by field name starts with `by`, such as `count() by bytes_sent > 10`. (#2026) (@h4sec)
- Fixed `re` being ignored when another modifier followed it. `|re|all` now matches each value in the list as a regular expression, and `|re|contains`, `|re|startswith` and `|re|endswith` match the regular expression anywhere, at the start or at the end of the value. Previously, the values were matched as wildcard strings, so these rules usually did not match. (#2034) (@YamatoSecurity)
- Rules that combine `re` with a modifier that does not work with regular expressions, such as `windash`, `fieldref`, `cidr` or a second `re`, now fail to load. Previously, one of the modifiers was silently ignored or applied incorrectly. (#2034, #2038) (@YamatoSecurity)
- Fixed a crash when loading rules with deeply nested conditions. Hayabusa now processes parentheses in one pass and reports a rule-loading error if nesting exceeds 64 levels. (#2024) (@h4sec) (@YamatoSecurity)
- Fixed a crash in `extract-base64` when an event has no `EventRecordID` or stores it as a string. (#2029) (@h4sec)
- Fixed a crash when loading rules with a non-string key in a detection selection, such as `4625: true`. Hayabusa now reports a rule-loading error. (#2027) (@h4sec)
- Fixed a crash when scanning with a rule that has a non-string YAML key, such as `1:` or `true:`, in its metadata. A rule with a non-string selection name under `detection` now fails to load. Previously, Hayabusa skipped that selection, so a rule without a `condition` could match without it. (#2037) (@h4sec)
- Fixed a crash in `computer-metrics` when a System log event 6009 or 6013 has fewer `Data` values than expected. (#2030) (@h4sec)
- Fixed crashes in `eid-metrics` when a JSON event has a non-string `Channel` value and in `logon-summary` when an event ID is a fractional or out-of-range number. `logon-summary` also no longer skips logon events whose event ID is stored as a string, as in some `.evtx` files and JSON exports. (#2035) (@h4sec)
- Temporal correlations now require all referenced rules to match within a single time window. Repeated events can complete a valid sequence, and an invalid reference or timespan no longer suppresses standalone alerts from the referenced rules. (#2025) (@h4sec) (@YamatoSecurity)
- Fixed a crash with `-G, --geo-ip` when `geoip_field_mapping.yaml` is empty, cannot be parsed or contains malformed entries. Hayabusa now skips malformed entries and leaves the GeoIP columns blank if no valid mapping remains. (#2028) (@h4sec)
- `|fieldref` and `|fieldref|neq` are now case-insensitive, like `|fieldref|startswith`, `|fieldref|endswith` and `|fieldref|contains`. Rules that compare paths or user names, such as `Process Deletion of Its Own Executable`, missed events where only the case differs (e.g. `C:\WINDOWS` and `C:\Windows`). `|equalsfield` is still case-sensitive. (#2032) (@gorkemhayan)
- Fixed a crash when a rule references a regex or allowlist file that contains an invalid regular expression. Hayabusa now reports the file, line number and pattern and skips the rule, and other rules continue scanning. A line that is not valid UTF-8 is also reported now. Previously, it was read as an empty pattern, which matches every value. (#2036) (@h4sec)

## 4.7.0 [2026/12/29] - Kampa Release

**Enhancements:**

- `-x, --recover-records` now also recovers records left in the slack space after the last record of a chunk that is still in use, not only records in empty chunks. Records recovered from slack are marked in the `RecoveredRecord` column and counted as recovered records. Exact copies of live records are skipped. (#2021) (@HeyAvijitRoy) (@YamatoSecurity)
- `-X` now also removes a record that `-x` recovered when another input file still holds the same event as a live record, such as with overlapping exports of the same log. It keeps the live record. `sort-csv` removes these duplicates the same way. (#2022) (@YamatoSecurity)

**Bug Fixes:**

- Fixed a bug that prevented an exact rule value such as `arrêté` from matching `ARRÊTÉ` in an event. Exact matches and channel filters now use the same Unicode case folding as case-insensitive regular expressions. (#2017) (@h4sec) (@YamatoSecurity)
- Fixed `pivot-keywords-list` crashing on blank or malformed entries in `pivot_keywords.txt`. It now ignores lines starting with `#`, trims whitespace around category and field names, and reports an error if no valid entries remain or an output file cannot be written. A failed scan no longer overwrites existing lists with empty results when using `-C`. (#2018) (@h4sec) (@YamatoSecurity)
- Fixed `%Data[1]%` showing `n/a` for a single unnamed value, such as the product name in MsiInstaller event 11724. (#2020) (@YamatoSecurity)
- Fixed a missing final group of records when an EVTX file ends partway through a chunk. Hayabusa reads complete records in the last chunk and logs an error if the file cuts off a record. (#2019) (@YamatoSecurity)
- Fixed a hang on corrupt EVTX files whose string or template tables link back to themselves, and a stack overflow crash on records with deeply nested BinXML. These records are now reported as parse errors. (#2021) (@h4sec)

## 4.6.1 [2026/12/27] - Christmas Release

**Bug Fixes:**

- Base64 matching in Sigma rules is now case-sensitive. `|base64|contains` and `|base64offset|contains` now check every encoded value when combined with `|all`. Hayabusa rejects empty Base64 patterns and one-byte `base64offset` inputs when loading rules to prevent missed detections and false positives. (#2016) (@h4sec) (@YamatoSecurity)

## 4.6.0 [2026/12/25] - Christmas Release

**New Features:**

- Added `-y, --timestamp-check` to `dfir-timeline` for CSV, JSON and JSONL. It compares the EVTX record header timestamp with the event’s `TimeCreated` timestamp. `TimestampMatch` is `Y` for gaps under one second, `N` for gaps of at least one second, and `-` when the timestamps cannot be compared. Mismatches also show `HeaderTimestamp` and the signed `TimestampGap` (for example, `1h10m3s`). (#1698) (@and910805)

**Enhancements:**

- Sped up scans of `.evtx` files and JSON logs. Hayabusa copied every event that passed the filters before rule matching, and it did this on the main thread while the other threads waited. It now passes each event on without copying it. Scans of large logs took about 3 to 7% less time in testing, and detection results are unchanged. (#1981) (@h4sec)
- Sped up scans by running each rule only on events it can match. Most rules look for certain event IDs in one event log, but Hayabusa ran every rule on every event. It now works out from each rule's condition which channels and event IDs the rule can match, and skips the other events. In testing, scans took up to about 50% less time depending on the logs, and detection results are unchanged. (#1980) (@h4sec)
- `dfir-timeline` and `pivot-keywords-list` now skip Sigma rules that require file or registry SACLs by default. To include these rules, choose **Yes** in the scan wizard or use `-w -L` (`--no-wizard --enable-sacl-rules`). (#2003) (@YamatoSecurity)
- `search` now maps field values in `AllFieldInfo` by default, just like `dfir-timeline`. Use `--no-field-data-mapping` to display the original codes. Searches and filters still match the original values. (#1626) (@YamatoSecurity)
- Added `-P, --proxy <URL>` and `--no-proxy` to `update-rules`. These options apply to Git, live response downloads and the version check for one run. (#2010) (@YamatoSecurity)

**Bug Fixes:**

- Fixed scans skipping the rest of an EVTX chunk after a damaged record. The bundled `hayabusa-evtx` 0.10.2 reports the damaged record and continues at the next valid record, so more events are recovered from damaged or partly overwritten logs. Such logs may also show more parse errors. Malformed BinXML data no longer crashes the parser. [hayabusa-evtx #100](https://github.com/Yamato-Security/hayabusa-evtx/issues/100), [fix #106](https://github.com/Yamato-Security/hayabusa-evtx/pull/106). (@and910805)
- Fixed a crash with `-T, --visualize-timeline` on terminals about 34 to 44 columns wide, which also stopped the results summary from being printed. When the chart's timestamp labels do not fit, Hayabusa now prints a short message instead of the chart and continues with the results summary. (#1995) (@YamatoSecurity)
- Fixed the `-L, --jsonl-output` option of the `search` command. Each result was written over several lines, and results from different files or batches could run together on one line, so JSONL tools could not read the output. Each result is now a complete JSON object on its own line. (#1998) (@AEP20)
- `search` now rejects `-S, --tab-separator` with JSON (`-J`) or JSONL (`-L`) output. Previously, combining these options merged all `AllFieldInfo` fields into one property. Use `-S` only for CSV output. (#2000) (@YamatoSecurity)
- Fixed `search` reporting `Saved results` for incomplete CSV, JSON and JSONL exports. Write and flush errors now show the destination and cause, and the command exits with a nonzero status. (#1999) (@YamatoSecurity)
- `search` now keeps the same output file open across batches. Moving an export no longer sends the remaining records to a replacement file. Multi-line JSON objects also stay separated across input files. If the export is moved, replaced or deleted during the search, Hayabusa says so and exits with a nonzero status. (#2007) (@YamatoSecurity)
- `update-rules` now uses the same proxy settings as git: `http.proxy` in the git config and the `https_proxy` and `no_proxy` environment variables. Previously, it ignored them when downloading the rules and connected to GitHub directly, so it failed on networks that only allow traffic through a proxy. (#2006) (@Patriqueoostrom)
- A failed rule or configuration update now returns a nonzero exit code. A blocked fetch no longer resets local rule edits, and failed downloads leave the existing live response files in place. (#2010) (@YamatoSecurity)
- Fixed a crash when a program such as `head` or `less` stops reading Hayabusa’s output. Hayabusa now stops quietly and still finishes any requested file exports. (#2009) (@YamatoSecurity)

**Other:**

- Updated the Rust dependencies, including the VHDX and E01 image reader (`ys-vhdx-mount`) to 1.5.0 and the GeoIP reader (`maxminddb`) to 0.34. When scanning VHDX and E01 images, Hayabusa now lists BitLocker, BitLocker To Go and ReFS partitions, which it skipped silently before, and partitions that extend past the end of the image. It also reads NTFS volumes with native 4 KiB sectors. The OpenSSL library that `update-rules` uses on Linux is now 4.1. (@YamatoSecurity)

## 4.5.2 [2026/12/08] - December Release

**Enhancements:**

- Sped up scans with long Sigma `field|contains` lists, including the process-creation rules that look for emoji in command lines. (#1976) (@YamatoSecurity)
- `all of selection*` and `1 of selection*` conditions now check the matching selections in the order they are written in the rule. Hayabusa stops checking once the result is decided, but the order used to change from run to run, so the same scan could use much more CPU on some runs, for example with the Net WebClient Casing Anomalies rule. Rule authors can now put a cheap check first. Detection results are unchanged. (#1977) (@YamatoSecurity)
- Sped up preparing each event for rule matching. Hayabusa looked up every field name used by the loaded rules in each event, and searched the whole event for every name it did not find directly under `EventData` or `UserData`. It now goes through the event's own fields once. This step takes about a third less CPU time, and detection results are unchanged. (#1982) (@YamatoSecurity)

**Bug Fixes:**

- Fixed a stored cross-site scripting (XSS) vulnerability in the HTML report (`-H, --html-report`). The path of each rule file was put into its link in the report without escaping, so a rule pack with a crafted folder name could add a `javascript:` link that ran a script when clicked. Rule links now point to the scanned files even when the report is saved in another directory. Links in the report can only point to relative paths or `http`, `https`, `file` and `mailto` URLs. The report also escapes rule types, the command line, saved file paths, excluded tags and output profile names. ([GHSA-fxwc-6phv-673v](https://github.com/Yamato-Security/hayabusa/security/advisories/GHSA-fxwc-6phv-673v)) (#1993) (@YamatoSecurity)
  - Many thanks to @johto89 for finding and reporting this!
- Hayabusa now exits with code `1` when a scan refuses to overwrite an existing output file. Previously it printed an error but returned `0`, so scripts could mistake an old file for fresh results. Use `-C, --clobber` to allow overwriting. (#1987) (@AEP20)

**Other:**

- Updated Rust dependencies, including the VHDX reader to 1.2.0. When scanning a VHDX image, the reader now skips unused NTFS directory index blocks.
- Contributors now sign the [Contributor License Agreement](https://github.com/Yamato-Security/hayabusa/blob/main/CLA.md) once through [CLA Assistant](https://cla-assistant.io/Yamato-Security/hayabusa). One signature covers all Yamato Security projects, and each pull request shows the result as the `license/cla` check. The `cla/required` check and its maintainer-verified signer list have been removed. (@YamatoSecurity)

## 4.5.1 [2026/12/02] - Thanksgiving Release

**Bug Fixes:**

- Fixed binary GUIDs read from EVTX being output without the braces that Windows shows (for example `{0CCE9210-69AE-11D9-BED3-505054503030}`). The Sigma rules for Security event 4719 can now tell important audit-policy changes (high) apart from other changes (low). Other GUID fields in the results, such as provider GUIDs and Sysmon process and logon GUIDs, now have braces too, so custom rules and scripts that compare them with a bare GUID need the braces added. The fix is in the bundled `hayabusa-evtx` 0.10.1 ([hayabusa-evtx #104](https://github.com/Yamato-Security/hayabusa-evtx/pull/104)). (#1972) (@YamatoSecurity)
- Fixed the `Data[n]` index of array elements, such as unnamed `Data` elements, after the 127th element. The index was held in an `i8`, so in release builds the 128th element was output as `Data[-128]`, the 129th to 256th as plain `Data` (elements with the same value were merged into one), and the 257th onward as `Data[1]`, `Data[2]`, ... again. Overflow-checked builds panicked. The index is now an `i64`. (#1970) (@GTosetti)

**Other:**

- Contributions now need a signed [Contributor License Agreement](https://github.com/Yamato-Security/hayabusa/blob/main/CLA.md). It lets Zachary Mathis and Shirofune Security Co., Ltd. use and relicense covered contributions, including in paid, closed-source editions, while contributors keep ownership and accepted contributions stay available in the open-source community edition. A `cla/required` check on each pull request looks the authors up in a maintainer-verified signer list. See [CONTRIBUTING.md](https://github.com/Yamato-Security/hayabusa/blob/main/CONTRIBUTING.md) for how to sign. (@YamatoSecurity)

## 4.5.0 [2026/11/27] - Thanksgiving Release

**Enhancements:**

- Hayabusa shows an orange turkey at startup on U.S. Thanksgiving (the fourth Thursday in November), using the local date. (#1965) (@YamatoSecurity)
- When `update-rules` has to clone the rules (no `rules` folder yet, or a new `-r` folder), it now clones only the latest commit. The rules folder's `.git` is about 8 MB instead of about 37 MB of history, and later updates work as before. (@YamatoSecurity)

**Bug Fixes:**

- Fixed scans silently skipping valid EVTX records when an earlier record in a chunk had the same record ID as the last record. The updated `hayabusa-evtx` 0.10.0 reader uses the last record’s offset within the chunk to determine where to stop. This affects ordinary scans as well as scans with `-x`. [hayabusa-evtx #99](https://github.com/Yamato-Security/hayabusa-evtx/issues/99), [fix #102](https://github.com/Yamato-Security/hayabusa-evtx/pull/102). (@YamatoSecurity)
- `update-rules`, `list-profiles`, `list-contributors`, `set-default-profile` and `sort-csv` no longer print `Cannot open file` errors for the rules config files when there is no `rules` folder yet. These commands don't use those files, so they no longer load them. (@YamatoSecurity)
- Commands that need the rules and the rules config files (`dfir-timeline`, `logon-summary`, `eid-metrics`, `search`, `pivot-keywords-list`, `level-tuning`, `expand-list` and the other metrics commands) now stop with one error that says to run `update-rules` when the `rules` folder is missing or empty, for example after compiling from source without running `update-rules`. Before, they printed a `Cannot open file` error for each config file and then either crashed (`eid-metrics`) or produced results computed without the config files (for example `logon-summary` reported no logons). All required config files must exist in the selected folder, the `-c` folder or the default `rules/config`; a folder that is missing or lacks any of them is an error that lists the missing files. The check runs before any config file is loaded, so no per-file errors are printed. (#1963) (@YamatoSecurity)

**Other:**

- Updated Rust dependencies, including the EVTX, VHDX and E01 readers. Updated `indicatif` to the revision that fixes multiline progress bars during long scans. [indicatif #861](https://github.com/console-rs/indicatif/pull/861). (@YamatoSecurity)
- Release packages are smaller. The bundled `rules` folder now comes with a shallow git clone (about 5 MB instead of about 38 MB of history), so each platform package shrinks by about 30 MB. The all-platforms package takes the complete rules tree and its Git metadata from one build, avoiding duplicate Git packs and untracked rules from mixed revisions. `update-rules` works as before. (@YamatoSecurity)

## 4.4.0 [2026/11/10] - CODE BLUE Release

**New Features:**

- Added `--e01` to all event-log scanning commands for native, read-only EWF1/EWF2 input on Linux, macOS and Windows. Read EVTX/JSON streams directly from NTFS volumes without extraction, handle split first segments and mixed `--vhdx --e01` directories, protect source segments from output replacement, and report incomplete acquisitions and read failures while keeping readable results. Rust 1.99 or newer is required by the EWF reader. (#1955) (@YamatoSecurity)

- Added `--vhdx` to all event-log scanning commands. Scan one image with `-f` or discover images through three subdirectory levels with `-d`; logs are read recursively across all NTFS volumes using the portable NTFS image API shared with Juntei. Native scanning works on Linux, macOS, and Windows without mounting drivers, administrator privileges, or temporary log extraction. Evidence paths retain the image and internal filename. Partial scans retain readable outputs, including HTML reports and pivot files, mark reports incomplete, and exit nonzero. (@YamatoSecurity)

**Bug Fixes:**

- Fixed `pivot-keywords-list` finding no keywords with the current rules. The rules' `eventkey_alias.txt` no longer has aliases that only repeat an `EventData` field name, and pivot fields were resolved only through aliases. They are now resolved like rule fields, so values that are only in `UserData`, such as `SubjectUserName` in log-cleared events, are also collected. Empty values are no longer listed as a blank keyword. (#1957) (@YamatoSecurity)

**Other:**

- Refreshed 28 direct and transitive Rust dependency packages to their latest versions compatible with Rust 1.99, including the direct dependencies `encoding_rs` 0.8.44, `openssl` 0.10.82, `pulldown-cmark` 0.13.6, `ureq` 3.5.1 and `uuid` 1.29.2. `indicatif` stays pinned to 0.18.4 until console-rs/indicatif#859 is fixed. (@YamatoSecurity)

## 4.3.1 [2026/10/29] - Vulnpocalypse Release

**Bug Fixes:**

- Fixed CSV and JSON/JSONL timelines repeating fields in `ExtraFieldInfo` when the same values were already shown in `Details` but their intermediate whitespace representations differed. CSV normalizes ASCII whitespace in rule-based `Details`, generated details can retain `\r`, `\n`, and `\t`, and the JSON writer trims some leading/trailing whitespace later; the exact-value deduplication therefore treated visually identical values as different. Values ending in a comma were also compared inconsistently. The comparison now applies the same whitespace and trailing-comma canonicalization to both sides without changing the displayed values. (#1950) (@YamatoSecurity)

**Other:**

- Refreshed four direct and transitive Rust dependency packages to their latest versions compatible with Rust 1.97.1: `globset` 0.4.21, `libz-sys` 1.1.31, `rustix` 1.1.6, and `unicode-width` 0.2.3. (@YamatoSecurity)

## 4.3.0 [2026/10/28] - Vulnpocalypse Release

**Enhancements:**

- Added `-Z, --timezone <OFFSET>` to `dfir-timeline`, `search`, `eid-metrics`, `logon-summary`, `log-metrics`, and `extract-base64` to render output timestamps with a fixed UTC offset. It accepts only signed `+HH:MM` or `-HH:MM` values (for example, `--timezone "+09:00"` or `-Z "-01:00"`), rejects malformed or out-of-range values with example syntax, and conflicts with `--utc` and `--iso-8601`. The selected offset is applied consistently to timeline fields, metrics, searches, Base64 extraction, summary dates, and detection-frequency visualization labels and markers, while internal timestamps used for filtering, sorting, and histogram bins remain in UTC. (#1935) (@YamatoSecurity)
- Unaliased rule fields are now resolved from both `EventData` and `UserData`, including nested structures such as WMI Event ID 5859's `Operation_EssStarted`. Explicit aliases and direct fields keep priority, while recursive lookup rejects ambiguous duplicate field names instead of depending on JSON object order. This lets synchronized upstream Sigma rules retain their original field names without rule-specific rewrites. (#1941) (@YamatoSecurity)

**Bug Fixes:**

- Fixed automatically generated `Details` interpreting percent-delimited event values such as `%systemroot%` and URL-encoded `Program%20Files%20` as `%FieldAlias%` placeholders. This produced `n/a` in `Details` while leaving the intact value in `ExtraFieldInfo`. Placeholder expansion now applies only to rule and default-details templates; details already generated from record fields remain literal. (#1948) (@YamatoSecurity)
- Fixed leading spaces being trimmed from event field values, so a rule value starting with a space did not match: `CommandLine|contains: ' /s '` missed `" /s C:\...\AllTheThingsx86.dll"` ("Regsvr32.EXE Calling of DllRegisterServer Export Function Implicitly" in `hayabusa-sample-evtx`). Trailing whitespace and the leading `\r`, `\n`, `\t` left by the XML rendering are still removed. (#1942) (@MatteoPapa)
- Fixed Sigma `windash` matching only the first command-line option prefix with `contains` and being ignored with `startswith` and `endswith`. Eligible option-prefix dashes in the rule are now represented by compact regex character classes and matched against the original event value, while internal and boundary-dependent literal dashes remain unchanged. The regex fallback also honors `cased`. Added regression coverage for the reported Procdump and Taskkill command lines, Unicode dash variants and case folding, literal and internal dashes, multiple options, case-sensitive matching, and regex fallback. (#1938, #1939) (@YamatoSecurity)

**Other:**

- Refreshed 28 direct and transitive Rust dependency packages to their latest versions compatible with Rust 1.97.1, including direct updates to `pulldown-cmark` 0.13.5, `tokio` 1.54.1, `ureq` 3.5.0, `uuid` 1.29.0, and `wildmatch` 2.7.0. (@YamatoSecurity)

## 4.2.0 [2026/10/12] - Autumn Release

**Enhancements:**

- Log files found with `-d, --directory` or `-l, --live-analysis` (evtx files, or JSON/JSONL files with `-J`) are now scanned in sorted path order instead of the order the filesystem lists them. An unsorted timeline is written in scan order, so the same logs could previously produce a differently ordered timeline on another OS or filesystem, or after the directory was copied. The detections were the same; only their order differed. (#1929) (@YamatoSecurity)
- Rule files loaded from a rules directory (`rules/` or `-r <dir>`) are now loaded in sorted path order instead of the order the filesystem lists them. Detections found in the same batch of records are written in rule load order, so the same rules and logs could previously produce a differently ordered unsorted timeline on another OS or filesystem, or after the rules directory was copied. The detections were the same; only their order differed. Rules loaded from `encoded_rules.yml` already had a fixed order and are unchanged. (#1929) (@YamatoSecurity)

**Bug Fixes:**

- Fixed multiline Sigma `condition` expressions from YAML block scalars failing to load because the condition parser only accepted literal spaces between tokens. Condition whitespace is now normalized to single spaces once during rule compilation, before both the selection and the aggregation (`| count() ...`) parts are parsed, so equivalent multiline and single-line conditions parse identically. The normalization only runs while rules are loaded and does not affect per-event matching performance. (#1934) (@YamatoSecurity)
- Fixed Sigma backslash and wildcard escapes being decoded differently by the fast-match and regex paths instead of being paired from left to right. This caused bundled Security EID 5145 rules such as "Suspicious PsExec Execution" to miss the real PsExec `ShareName` (two leading backslashes, a literal `*`, then `\IPC$`) and could produce false positives on values with extra backslashes or no literal asterisk. Both matching paths now share Sigma-compliant escape parsing, including for `startswith`, `endswith`, and `contains`; escaped-wildcard, UNC-path, and public PsExec EVTX regression cases are covered. (#1933) (@YamatoSecurity)
- Fixed the `Elapsed time` shown at the end of a scan (and the `--debug` per-phase times) not carrying milliseconds into seconds. The timer adds up each phase's milliseconds, and the formatter printed the sum as-is, so a scan that took 114.393 seconds could be displayed as `00:01:53.1393`. The seconds and milliseconds are now combined before formatting, so the same scan shows `00:01:54.393`. (#1930) (@YamatoSecurity)
- Fixed an unsorted `dfir-timeline` (the default, without `-s`) writing its aggregation (`count() by ...`) detections in a different order on every run, so two scans of the same logs could not be compared with a hash or diff. These detections are emitted after the last record, and their per-group results were read out of a `HashMap` whose iteration order is reseeded per process. The group keys are now visited in sorted order, and temporal correlation rules built on these results inherit the fixed order. Only the ordering changes: the detections and their contents are the same. The order only varied when a `count() by X` rule matched two or more distinct values of X, which is why small scans did not show it. (#1929) (@YamatoSecurity)

**Other:**

- Refreshed Rust crate dependencies and updated the bundled `hayabusa-evtx` revision to include bounded BinXML allocation and name-length validation (hayabusa-evtx#96), and replacement of the unmaintained `encoding` crate with `encoding_rs` (hayabusa-evtx#97). (@YamatoSecurity)

## 4.1.0 [2026/09/12] - Suzumushi Release

**New Features:**

- Added a `sort-csv` command that post-processes a Hayabusa CSV: it keeps the header, sorts the rows by the `Timestamp` column, and removes duplicate detections (comparing every column except `EvtxFile`, so the same event collected from overlapping/backup `.evtx` files collapses to one entry). Takes a single file with `-f, --file` or a whole directory of CSVs with `-d, --directory` (handy for CSVs collected from many endpoints), and writes to `-o, --output` (or stdout), with `-C, --clobber` to overwrite. This does in post-processing what `--low-memory-mode` can't do during the scan. (#1295) (@ChrisJr404)

**Enhancements:**

- Added embedded version information (`VERSIONINFO`) to Windows executables, including the product name, file description, company name, copyright, and original filename. File and product versions are generated automatically from the package version in `Cargo.toml`, and the release workflow verifies the metadata before packaging. (#1926) (@YamatoSecurity)
- Added the `-G, --geo-ip` option to the `logon-summary` command, which appends `Source ASN`, `Source Country` and `Source City` columns for the source IP address of each summarized logon. (#1920) (@fukusuket)

**Bug Fixes:**

- Fixed the `-T, --visualize-timeline` histogram printing its axis markers in UTC regardless of the selected time format, so they disagreed with every other timestamp in the same output by the host's UTC offset -- an axis reading `2026-05-06 12:49:03` sat about ten lines above `First timestamp: 2026-05-06 15:49:03.364 +03:00` in the same summary, with nothing on screen saying which of the two was UTC. `calc_statistic_info` collected raw UTC epoch seconds, and krapslog renders each marker with `DateTime::from_timestamp` (always UTC) and strips the trailing `" UTC"`, so the markers came out as unlabelled UTC; the helper that used to add the offset before the value reached krapslog lost its last caller in February 2024 and has been dead code since. The offset is applied again, now taken at the instant being converted rather than at the Unix epoch (the old helper read `Local.timestamp_opt(0, 0)`, i.e. the 1970 offset, which is wrong for any zone that observes DST or has changed its rules since). It is applied to the axis markers alone, where they are rendered: krapslog picks its markers by index, but bins the sparkline by value, so shifting the collected timestamps themselves would let a DST fall-back merge two distinct hours into one bin and a spring-forward stretch the drawn duration by an hour. `format_time` and the histogram each spelled out the "is this output UTC?" condition separately and now share `TimeFormatOptions::is_utc_output`, so a future always-UTC format cannot leave them disagreeing again. Since the markers carry no offset of their own, the histogram title now names the zone: `Detection Frequency Timeline (local time)`, or `(UTC)` under `-U`/`--iso-8601`. (#1914) (@kotru21)

**Other:**

- Refreshed Rust crate dependencies and updated the bundled `hayabusa-evtx` crate to `0.9.12` (hayabusa-evtx#94), which includes `quick-xml` 0.42 compatibility changes. (@YamatoSecurity)

## 4.0.0 [2026/07/29] - Black Hat Arsenal USA Release

**Enhancements:**

- Combined the `csv-timeline` and `json-timeline` commands into a single **`dfir-timeline`** command whose output format is chosen with `-t, --output-type`: unspecified or `-t csv` outputs CSV (default), `-t json` outputs JSON, and `-t jsonl` outputs JSONL. The value is case-insensitive (e.g. `-t JSONL`). The `-t` shorthand, previously `--threads`, now belongs to `--output-type` (`--threads` keeps its long form). The CSV-only options `-M, --multiline`, `-S, --tab-separator`, and `-R, --remove-duplicate-data` are grouped under a new "CSV Output" help category and now error if used with a non-CSV `-t`. The old `json-timeline` `-L, --JSONL-output` flag is removed (use `-t jsonl`). (#1906) (@YamatoSecurity)
- Standardized all command-line option long names to lowercase for consistency: `--GeoIP`→`--geo-ip`, `--HTML-report`→`--html-report`, `--UTC`→`--utc`, `--ISO-8601`→`--iso-8601`, `--RFC-2822`/`--RFC-3339`→`--rfc-2822`/`--rfc-3339`, `--US-time`/`--US-military-time`/`--European-time`→lowercase, `--JSON-input`/`--JSON-output`→`--json-input`/`--json-output`, and `--EID-filter`→`--eid-filter` (`--GeoIP` was the only long name that joined words by capitalization, so it also gains a hyphen). Short flags are unchanged. The help for `-T, --visualize-timeline`, `-X, --remove-duplicate-detections`, and `-R, --remove-duplicate-data` now notes that they require event sorting (`-s, --sort`). (#1909) (@YamatoSecurity)
- Added a Linux aarch64 (ARM64) musl release binary (`hayabusa-<ver>-lin-aarch64-musl`), built with a proper aarch64 musl cross toolchain so it runs correctly. (The previously reported failure was from linking a musl target with the glibc `aarch64-linux-gnu-gcc`, which produced a binary killed at startup.) (#1332) (@YamatoSecurity)
- The `logon-summary` command now also counts RDP session events: Security `4778`/`4779` (session reconnect/disconnect, which carry the RDP client's workstation name and IP) and the Terminal Services operational events RemoteConnectionManager/Operational `1149` (network-level authentication) and LocalSessionManager/Operational `25` (session reconnect) — on top of the existing LocalSessionManager `21` and Gateway `302`. This keeps RDP logons summarized even when the matching Security `4624` has been flooded out of the log, and surfaces the source client hostname for reconnect/disconnect. (#1893) (@YamatoSecurity)
- Added PowerShell event IDs `4100`/`4102` (Microsoft-Windows-PowerShell/Operational and PowerShellCore/Operational) and classic `403`/`600` (Windows PowerShell) to the `extract-base64` command. `4100`/`4102` scan the `ContextInfo` (`Host Application = powershell -encodedcommand ...`) and `Payload` fields; `403`/`600` scan the `EventData.Data` detail blob like the existing `400`. (#1889) (@YamatoSecurity)
- Added `First Logon`/`Last Logon` columns to the `logon-summary` successful-logons table and `First Attempt`/`Last Attempt` columns to the failed-logons table, showing the time range over which each account/source combination logged on (or attempted to). (#1883) (@YamatoSecurity)

**Bug Fixes:**

- Fixed `eid-metrics`, `logon-summary` and `pivot-keywords-list` producing differently ordered output on every run, so two scans of the same logs could not be diffed. `eid-metrics` and `logon-summary` sorted only by count, leaving equal-count rows in `HashMap` iteration order, which is reseeded per process; ties are now broken by channel and event ID, and by the logon grouping key. `pivot-keywords-list` wrote each category's keywords in `IndexSet` insertion order, which varies because the values are inserted from the per-record parallel tasks; they are now sorted. Only the ordering changes -- the rows and keywords themselves are the same. (#1912) (@YamatoSecurity)
- Fixed a panic in the results-summary tables when a top-5 rule title or author name contained multi-byte UTF-8 (e.g. a Japanese rule title). The titles/authors were truncated with a raw byte slice (`&title[..32]`, `&author[0..24]`), which panics when the byte index falls inside a multi-byte character — so with piped/redirected output (where the width defaults such that titles over 32 bytes are truncated) the whole run crashed *after* the scan finished, losing the summary. Truncation is now done at character boundaries, and the width limits use saturating subtraction so very narrow terminals no longer underflow. (#1904) (@YamatoSecurity)
- Fixed `ComplexData` event fields (e.g. the `IdleState`/`PerfState` values in Kernel-Processor-Power EID `26`) not being extracted correctly: the two `Name` attributes collapsed into a `Name` array and the field values were dropped entirely. They are now keyed by their `Name` attribute like normal `<Data>` fields (fixed in the bundled `hayabusa-evtx`, bumped to `0.9.10`). (#1520) (@YamatoSecurity)
- Fixed `-c` (custom rules config directory) being ignored by `pivot-keywords-list`, which always loaded `pivot_keywords.txt` from the bundled config next to the executable. It now resolves `pivot_keywords.txt` through the `-c` directory (falling back to the bundled copy), the same way every other config file is loaded. (#1902) (@YamatoSecurity)
- Fixed the `read_jsonl_to_value`/`read_json_to_value` file-open error printing the literal placeholder `{path}` instead of the file path (the error string was a plain string literal rather than a `format!`). (#1897) (@YamatoSecurity)
- Fixed a `u16` underflow in the `eid-metrics` table's "Event" column width on terminals narrower than 55 columns: `terminal_width - 55` underflowed before the 45-character floor could apply, panicking in overflow-checked builds and wrapping to a huge value in release builds (leaving the column effectively uncapped). It now uses saturating subtraction. (#1897) (@YamatoSecurity)
- Fixed Splunk-JSON timestamps carrying an explicit UTC offset (e.g. `+09:00`) being parsed as a `NaiveDateTime`, which discards the offset and stored the local wall-clock time as if it were UTC — skewing the `log-metrics` First/Last Timestamp columns as well as the `eid-metrics`/`logon-summary` time ranges (`EventMetrics::stats_time_cnt` and `parse_evtx_datetime`). The timeline aggregators now share one offset-aware parser (`utils::parse_evtx_timestamp`) that applies the offset. (#1897) (@YamatoSecurity)
- Fixed `-G` (GeoIP enrichment) with a custom rules config directory (`-c`) ignoring that directory's `geoip_field_mapping.yaml`: the lookup used the extensionless name `geoip_field_mapping`, which never matched the real file, so it always fell back to the default bundled mapping. (#1897) (@YamatoSecurity)
- Fixed `count(field)` correlation rules producing a false-positive alert spanning longer than the rule's `timeframe`. In `judge_timeframe`'s sliding window, the branch handling a window that did not satisfy the count condition did an unchecked `add_data(right)` before dropping the left edge, pulling `records[right]` — already known to be outside the timeframe from the window's left edge — into the next window; when that record's field value was new it could push the distinct-value count over the threshold across a span longer than the timeframe. The slide now only drops the left edge and lets the inner loop re-extend `right` with the timeframe check, so no record beyond the timeframe is counted. Bare `count()` was unaffected. (#1896) (@YamatoSecurity)
- Fixed narrow-terminal issues in the results summary: `_print_timeline_hist` did unchecked `usize` subtraction that could underflow on a very narrow terminal (huge allocation / hang) — it now skips the histogram when there is no room and uses `saturating_sub`; the rule-authors table computed its row count with a hard-coded `is_multiple_of(4)` instead of the actual column count (uneven tables at most widths) — now `authors_num.div_ceil(table_column_num)`; and the rule-authors table now falls back to a single column on very narrow terminals (≤72 chars) instead of overflowing/wrapping. Timeline output is unaffected. (#1858) (@YamatoSecurity)
- Fixed the ungrammatical "Successed submodule update" message printed after `update-rules` (now "Submodule update succeeded"). (#1840) (@YamatoSecurity)
- Fixed `temporal`/`temporal_ordered` correlations not enforcing the rule's `group-by` value when combining referenced-rule matches. Each referenced rule was aggregated per group-by value, but matches from different groups (e.g. different Computers) could still be correlated together as long as their timestamps fit the timeframe, producing false-positive alerts. Referenced-rule matches are now required to share the base match's group-by value. (#1841) (@YamatoSecurity)
- Fixed `temporal_ordered` correlations not enforcing event order beyond the first referenced rule: a no-op assignment (`last_base = base`) left every subsequent rule checked only against the base event's window, so out-of-order attack-chain events (e.g. A→C→B for a rule requiring A→B→C) were still matched. Each referenced rule is now required to match at or after the previous rule's matched event while staying within the timeframe window anchored at the base event. (#1841) (@YamatoSecurity)

**Other:**

- Updated all Rust crate dependencies to their latest versions, including the bundled `hayabusa-evtx` crate to `0.9.11` (hayabusa-evtx#93). That release is a dependency refresh with no `.rs` changes, so evtx parsing behavior is unchanged: `dfir-timeline` CSV/JSON/JSONL output (including with `-x, --recover-records`) and `log-metrics` output are byte-identical over a 60-file evtx corpus. (#1912) (@YamatoSecurity)
- The version number in every command's CLI help banner (`Hayabusa vX.Y.Z - <Release Name>`) is now filled in automatically from `Cargo.toml` at compile time via `env!("CARGO_PKG_VERSION")`, instead of being hard-coded in each `help_template`. The release name lives in a single `RELEASE_NAME` constant in `src/detections/configs.rs`. Cutting a release now means bumping the version in `Cargo.toml` and editing that one constant, rather than hand-updating the banner in every subcommand. Help output is byte-identical. (#1909) (@YamatoSecurity)
- Bumped the `compact_str` dependency from 0.9 to 0.10. (#1909) (@YamatoSecurity)
- Renamed 292 one-character local variables — `let`/`for`/`if let` bindings, closure parameters, and a few function parameters — to descriptive names based on what each value holds (e.g. a value read from `["System"]["Computer"]` is now `computer`, a `File::open` result is `file`, a record row in a `.map` is `row`, a Sigma tag closure `|x|` is `|tag|`). Idiomatic names were kept (`Err(e)` error bindings, loop indices, trivial throwaway closures), and no struct fields, serde identifiers, function/type/macro names, or public API were touched. Pure rename with no functional change: the release binary's `.text` (machine code) section is byte-identical to before, and the `csv-timeline`/`json-timeline` output over the 599-file sample-evtx corpus is byte-for-byte unchanged. (#1905) (@YamatoSecurity)
- Reorganized `DefaultMatcher`'s pipe-modifier handling into per-category modules under `src/detections/rule/matchers/modifiers/` (`string`, `regex`, `numeric`, `cidr`, `fieldref`, `encoding`). Each modifier's logic (pattern wrapping/wildcard conversion, regex flags, numeric comparison, cidr, field references, base64/utf16 encoding) previously lived in hand-enumerated `match` arms spread across `pipe_element.rs` and `default_matcher.rs`; it now lives in one category module per group, with the value-matching modifiers (cidr/numeric/fieldref) behind a small `ValueMatcher` trait so `DefaultMatcher::is_match_inner` is a single `value_match` call. The `PipeElement` enum and the `MatchPlan` normalization from #1862 are unchanged, so adding a Sigma modifier now means editing one category module instead of several dispatch sites. Pure reorganization — 157 matcher tests pass and detection output is byte-identical (the sample-evtx CSV/JSON/search outputs and a 2,838-evtx `csv-timeline` corpus). (#1895) (@YamatoSecurity)
- Split `src/detections/rule/mod.rs` (~1,200 lines that mixed the module declarations with the core rule types and a large test module) into a new `rulenode.rs` holding `RuleNode`, `DetectionNode`, `CorrelationType`, `create_rule`/`get_detection_keys`, and the tests, and moved `AggResult` to `count.rs` (next to the aggregation logic and the `AggRecordTimeInfo` it depends on); `mod.rs` is now just module wiring plus re-exports, so every existing import path is unchanged. Pure code movement with byte-identical detection output. (#1890) (@YamatoSecurity)
- Refactored the ~860-line `App::analysis_files` function in `src/main.rs`, which inlined the entire interactive rule-set wizard, an unreadable five-positional-arg count closure, ad-hoc channel filters, and progress-bar setup. Extracted four named units: `run_scan_wizard()` (the whole interactive wizard, returning the selected rule-set label), `calculate_wizard_rule_count()` (the closure promoted to a free function taking a `WizardCountFilter` struct instead of a leading `bool` plus three `Vec<&str>`, now unit-tested), `apply_channel_filters()` (the `logon-summary`/`config-critical-systems`/`log-metrics` ad-hoc channel filters), and `build_progress_bar()`. `analysis_files` now reads as: print totals, wizard, load rules, filter, scan loop, emit. No behavior change — output is byte-identical across every affected subcommand, and the interactive wizard path (not covered by `--no-wizard` scans) was confirmed a faithful line-by-line move by an adversarial review. (#1885) (@YamatoSecurity)
- Refactored the ~700-line `StoredStatic::create_static_data` function in `src/detections/configs.rs`. It took an `Option<Config>` that was never `None` and `.unwrap()`ed it 33 times; the signature now takes `Config` and binds the action once (`let action = config.action.as_ref()`), removing the repeated unwraps and the panic-on-`None` footgun (all call sites updated). Also extracted three helpers to collapse the copy-paste: `resolve_config_file()` for the 12-line config-file fallback chain that was duplicated for 9 setting files, `is_valid_level()` for the repeated `LEVEL::iter().any(...)` level validation, and `compact_string_set()` for the ~120 lines of include/exclude computer and EID `.iter().map(CompactString::from).collect()` copy-paste. Net −250 lines in `configs.rs` with no behavior change — output is byte-identical across every affected subcommand (`csv-timeline`, `json-timeline`, `logon-summary`, `computer-metrics`, `log-metrics`, `search`; `eid-metrics` and the `logon-summary` successful table match too, modulo an intra-group tie-order nondeterminism present in the unmodified binary). (#1884) (@YamatoSecurity)
- De-duplicated the search command's hit-processing logic. `search_keyword` and `search_regex` carried a verbatim-identical ~65-line tail (extract the event info, look up the `Provider_EventID` field-abbreviation table, normalize the AllFieldInfo whitespace, and either collect the hit for sorting or write it out on the fly), so any fix to the hit path had to be applied twice and the two copies could drift. It is now a single `emit_hit` method that both loops call after their match predicate. Output is byte-identical for both search modes, sorted and on-the-fly. (#1881) (@YamatoSecurity)
- Retired the `PIVOT_KEYWORD` global mutable (a `lazy_static RwLock<IndexMap<String, PivotKeyword>>`, the `pivot-keywords-list` keyword accumulator): it became a `pivot_keyword: Arc<RwLock<PivotKeywordMap>>` field on `StoredStatic`. Because the keyword values are filled in from the per-record parallel tasks (`insert_pivot_keyword` in `execute_rule`, which reads `stored_static` from the `STORED_STATIC` global clone) and read back in `App::exec` (a separate instance), the `Arc` lets `StoredStatic::clone()` share one map across both (mirroring the existing `geo_ip_search` field). `load_pivot_keywords`/`insert_pivot_keyword` now take the map explicitly, and the `main.rs` read sites use `stored_static.pivot_keyword`. The `PIVOT_KEYWORD_TEST_LOCK` (only needed because the tests shared the global) is gone — each pivot test builds its own local map and they pass under full parallelism. Behavior-preserving — `pivot-keywords-list` produces the same category files with byte-identical sorted content on the sample-evtx corpus (the intra-category line order is inherently non-deterministic across runs, on `main` too, because the keywords are inserted from the parallel tasks). (#1873) (@YamatoSecurity)
- Retired the `ERROR_LOG_STACK` global mutable (a `lazy_static Mutex<Nested<String>>`, the run-wide error-log accumulator flushed to `./logs/errorlog-<timestamp>.log`): it became an `error_log_stack: Arc<Mutex<Nested<String>>>` field on `StoredStatic`. The `Arc` lets `StoredStatic::clone()` share one stack with the `STORED_STATIC` global clone, because errors are pushed from the per-record parallel tasks too (a `count(field)` miss runs inside `RuleNode::select`, called per rule from `execute_rule`). The ~28 push sites that already had `stored_static` in scope now use `stored_static.error_log_stack`; the four functions that only took a bare `quiet_errors_flag` (`create_error_log`, `get_file_size`, `peek_channel_from_evtx_first_record`/`create_channel_filter`, and the `count`→`create_count_key`→`get_alias_value_in_record` chain) take an explicit `&Mutex<Nested<String>>` threaded from their callers — including through `filter_evtx_files`→`apply_channel_filter` so `log-metrics` channel filtering keeps reporting evtx-open errors. Behavior-preserving — same collect-and-flush semantics, verified end to end (a corrupt evtx still writes the errorlog with its `Failed to open evtx file` entry). (#1875) (@YamatoSecurity)
- Retired the `STORED_STATIC` global mutable (a `lazy_static RwLock<Option<StoredStatic>>`, the god-struct itself and the last of the process globals): `Detection::execute_rule` runs each rule in its own spawned task and read the shared `StoredStatic` back out of this global, which `analysis_files` published once before the scan. It had exactly one production reader (`execute_rule`) and one production writer, so it was purely the fallback that handed `stored_static` to the `'static` spawned tasks. Now `analysis_files` snapshots `stored_static` once into an `Arc<StoredStatic>` — the same single clone the global held, and its `Arc`-wrapped inner fields (`error_log_stack`, `pivot_keyword`) stay shared with the live `stored_static`, so parallel-path accumulation is still visible — and threads it through `analysis_file`/`analysis_json_file`/`process_detection_batch` into `Detection::start`/`execute_rules`, which hands each spawned task its own cheap `Arc::clone` (mirroring the existing `records_arc`); `execute_rule` reads its `stored_static` argument. The one production write, the global definition, and the redundant test-only primings are gone. Behavior-preserving — detection output is byte-identical on the sample-evtx corpus (CSV, super-verbose profile). (#1876) (@YamatoSecurity)
- Retired the last shared-mutable process globals — `COMPUTER_MITRE_ATTCK_MAP` (a `DashMap`) and `COMPUTER_MITRE_ATTCK_UNIQUE_KEYS` (a `DashSet`), the per-computer MITRE ATT&CK tactic accumulators for the HTML report. They became `computer_mitre_attck_map: Arc<DashMap<..>>` / `computer_mitre_attck_unique_keys: Arc<DashSet<..>>` fields on `StoredStatic` (mirroring `pivot_keyword`/`error_log_stack`): written from the per-record parallel tasks (`create_log_record` in `execute_rule`, via the shared `Arc`) and read/cleared when the report is rendered (`_output_html_computer_by_mitre_attck` now takes `stored_static`). With `STORED_STATIC` already gone, no shared-mutable state remains to force serialized tests, so `RUST_TEST_THREADS: 1` is dropped from the `rust.yml` and `coverage.yml` workflows — the lib + bin suites pass under full parallelism. Behavior-preserving — `csv-timeline` output and the HTML report's MITRE ATT&CK Tactics table (per-computer unique|total counts) are byte-identical on the sample-evtx corpus. (#1878) (@YamatoSecurity)
- Scoped the MITRE ATT&CK tactics HTML-report accumulators (`COMPUTER_MITRE_ATTCK_MAP` and `COMPUTER_MITRE_ATTCK_UNIQUE_KEYS`) to a single report by clearing them after the table is emitted, so a report generated later in the same process no longer leaks keys or undercounts the per-tactic unique count; also removed an intermediate `Vec` when joining the tactic cells. No behavior change for normal single-report runs. (#1840) (@YamatoSecurity)
- Collapsed the three near-identical detection-selection node types (`AndSelectionNode`, `AllSelectionNode`, `OrSelectionNode`) into a single `NarySelectionNode` parameterised by a logical `All`/`Any` operator, removing ~105 lines of duplicated code. Pure refactor; output verified byte-identical. (#1843) (@YamatoSecurity)
- Replaced the hand-rolled JSON string escaping in `afterfact.rs` (`_convert_valid_json_str`'s `.replace('🛂', "\\").replace('\\', "\\\\").replace('"', "\\\"")` chain) with a `serde_json`-backed helper, so backslash/quote/control-character escaping is handled by the serializer instead of by inspection. Byte-identical `csv-timeline` and `json-timeline` output (verified on the sample-evtx corpus; locked by a new regression test and the existing exact-string emit tests); first step of #1845. (#1850) (@YamatoSecurity)
- Second step of the JSON-serialization refactor tracked in #1845: rebuilt the `json-timeline` record assembly on `serde_json` — each record is now an ordered `serde_json` value serialized by the library instead of hand-rolled string concatenation, deleting `_create_json_output_format`, `_convert_valid_json_str`, `json_escape_body`, and `process_target_stock`. `csv-timeline` output is byte-identical; `json-timeline` data is identical (verified with an order-preserving canonical compare on the sample-evtx corpus) except that repeated `Details` arrays now print multi-line, JSONL is standard-compact (`"k":v`), and a data-corruption bug is fixed — the old JSONL path stripped double-spaces inside values (mangling e.g. author lists and `EvtxFile` paths), now preserved verbatim. (#1851) (@YamatoSecurity)
- Third step of the JSON-serialization refactor (#1845): the `json-timeline` output no longer goes through a `csv::Writer` abused as a plain-text sink — JSON/JSONL records are now written directly to the target (via a `ResultWriter` enum), while `csv-timeline` keeps using `csv::Writer`. Byte-identical output for `csv-timeline`, `json-timeline` (`-o`) and `json-timeline` (`-L`), verified on the sample-evtx corpus. (#1852) (@YamatoSecurity)
- Renamed the obscure `afterfact` module and its identifiers to self-describing result-output names: `src/afterfact.rs`→`src/results.rs`, `AfterfactInfo`→`ResultOutputState`, `AfterfactWriter`→`OutputWriter`, `output_afterfact`→`output_results`, `output_additional_afterfact`→`output_result_summary`, and the local `afterfact_info`/`afterfact_writer`→`result_state`/`output_writer`. Pure rename; no behavior change (full test suite passes). (#1853) (@YamatoSecurity)
- Removed the `🛂` emoji-sentinel placeholders that `remove_sp_char` used to protect `\n`/`\r`/`\t` from its control-character stripping (final step of the #1845 refactor). The real characters are now kept and handled per output format — escaped by `serde_json` for JSON, collapsed to spaces for CSV/`search`. **`csv-timeline` output is byte-identical**; **`json-timeline` output changes**: an interior newline/tab/CR in a value now serializes as a proper `\n`/`\t`/`\r` escape instead of the old visible `\\n` text, and leading/trailing newlines in `Details` values are now trimmed. Verified on the sample-evtx corpus (JSON differs only by those two things; no interior content lost). (#1849) (@YamatoSecurity)
- Split the ~4,092-line `src/results.rs` into a `src/results/` module directory (`mod.rs` plus `csv.rs`, `json.rs`, `display.rs`, `summary.rs`, `html_stock.rs`), separating writer construction, CSV/JSON/terminal-display emit, the summary renderers/statistics, and HTML-stock assembly. Pure code movement — output is byte-identical (verified on the sample-evtx corpus) and the full test suite passes. (#1856) (@YamatoSecurity)
- Removed the last `🛂` emoji-sentinel marker — the `🛂🛂` separator used to join multi-author `RuleAuthor` values for `--multiline`/`--tab-separator` CSV (and terminal display). The author string is now kept raw and split/joined per output mode at the output boundary instead of round-tripping through a marker. Output is byte-identical (verified on the sample-evtx corpus for default/multiline/tab CSV, JSON, and terminal display). Completes the emoji-sentinel removal begun in #1849. (#1860) (@YamatoSecurity)
- Normalized `DefaultMatcher`'s pipe-modifier handling: the fast matcher was built from a hand-enumerated, order- and index-sensitive table of pipe-count / pipe-tuple cases (`pipes[0] == Base64 && pipes[1] == Contains`, `utf16|base64offset|contains`, `|contains|all|windash`, …); it now folds the pipe list into a canonical `MatchPlan { wrap, encoding, utf16, cased, windash, all }` in one O(n) pass and builds the matcher from that, and the now-subsumed `create_fast_match` helper was removed. All 157 matcher tests and the full lib suite pass, and detection output is byte-identical on the sample-evtx corpus (CSV and JSON). The new dispatch is order- and count-independent: canonically-ordered rules (every real Sigma rule) are unchanged, while a non-canonical modifier order that the old table silently dropped to a regex fallback — ignoring the missed modifier (e.g. `|cased|contains` matched case-insensitively) — is now normalized like its canonical form. Part 1 of #1861; the `matchers.rs` module split is a follow-up. (#1862) (@YamatoSecurity)
- Split the ~4,900-line `src/detections/rule/matchers.rs` into a `src/detections/rule/matchers/` module directory (`mod.rs` plus `leaf_matchers.rs`, `default_matcher.rs`, `pipe_element.rs`, `tests.rs`), separating the `LeafMatcher` trait, the file-based matchers, `DefaultMatcher`/`MatchPlan`, the `PipeElement` enum, and the unit tests. Pure code movement — output is byte-identical (verified on the sample-evtx corpus for CSV and JSON) and the full test suite passes. Part 2 of #1861; the per-modifier trait reorganization is a follow-up. (#1863) (@YamatoSecurity)
- De-duplicated the detection batch loops in `main.rs`: the evtx and JSON scan loops shared a copy-pasted tail (build records → timeline → run rules → stream-or-buffer the results), and the "emit each batch vs buffer for a final sorted output" branch was repeated at three sites. Extracted a single `emit_or_buffer` policy helper and a shared `process_detection_batch` for the tail (parameterized by a named `BatchPolicy` for the two points where the loops differ). Behavior is unchanged — sorted output is byte-identical on the sample-evtx corpus for CSV and JSON, and the full lib + bin test suites pass. (#1865) (@YamatoSecurity)
- Split the ~1,030-line `App::exec` god function in `main.rs` into per-subcommand methods so it reads as a dispatcher: `run_update_rules`, `run_level_tuning`, `run_set_default_profile`, `run_list_profiles`, `run_expand_list` (the five early-returning match arms), `run_pivot_keywords_output` (the pivot-keywords-list output block), `prompt_critical_systems_config` (the config-critical-systems interactive prompt, incl. the 37-line `ColorfulTheme` literal — extracted but still called in place so the prompt keeps appearing before "Start time:"), and `print_closing_summary` (the elapsed-time / report-links / HTML-render / error-log / debug-stats tail). The method bodies are the original code verbatim; to let them borrow `stored_static` freely the dispatch now matches on an owned `stored_static.config.action.clone()` instead of a borrow. Behavior-preserving — `csv-timeline`/`json-timeline`/`pivot-keywords-list` output is byte-identical on the sample-evtx corpus. (#1877) (@YamatoSecurity)
- De-duplicated repeated clap arguments in `src/detections/configs.rs`: `--clobber` (declared in 8 subcommand structs), `--timeline-start`/`--timeline-end` (4 each), and `--disable-abbreviations` (4) were extracted into shared `ClobberOption`/`TimeRangeOption`/`DisableAbbreviationsOption` structs and `#[clap(flatten)]`-ed into each subcommand, so a new subcommand flattens the shared arg instead of re-declaring it. No CLI change — every subcommand's `--help` is byte-identical, and detection output is byte-identical on the sample-evtx corpus (CSV and JSON). (#1867) (@YamatoSecurity)
- Retired the `STORED_EKEY_ALIAS` global mutable (a `lazy_static RwLock<Option<EventKeyAliasConfig>>`) in favor of passing the alias config explicitly: `create_log_record`/`create_agg_log_record` now read `&stored_static.eventkey_alias` directly, `count`/`countup`/`create_rec_info` take an explicit `&EventKeyAliasConfig` (grouped with the rule keys into a `RecordBuildContext` built once per scanned file and `Arc`-shared into the per-record parallel tasks), and the ~33 `*STORED_EKEY_ALIAS.write() = Some(...)` test primings are gone. Behavior-preserving — detection output is byte-identical on the sample-evtx corpus (CSV and JSON). First increment of retiring the process-global mutable state; the remaining globals are follow-ups. (#1869) (@YamatoSecurity)
- Retired the four geo-IP global mutables (`GEOIP_DB_PARSER`/`GEOIP_DB_YAML`/`GEOIP_FILTER` and the `IP_MAP` lookup cache): the cache became a `Mutex` field on `GeoIPSearch` (used by `convert_ip_to_geo`), and the three DB/config globals became `StoredStatic` fields (`geo_ip_search: Option<Arc<GeoIPSearch>>`, `geo_ip_db_yaml`, `geo_ip_filter`), read via `stored_static.geo_ip_*` at every site (`create_log_record`, `emit_csv_inner`, `load_profile`). Behavior-preserving — with `--GeoIP` (exercising the geo path), detection output is byte-identical on the sample-evtx corpus (CSV and JSON). Second increment of retiring the process-global mutable state. (#1870) (@YamatoSecurity)
- Retired the `CHECKPOINT` global mutable (a `lazy_static Mutex<CheckPointProcessTimer>`, the phase-timing stopwatch): it was only ever used from `App::exec`/`App::analysis_files` (both `&mut self`) and never from the parallel tasks, so it became a plain `checkpoint` field on `App` (no global, no `Mutex`), with the 11 `CHECKPOINT.lock()...` sites replaced by `self.checkpoint`. Behavior-preserving — the timer only records phase laps and prints them under `--debug`; a `--debug` run still shows the Rule Parse / Analysis / Output processing laps and the elapsed total. Third increment of retiring the process-global mutable state. (#1871) (@YamatoSecurity)
- Retired the `HTML_REPORTER` global mutable (a `lazy_static RwLock<HtmlReporter>`, the HTML-report accumulator): `add_md_data` became a method on `HtmlReporter` and `create_html` now takes `&self`, and `App::exec` owns a single `HtmlReporter` threaded as `&mut` down every path that records report sections (rule-load info, results summary, profile/overview) before rendering it — replacing the global writes and the final `read().to_owned().create_html()`. The `HTML_REPORTER_TEST_LOCK` (only needed because tests shared the global) is also gone, and the report-section keys now use the `GENERAL_OVERVIEW_SECTION`/`RESULTS_SUMMARY_SECTION` constants everywhere. Behavior-preserving — with `--html-report` the generated HTML is byte-identical on the sample-evtx corpus (aside from the non-deterministic elapsed time). Fourth increment of retiring the process-global mutable state. (#1872) (@YamatoSecurity)

## 3.10.0 [2026/07/04] - Independence Day Release

**Enhancements:**

- Added support for the `|neq` and `|fieldref|neq` field modifiers from the Sigma 2.1 specification. `|neq` negates a comparison and can be combined with other modifiers (`|contains|neq`, `|startswith|neq`, `|endswith|neq`, `|fieldref|neq`, ...). (#1684) (@YamatoSecurity)
- Added unique and total alert count to MITRE ATT&CK tactics found. (#1753) (@fukusuket)

**Bug Fixes:**

- MITRE ATT&CK Tactics were not line-breaking properly in HTML reports (#1751) (@fukusuket)
- Fixed the scan progress bar not redrawing in place (each update was printed on a new line) during large scans, caused by literal carriage returns (`\r\n`) in the progress bar template. (#1760) (@YamatoSecurity)
- Fixed a typo (`infomational` → `informational`) in the pivot keyword list level exclusion that prevented `informational`-level records from being excluded, so their field values polluted the pivot keyword lists. (#1804) (@YamatoSecurity)
- Fixed a Markdown-injection issue in the HTML report: user-supplied values (e.g. computer names) were HTML-escaped but not Markdown-escaped, so a value like `[x](javascript:alert(1))` could render as a clickable `javascript:` link. Markdown metacharacters in user values are now escaped as well. (#1806) (@YamatoSecurity)
- The exemption that keeps the null-UUID test rule out of the excluded/noisy rule counts compared the exclude-list file path instead of the rule ID, so it never applied and test rules inflated the `Excluded rules` count. (#1821) (@YamatoSecurity)
- Unique detection percentages in the Results Summary (and the HTML report) were mirrored across levels: the percentage was computed with the reversed loop index, so e.g. the `critical` row showed `informational`'s percentage and vice versa (only `medium` was correct). (#1812) (@YamatoSecurity)
- `logon-summary`: the Target Domain column was always `-` for RDS Gateway logons (EID 302 in `Microsoft-Windows-TerminalServices-Gateway/Operational`) because the `dst_domain` lookup used the misspelled event key alias `RdsGtwUserName` instead of `RdsGtwUsername`, so the domain in `DOMAIN\user` values was silently dropped. (#1809) (@YamatoSecurity)
- The GeoIP function treated every public IPv6 address as `Private` and never performed a lookup for them, because the IPv6 private range list included `2000::/3` (the entire global unicast space). Removed it (along with the redundant `FD00::/8`, a subset of `FC00::/7`) so that public IPv6 addresses are now enriched with ASN/Country/City. (#1819) (@YamatoSecurity)
- Wildcard field patterns that fall back to regex matching (patterns containing `?`, a mid-string `*`, or non-ASCII text together with `*`) were compiled to an unanchored regex and evaluated with `Regex::is_match()` (a substring search), so they matched any value that merely *contained* the pattern instead of the whole field value (e.g. `Channel: Sec?rity` matched `MySec1rityLog`, and `net*user` matched `mynetXuserZ`). These wildcard regexes are now anchored to the full value, matching Sigma full-value semantics and Hayabusa's own fast-match paths (`Exact`/`StartsWith`/`EndsWith`). Keyword (grep) searches and `|re` regexes remain intentionally unanchored. (#1826) (@YamatoSecurity)
- The HTML report's General Overview section was missing the analyzed event file count, total file size, selected detection rule set, and excluded tags. These lines were registered under a misspelled section key (`General Overview #{general_overview}` with `#` outside the braces, instead of `{#general_overview}`), which is not one of the sections the renderer emits, so the data was silently dropped. Fixed the key (now sourced from shared section-name constants so it cannot drift again) along with the mislabeled total-file-size and rule-set lines on it. (#1827) (@YamatoSecurity)
- `-X`/`--remove-duplicate-detections` did not remove the second of two identical detections when the copies were the first records of a timestamp group. `get_duplicate_indices()` never added the first record of each group to its comparison set (both the initial-record and timestamp-boundary branches skipped insertion), so the second copy was treated as unique and only the third and later copies were removed, leaving duplicate rows in `csv-timeline`/`json-timeline` output and inflating detection counts. Fixed so exactly one of N identical detections in a timestamp group survives. (#1828) (@YamatoSecurity)
- `read_encoded_file` silently discarded I/O read errors (returning a truncated or empty rule set) and panicked via `.expect()` on invalid UTF-8 when loading encoded rules (`encoded_rules.yml`); both are now surfaced as errors through its `Result`. (#1834) (@YamatoSecurity)

**Other:**

- Translated all remaining Japanese code comments to English, cleaned up and added many code comments for readability, and fixed misspelled internal identifiers. Comments and identifiers only; no behavior changes. (#1808) (@YamatoSecurity)
- Renamed 76 cryptic, misleading, or hayabusa-specific variable, parameter, and struct-field names in `src/` (e.g. `datas`→`records`, `con_cal`→`joined_value`, `name_2_node`→`name_to_node`, `hlch`→`horizontal_line_char`, `rulepath`→`rule_path`, `ext_field`→`output_fields`, and a misnamed `or_node`→`all_node` that actually held an AND-semantics `AllSelectionNode`) to clearer, idiomatic Rust names for readability. Internal identifiers only; no behavior or output changes. (#1830) (@YamatoSecurity)
- Updated the `hayabusa-evtx` crate to `0.9.9`, bumping all of its dependencies (notably `thiserror` 1→2 and `criterion` 0.5→0.8) to their latest versions. No behavior change. (#1835) (@YamatoSecurity)
- Removed two pieces of dead code surfaced during review: an always-empty `addition_header` branch in the JSON string escaper, and a never-taken branch plus a per-unit `Vec` allocation in the relative time-offset parser. No behavior change. (#1834) (@YamatoSecurity)

## 3.9.0 [2026/04/29] - Showa Day Release

**Enchancements:**

Support for MITRE ATT&CK v19. (@fukusuket)

**Other:**

Added unit tests. (#1746) (@Fuzzdkk)

## 3.8.1 [2026/02/24] - Spring Hayfever Release

**Bug Fixes:**

Fixed multiple progress bars issue. (#1740) (@fukusuket)

## 3.8.0 [2026/01/31] - Winter Release

**Bug Fixes:**

- Fixed MaxMind compile error. (#1722) (@fukusuket)
- When `-GeoIP` is specified, the GeoIP fields were outputed in both the `Details` and `ExtraFieldInfo` in the JSON timelines. (#1724) (@fukusuket)
- Fixed a possible panic with corrupted logs. (#1732) (@fukusuket)

**Vulnerability Fixes:**

- Fixed an XSS vulnerability in the HTML report if a user scans JSON exported logs (not the standard `.evtx` files) and an attacker has the ability to inject malicious Javascript in the `Computer` field of those logs. (@fukusuket)
  - Many thanks to the [Mobasi](https://mobasi.ai/) team for finding and reporting this!

## 3.7.0 [2025/11/15] - CODE BLUE Release

**New Features:**

- Added a `-V, --validate-checksums` option to check chunk header checksums in the `csv-timeline` and `json-timeline` commands. (#1709) (@fukusuket)

**Enhancements:**

- Added four new command-line options `--include-channel`, `--exclude-channel`, `--include-filename`, and `--exclude-filename` to the `log-metrics` command. (#1715) (@fukusuket)
- Updated the Timesketch install readme to support Timesketch on ARM-based Macs. (#1719) (@fukusuket)

**Bug Fixes:**

- When `validate_checksum` is disabled (default), an infinite loop and memory leak when the data_size of an event is set to zero was fixed. (omerbenamram/evtx#264)
- `-t, --threads` was not working in the `computer-metrics` and `search` commands. (#1563) (@hach1yon)
- `computer-metrics` was giving incorrect results when logs from multiple comuters were scanned. (#1713) (@fukusuket)

## 3.6.0 [2025/09/25] - Nezamezuki Release

**Enhancements:**

- Event and record IDs with multiple possibilities due to correlation rules are now outputted as empty strings instead of `-` for easier parsing. (#1694) (@fukusuket)
- We now output first and last detection timestamps instead of just the first and last timestamps found in the `Results Summary` of the `csv-timeline` and `json-timeline` commands. (#1688) (@fukusuket)
- The guide on how to import Hayabusa JSONL results into SOF-ELK (Elastic Stack) was updated. (#1091) (@yamatosecurity)
- Output an empty string instead of `-` in the rule's modified date if it is not defined to make importing into a SIEM easier. (#1702) (@yamatosecurity)
- Empty fields in rule metadata like `RuleModifiedDate`, etc... are not outputted to JSON if they are empty in order to make parsing easier and decrease file size. (#1702) (@fukusuket)

**Bug Fixes:**

- `-T, --visualize-timeline` would output incorrect results if `-s, --sort` was not specified so we now require `-s` when `-T` is used. (#1690) (@yamatosecurity)
- Records outside the range specified by the time range options (`--timeline-start`/`--timeline-end`) were being displayed because we were filtering with the timestamps in the record headers instead of the timestamps in the records themselves. (#1689) (@fukusuket)
- GeoIP lookup was not working with `json-timeline`. (#1693) (@fukusuket)
- The `search` command would not consistently abbreviate fields. (#1697) (@fukusuket)

## 3.5.0 [2025/08/16] - Obon Release

**Enhancements:**

- Hayabusa now supports the `base64` field modifier. (#1677) (@fukusuket)

## 3.4.0 [2025/08/01] - Black Hat Arsenal USA 2025 Release

**Enhancements:**

- Field names are now abbreviated in the `search` command. You can disable with `-b, --disable-abbreviations`. (#1627) (@hitenkoku)
- 32-bit version of Hayabusa will now also run on 64-bit OSes. (#1665) (@akkuman)
- We now put a return character after the last line in JSON/L files so that filebeat will not miss the last event. (#1666) (@fukusuket)

**Bug Fixes:**

- Levels would be abbreviated even when `--disable-abbreviations` was enabled. (#1672) (@fukusuket)

## 3.3.0 [2025/03/22] - AUSCERT/SINCON Release

**Enhancements:**

- Now output file size in base 1024 (Ex: `KiB`, `MiB`, `GiB`). (#1648) (@fukusuket)
- Improved the uptime calculation in the `computer-metrics` command. (#1656) (@fukusuket)

**Bug Fixes:**

- The `computer-metrics` command was not working with the Windows live response package. (#1654) (@fukusuket)
- `ruletype` field was returned to being an optional field. (#1660) (@fukusuket)

## 3.2.0 [2025/04/02] - Vegemite Release

**Enhancements:**

- Added uptime and timezone info to the `computer-metrics` command. (#1638) (@fukusuket)
- Improved checking and logging of invalid rules. (#1601) (@fukusuket)
- Added first and last timestamp to the default output. (#1616) (@fukusuket)

**Bug Fixes:**

- Scans would fail if the `.evtx` file was not able to be opened. (#1634) (@fukusuket)
- Elapsed time and saved file information was not being outputted in the HTML report. (#1643) (@fukusuket)

## 3.1.1 [2025/03/12] - Laksa Release

**Enhancements:**

- Updated Rust edition to 2024. (@fukusuket)
- Added OS information to the `computer-metrics` command. (#1629) (@fukusuket)

**Bug Fixes:**

- The number of `expand` rules was not being properly displayed on the terminal. (#1598) (@fukusuket)
- Rules without the `status` field defined would be loaded even if you specified `status: test, stable`, etc... in the Scan Wizard. (#1602) (@fukusuket)
- `expand` rules were being loaded without configuration. (#1606) (@fukusuket)
- Detecting double Base64 encoding was not working properly with the `extract-base64` command. (#1607) (@fukusuket)
- The terminal text would sometimes turn red after an error message. (#1610) (@fukusuket)
- The progress bar would not display when `-d` option was used but `-o` was not used for some commands. (#1617) (@fukusuket)
- The `pivot-keywords-list` command was broken. (#1619) (@fukusuket)
- Field data mapping was not working when `details` was not defined. (#1614) (@fukusuket)
- When the `details` field was not set, duplicate data was outputted to both the `Details` column and `ExtraFieldInfo` column. Now it is just outputted to the `Details` column. (#1623) (@fukusuket)

## 3.1.0 [2025/02/22] - Ninja Day Release

**New Features:**

- `-X, --remove-duplicate-detections` option to `eid-metrics` and `logon-summary` commands. (#1552) (@fukusuket)
- New "Emergency Alerts" and severity level adjustment based on critical systems. Add a list of the computer names of critical systems (Ex: Domain Controllers, File Servers, etc...) to `config/critical_systems.txt` and all of the alerts above `low` will be adjusted one higher. That is, `low` will become `medium`, `medium` will become `high`, etc... `critical` alerts will become new `emergency` alerts. (#1551) (@fukusuket)
- New `config-critical-systems` command to automatically find domain controllers and file servers to add to the `./config/critical_systems.txt` file. (#1570) (@fukusuket)
- Added a `-S, --tab-separator` option in the `csv-timeline`, `search` and `log-metrics` commands to separate field information by tabs. (#1587) (@fukusuket)

**Enhancements:**

- Added `--timeline-start/--timeline-end` options to the `search` command. (#1543) (@fukuseket)
- Significantly improved the speed of the `logon-summary` command with channel filtering. (#1544) (@fukusuket)
- The `extract-base64` command now also works on `PowerShell Classic EID 400` events. (#1549) (@fukusuket)
- The `extract-base64` command now also scans PowerShell Core logs as well. (#1558) (@fukusuket)
- The `extract-base64` command now also scans `System 7045` (Service Creation) events. (#1583) (@fukusuket)
- `search` command uses much less memory and is faster as it does not sort results by default now. You can sort results like before with the new `-s, --sort` option. (#1475) (@hach1yon)

**Bug Fixes:**

- An unneeded file was being created with `logon-summary` and `pivot-keywords-list` commands. (#1553) (@fukusuket)
- MITRE tactics JSON output was not consistent for a few rules. (#1573) (@fukusuket)
- Rule authors would not be outputted to the HTML report in version `v3.0.x`. (#1571) (@fukusuket)
- The rule file name for correlation rules would not be outputted in the JSON timeline when the live response encoded rules were used. (#1572) (@fukusuket)
- The `level-tuning` command was not working. (#1584) (@fukusuket)

**Other:**

- The `-s, --sort-events` options have been renamed to `-s, --sort`. (@YamatoSecurity)
- Added the `RuleID` to all profiles except `minimal`. (@YamatoSecurity)
- Code refactoring: use default trait to reduce unnecessary initialization codes in StoredStatic. (#1588) (@fukusuket)

## 3.0.1 [2024/12/29] - 3rd Year Anniversary Release

**Bug Fixes:**

- Hayabusa would fail in rule parse checking on the backend with `expand` rules. (#1537) (@fukusuket)

## 3.0.0 [2024/12/25] - 3rd Year Anniversary Release

**New Features:**

- New `extract-base64` command to extract and decode base64 strings from events. (#1512) (@fukusuket)
- New `expand-list` command to output placeholder names used for rules with the `expand` modifier. (#1513) (@fukuseket)
- Support for `expand` field modifiers. (#1434) (@fukusuket)
- Support for Temporal Proximity (`temporal`) correlation rules. (#1446) (@fukusuket)
- Support for Temporal Ordered Proximity (`temporal_ordered`) correlation rules. (#1447) (@fukusuket)

**Enhancements:**

- Log file size added to `log-metrics` command. (#1528) (@fukusuket)

**Bug Fixes:**

- Sorting with `csv-timeline` was not done perfectly when record IDs were outputted. (#1519) (@fukusuket)
- `-J, --JSON-input` would only accept `.json` files, not `.jsonl` files so now both are supported. (#1530) (@fukusuket)

## 2.19.0 [2024/11/26] - "Every Day Is A Good Day" Release

**New Features:**

- Support for the `gt`, `gte`, `lt`, `lte` field modifiers. (#1433) (@fukusuket)
- New `log-metrics` command to get information about `.evtx` files. (computer names, event count, first timestamp, last timestamp, channels, providers) (#1474) (@fukusuket)
- New `-b, --disable-abbreviations` options for the following commands to disable `Channel` and `Provider` abbreviations for when you want to check the original values. (#1485) (@fukusuket)
  * `csv-timeline`
  * `json-timeline`
  * `eid-metrics`
  * `log-metrics`
  * `search`
- Support for `utf16/utf16be/utf16le/wide` field modifiers to be used with the `base64offset|contains` field modifier. (#1432) (@fukusuket)
  * `utf16|base64offset|contains`
  * `utf16be|base64offset|contains`
  * `utf16le|base64offset|contains`
  * `wide|base64offset|contains`

**Enhancements:**

- Updated the `yaml-rust` crate to `yaml-rust2`. (#461) (@yamatosecurity)
- `windash` characters are now being dynamically read from `rules/config/windash_characters.txt`. (#1440) (@fukusuket)
- `logon-summary` command now displays logon information from RDP events. Note: Hayabusa will output more detailed information when saving to a file. (#1468) (@fukusuket)
- The colors were updated to make it easier to read. (#1480) (@yamatosecurity)
- Added start and finish messages of the day. (#1492) (@fukusuket)
- New color scheme added to output. (#1491) (@fukusuket)
- File size is now displayed next to the file name under the progress bar. (#1471) (@fukusuket)

**Bug Fixes:**

- `logon-summary` command would sometimes crash with corrupted logs. (#1477) (@fukusuket)
- Some results would be displayed after the progress bar when outputting results to the terminal with `csv-timeline` and `json-timeline`. (#1459) (@fukusuket)
- The detailed field value results in aggregation rule alerts were not sorted so `csv-timeline` and `json-timeline` would not output completely exact results each time. (#1466) (@fukusuket)
- Updated `hayabusa-evtx` crate to `0.8.12`. (@yamatosecurity)
  - JSON field output order is now preserved according to the original XML. (omerbenamram/evtx #241)
  - Multiple sub-nodes with attributes and the same name would be overwritten and only the last one kept. (omerbenamram/evtx #245)
- `logon-summary` and `eid-metrics` would sometimes output multiple progress bars. #1479 (@fukusuket)
- The progress bar has been removed when outputting to terminal and not sorting events as is unneeded. #1508 (@fukusuket)

**Other:**

- The `--timeline-offset` option has been renamed to `--time-offset`. (#1490) (@yamatosecurity)

## 2.18.0 [2024/10/23] - SecTor Release

**New Features:**

- Support for the `fieldref` modifier (alias to the `equalsfield` modifier). (#1409) (@hitenkoku)
- The `fieldref|endswith` modifier was created as an alias to `endswithfield` to replace it in the future. (#1437) (@fukusuket)
- Support for `fieldref|startswith` and `fieldref|contains` modifiers. (#1439) (@fukusuket)
- Support for XOR encoded rules to minimize files put on the system as well as bypass anti-virus products that give false positives on rules. (#1419) (@fukusuket)
  - We will include packages in the Releases page that are already configured to use this. If you wanted to manually configure this though, download [encoded_rules.yml](https://github.com/Yamato-Security/hayabusa-encoded-rules/raw/refs/heads/main/encoded_rules.yml) and place it in the Hayabusa's root folder. This file is created from the rules in the hayabusa-rules repository and is automatically updated anytime there is a rule update. Delete all of the files inside the `rules` folder except for the `config` directory as those files are not yet contained in a single file.
  - Note: The report generated by the `-H` option cannot create a link to the rule (only the rule name is outputted.) 
  - `rules/config` config files are now loaded from a single file [rules_config_files.txt](https://github.com/Yamato-Security/hayabusa-encoded-rules/raw/refs/heads/main/rules_config_files.txt) to reduce the number of files needed to be stored on a target system for live response. (#1420) (@fukusuket)

**Bug Fixes:**

- Unneeded line breaks when using `-o` in the `search` command. (#1425) (@fukusuket)
- Sigma correlation rules required the `group-by` field but now it is optional. (#1442) (@fukusuket)
- Hayabusa will give an error message if the rules referenced by a correlation rule are not found. (#1444) (@fukusuket)
- Field information was not being outputted when the `all-field-info` profiles were used. (#1450) (@fukusuket)

**Other:**

- License is changed from GPL-3.0 to AGPL-3.0. (@yamatosecurity)

## 2.17.0 [2024/08/23] "HITCON Community Release"

**New Features:**

- Support for the Sigma V2 `|re:` submodifers. (#1399) (@fukusuket)
  - Reference: https://github.com/SigmaHQ/sigma-specification/blob/main/appendix/sigma-modifiers-appendix.md
    * `|re|i:`: (insensitive) disable case-sensitive matching.
    * `|re|m:`: (multi-line) match across multiple lines. `^` /`$` match the start/end of line.
    * `|re|s:`: (single-line) the dot character (`.`) matches all characters, including the newline character.
- Support for the Sigma V2 `|exists:` modifier. (#1400) (@hitenkoku)
- Support for the Sigma V2 `|cased:` modifier. (#1401) (@hitenkoku)

**Enhancements:**

- Support for the newer version 0.6.x `cidr-utils` crate. (#1366) (@hitenkoku)
- Added support for Sigma correlation rule's `name` lookup. (#1363) (@fukusuket)
- Enabled low memory mode by default. `-s, --low-memory-mode` is now `-s, --sort-events` - Sort events before outputting results. (warning: this uses much more memory!). (#1361) (@hitenkoku)
  - Note: you need to enable sorting in order to use  `-R, --remove-duplicate-data` and `-X, --remove-duplicate-detections`.
- Sigma correlation reference rules now do not output alerts by default. You can enable them by adding `generate: true` to the rule. (#1367) (@fukusuket)
- `Data` fields are now displayed as indexed strings instead of as all `Data` fields or in an array for JSON. (#1371) (@fukusuket)
  - Before: `"Data": ["17514", "Multiprocessor Free", "Service Pack 1"]`
  - After: `"Data[3]": "17514", "Data[4]": "Multiprocessor Free", "Data[5]": "Service Pack 1"`
- The configuration files in the `config` folder are now also embedded in the binary to reduce the number of files in the release package. (#1370) (@hitenkoku)
  - Note: you will not be able to run the `set-default-profile` command without the `config` directory files as it relies on `config/default_profile.yaml`.
- Aggregation rule alerts now show `Channel` and `EventID` information even when there are multiple results. (#1342) (@fukusuket)
- In the JSON timeline, when there is no information in the `Details` field, we changed the default output of `"-"` to `{}` in order to make parsing easier. (#1386) (@hitenkoku)
- Added support for the `–` (en dash), `—` (em dash), and `―` (horizontal bar) characters for the `windash` modifier to prevent signature bypass. (#1392) (@hitenkoku)
- Updated the MITRE ATT&CK tags to support Sigma version 2 format. (Ex: `defense_evasion` => `defense-evasion`) (@fukusuket)
- Updated the `evtx` crate to the latest for enhancements and bug fixes.

**Bug Fixes:**

- Sigma correlation rule count was not showing up in `Events with hits`. (#1373) (@fukusuket)
- Correlation rule count was not showing up in `Events with hits`. (#1374) (@fukusuket)
- Aggregation condition rule count was not showing up in `Events with hits`. (#1375) (@fukusuket)
- In rare cases, the list of rule authors would not be displayed to the terminal. (#1383) (@fukusuket)

## 2.16.0 [2024/06/11] "FIRSTCON24 Release"

**New Features:**

- By default now, only rules that are applicable to loaded evtx files will be enabled. This is based on the `Channel` field in `.evtx` file and `.yml` rule. For example, if `Security.evtx` was being scanned, then only rules that have `Channel: Security` defined will be used against this file. In our benchmarks, this usually gives a speed benefit of around 20% when scanning single `evtx` files but can give up a 10x speed performance depending on the file. If you think there are multiple channels being used in a single `.evtx` file or you want to use rules that do not have the `Channel` field defined in order to scan all `.evtx` files regardless of the channel, then you can turn off this filtering with the `-A, --enable-all-rules` option in `csv-timeline` and `json-timeline`.  (#1317) (@fukusuket)
  - Currently, the only two detection rules that do not have `Channel` defined and are intended to scan all `.evtx` files are the following:
    - [Possible Hidden Shellcode](https://github.com/Yamato-Security/hayabusa-rules/blob/main/hayabusa/builtin/UnkwnChannEID_Med_PossibleHiddenShellcode.yml)
    - [Mimikatz Use](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/win_alert_mimikatz_keywords.yml)
- By default now, `.evtx` files that have applicable rules will be loaded. So for example, if you are scanning a directory of various event logs but only enable a rule that is looking for `Channel: Security` then Hayabusa will ignore all non-security event logs. In our benchmarks, this gives a speed benefit of around 10% with normal scans and up to 60%+ performance increase when scanning with a single rule. If you want to load all `.evtx` files regardless of channel, then you can turn off this filtering with the `-a, --scan-all-evtx-files` option in `csv-timeline` and `json-timeline`. (#1318) (@fukusuket)
- Note: Channel filtering only works with .evtx files and you will receive an error if you try to load event logs from a JSON file with `-J, --json-input` and also specify `-A` or `-a`. (#1345) (@fukusuket)
- Support for Sigma Correlation's Event Count. (#1337) (@fukusuket)
- Support for Sigma Correlation's Value Count. (#1338) (@fukusuket)

**Enhancements:**

- You can now specify multiple directories with the `-d, --directory` option. (#1335) (@hitenkoku)
- You can now analyze Splunk logs exported from the REST API. (#1083) (@hitenkoku)
- You can now specify multiple groups with `count`. Ex: `count() by IpAddress,SubStatus,LogonType >= 2` Also, the output has been updated. Ex: `[condition] count(TargetUserName) by IpAddress > 3 in timeframe [result] count: 4 TargetUserName:tanaka/Administrator/adsyncadmin/suzuki IpAddress:- timeframe:5m` -> `Count: 4 ¦ TargetUserName: tanaka/Administrator/adsyncadmin/suzuki ¦ IpAddress: -` (#1339) (@fukusuket)
- Added support for specifying an optional `Provider_Name` field in field data mapping files (`rules/config/data_mapping/*.yaml`) as well as support for `Data[x]` notation. (#1350) (@fukusuket)
- JSON output in count rules now separates field information. (#1342) (@fukusuket)
  - Before: `"Details": "[condition] count() by IpAddress >= 5 in timeframe [result] count:3558 IpAddress:192.168.198.149 timeframe:5m"`
  - After: `"Details": { "Count": 3558, "IpAddress": "192.168.198.149" }`

## 2.15.0 [2024/04/20] "Sonic Release"

**Enhancements:**

- Added support for `windash` field modifier (ex. `|contains|windash:`, `|contains|all|windash:`) in sigma rules. (#1319) (@hitenkoku)
  - https://sigmahq.io/docs/basics/modifiers.html#windash
  - Note: currently on the backend we convert the use of `windash` in rules so they are compatibile with previous versions of Hayabusa, however, around the end of May we will start to keep the use of `windash` as-is so please update to this version before then or else you will recieve rule parsing errors if you update rules.

**Bug Fixes:**

- `-T` detection frequency timeline was not usable in version 2.14.0. (#1322) (@fukusuket)
- Fixed `windash` not working when there is a wildcard. (#1327) (@hitenkoku)

## 2.14.0 [2024/03/30] "BSides Tokyo Release"

**New Features:**

- Added `--include-status` option: You can specify rules based on their `status`. (#1193) (@hitenkoku)
- Added a `-s, --low-memory-mode` option that uses up to 95% less memory. However, in order to do this, Hayabusa cannot sort results nor use `-R, --remove-duplicate-data` and/or `-X, --remove-duplicate-detections` in combination.  (#1254) (@hach1yon @hitenkoku)

**Enhancements:**

- Removed unused crates. (@YamatoSecurity)
- JSON input now supports the format exported from Splunk. (#1083) (@hitenkoku)
- Performance enchancements. (#1277, #1278) (@fukusuket)
- Reordered `search` result fields to look similar to the `csv-timeline` command results. (#1297) (@hitenkoku)
- Added master piece character in ascii art eggs. R.I.P. lovely master hidden behind the gas mask. (#1304) (@hitenkoku)
- Unified help option format in `computer-metrics` command with other commands. (#1314) (@hitenkoku)

**Bug Fixes:**

- JSON output of the `search` command was missing the `AllFieldInfo` field. (#1251) (@hitenkoku)
- The time the user took to choose options in the scan wizard was included in elapsed time so we now exclude that. (#1291) (@hitenkoku)
- Fixed `-h, --help` option is being displayed multiple times. (#1309) (@hitenkoku)

## 2.13.0 [2024/02/11] "Year Of The Dragon Release"

**Enhancements:**

- Adjusted the `search` command's Filter option to be an exact match and support wildcard characters. (#1240) (@hitenkoku)
- Any time there is a change in a detection rule, it will be displayed when running the `update-rules` command. Previously, only rules that updated their `modified` field would be displayed. (#1243) (@hitenkoku)
- The `json-timeline` command now outputs in JSON format when outputting to the terminal. (#1197) (@hitenkoku)
- Added support for parsing JSON input when the data is inside an array. (#1248) (@hitenkoku)
- Changed the `‖` separator into a `·` separator to make it easier to read and render properly on older terminals. (#1258) (@YamatoSecurity)
- Added a `-h, --help` option to General Options for all commands. (#1255) (@hitenkoku)
- Changed the `Details` output in the `json-timeline` command from alphabetical order to the original order.
- Loading detection rules is now skipped when running commands that do not need them. (#1263) (@hitenkoku)
- Improved the standard output colors in the `csv-timeline` command. (#1271) (@hitenkoku)
- Refactoring and performance enhancements. (#1268, #1260) (@hach1yon)

**Bug Fixes:**

- Removed newline characters in the `search` command output. (#1253) (@hitenkoku)
- Fixed the progress bar and wizard colored output when the `--no-color` option is used. (#1256) (@hitenkoku)
- Fixed a panic when the local timezone was not able to be identified. This was fixed in the `chrono` crate version 0.4.32. (#1273)

## 2.12.0 [2023/12/23] "SECCON Christmas Release"

**Enhancements:**

- `%MitreTactics%`, `%MitreTags%`, `%OtherTags%` fields are now outputted as an array of strings in JSON output. (#1230) (@hitenkoku)
- Added a summary of MITRE ATT&CK tactics that were detected for each computer in the HTML report. In order to use this feature, you need to use a profile that includes the `%MitreTactics%` field. (#1226) (@hitenkoku)
- Output messages about reporting issues and false positives when using `csv-timeline` or `json-timeline` commands. (#1236) (@hitenkoku)

**Bug Fixes:**

- In JSON output, multiple field names with the same names were not outputted as an array so only one result would be returned when parsing with `jq`. We fixed this by outputting multiple field data with the same field name inside an array. (#1202) (@hitenkoku)
- Fixed a bug in the `csv-timeline`, `json-timeline`, `eid-metrics`, `logon-summary`, `pivot-keywords-list` and `search` commands so that Hayabusa will quit whenever no input option (`-l`, `-f` or `-d`) is specified. (#1235) (@hitenkoku)

## 2.11.0 [2023/12/03] "Nasi Lemak Release"

**New Features:**

- Extraction of fields from PowerShell classic logs. (Can disable with `--no-pwsh-field-extraction`) (#1220) (@fukusuket)

**Enhancements:**

- Added rule count in the scan wizard. (#1206) (@hitenkoku)

## 2.10.1 [2023/11/13] "Kamemushi Release"

**Enhancements:**

- Added questions to the scan wizard. (#1207) (@hitenkoku)

**Bug Fixes:**

- `update-rules` command would output `You currently have the latest rules` even if new rules were downloaded in version `2.10.0`. (#1209) (@fukusuket)
- Regular expressions would sometimes be incorrectly handled. (#1212) (@fukusuket)
- In the rare case that there is no `Data` field such as for JSON input, a panic would occur. (#1215) (@fukusuket)

## 2.10.0 [2023/10/31] "Halloween Release"

**Enhancements:**

- Added a scan wizard to help new users choose which rules they want to enable. Add the `-w, --no-wizard` option to run Hayabusa in the traditional way. (Scan for all events and alerts, and customize options manually.) (#1188) (@hitenkoku)
- Added the `--include-tag` option to the `pivot-keywords-list` command to only load rules with the specified `tags` field. (#1195) (@hitenkoku)
- Added the `--exclude-tag` option to the `pivot-keywords-list` command to exclude rules with specific `tags` from being loaded. (#1195) (@hitenkoku)

**Bug Fixes:**

- Fixed that field information defined in `Details` was also output to `ExtraFieldInfo` in some cases. (#1145) (@hitenkoku)
- Fixed output of newline and tab characters in `AllFieldInfo` in JSON output. (#1189) (@hitenkoku)
- Fixed output of space characters in some fields in standard output. (#1192) (@hitenkoku)

## 2.9.0 [2023/09/22] "Autumn Rain Release"

**Enhancements:**

- Added an error message to indicate that when you can't load evtx files in Windows due to specifying a directory path with spaces in it, you need to remove the trailing backslash. (#1166) (@hitenkoku, thanks for the suggestion from @joswr1ght)
- Optimized the number of records to load at a time for performance. (#1175) (@yamatosecurity)
- Replaced double backslashes in paths under the progress bar on Windows systems with single forward slashes. (#1172) (@hitenkoku)
- Made the `Details` field for `count` rules a string in the JSON output for easier parsing. (#1179) (@hitenkoku)
- Changed the default number of threads from number of CPUs to the estimate of the default amount of parallelism a program should use (`std::thread::available_parallelism`). (#1182) (@hitenkoku)

**Bug Fixes:**

- Fixed JSON fields would not be correctly parsed in rare cases. (#1145) (@hitenkoku)

**Other:**

- Removed the unmaintained `hhmmss` crate that uses an old `time` crate in order to pass the code coverage CI checks. (#1181) (@hitenkoku)

## 2.8.0 [2023/09/01] "Double X Release"

**New Features:**

- Added support for `HexToDecimal` in the field mapping configuration files to convert hex values to decimal. (Useful for converting the original process IDs from hex to decimal.) (#1133) (@fukusuket)
- Added `-x, --recover-records` option to `csv-timeline` and `json-timeline` to recover evtx records through file carving in evtx slack space. (#952) (@hitenkoku) (Evtx carving feature is thanks to @forensicmatt)
- Added `-X, --remove-duplicate-detections` option to `csv-timeline` and `json-timeline` to not output any duplicate detection entries. (Useful when you use `-x`, include backup logs or logs extracted from VSS with duplicate data, etc...)
- Added a `--timeline-offset` option to `csv-timeline`, `json-timeline`, `logon-summary`, `eid-metrics`, `pivot-keywords-list` and `search` commands to scan just recent events based on a offset of years, months, days, hours, etc... (#1159) (@hitenkoku)
- Added a `-a, --and-logic` option in the `search` command to search keywords with AND logic. (#1162) (@hitenkoku)

**Other:**

- When using `-x, --recover-records`, an additional `%RecoveredRecord%` field will be added to the output profile and will output `Y` to indicate if a record was recovered. (#1160) (@hitenkoku)

## 2.7.0 [2023/08/03] "SANS DFIR Summit Release"

**New Features:**

- Certain code numbers are now mapped to human-readable messages based on the `.yaml` config files in `./rules/config/data_mapping`. (Example: `%%2307` will be converted to `ACCOUNT LOCKOUT`). You can turn off this behavior with the `-F, --no-field-data-mapping` option. (#177) (@fukusuket)
- Added the `-R, --remove-duplicate-data` option in the `csv-timeline` command to replace duplicate field data with the string `DUP` in the `%Details%`, `%AllFieldInfo%`, `%ExtraFieldInfo%` columns to reduce file size. (#1056) (@hitenkoku)
- Added the `-P, --proven-rules` option in `csv-timeline` and `json-timeline` commands. When used, Hayabusa will only load rules that have been proven to work. These are defined by rule ID in the `./rules/config/proven_rules.txt` config file. (#1115) (@hitenkoku)
- Added the `--include-tag` option to `csv-timeline` and `json-timeline` commands to only load rules with the specified `tags` field. (#1108) (@hitenkoku)
- Added the `--exclude-tag` option to `csv-timeline` and `json-timeline` commands to exclude rules with specific `tags` from being loaded. (#1118) (@hitenkoku)
- Added `--include-category` and `--exclude-category` options to `csv-timeline` and `json-timeline` commands. When using `--include-category`, only rules with the specified `category` field will be loaded. `--exclude-category` will exclude rules from being loaded based on `category`. (#1119) (@hitenkoku)
- Added the `computer-metrics` command to list up how many events there are based on computer name. (#1116) (@hitenkoku)
- Added `--include-computer` and `--exclude-computer` options to `csv-timeline`, `json-timeline`, `metrics`, `logon-summary` and `pivot-keywords-list` commands. The `--include-computer` option only scans the specified computer(s). `--exclude-computer` excludes them. (#1117) (@hitenkoku)
- Added `--include-eid` and `--exclude-eid` options to `csv-timeline`, `json-timeline`, and `pivot-keywords-list` commands. The `--include-eid` option only scans the specified EventID(s). `--exclude-eid` excludes them. (#1130) (@hitenkoku)
- Added the `-R, --remove-duplicate-data` option to the `json-timeline` command to replace duplicate field data with the string `DUP` in the `%Details%`, `%AllFieldInfo%`, `%ExtraFieldInfo%` fields to reduce file size. (#1134) (@hitenkoku)

**Enhancements:**

- Ignore corrupted event records with timestamps before 2007/1/31 when Windows Vista was released with the new `.evtx` log format. (#1102) (@fukusuket)
- When `--output` is set in the `metrics` command, the results will not be displayed to screen. (#1099) (@hitenkoku)
- Added the `-C, --clobber` option to overwrite existing output files in the `pivot-keywords-list` command. (#1125) (@hitenkoku)
- Renamed the `metrics` command to `eid-metrics`. (#1128) (@hitenkoku)
- Reduced progress bar width to leave room for adjustment of the terminal. (#1135) (@hitenkoku)
- Added support for outputing timestamps in the following formats in the `search` command: `--European-time`, `--ISO-8601`, `--RFC-2822`, `--RFC-3339`, `--US-time`, `--US-military-time`, `-U, --UTC`. (#1040) (@hitenkoku)
- Replaced the ETA time in the progress bar with elapsed time as the ETA time was not accurate. (#1143) (@YamatoSecurity)
- Added `--timeline-start` and `--timeline-end` to the `logon-summary` command. (#1152) (@hitenkoku)

**Bug Fixes:**

- The total number of records being displayed in the `metrics` and `logon-summary` commands differed from the `csv-timeline` command. (#1105) (@hitenkoku)
- Changed rule count by rule ID instead of path. (#1113) (@hitenkoku)
- Fixed a problem with incorrect field splitting in the `CommandLine` field in JSON output. (#1145) (@hitenkoku)
- `--timeline-start` and `--timeline-end` were not working correctly with the `json-timeline` command. (#1148) (@hitenkoku)
- `--timeline-start` and `--timeline-end` were not working correctly with the `pivot-keywords-list` command. (#1150) (@hitenkoku)

**Other:**

- The total count of unique detections are now based on rule IDs instead of rule file paths. (#1111) (@hitenkoku)
- Renamed the `--live_analysis` option to `--live-analysis`. (#1139) (@hitenkoku)
- Renamed the `metrics` command to `eid-metrics`. (#1128) (@hitenkoku)

## 2.6.0 [2023/06/16] "Ajisai Release"

**New Features:**

- Added support for `'|all':`  keyword in sigma rules. (#1038) (@kazuminn)

**Enhancements:**

- Added `%ExtraFieldInfo%` alias to output profiles which will output all of the other fields that do not get outputted in `Details`. This is now included in the default `standard` output profile. (#900) (@hitenkoku)
- Added error messages for incompatible arguments. (#1054) (@YamatoSecurity)
- The output profile name is now outputted to standard output and in the HTML report. (#1055) (@hitenkoku)
- Added rule author names next to rule alerts in the HTML report. (#1065) (@hitenkoku)
- Made the table width shorter to prevent tables breaking in smaller terminal sizes. (#1071) (@hitenkoku)
- Added the `-C, --clobber` option to overwrite existing output files in `csv-timeline`, `json-timeline`, `metrics`, `logon-summary`, and `search` commands. (#1063) (@YamatoSecurity, @hitenkoku)
- Made the HTML report portable by embedding the images and inlining CSS. (#1078) (@hitenkoku, thanks for the suggestion from @joswr1ght)
- Speed improvements in the output. (#1088) (@hitenkoku, @fukusuket)
- The `metrics` command now performs word wrapping to make sure the table gets rendered correctly. (#1067) (@garigariganzy)
- `search` command results can now be outputted to JSON/JSONL. (#1041) (@hitenkoku)

**Bug Fixes:**

- `MitreTactics`, `MitreTags`, `OtherTags` fields were not being outputted in the `json-timeline` command. (#1062) (@hitenkoku)
- The detection frequency timeline (`-T`) would not output when the `no-summary` option was also enabled. (#1072) (@hitenkoku)
- Control characters would not be escaped in the `json-timeline` command causing a JSON parsing error. (#1068) (@hitenkoku)
- In the `metrics` command, channels would not be abbreviated if they were lowercase. (#1066) (@garigariganzy)
- Fixed an issue where some fields were misaligned in the JSON output. (#1086) (@hitenkoku)

## 2.5.1 [2023/05/14] "Mothers Day Release"

**Enhancements:**

- Reduced memory usage by half when using newly converted rules. (#1047) (@fukusuket)

**Bug Fixes:**

- Data in certain fields such as `AccessMask` would not be separated by spaces when outputted from the `details` field. (#1035) (@hitenkoku)
- Multiple spaces would be condensed to a single space when outputting to JSON. (#1048) (@hitenkoku)
- Output would be in color even if `--no-color` was used in the `pivot-keywords-list` command. (#1044) (@kazuminn)

## 2.5.0 [2023/05/07] "Golden Week Release"

**Enhancements:**

- Added `-M, --multiline` option to search command. (#1017) (@hitenkoku)
- Deleted return characters in the output of the `search` command. (#1003) (@hitenkoku)
- `regex` crate updated to 1.8 which allows unnecessary escapes in regular expressions reducing parsing errors. (#1018) (@YamatoSecurity)
- Deleted return characters in output of the `csv-timeline` command. (#1019) (@hitenkoku)
- Don't show new version information with the `update-rules` command when building a newer dev build. (#1028) (@hitenkoku)
- Sorted `search` timeline order. (#1033) (@hitenkoku)
- Enhanced `pivot-keywords-list` terminal output. (#1022) (@kazuminn)

**Bug Fixes:**

- Unconverted sigma rules that search for a string that end in a backslash would not be detected. Also `|contains` conditions would not match if the string was located in the beginning. (#1025) (@fukusuket)
- In versions 2.3.3-2.4.0, informational level alerts in the Results Summary would show the top 5 events twice instead of the top 10 events. (#1031) (@hitenkoku)

## 2.4.0 [2023/04/19] "SANS Secure Korea Release"

**New Features:**

- Added `search` command to search for specified keywords in records. (#617) (@itiB, @hitenkoku)
- Added `-r, --regex` option in the `search` command to search for regular expressions. (#992) (@itiB)

**Enhancements:**

- Alphabetically sorted commands. (#991) (@hitenkoku)
- Added attribute information of `Event.UserData` to the output of `AllFieldInfo` in `csv-timeline`, `json-timeline` and `search` commands. (#1006) (@hitenkoku)
- Updated Aho-Corasick crate to 1.0. (#1013) (@hitenkoku)

**Bug Fixes:**

- Fixed timestamps that did not exist from being displayed in the event frequency timeline (`-T, --visualize-timeline`) in version 2.3.3. (#977) (@hitenkoku)

## 2.3.3 [2023/04/07] "Sakura Release"

**Enhancements:**

- Removed an extra space when outputting the rule `level` to files (CSV, JSON, JSONL). (#979) (@hitenkoku)
- Rule authors are now outputted in multiple lines with the `-M, --multiline` option. (#980) (@hitenkoku)
- Approximately 3-5% speed increase by replacing String with CoW. (#984) (@hitenkoku)
- Made sure text after the logo does not turn green with recent clap versions. (#989) (@hitenkoku)

**Bug Fixes:**

- Fixed a crash when the `level-tuning` command was executed on version 2.3.0. (#977) (@hitenkoku)

## 2.3.2 [2023/03/22] "TMCIT Release-3"

**Enhancements:**

- Added `-M, --multiline` option in the `csv-timeline` command. (#972) (@hitenkoku)

## 2.3.1 [2023/03/18] "TMCIT Release-2"

**Enhancements:**

- Added double quotes in CSV fields of `csv-timeline` output to support multiple lines in fields. (#965) (@hitenkoku)
- Updated `logon-summary` headers. (#964) (@yamatosecurity)
- Added short-hand option `-D` for `--enable-deprecated-rules` and `-u` for `--enable-unsupported-rules`. (@yamatosecurity)
- Reordered option in Filtering and changed option help contents. (#969) (@hitenkoku)

**Bug Fixes:**

- Fixed a crash when the `update-rules` command was executed on version 2.3.0. (#965) (@hitenkoku)
- Fixed long underlines displayed in the help menu in Command Prompt and PowerShell prompt. (#911) (@yamatosecurity)

## 2.3.0 [2023/03/16] "TMCIT Release"

**New Features:**

- Added support for `|cidr`. (#961) (@fukusuket)
- Added support for `1 of selection*` and `all of selection*`. (#957) (@fukusuket)
- Added support for the `|contains|all` pipe keyword. (#945) (@hitenkoku)
- Added the `--enable-unsupported-rules` option to enable rules marked as `unsupported`. (#949) (@hitenkoku)

**Enhancements:**

- Approximately 2-3% speed increase and memory usage reduction by improving string contains check. (#947) (@hitenkoku)

**Bug Fixes:**

- Some event titles would be displayed as `Unknown` in the `metrics` command even if they were defined. (#943) (@hitenkoku)

## 2.2.2 [2023/2/22] "Ninja Day Release"

**New Features:**

- Added support for the `|base64offset|contains` pipe keyword. (#705) (@hitenkoku)

**Enhancements:**

- Reorganized the grouping of command line options. (#918) (@hitenkoku)
- Reduced memory usage by approximately 75% when reading JSONL formatted logs. (#921) (@fukusuket)
- Channel names are now further abbreviated in the metrics, json-timeline, csv-timeline commands according to `rules/config/generic_abbreviations.txt`. (#923) (@hitenkoku)
- Reduced parsing errors by updating the evtx crate. (@YamatoSecurity)
- Provider names (`%Provider%` field) are now abbreviated like channel names according to `rules/config/provider_abbreviations.txt` and `rules/config/generic_abbreviations.txt`. (#932) (@hitenkoku)
- Print the first and last timestamps in the metrics command when the `-d` directory option is used. (#935) (@hitenkoku)
- Added first and last timestamp to Results Summary. (#938) (@hitenkoku)
- Added Time Format options for `logon-summary`, `metrics` commands. (#938) (@hitenkoku)
- `\r`, `\n`, and `\t` characters are preserved (not converted to spaces) when saving results with the `json-output` command. (#940) (@hitenkoku)

**Bug Fixes:**

- The first and last timestamps in the `logon-summary` and `metrics` commands were blank. (#920) (@hitenkoku)
- Event titles stopped being shown in the `metrics` command during development of 2.2.2. (#933) (@hitenkoku)

## 2.2.0 [2023/2/12] "SECCON Release"

**New Features:**

- Added support for input of JSON-formatted event logs (`-J, --JSON-input`). (#386) (@hitenkoku)
- Log enrichment by outputting the ASN organization, city and country of source and destination IP addresses based on MaxMind GeoIP databases (`-G, --GeoIP`). (#879) (@hitenkoku)
- Added the `-e, --exact-level` option to scan for only specific rule levels. (#899) (@hitenkoku)

**Enhancements:**

- Added the executed command line to the HTML report. (#877) (@hitenkoku)
- Approximately 3% speed increase and memory usage reduction by performing exact string matching on Event IDs. (#882) (@fukusuket)
- Approximately 14% speed increase and memory usage reduction by filtering before regex usage. (#883) (@fukusuket)
- Approximately 8% speed increase and memory usage reduction by case-insensitive comparisons instead of regex usage. (#884) (@fukusuket)
- Approximately 5% speed increase and memory usage reduction by reducing regex usage in wildcard expressions. (#890) (@fukusuket)
- Further speed increase and memory usage reduction by removing unnecessary regex usage. (#894) (@fukusuket)
- Approximately 3% speed increase and 10% memory usage reduction by reducing regex usage. (#898) (@fukuseket)
- Improved `-T, --visualize-timeline` by increasing the height of the markers to make it easier to read. (#902) (@hitenkoku)
- Reduced memory usage by approximately 50% when reading JSON/L formatted logs. (#906) (@fukusuket)
- Alphabetically sorted options based on their long names. (#904) (@hitenkoku)
- Added JSON input support (`-J, --JSON-input` option) for `logon-summary`, `metrics` and `pivot-keywords-list` commands. (#908) (@hitenkoku)

**Bug Fixes:**

- Fixed a bug when rules with 4 consecutive backslashes in their conditions would not be detected. (#897) (@fukusuket)
- When parsing PowerShell EID 4103, the `Payload` field would be separated into multiple fields when outputting to JSON. (#895) (@hitenkoku)
- Fixed a crash when looking up event log file size. (#914) (@hitenkoku)

**Vulnerability Fixes:**

- Updated the git2 and gitlib2 crates to prevent a possible SSH MITM attack (CVE-2023-22742) when updating rules and config files. (#888) (@YamatoSecurity)

## 2.1.0 [2023/01/10] "Happy Year of the Rabbit Release"

**Enhancements:**

- Speed improvements. (#847) (@hitenkoku)
- Improved speed by up to 20% by improving I/O processesing. (#858) (@fukusuket)
- The timeline order of detections are now sorted to a fixed order even when the timestamp is identical. (#827) (@hitenkoku)

**Bug Fixes:**

- Successful login CSV results were not correctly being outputted when using the logon timeline function. (#849) (@hitenkoku)
- Removed unnecessary line breaks that would occur when using the `-J, --jsonl` option. (#852) (@hitenkoku)

## 2.0.0 [2022/12/24] "Merry Christmas Release"

**New Features:**

- Command usage and help menu are now done by subcommands. (#656) (@hitenkoku)

## 1.9.0 [2022/12/24] "Merry Christmas Release"

**New Features:**

- Added a new pipe keyword. (`|endswithfield`) (#740) (@hach1yon)
- Added `--debug` option to display memory utilization at runtime. (#788) (@fukusuket)

**Enhancements:**

- Updated clap crate package to version 4 and changed the `--visualize-timeline` short option `-V` to `-T`. (#725) (@hitenkoku)
- Added output of logon types, source computer and source IP address in Logon Summary as well as failed logons. (#835) (@garigariganzy @hitenkoku)
- Optimized speed and memory usage. (#787) (@fukusuket)
- Changed output color in eggs ascii art.(#839) (@hitenkoku)
- Made the `--debug` option hidden by default. (#841) (@hitenkoku)
- Added color to the ascii art eggs. (#839) (@hitenkoku)

**Bug Fixes:**

- Fixed a bug where evtx files would not be loaded if run from a command prompt and the directory path was enclosed in double quotes. (#828) (@hitenkoku)
- Fixed unneeded spaces outputted when there were rule parsing errors. (#829) (@hitenkoku)

## 1.8.1 [2022/11/21]

**Enhancements:**

- Specified the minimum Rust version `rust-version` field in `Cargo.toml` to avoid build dependency errors. (#802) (@hitenkoku)
- Reduced memory usage. (#806) (@fukusuket)
- Added the support for the `%RenderedMessage%` field in output profiles which is the rendered message in logs forwarded by WEC. (#760) (@hitenkoku)

**Bug Fixes:**

- Fixed a problem where rules using the `Data` field were not being detected. (#775) (@hitenkoku)
- Fixed a problem where the `%MitreTags%` and `%MitreTactics%` fields would randomly miss values. (#807) (@fukusuket)

## 1.8.0 [2022/11/07]

**New Features:**

- Added the `--ISO-8601` output time format option. This good to use when importing to Elastic Stack. It is exactly the same as what is in the original log.  (#767) (@hitenkoku)

**Enhancements:**

- Event ID filtering is now turned off by default. Use the `-e, --eid-filter` option to filter by Event ID. (Will usually be 10%+ faster but with a small chance of false negatives.) (#759) (@hitenkoku)
- Print an easy to understand error message when a user tries to download new rules with a different user account. (#758) (@fukusuket)
- Added total and unique detecion count information in the HTML Report. (#762) (@hitenkoku)
- Removed unnecessary array structure in the JSON output. (#766)(@hitenkoku)
- Added rule authors (`%RuleAuthor%`), rule creation date (`%RuleCreationDate%`), rule modified date (`%RuleModifiedDate%`), and rule status (`%Status%`) fields to output profiles. (#761) (@hitenkoku)
- Changed Details field in JSON output to an object. (#773) (@hitenkoku)
- Removed `build.rs` and changed the memory allocator to mimalloc for a speed increase of 20-30% on Intel-based OSes. (#657) (@fukusuket)
- Replaced `%RecordInformation%` alias in output profiles to `%AllFieldInfo%`, and changed the `AllFieldInfo` field in JSON output to an object. (#750) (@hitenkoku)
- Removed `HBFI-` prefix in `AllFieldInfo` field of json output. (#791) (@hitenkoku)
- Don't display result summary, etc... when `--no-summary` option is used. (This is good to use when using as a Velociraptor agent, etc... It will usually be 10% faster.) (#780) (@hitenkoku)
- Reduced memory usage and improved speed performance. (#778 #790) (@hitenkoku)
- Don't display Rule Authors list when authors list is empty. (#795) (@hitenkoku)
- Added rule ID (`%RuleID%`) and Provider Name (`%Provider%`) fields to output profiles. (#794) (@hitenkoku)

**Bug Fixes:**

- Fixed rule author unique rule count. (It was displaying one extra.) (#783) (@hitenkoku)

## 1.7.2 [2022/10/17]

**New Features:**

- Added `--list-profiles` option to print a list of output profiles. (#746) (@hitenkoku)

**Enhancements:**

- Moved the saved file line and shortened the update option output. (#754) (@YamatoSecurity)
- Limited rule author names of detected alerts to 40 characters. (#751) (@hitenkoku)

**Bug Fixes:**

- Fixed a bug where field information would get moved over in JSON/JSONL output when a drive letter (ex: `c:`) was in the field. (#748) (@hitenkoku)

## 1.7.1 [2022/10/10]

**Enhancements:**

- Hayabusa now checks Channel and EID information based on `rules/config/channel_eid_info.txt` to provide more accurate results. (#463) (@garigariganzy)
- Do not display a message about loading detection rules when using the `-M` or `-L` options. (#730) (@hitenkoku)
- Added a table of rule authors to standard output. (#724) (@hitenkoku)
- Ignore event records when the channel name is `null` (ETW events) when scanning and showing EID metrics. (#727) (@hitenkoku)

**Bug Fixes:**

- Fixed a bug where the same Channel and EID would be counted separately with the `-M` option. (#729) (@hitenkoku)

## 1.7.0 [2022/09/29]

**New Features:**

- Added a HTML summary report output option (`-H, --html-report`). (#689) (@hitenkoku, @nishikawaakira)

**Enhancements:**

- Changed Event ID Statistics option to Event ID Metrics option. (`-s, --statistics`  -> `-M, --metrics`) (#706) (@hitenkoku)
  (Note: `statistics_event_info.txt` was changed to `event_id_info.txt`.)
- Display new version of Hayabusa link when updating rules if there is a newer version. (#710) (@hitenkoku)
- Added logo in HTML summary output. (#714) (@hitenkoku)
- Unified output to one table when using `-M` or `-L` with the `-d` option. (#707) (@hitenkoku)
- Added Channel column to metrics output. (#707) (@hitenkoku)
- Removed First Timestamp and Last Timestamp of `-M` and `-L` option with the `-d` option. (#707) (@hitenkoku)
- Added csv output option(`-o --output`) when `-M` or `-L` option is used. (#707) (@hitenkoku)
- Separated Count and Percent columns in metric output. (#707) (@hitenkoku)
- Changed output table format of the metric option and logon information crate from prettytable-rs to comfy_table. (#707) (@hitenkoku)
- Added favicon.png in HTML summary output. (#722) (@hitenkoku)

## v1.6.0 [2022/09/16]

**New Features:**

- You can now save the timeline to JSON files with the `-j, --json` option.  (#654) (@hitenkoku)
- You can now save the timeline to JSONL files with the `-J, --jsonl` option.  (#694) (@hitenkoku)

**Enhancements:**

- Added top alerts to results summary. (#667) (@hitenkoku)
- Added `--no-summary` option to not display the results summary. (#672) (@hitenkoku)
- Made the results summary more compact. (#675 #678) (@hitenkoku)
- Made Channel field in channel_abbreviations.txt case-insensitive. (#685) (@hitenkoku)
- Changed pipe separator character in output from `|` to `‖`. (#687) (@hitenkoku)
- Added color to Saved alerts and events / Total events analyzed. (#690) (@hitenkoku)
- Updated evtx crate to 0.8.0. (better handling when headers or date values are invalid.)
- Updated output profiles. (@YamatoSecurity)

**Bug Fixes:**

- Hayabusa would crash with `-L` option (logon summary option). (#674) (@hitenkoku)
- Hayabusa would continue to scan without the correct config files but now will print and error and gracefully terminate. (#681) (@hitenkoku)
- Fixed total events from the number of scanned events to actual events in evtx. (#683) (@hitenkoku)

## v1.5.1 [2022/08/20]

**Enhancements:**

- Re-released v1.5.1 with an updated output profile that is compatible with Timesketch. (#668) (@YamatoSecurity)

## v1.5.1 [2022/08/19]

**Bug Fixes:**

- Critical, medium and low level alerts were not being displayed in color. (#663) (@fukusuket)
- Hayabusa would crash when an evtx file specified with `-f` did not exist. (#664) (@fukusuket)

## v1.5.0 [2022/08/18]

**New Features:**

- Customizable output of fields defined at `config/profiles.yaml` and `config/default_profile.yaml`. (#165) (@hitenkoku)
- Implemented the `null` keyword for rule detection. It is used to check if a target field exists or not. (#643) (@hitenkoku)
- Added output to JSON option (`-j` and `--json-timeline` )  (#654) (@hitenkoku)

**Enhancements:**

- Trimmed `./` from the rule path when updating. (#642) (@hitenkoku)
- Added new output aliases for MITRE ATT&CK tags and other tags. (#637) (@hitenkoku)
- Organized the menu output when `-h` is used. (#651) (@YamatoSecurity and @hitenkoku)
- Added commas to summary numbers to make them easier to read. (#649) (@hitenkoku)
- Added output percentage of detections in Result Summary. (#658) (@hitenkoku)

**Bug Fixes:**

- Fixed miscalculation of Data Reduction due to aggregation condition rule detection. (#640) (@hitenkoku)
- Fixed a race condition bug where a few events (around 0.01%) would not be detected. (#639 #660) (@fukusuket)

## v1.4.3 [2022/08/03]

**Bug Fixes:**

- Hayabusa would not run on Windows 11 when the VC redistribute package was not installed but now everything is compiled statically. (#635) (@fukusuket)

## v1.4.2 [2022/07/24]

**Enhancements:**

- You can now update rules to a custom directory by combining the `--update-rules` and `--rules` options. (#615) (@hitenkoku)
- Improved speed with parallel processing by up to 20% with large files. (#479) (@kazuminn)
- When saving files with `-o`, the `.yml` detection rule path column changed from `RulePath` to `RuleFile` and only the rule file name will be saved in order to decrease file size. (#623) (@hitenkoku)

**Bug Fixes:**

- Fixed a runtime error when hayabusa is run from a different path than the current directory. (#618) (@hitenkoku)

## v1.4.1 [2022/06/30]

**Enhancements:**

- When no `details` field is defined in a rule nor in `./rules/config/default_details.txt`, all fields will be outputted to the `details` column. (#606) (@hitenkoku)
- Added the `-D, --deep-scan` option. Now by default, events are filtered by Event IDs that there are detection rules for defined in `./rules/config/target_event_IDs.txt`. This should improve performance by 25~55% while still detecting almost everything. If you want to do a thorough scan on all events, you can disable the event ID filter with `-D, --deep-scan`. (#608) (@hitenkoku)
- `channel_abbreviations.txt`, `statistics_event_info.txt` and `target_event_IDs.txt` have been moved from the `config` directory to the `rules/config` directory in order to provide updates with `-U, --update-rules`.

## v1.4.0 [2022/06/26]

**New Features:**

- Added `--target-file-ext` option. You can specify additional file extensions to scan in addtition to the default `.evtx` files. For example, `--target-file-ext evtx_data` or multiple extensions with `--target-file-ext evtx1 evtx2`. (#586) (@hitenkoku)
- Added `--exclude-status` option: You can ignore rules based on their `status`. (#596) (@hitenkoku)

**Enhancements:**

- Added default details output based on `rules/config/default_details.txt` when no `details` field in a rule is specified. (i.e. Sigma rules) (#359) (@hitenkoku)
- Updated clap crate package to version 3. (#413) (@hitnekoku)
- Updated the default usage and help menu. (#387) (@hitenkoku)
- Hayabusa can be run from any directory, not just from the current directory. (#592) (@hitenkoku)
- Added saved file size output when `output` is specified. (#595) (@hitenkoku)

**Bug Fixes:**

- Fixed output error and program termination when long output is displayed with color. (#603) (@hitenkoku)
- Ignore loading yml files in `rules/tools/sigmac/testfiles` to fix `Excluded rules` count. (#602) (@hitenkoku)

## v1.3.2 [2022/06/13]

**Enhancements:**

- Changed the evtx Rust crate from 0.7.2 to 0.7.3 with updated packages. (@YamatoSecurity)

## v1.3.1 [2022/06/13]

**New Features:**

- You can now specify specific fields when there are multiple fields with the same name (Ex: `Data`). In the `details` line in a rule, specify a placeholder like `%Data[1]%` to display the first `Data` field. (#487) (@hitenkoku)
- Added loaded rules status summary. (#583) (@hitenkoku)

**Enhancements:**

- Debug symbols are stripped by default for smaller Linux and macOS binaries. (#568) (@YamatoSecurity)
- Updated crate packages (@YamatoSecurity)
- Added new output time format options. (`--US-time`, `--US-military-time`, `--European-time`) (#574) (@hitenkoku)
- Changed the output time format when `--rfc-3339` option is enabled. (#574) (@hitenkoku)
- Changed the `-R / --display-record-id` option to `-R / --hide-record-id` and now by default the event record ID is displayed. You can hide the record ID with `-R / --hide-record-id`. (#579) (@hitenkoku)
- Added rule loading message. (#583) (@hitenkoku)

**Bug Fixes:**

- The RecordID and RecordInformation column headers would be shown even if those options were not enabled. (#577) (@hitenkoku)

## v1.3.0 [2022/06/06]

**New Features:**

- Added `-V / --visualize-timeline` option: Event Frequency Timeline feature to visualize the number of events. (Note: There needs to be more than 5 events and you need to use a terminal like Windows Terminal, iTerm2, etc... for it to properly render.) (#533, #566) (@hitenkoku)
- Display all the `tags` defined in a rule to the `MitreAttack` column when saving to CSV file with the `--all-tags` option. (#525) (@hitenkoku)
- Added the `-R / --display-record-id` option: Display the event record ID (`<Event><System><EventRecordID>`). (#548) (@hitenkoku)
- Display dates with most detections. (#550) (@hitenkoku)
- Display the top 5 computers with the most unique detections. (#557) (@hitenkoku)

**Enhancements:**

- In the `details` line in a rule, when a placeholder points to a field that does not exist or there is an incorrect alias mapping, it will be outputted as `n/a` (not available). (#528) (@hitenkoku)
- Display total event and data reduction count. (How many and what percent of events were ignored.) (#538) (@hitenkoku)
- New logo. (#536) (@YamatoSecurity)
- Display total evtx file size. (#540) (@hitenkoku)
- Changed logo color. (#537) (@hitenkoku)
- Display the original `Channel` name when not specified in `channel_abbrevations.txt`. (#553) (@hitenkoku)
- Display separately `Ignored rules` to `Exclude rules`, `Noisy rules`, and `Deprecated rules`. (#556) (@hitenkoku)
- Display results messge when `output` option is set. (#561) (@hitenkoku)

**Bug Fixes:**

- Fixed the `--start-timeline` and `--end-timeline` options as they were not working. (#546) (@hitenkoku)
- Fixed crash bug when level in rule is not valid. (#560) (@hitenkoku)

## v1.2.2 [2022/05/20]

**New Features:**

- Added a logon summary feature. (`-L` / `--logon-summary`) (@garigariganzy)

**Enhancements:**

- Colored output is now on by default and supports Command and Powershell prompts. (@hitenkoku)

**Bug Fixes:**

- Fixed a bug in the update feature when the rules repository does not exist but the rules folder exists. (#516) (@hitenkoku)
- Fixed a rule parsing error bug when there were .yml files in a .git folder. (#524) (@hitenkoku)
- Fixed wrong version number in the 1.2.1 binary.

## v1.2.1 [2022/04/20] Black Hat Asia Arsenal 2022 RC2

**New Features:**

- Added a `Channel` column to the output based on the `./config/channel_abbreviations.txt` config file. (@hitenkoku)
- Rule and rule config files are now forcefully updated. (@hitenkoku)

**Bug Fixes:**

- Rules marked as noisy or excluded would not have their `level` changed with `--level-tuning` but now all rules will be checked. (@hitenkoku)

## v1.2.0 [2022/04/15] Black Hat Asia Arsenal 2022 RC1

**New Features:**

- Specify config directory (`-C / --config`): When specifying a different rules directory, the rules config directory will still be the default `rules/config`, so this option is useful when you want to test rules and their config files in a different directory. (@hitenkoku)
- `|equalsfield` aggregator: In order to write rules that compare if two fields are equal or not. (@hach1yon)
- Pivot keyword list generator feature (`-p / --pivot-keywords-list`): Will generate a list of keywords to grep for to quickly identify compromised machines, suspicious usernames, files, etc... (@kazuminn)
- `-F / --full-data` option: Will output all field information in addition to the fields defined in the rule’s `details`. (@hach1yon)
- `--level-tuning` option: You can tune the risk `level` in hayabusa and sigma rules to your environment. (@itib and @hitenkoku)

**Enhancements:**

- Updated detection rules and documentation. (@YamatoSecurity)
- Mac and Linux binaries now statically compile the OpenSSL libraries. (@YamatoSecurity)
- Performance and accuracy improvement for fields with tabs, etc... in them. (@hach1yon and @hitenkoku)
- Fields that are not defined in eventkey_alias.txt will automatically be searched in Event.EventData. (@kazuminn and @hitenkoku)
- When updating rules, the names of new rules as well as the count will be displayed. (@hitenkoku)
- Removed all Clippy warnings from the source code. (@hitenkoku and @hach1yon)
- Updated the event ID and title config file (`timeline_event_info.txt`) and changed the name to `statistics_event_info.txt`. (@YamatoSecurity and @garigariganzy)
- 32-bit Hayabusa Windows binaries are now prevented from running on 64-bit Windows as it would cause unexpected results. (@hitenkoku)
- MITRE ATT&CK tag output can be customized in `output_tag.txt`. (@hitenkoku)
- Added Channel column output. (@hitenkoku)

**Bug Fixes:**

- `.yml` files in the `.git` folder would cause parse errors so they are now ignored. (@hitenkoku)
- Removed unnecessary newline due to loading test file rules. (@hitenkoku)
- Fixed output stopping in Windows Terminal due a bug in Terminal itself. (@hitenkoku)

## v1.1.0 [2022/03/03]

**New Features:**

- Can specify a single rule with the `-r / --rules` option. (Great for testing rules!) (@kazuminn)
- Rule update option (`-u / --update-rules`): Update to the latest rules in the [hayabusa-rules](https://github.com/Yamato-Security/hayabusa-rules) repository. (@hitenkoku)
- Live analysis option (`-l / --live-analysis`): Can easily perform live analysis on Windows machines without specifying the Windows event log directory. (@hitenkoku)

**Enhancements:**

- Updated documentation. (@kazuminn , @hitenkoku , @YamatoSecurity)
- Updated rules. (20+ Hayabusa rules, 200+ Sigma rules) (@YamatoSecurity)
- Windows binaries are now statically compiled so installing Visual C++ Redistributable is not required. (@hitenkoku)
- Color output (`-c / --color`) for terminals that support True Color (Windows Terminal, iTerm2, etc...). (@hitenkoku)
- MITRE ATT&CK tactics are included in the saved CSV output. (@hitenkoku)
- Performance improvement. (@hitenkoku)
- Comments added to exclusion and noisy config files. (@kazuminn)
- Using faster memory allocators (rpmalloc for Windows, jemalloc for macOS and Linux.) (@kazuminn)
- Updated cargo crates. (@YamatoSecurity)

**Bug Fixes:**

- Made the clap library version static to make `cargo update` more stable. (@hitenkoku)
- Some rules were not alerting if there were tabs or carriage returns in the fields. (@hitenkoku)

## v1.0.0-Release 2 [2022/01/27]

- Removed Excel result sample files as they were being flagged by anti-virus. (@YamatoSecurity)
- Updated the Rust evtx library to 0.7.2 (@YamatoSecurity)

## v1.0.0 [2021/12/25]

- Initial release.
