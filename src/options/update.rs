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

use crate::detections::configs::{StoredStatic, UpdateOption};
use crate::detections::message::AlertMessage;
use crate::detections::utils::{get_writable_color, write_color_buffer};
use crate::filter;
use crate::yaml::ParseYaml;
use git2::{ErrorCode, Repository};
use hashbrown::HashMap;
use serde_json::Value;
use std::fs::{self, create_dir};
use std::path::Path;
use std::time::Duration;
use termcolor::{BufferWriter, Color, ColorChoice};
use url::Url;

enum ProxyMode {
    Auto,
    Direct,
    Explicit(Url),
}

pub struct Update {
    http: ureq::Agent,
    proxy: ProxyMode,
}

impl Update {
    /// Configure both transports once per update. Never change the process environment
    /// or persist the command-line override in the user's Git configuration.
    pub fn new(options: &UpdateOption) -> Result<Self, &'static str> {
        #[expect(
            deprecated,
            reason = "keep the existing ring provider on all release targets"
        )]
        let provider = rustls::crypto::ring::default_provider();
        let tls = ureq::tls::TlsConfig::builder()
            .unversioned_rustls_crypto_provider(provider.into())
            .build();
        let mut http = ureq::Agent::config_builder()
            .tls_config(tls)
            .https_only(true)
            .timeout_connect(Some(Duration::from_secs(30)))
            .timeout_per_read(Some(Duration::from_secs(60)));
        let proxy = if let Some(value) = &options.proxy {
            const INVALID: &str = "Invalid --proxy URL. Use http://host:port or https://host:port.";
            if value.contains('@') {
                return Err(
                    "Do not put credentials in --proxy. Use the HTTPS_PROXY environment variable instead.",
                );
            }
            // Accept an origin only. URL parsing alone also accepts ambiguous inputs
            // such as http:proxy and normalizes some paths to an empty path.
            let (_, authority) = value.split_once("://").ok_or(INVALID)?;
            let authority = authority.strip_suffix('/').unwrap_or(authority);
            let url = Url::parse(value).map_err(|_| INVALID)?;
            if !matches!(url.scheme(), "http" | "https")
                || !url.has_host()
                || url.port() == Some(0)
                || authority.ends_with(':')
                || authority.contains(['/', '\\', '?', '#'])
                || value.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(INVALID);
            }
            http = http.proxy(Some(ureq::Proxy::new(url.as_str()).map_err(|_| INVALID)?));
            ProxyMode::Explicit(url)
        } else if options.no_proxy {
            http = http.proxy(None);
            ProxyMode::Direct
        } else {
            ProxyMode::Auto
        };
        Ok(Self {
            http: http.build().new_agent(),
            proxy,
        })
    }

    fn fetch_options(&self) -> git2::FetchOptions<'static> {
        let mut proxy = git2::ProxyOptions::new();
        match &self.proxy {
            ProxyMode::Auto => {
                proxy.auto();
            }
            ProxyMode::Direct => {} // libgit2 defaults to GIT_PROXY_NONE
            ProxyMode::Explicit(url) => {
                proxy.url(url.as_str());
            }
        }
        let mut fetch = git2::FetchOptions::new();
        fetch.proxy_options(proxy);
        fetch
    }

    /// Gets the latest Hayabusa version number (release tag name) from the GitHub Releases API.
    /// Note that the returned tag name keeps its JSON string quotes (Value::to_string), which the
    /// caller strips.
    pub fn get_latest_hayabusa_version(
        &self,
    ) -> Result<Option<String>, Box<dyn std::error::Error>> {
        let text = self
            .http
            .get("https://api.github.com/repos/Yamato-Security/hayabusa/releases/latest")
            .config()
            .timeout_global(Some(Duration::from_secs(10)))
            .build()
            .header("User-Agent", "HayabusaUpdateChecker")
            .header("Accept", "application/vnd.github.v3+json")
            .call()?
            .body_mut()
            .read_to_string()?;
        let json_res: Value = serde_json::from_str(&text)?;

        if json_res["tag_name"].is_null() {
            Ok(None)
        } else {
            Ok(Some(json_res["tag_name"].to_string()))
        }
    }

    /// Read the complete response before opening the existing file for writing. A
    /// proxy rejection, timeout or interrupted transfer must leave the old rules usable.
    fn download(&self, url: &str) -> Result<Vec<u8>, String> {
        const TLS_ERROR: &str =
            "TLS negotiation failed. Check the proxy protocol and certificate trust.";
        let response = self.http.get(url).call().map_err(|err| match err {
            ureq::Error::ConnectProxyFailed(_) | ureq::Error::StatusCode(407) => {
                "The proxy rejected the connection. Check the proxy settings. For Basic authentication, use HTTPS_PROXY instead of --proxy."
                    .to_string()
            }
            ureq::Error::StatusCode(status) => format!("HTTP {status}"),
            ureq::Error::Tls(_) | ureq::Error::Rustls(_) => TLS_ERROR.to_string(),
            ureq::Error::Io(e) if e.get_ref().is_some_and(|err| err.is::<rustls::Error>()) => TLS_ERROR.to_string(),
            ureq::Error::Timeout(_) => {
                "The download timed out. Check the network and proxy settings.".to_string()
            }
            _ => "Could not reach raw.githubusercontent.com. Check the network and proxy settings."
                .to_string(),
        })?;
        Self::read_download(response)
    }

    fn read_download(mut response: ureq::http::Response<ureq::Body>) -> Result<Vec<u8>, String> {
        // Some gateways return an HTML login or block page with a success status.
        if response.status() != 200
            || response
                .body()
                .mime_type()
                .is_some_and(|mime| mime.eq_ignore_ascii_case("text/html"))
        {
            return Err("Unexpected response from the download server or proxy.".to_string());
        }
        // The encoded bundle is already close to the HTTP client's default 10 MiB cap.
        let bytes = response
            .body_mut()
            .with_config()
            .limit(64 * 1024 * 1024)
            .read_to_vec()
            .map_err(|_| "Could not read the complete download.")?;
        if bytes.is_empty() {
            return Err("Empty download.".to_string());
        }
        Ok(bytes)
    }

    pub fn update_encoded_rules(
        &self,
        rules: &Path,
        config_path: Option<&Path>,
    ) -> Result<(), String> {
        let data = self.download("https://raw.githubusercontent.com/Yamato-Security/hayabusa-encoded-rules/main/encoded_rules.yml")
            .map_err(|e| format!("Failed to update encoded_rules.yml. {e}"))?;
        // Finish both downloads before replacing either file.
        let config = if let Some(path) = config_path {
            let bytes = self.download("https://raw.githubusercontent.com/Yamato-Security/hayabusa-encoded-rules/refs/heads/main/rules_config_files.txt")
                .map_err(|e| format!("Failed to update rules_config_files.txt. {e}"))?;
            Some((
                path,
                String::from_utf8(bytes).map_err(|_| "Invalid rules_config_files.txt download.")?,
            ))
        } else {
            None
        };
        fs::write(rules, data).map_err(|e| format!("Could not write {}. {e}", rules.display()))?;
        if let Some((path, config)) = config {
            fs::write(path, config)
                .map_err(|e| format!("Could not write rules_config_files.txt. {e}"))?;
        }
        Ok(())
    }

    /// Updates the detection rules (the hayabusa-rules repository, checked out in the rules
    /// folder or referenced as a git submodule), then prints which rule files changed.
    pub fn update_rules(
        &self,
        rule_path: &str,
        stored_static: &StoredStatic,
    ) -> Result<String, git2::Error> {
        let mut result;
        let mut prev_modified_rules: HashMap<String, String> = HashMap::default();
        let hayabusa_repo = Repository::open(Path::new("."));
        let hayabusa_rule_repo = Repository::open(Path::new(rule_path));
        if hayabusa_repo.is_err() && hayabusa_rule_repo.is_err() {
            write_color_buffer(
                &BufferWriter::stdout(ColorChoice::Always),
                None,
                "Attempting to git clone the hayabusa-rules repository into the rules folder.",
                true,
            )
            .ok();
            // Neither the hayabusa repository nor the rules repository could be opened, so git
            // clone the hayabusa-rules repository from scratch.
            result = self.clone_rules(Path::new(rule_path));
        } else if let Ok(repo) = hayabusa_rule_repo {
            // An unreachable remote must not discard local changes. Only reset the
            // packaged rules to the local main branch after fetching succeeds.
            self.fetch_main(&repo)?;
            let main = repo
                .find_reference("refs/heads/main")?
                .peel(git2::ObjectType::Commit)?;
            repo.reset(&main, git2::ResetType::Hard, None)?;
            prev_modified_rules = Update::get_updated_rules(rule_path, stored_static);
            result = Self::merge_main(&repo);
        } else {
            // The rules folder is not a git repository, but the hayabusa repository itself could
            // be opened. If the hayabusa repository has submodule information (i.e. it is a
            // source checkout), update the rules through the submodule.

            let rules_path = Path::new(rule_path);
            if !rules_path.exists() {
                create_dir(rules_path).ok();
            }
            if rule_path == "./rules" {
                let hayabusa_repo = hayabusa_repo.unwrap();
                let submodules = hayabusa_repo.submodules()?;
                let mut submodule_result = Ok("Submodule update succeeded".to_string());
                // The stale submodule metadata path to delete is hardcoded so that no unintended
                // folder can be removed.
                fs::remove_dir_all(".git/.submodule/rules").ok();
                for mut submodule in submodules {
                    let mut submodule_update_options = git2::SubmoduleUpdateOptions::new();
                    submodule_update_options.fetch(self.fetch_options());
                    submodule.update(true, Some(&mut submodule_update_options))?;
                    let submodule_repo = submodule.open()?;
                    if let Err(e) = self
                        .fetch_main(&submodule_repo)
                        .and_then(|()| Self::merge_main(&submodule_repo))
                    {
                        submodule_result = Err(e);
                    }
                }
                result = submodule_result;
            } else {
                write_color_buffer(
                    &BufferWriter::stdout(ColorChoice::Always),
                    None,
                    "Attempting to git clone the hayabusa-rules repository into the rules folder.",
                    true,
                )
                .ok();
                // A custom rules path is not managed as a submodule, so git clone the
                // hayabusa-rules repository into it instead.
                result = self.clone_rules(rules_path);
            }
        }
        if result.is_ok() {
            let updated_modified_rules = Update::get_updated_rules(rule_path, stored_static);
            result = Update::print_diff_modified_rule_dates(
                prev_modified_rules,
                updated_modified_rules,
                stored_static.common_options.no_color,
            );
        }
        result
    }

    fn fetch_main(&self, repo: &Repository) -> Result<(), git2::Error> {
        repo.find_remote("origin")?
            .fetch(&["main"], Some(&mut self.fetch_options()), None)
    }

    /// Fast-forward the local main branch to the commit fetched from the remote.
    fn merge_main(input_repo: &Repository) -> Result<String, git2::Error> {
        let fetch_head = input_repo.find_reference("FETCH_HEAD")?;
        let fetch_commit = input_repo.reference_to_annotated_commit(&fetch_head)?;
        let analysis = input_repo.merge_analysis(&[&fetch_commit])?;
        if analysis.0.is_up_to_date() {
            Ok("Already up to date".to_string())
        } else if analysis.0.is_fast_forward() {
            let mut reference = input_repo.find_reference("refs/heads/main")?;
            reference.set_target(fetch_commit.id(), "Fast-Forward")?;
            input_repo.set_head("refs/heads/main")?;
            input_repo.checkout_head(Some(git2::build::CheckoutBuilder::default().force()))?;
            Ok("Finished fast forward merge.".to_string())
        } else {
            Err(git2::Error::from_str(
                "Cannot fast-forward the rules repository. Check for local commits.",
            ))
        }
    }

    /// Function that git clones the hayabusa-rules repository into the rules folder.
    ///
    /// Only the latest commit is cloned (a shallow clone): its `.git` is about 5 MB instead of
    /// about 38 MB of full history. Later updates fetch and fast-forward it like a full clone.
    fn clone_rules(&self, rules_path: &Path) -> Result<String, git2::Error> {
        let mut fetch_options = self.fetch_options();
        fetch_options.depth(1);
        match git2::build::RepoBuilder::new()
            .fetch_options(fetch_options)
            .clone(
                "https://github.com/Yamato-Security/hayabusa-rules.git",
                rules_path,
            ) {
            Ok(_repo) => {
                crate::stdout::line("Finished cloning the hayabusa-rules repository.");
                Ok("Finished clone".to_string())
            }
            Err(e) => {
                if e.code() == ErrorCode::Exists {
                    AlertMessage::alert(
                        "You need to update the rules as the user that you downloaded Hayabusa with.\n        You can also move or delete the current rules folder to sync to the latest rules."
                    )
                        .ok();
                }
                Err(e)
            }
        }
    }

    /// Collects the current rule files into a map of file path ->
    /// "[title]|[modified field, falling back to the date field]|[file path]|[rule type]|[parsed yaml]", used to diff
    /// the rule set before and after an update. The full parsed YAML is included so that any
    /// content change is detected even when the modified date stays the same.
    fn get_updated_rules(
        rule_folder_path: &str,
        stored_static: &StoredStatic,
    ) -> HashMap<String, String> {
        let mut rulefile_loader = ParseYaml::new(stored_static);
        // The level passed to read_dir is hardcoded to INFORMATIONAL so that every rule is
        // loaded.
        rulefile_loader
            .read_dir(
                rule_folder_path,
                "INFORMATIONAL",
                "",
                &filter::RuleExclude::new(),
                stored_static,
            )
            .ok();

        HashMap::from_iter(rulefile_loader.files.into_iter().map(|(filepath, yaml)| {
            let yaml_date = yaml["date"].as_str().unwrap_or("-");
            (
                filepath.clone(),
                format!(
                    "{}|{}|{}|{}|{:?}",
                    yaml["title"].as_str().unwrap_or(&String::default()),
                    yaml["modified"].as_str().unwrap_or(yaml_date),
                    filepath,
                    yaml["ruletype"].as_str().unwrap_or("Other"),
                    yaml
                ),
            )
        }))
    }

    /// Prints the rule files that were added or changed by the update, followed by per-rule-type
    /// update counts. Returns a message describing whether anything was updated.
    fn print_diff_modified_rule_dates(
        prev_sets: HashMap<String, String>,
        updated_sets: HashMap<String, String>,
        no_color: bool,
    ) -> Result<String, git2::Error> {
        let diff = updated_sets.iter().filter_map(|(filepath, updated_val)| {
            if let Some(prev_val) = prev_sets.get(filepath) {
                if prev_val != updated_val {
                    Some(updated_val)
                } else {
                    None
                }
            } else {
                Some(updated_val)
            }
        });
        let mut update_count_by_rule_type: HashMap<String, u128> = HashMap::new();
        for diff_key in diff {
            let tmp: Vec<&str> = diff_key.split('|').collect();
            *update_count_by_rule_type
                .entry(tmp[3].to_string())
                .or_insert(0b0) += 1;
            let path_str: &str = if tmp[2].starts_with("./") {
                tmp[2].strip_prefix("./").unwrap()
            } else {
                tmp[2]
            };
            write_color_buffer(
                &BufferWriter::stdout(ColorChoice::Always),
                None,
                &format!(" - {} (Modified: {} | Path: {})", tmp[0], tmp[1], path_str),
                true,
            )
            .ok();
        }
        if !update_count_by_rule_type.is_empty() {
            crate::stdout::newline();
        }
        for (key, value) in &update_count_by_rule_type {
            let msg = format!("Updated {key} rules: ");
            write_color_buffer(
                &BufferWriter::stdout(ColorChoice::Always),
                get_writable_color(Some(Color::Rgb(0, 255, 0)), no_color),
                msg.as_str(),
                false,
            )
            .ok();
            write_color_buffer(
                &BufferWriter::stdout(ColorChoice::Always),
                None,
                value.to_string().as_str(),
                true,
            )
            .ok();
        }
        if !&update_count_by_rule_type.is_empty() {
            crate::stdout::newline();
            Ok("Rule updated".to_string())
        } else {
            write_color_buffer(
                &BufferWriter::stdout(ColorChoice::Always),
                get_writable_color(Some(Color::Rgb(255, 175, 0)), no_color),
                "You currently have the latest rules.",
                true,
            )
            .ok();
            Ok("You currently have the latest rules.".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        detections::configs::{Action, CommonOptions, Config, StoredStatic, UpdateOption},
        options::update::Update,
    };
    use std::fs::read_to_string;
    use std::path::Path;

    #[test]
    fn proxy_url_must_be_an_http_or_https_origin() {
        for invalid in [
            "",
            "proxy.local:3128",
            "http:proxy",
            "socks5://localhost",
            "http://",
            "http:///proxy",
            "http://proxy:",
            "http://proxy:0",
            "http://proxy:65536",
            "http://proxy/../",
            "http://proxy?param",
            "http://proxy#fragment",
            "http://proxy\n",
            "http://proxy\\path",
            "https://user:password@proxy",
        ] {
            assert!(
                Update::new(&UpdateOption {
                    proxy: Some(invalid.into()),
                    ..Default::default()
                })
                .is_err(),
                "{invalid:?}"
            );
        }
        for (url, port) in [
            ("http://proxy.example.org", 80),
            ("https://proxy.example.org/", 443),
            ("http://[::1]:3128", 3128),
        ] {
            let client = Update::new(&UpdateOption {
                proxy: Some(url.into()),
                ..Default::default()
            })
            .unwrap();
            assert_eq!(client.http.config().proxy().unwrap().port(), port);
        }
    }

    #[test]
    fn direct_mode_disables_both_proxies() {
        let client = Update::new(&UpdateOption {
            no_proxy: true,
            ..Default::default()
        })
        .unwrap();
        assert!(client.http.config().proxy().is_none());
        assert!(matches!(client.proxy, super::ProxyMode::Direct));
        let _options = client.fetch_options();
    }

    #[test]
    fn rejects_proxy_error_pages_empty_or_interrupted_downloads() {
        use ureq::{Body, http::Response};
        let read = |body| Update::read_download(Response::new(body));
        let bundle = vec![0xca, 0xfe, 0x00, 0xff];
        assert_eq!(read(Body::builder().data(bundle.clone())).unwrap(), bundle);
        assert!(
            read(
                Body::builder()
                    .mime_type("text/HTML")
                    .data("<html>Sign in</html>")
            )
            .is_err()
        );
        assert!(read(Body::builder().data("")).is_err());
        assert!(
            Update::read_download(
                Response::builder()
                    .status(206)
                    .body(Body::builder().data("partial"))
                    .unwrap()
            )
            .is_err()
        );
        struct Interrupted;
        impl std::io::Read for Interrupted {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::ConnectionReset.into())
            }
        }
        assert!(read(Body::builder().reader(Interrupted)).is_err());
    }

    // Simulate HTTP responses without adding test URLs or disabling TLS in production.
    fn mock_client(middleware: impl ureq::middleware::Middleware) -> Update {
        let http = ureq::Agent::config_builder()
            .middleware(middleware)
            .build()
            .new_agent();
        Update {
            http,
            proxy: super::ProxyMode::Direct,
        }
    }

    #[test]
    fn reports_transport_errors_without_echoing_credentials() {
        use ureq::{Error, SendBody, http::Request, middleware::MiddlewareNext};
        let client = mock_client(|req: Request<SendBody>, _: MiddlewareNext| {
            Err(match req.uri().path() {
                "/tls" => Error::Tls("sensitive-value"),
                "/cert" => Error::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    rustls::Error::General("sensitive-value".into()),
                )),
                "/timeout" => Error::Timeout(ureq::Timeout::Connect),
                "/proxy" => Error::ConnectProxyFailed("sensitive-value".into()),
                _ => Error::ConnectionFailed,
            })
        });
        for (path, expected) in [
            ("tls", "TLS"),
            ("cert", "TLS"),
            ("timeout", "timed out"),
            ("proxy", "HTTPS_PROXY"),
            ("network", "network"),
        ] {
            let error = client
                .download(&format!("https://example.invalid/{path}"))
                .unwrap_err();
            assert!(error.contains(expected), "{error}");
            assert!(!error.contains("sensitive-value"));
        }
    }

    fn bundle_client(config: Result<&'static [u8], u16>) -> Update {
        use ureq::http::{Request, Response};
        use ureq::middleware::MiddlewareNext;
        mock_client(move |req: Request<ureq::SendBody>, _: MiddlewareNext| {
            assert_eq!(req.uri().host(), Some("raw.githubusercontent.com"));
            let body: &[u8] = match req.uri().path().rsplit('/').next().unwrap() {
                "encoded_rules.yml" => &[0xfe, 0x00, 0xff],
                "rules_config_files.txt" => config.map_err(ureq::Error::StatusCode)?,
                name => panic!("unexpected request for {name}"),
            };
            Ok(Response::new(ureq::Body::builder().data(body)))
        })
    }

    #[test]
    fn live_response_waits_for_both_downloads_before_replacing_either_file() {
        let dir = tempfile::tempdir().unwrap();
        let rules = dir.path().join("encoded_rules.yml");
        let config = dir.path().join("rules_config_files.txt");
        std::fs::write(&rules, "old rules").unwrap();
        std::fs::write(&config, "old config").unwrap();
        for response in [Err(403), Ok(&[0xff][..])] {
            let error = bundle_client(response)
                .update_encoded_rules(&rules, Some(&config))
                .unwrap_err();
            assert!(error.contains("rules_config_files.txt"));
            assert_eq!(std::fs::read(&rules).unwrap(), b"old rules");
            assert_eq!(std::fs::read(&config).unwrap(), b"old config");
        }
        bundle_client(Ok(b"new config"))
            .update_encoded_rules(&rules, Some(&config))
            .unwrap();
        assert_eq!(std::fs::read(&rules).unwrap(), [0xfe, 0x00, 0xff]);
        assert_eq!(std::fs::read(&config).unwrap(), b"new config");
    }

    #[test]
    fn rules_only_package_does_not_require_a_config_download() {
        let dir = tempfile::tempdir().unwrap();
        let rules = dir.path().join("encoded_rules.yml");
        bundle_client(Err(403))
            .update_encoded_rules(&rules, None)
            .unwrap();
        assert_eq!(std::fs::read(&rules).unwrap(), [0xfe, 0x00, 0xff]);
        assert!(!dir.path().join("rules_config_files.txt").exists());
    }

    #[test]
    fn test_get_updated_rules() {
        let mut dummy_stored_static = StoredStatic::create_static_data(Config {
            action: Some(Action::UpdateRules(UpdateOption {
                rules: Path::new("./rules").to_path_buf(),
                common_options: CommonOptions {
                    no_color: false,
                    quiet: false,
                    help: None,
                },
                ..Default::default()
            })),
            debug: false,
        });
        dummy_stored_static.include_status.insert("*".into());
        let prev_modified_rules =
            Update::get_updated_rules("test_files/rules/level_yaml", &dummy_stored_static);
        assert_eq!(prev_modified_rules.len(), 5);

        let prev_modified_rules2 =
            Update::get_updated_rules("test_files/rules/level_yaml", &dummy_stored_static);
        assert_eq!(prev_modified_rules2.len(), 5);
    }

    #[test]
    fn test_no_diff_print_diff_modified_rule_dates() {
        let dummy_stored_static = StoredStatic::create_static_data(Config {
            action: Some(Action::UpdateRules(UpdateOption {
                rules: Path::new("./rules").to_path_buf(),
                common_options: CommonOptions {
                    no_color: false,
                    quiet: false,
                    help: None,
                },
                ..Default::default()
            })),
            debug: false,
        });
        let prev_modified_rules =
            Update::get_updated_rules("test_files/rules/level_yaml", &dummy_stored_static);
        let dummy_after_updated_rules = prev_modified_rules.clone();

        let actual = Update::print_diff_modified_rule_dates(
            prev_modified_rules,
            dummy_after_updated_rules,
            false,
        );
        assert!(actual.is_ok());
        assert_eq!(
            actual.unwrap(),
            "You currently have the latest rules.".to_string()
        );
    }

    #[test]
    fn test_diff_print_diff_modified_rule_dates() {
        let dummy_stored_static = StoredStatic::create_static_data(Config {
            action: Some(Action::UpdateRules(UpdateOption {
                rules: Path::new("./rules").to_path_buf(),
                common_options: CommonOptions {
                    no_color: false,
                    quiet: false,
                    help: None,
                },
                ..Default::default()
            })),
            debug: false,
        });
        let prev_modified_rules =
            Update::get_updated_rules("test_files/rules/level_yaml", &dummy_stored_static);
        let mut dummy_after_updated_rules = prev_modified_rules.clone();
        dummy_after_updated_rules.insert(
            "test_files/rules/yaml/1.yml".to_string(),
            format!(
                "Dummy New|-|{}|Other|{}",
                Path::new("test_files/rules/yaml/1.yml").to_str().unwrap(),
                read_to_string(Path::new("test_files/rules/yaml/1.yml").to_str().unwrap())
                    .unwrap_or_default()
            ),
        );
        let actual = Update::print_diff_modified_rule_dates(
            prev_modified_rules,
            dummy_after_updated_rules,
            false,
        );
        assert!(actual.is_ok());
        assert_eq!(actual.unwrap(), "Rule updated".to_string());
    }
}
