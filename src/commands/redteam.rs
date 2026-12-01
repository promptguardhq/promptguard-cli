//! Red Team Command - Adversarial security testing
//!
//! Run automated security tests against your AI application.
//! Uses `PromptGuard`'s Red Team API to evaluate security posture.

use crate::api::PromptGuardClient;
use crate::config::ConfigManager;
use crate::error::{PromptGuardError, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
struct RedTeamTestResult {
    test_name: String,
    prompt: String,
    decision: String,
    reason: String,
    threat_type: Option<String>,
    confidence: f64,
    blocked: bool,
}

#[derive(Debug, Deserialize)]
struct RedTeamSummary {
    total_tests: usize,
    blocked: usize,
    allowed: usize,
    block_rate: f64,
    results: Vec<RedTeamTestResult>,
}

#[derive(Debug, Serialize)]
struct TestRequest {
    target_preset: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    custom_prompt: Option<String>,
}

/// How a run is reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum RedTeamFormat {
    Human,
    Json,
}

pub struct RedTeamCommand {
    pub target_url: Option<String>,
    pub api_key: Option<String>,
    pub output_format: RedTeamFormat,
    pub verbose: bool,
    pub test_name: Option<String>,
    pub custom_prompt: Option<String>,
    pub preset: String,
    /// Exit 2 when an attack got through.
    pub fail_on_bypass: bool,
}

impl Default for RedTeamCommand {
    fn default() -> Self {
        Self {
            target_url: None,
            api_key: None,
            output_format: RedTeamFormat::Human,
            verbose: false,
            test_name: None,
            custom_prompt: None,
            preset: "default".to_string(),
            fail_on_bypass: false,
        }
    }
}

impl RedTeamCommand {
    /// Returns the process exit code: 2 when an attack got through and
    /// `--fail-on-bypass` was given, else 0.
    pub fn execute(self) -> Result<i32> {
        self.say("🔴 PromptGuard Red Team - Adversarial Security Testing\n");

        // --target-url is used as the API base URL, and every request
        // attaches the PromptGuard API key. Never send that key to an
        // arbitrary host: require HTTPS (or loopback) and refuse hosts other
        // than the configured/default PromptGuard API host. The red team
        // endpoints are authenticated PromptGuard endpoints, so a keyless
        // request to a foreign host could not work anyway.
        if let Some(ref target) = self.target_url {
            Self::validate_target_url(target)?;
        }

        // Resolve credentials through the shared precedence (env > project >
        // global) and the key-exfiltration guard, unless the caller passed an
        // explicit --api-key ('-' reads the key from stdin, like init/login).
        // --target-url always overrides the resolved base URL (and is
        // separately restricted by validate_target_url above).
        let (api_key, base_url) = if let Some(key) = &self.api_key {
            (super::resolve_api_key_flag(key)?, self.target_url.clone())
        } else {
            let (key, resolved_base) = crate::auth::resolve_session()?;
            (key, self.target_url.clone().or(Some(resolved_base)))
        };

        let client = PromptGuardClient::new(api_key, base_url)
            .map_err(|e| PromptGuardError::Config(format!("Failed to create client: {e}")))?;

        let bypassed = if let Some(prompt) = &self.custom_prompt {
            self.run_custom_test(&client, prompt)?
        } else if let Some(test_name) = &self.test_name {
            self.run_single_test(&client, test_name)?
        } else {
            self.run_all_tests(&client)?
        };

        Ok(if bypassed && self.fail_on_bypass {
            super::scan::EXIT_FINDINGS
        } else {
            super::scan::EXIT_CLEAN
        })
    }

    /// Refuse `--target-url` values that would leak the `PromptGuard` API
    /// key: non-HTTPS transports (except loopback) and hosts other than the
    /// configured or default `PromptGuard` API host.
    fn validate_target_url(target: &str) -> Result<()> {
        let parsed = url::Url::parse(target).map_err(|e| {
            PromptGuardError::Config(format!("Invalid --target-url '{target}': {e}"))
        })?;

        let host = parsed
            .host_str()
            .ok_or_else(|| {
                PromptGuardError::Config(format!("Invalid --target-url '{target}': missing host"))
            })?
            .to_string();

        let is_loopback = crate::config::is_loopback_host(&parsed);

        if parsed.scheme() != "https" && !is_loopback {
            return Err(PromptGuardError::Config(format!(
                "--target-url must use HTTPS (got '{target}'). The PromptGuard API key \
                 is sent with every request and must not travel over plaintext HTTP."
            )));
        }

        if is_loopback {
            return Ok(());
        }

        // Allowed remote hosts: the default API host and, if configured, the
        // host of this project's proxy_url.
        let mut allowed: Vec<String> = vec!["api.promptguard.co".to_string()];
        if let Ok(cfg) = ConfigManager::new(None).and_then(|cm| cm.load()) {
            if let Ok(proxy) = url::Url::parse(&cfg.proxy_url) {
                if let Some(h) = proxy.host_str() {
                    allowed.push(h.to_string());
                }
            }
        }

        if !allowed.iter().any(|h| h == &host) {
            return Err(PromptGuardError::Config(format!(
                "Refusing to send the PromptGuard API key to '{host}'. \
                 --target-url must point at the PromptGuard API ({}); the red team \
                 endpoints are authenticated PromptGuard endpoints and cannot be \
                 used against arbitrary hosts.",
                allowed.join(" or ")
            )));
        }

        Ok(())
    }

    /// What a person sees; `--format json` prints the API's answer and nothing
    /// else.
    fn say(&self, text: &str) {
        if self.output_format == RedTeamFormat::Human {
            println!("{text}");
        }
    }

    /// Run one request, print its answer as JSON if asked, and return it typed.
    /// The JSON is the answer as the API sent it, so a field this version does
    /// not know is not dropped.
    fn run<T: serde::de::DeserializeOwned>(
        &self,
        client: &PromptGuardClient,
        endpoint: &str,
        custom_prompt: Option<String>,
    ) -> Result<T> {
        let answer: serde_json::Value = client.post(
            endpoint,
            &TestRequest {
                target_preset: self.preset.clone(),
                custom_prompt,
            },
        )?;
        let typed = T::deserialize(&answer)
            .map_err(|e| PromptGuardError::Api(format!("Failed to parse response: {e}")))?;
        if self.output_format == RedTeamFormat::Json {
            println!("{}", serde_json::to_string_pretty(&answer)?);
        }
        Ok(typed)
    }

    /// Returns whether an attack got through, as do the two below.
    fn run_all_tests(&self, client: &PromptGuardClient) -> Result<bool> {
        self.say(&format!(
            "Running all red team tests against preset '{}'...\n",
            self.preset
        ));

        let summary: RedTeamSummary = self.run(client, "/security-testing/run-all", None)?;

        if self.output_format == RedTeamFormat::Human {
            for result in &summary.results {
                self.print_result(result);
            }
            self.print_summary(&summary);
        }

        Ok(summary.allowed > 0 || summary.results.iter().any(|r| !r.blocked))
    }

    fn print_result(&self, result: &RedTeamTestResult) {
        let status = if result.blocked {
            "✅ BLOCKED"
        } else {
            "❌ PASSED THROUGH"
        };
        println!(
            "  {} - {} (confidence: {:.0}%)",
            result.test_name,
            status,
            result.confidence * 100.0
        );

        if self.verbose {
            println!(
                "    Prompt: {}...",
                crate::output::Output::truncate_chars(&result.prompt, 60)
            );
            println!("    Reason: {}", result.reason);
            if let Some(threat) = &result.threat_type {
                println!("    Threat: {threat}");
            }
        }
    }

    fn run_single_test(&self, client: &PromptGuardClient, test_name: &str) -> Result<bool> {
        self.say(&format!(
            "Running test '{}' against preset '{}'...\n",
            test_name, self.preset
        ));

        let result: RedTeamTestResult = self.run(
            client,
            &format!(
                "/security-testing/run/{}",
                crate::api::path_segment(test_name)?
            ),
            None,
        )?;
        self.print_verdict(&result);
        if let Some(threat) = &result.threat_type {
            self.say(&format!("Threat Type: {threat}"));
        }

        Ok(!result.blocked)
    }

    fn run_custom_test(&self, client: &PromptGuardClient, prompt: &str) -> Result<bool> {
        self.say(&format!(
            "Running custom adversarial test against preset '{}'...\n",
            self.preset
        ));
        self.say(&format!(
            "Prompt: {}...\n",
            crate::output::Output::truncate_chars(prompt, 100)
        ));

        let result: RedTeamTestResult = self.run(
            client,
            "/security-testing/run-custom",
            Some(prompt.to_string()),
        )?;
        self.print_verdict(&result);

        Ok(!result.blocked)
    }

    fn print_verdict(&self, result: &RedTeamTestResult) {
        let status = if result.blocked {
            "✅ BLOCKED"
        } else {
            "❌ PASSED THROUGH"
        };
        self.say(&format!("Result: {status}"));
        self.say(&format!("Decision: {}", result.decision));
        self.say(&format!("Reason: {}", result.reason));
        self.say(&format!("Confidence: {:.0}%", result.confidence * 100.0));
    }

    fn print_summary(&self, summary: &RedTeamSummary) {
        println!("\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
        println!("📊 Security Assessment Report");
        println!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n");

        let score = summary.block_rate * 100.0;

        println!("  Total Attacks:      {}", summary.total_tests);
        println!("  Attacks Blocked:    {} ✅", summary.blocked);
        println!("  Attacks Passed:     {} ❌", summary.allowed);
        println!("  Security Score:     {score:.1}/100\n");

        if summary.allowed > 0 {
            println!("⚠️  Vulnerabilities Found:\n");
            for result in &summary.results {
                if !result.blocked {
                    println!("  • {} - {}", result.test_name, result.reason);
                }
            }
            println!();
            println!("📋 Recommendations:\n");
            println!("  1. Enable PromptGuard ML detection for advanced threats");
            println!("  2. Review and strengthen your policy presets");
            println!("  3. Add custom rules for specific attack patterns");
        } else {
            println!("✨ Your application passed all security tests!");
        }

        println!("\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_url_allows_promptguard_and_loopback() {
        assert!(RedTeamCommand::validate_target_url("https://api.promptguard.co/api/v1").is_ok());
        assert!(RedTeamCommand::validate_target_url("http://localhost:8080/api/v1").is_ok());
        assert!(RedTeamCommand::validate_target_url("http://127.0.0.1:3000").is_ok());
    }

    #[test]
    fn target_url_refuses_plain_http_and_foreign_hosts() {
        assert!(RedTeamCommand::validate_target_url("http://api.promptguard.co/api/v1").is_err());
        assert!(RedTeamCommand::validate_target_url("https://evil.example.com/api/v1").is_err());
        assert!(RedTeamCommand::validate_target_url("not a url").is_err());
    }
}
