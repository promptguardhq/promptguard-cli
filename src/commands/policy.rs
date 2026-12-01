//! Policy-as-Code Command
//!
//! Define guardrails in YAML, version in git, apply via CLI.
//! Maps to the existing guardrail config API - a YAML front-end,
//! not a new config system.

use super::scan::{EXIT_CLEAN, EXIT_FINDINGS};
use crate::api::PromptGuardClient;
use crate::error::{PromptGuardError, Result};
use crate::write_approval::WriteApproval;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Wrapper for the guardrails API response.
#[derive(Debug, Deserialize)]
struct GuardrailsResponse {
    guardrails: serde_json::Value,
}

/// Wrapper for the guardrails API update request.
#[derive(Debug, Serialize)]
struct GuardrailsUpdateRequest {
    guardrails: serde_json::Value,
}

const VALID_LEVELS: &[&str] = &["strict", "moderate", "permissive"];
// Mirrors `PIIMode` in the platform's shared/security/pii_modes.py, which is
// the single home for this vocabulary. `tokenize` is the reversible mode: the
// proxy tokenises on the way out and restores on the way back, streaming
// included.
//
// It was missing here, so `policy apply` rejected a mode the API accepts and
// told the user the value was invalid. The backend has had this exact bug:
// `tokenize` was implemented end to end and then omitted from the write
// schema, "which made a fully implemented feature unreachable for every
// customer". They fixed it by writing the vocabulary once. This list is a
// third copy of it, and stays hand-maintained for the reasons in AGENTS.md --
// so when a mode is added, it is added here too.
const VALID_PII_MODES: &[&str] = &["redact", "mask", "block", "tokenize"];

pub enum PolicyAction {
    Apply {
        file: String,
        dry_run: bool,
        approval: WriteApproval,
    },
    Diff {
        file: String,
        exit_code: bool,
    },
    Export,
}

pub struct PolicyCommand {
    pub action: PolicyAction,
    pub project_id: String,
    pub api_key: Option<String>,
    pub base_url: Option<String>,
    pub json: bool,
}

/// One field that differs. A side the field is absent from is `None`, which a
/// JSON `null` is not.
struct Change {
    field: String,
    current: Option<serde_json::Value>,
    desired: Option<serde_json::Value>,
}

impl Change {
    fn new(
        field: String,
        current: Option<&serde_json::Value>,
        desired: Option<&serde_json::Value>,
    ) -> Self {
        Self {
            field,
            current: current.cloned(),
            desired: desired.cloned(),
        }
    }

    fn text(side: Option<&serde_json::Value>) -> String {
        side.map_or_else(|| "(none)".to_string(), ToString::to_string)
    }

    fn to_json(&self) -> serde_json::Value {
        let mut object = serde_json::json!({ "field": self.field });
        for (name, side) in [("current", &self.current), ("desired", &self.desired)] {
            if let Some(value) = side {
                object[name] = value.clone();
            }
        }
        object
    }
}

fn changes_json(changes: &[Change]) -> Vec<serde_json::Value> {
    changes.iter().map(Change::to_json).collect()
}

impl PolicyCommand {
    /// Returns the process exit code: 2 from `diff --exit-code` when there are
    /// differences, else 0.
    pub fn execute(self) -> Result<i32> {
        // Resolve credentials through the shared precedence (env > project >
        // global) and the key-exfiltration guard, unless the caller passed an
        // explicit --api-key ('-' reads the key from stdin, like init/login).
        // An explicit --base-url always wins over the resolved base URL.
        let (api_key, base_url) = if let Some(key) = &self.api_key {
            (super::resolve_api_key_flag(key)?, self.base_url.clone())
        } else {
            let (key, resolved_base) = crate::auth::resolve_session()?;
            (key, self.base_url.clone().or(Some(resolved_base)))
        };

        let client = PromptGuardClient::new(api_key, base_url)
            .map_err(|e| PromptGuardError::Config(format!("Failed to create client: {e}")))?;

        match self.action {
            PolicyAction::Apply {
                ref file,
                dry_run,
                ref approval,
            } => {
                self.apply(&client, file, dry_run, approval)?;
                Ok(EXIT_CLEAN)
            },
            PolicyAction::Diff {
                ref file,
                exit_code,
            } => {
                let differs = self.diff(&client, file)?;
                Ok(if differs && exit_code {
                    EXIT_FINDINGS
                } else {
                    EXIT_CLEAN
                })
            },
            PolicyAction::Export => {
                self.export(&client)?;
                Ok(EXIT_CLEAN)
            },
        }
    }

    fn load_yaml(path: &str) -> Result<serde_json::Value> {
        // Route through the shared helper so file-read errors read the same as
        // scan/redact ("File not found: …" / "Not a file: …") with no raw
        // "(os error N)" tail, instead of the old "Failed to read …: … (os
        // error 2)".
        let content = super::read_file_friendly(path)?;

        let json_value: serde_json::Value =
            serde_saphyr::from_str_with_options(&content, Self::yaml_options())
                .map_err(|e| PromptGuardError::Config(format!("YAML parse error: {e}")))?;

        let guardrails = json_value
            .get("guardrails")
            .ok_or_else(|| {
                PromptGuardError::Config("YAML must have a top-level 'guardrails' key".to_string())
            })?
            .clone();

        Self::validate(&guardrails)?;
        Ok(guardrails)
    }

    /// How a policy file is read. `serde-saphyr` defaults lean YAML 1.1;
    /// these keep the meaning a file had under `serde_yaml` 0.9 (YAML 1.2
    /// core), which is what every existing policy file was written against:
    /// `yes`/`on`/`no`/`off` stay strings, and `<<` is an ordinary key rather
    /// than a merge. An unknown tag is refused instead of becoming a
    /// `{"!tag": value}` object the API would never expect. Pinned end to end
    /// by `tests/policy_yaml_tests.rs`.
    fn yaml_options() -> serde_saphyr::Options {
        let mut options = serde_saphyr::Options::default();
        options.strict_booleans = true;
        options.merge_keys = serde_saphyr::MergeKeyPolicy::AsOrdinary;
        options.reject_unsupported_tags = true;
        options
    }

    fn validate(guardrails: &serde_json::Value) -> Result<()> {
        let mut errors: Vec<String> = Vec::new();

        let level_fields = [
            "prompt_injection",
            "data_exfiltration",
            "secret_key_detection",
        ];

        for field in &level_fields {
            if let Some(cfg) = guardrails.get(field) {
                if let Some(level) = cfg.get("level").and_then(|v| v.as_str()) {
                    if !VALID_LEVELS.contains(&level) {
                        errors.push(format!(
                            "guardrails.{field}.level: must be one of {VALID_LEVELS:?}"
                        ));
                    }
                }
            }
        }

        if let Some(pii) = guardrails.get("pii_detection") {
            if let Some(level) = pii.get("level").and_then(|v| v.as_str()) {
                if !VALID_LEVELS.contains(&level) {
                    errors.push(format!(
                        "guardrails.pii_detection.level: must be one of {VALID_LEVELS:?}"
                    ));
                }
            }
            if let Some(mode) = pii.get("mode").and_then(|v| v.as_str()) {
                if !VALID_PII_MODES.contains(&mode) {
                    errors.push(format!(
                        "guardrails.pii_detection.mode: must be one of {VALID_PII_MODES:?}"
                    ));
                }
            }
        }

        if let Some(toxicity) = guardrails.get("toxicity") {
            if let Some(t) = toxicity.get("threshold") {
                if let Some(val) = t.as_f64() {
                    if !(0.0..=1.0).contains(&val) {
                        errors.push("guardrails.toxicity.threshold: must be 0.0-1.0".to_string());
                    }
                }
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(PromptGuardError::Config(format!(
                "Policy validation failed:\n  {}",
                errors.join("\n  ")
            )))
        }
    }

    fn endpoint(&self) -> Result<String> {
        Ok(format!(
            "/projects/{}/guardrails",
            crate::api::path_segment(&self.project_id)?
        ))
    }

    fn fetch_current(&self, client: &PromptGuardClient) -> Result<serde_json::Value> {
        let endpoint = self.endpoint()?;
        let resp: GuardrailsResponse = client.get(&endpoint)?;
        Ok(resp.guardrails)
    }

    fn compute_diff(current: &serde_json::Value, desired: &serde_json::Value) -> Vec<Change> {
        let mut diffs: Vec<Change> = Vec::new();

        let cur_map = current.as_object().cloned().unwrap_or_default();
        let des_map = desired.as_object().cloned().unwrap_or_default();

        let mut all_keys: BTreeSet<String> = BTreeSet::new();
        for k in cur_map.keys().chain(des_map.keys()) {
            all_keys.insert(k.clone());
        }

        for key in &all_keys {
            let old = cur_map.get(key);
            let new = des_map.get(key);

            if old == new {
                continue;
            }

            match (
                old.and_then(|v| v.as_object()),
                new.and_then(|v| v.as_object()),
            ) {
                (Some(old_obj), Some(new_obj)) => {
                    let mut sub_keys: BTreeSet<String> = BTreeSet::new();
                    for k in old_obj.keys().chain(new_obj.keys()) {
                        sub_keys.insert(k.clone());
                    }
                    for sk in &sub_keys {
                        let ov = old_obj.get(sk);
                        let nv = new_obj.get(sk);
                        if ov != nv {
                            diffs.push(Change::new(format!("{key}.{sk}"), ov, nv));
                        }
                    }
                },
                _ => diffs.push(Change::new(key.clone(), old, new)),
            }
        }

        diffs
    }

    /// What a person sees; `--json` prints one JSON value and nothing else.
    fn say(&self, text: &str) {
        if !self.json {
            println!("{text}");
        }
    }

    fn print_applied(&self, applied: bool, dry_run: bool, changes: &[Change]) -> Result<()> {
        if self.json {
            let report = serde_json::json!({
                "applied": applied,
                "dry_run": dry_run,
                "changes": changes_json(changes),
            });
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Ok(())
    }

    fn apply(
        &self,
        client: &PromptGuardClient,
        file: &str,
        dry_run: bool,
        approval: &WriteApproval,
    ) -> Result<()> {
        self.say(&format!("📋 Loading policy from {file}...\n"));

        let desired = Self::load_yaml(file)?;
        self.say("✅ Policy validated successfully\n");

        let current = self.fetch_current(client)?;
        let changes = Self::compute_diff(&current, &desired);

        if changes.is_empty() {
            self.say("No changes - policy already matches.");
            return self.print_applied(false, dry_run, &changes);
        }

        self.say("Changes to apply:\n");
        for change in &changes {
            self.say(&format!(
                "  {}: {} -> {}",
                change.field,
                Change::text(change.current.as_ref()),
                Change::text(change.desired.as_ref())
            ));
        }
        self.say("");

        if dry_run {
            self.say("(dry-run) No changes applied.");
            return self.print_applied(false, dry_run, &changes);
        }

        let endpoint = self.endpoint()?;
        let body = serde_json::to_value(GuardrailsUpdateRequest {
            guardrails: desired,
        })?;
        approval.run(client, |id| {
            client.write(&reqwest::Method::PUT, &endpoint, Some(&body), id)
        })?;

        self.say("✅ Policy applied successfully.");
        self.print_applied(true, dry_run, &changes)
    }

    /// Returns whether there are differences.
    fn diff(&self, client: &PromptGuardClient, file: &str) -> Result<bool> {
        self.say(&format!("📋 Comparing {file} against live config...\n"));

        let desired = Self::load_yaml(file)?;
        let current = self.fetch_current(client)?;
        let changes = Self::compute_diff(&current, &desired);

        if self.json {
            let report = serde_json::json!({
                "differs": !changes.is_empty(),
                "changes": changes_json(&changes),
            });
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else if changes.is_empty() {
            println!("No differences - policy matches live config.");
        } else {
            println!("Differences:\n");
            for change in &changes {
                println!("  {}:", change.field);
                println!("    - {}", Change::text(change.current.as_ref()));
                println!("    + {}", Change::text(change.desired.as_ref()));
            }
        }

        Ok(!changes.is_empty())
    }

    fn export(&self, client: &PromptGuardClient) -> Result<()> {
        let current = self.fetch_current(client)?;

        let wrapper = serde_json::json!({ "guardrails": current });
        if self.json {
            println!("{}", serde_json::to_string_pretty(&wrapper)?);
            return Ok(());
        }
        let yaml_str = serde_saphyr::to_string(&wrapper)
            .map_err(|e| PromptGuardError::Config(format!("Failed to serialize YAML: {e}")))?;

        print!("{yaml_str}");
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    /// `validate` is private, which AGENTS.md names as the one case where an
    /// inline test module beats an integration test in `tests/`.
    fn guardrails_with_pii_mode(mode: &str) -> serde_json::Value {
        serde_json::json!({ "pii_detection": { "mode": mode } })
    }

    /// Regression: `tokenize` is a real PII mode -- the reversible one -- and
    /// `policy apply` rejected it, so the only mode the proxy can undo was
    /// unreachable from policy-as-code. The backend shipped the same omission
    /// in its write schema before writing the vocabulary down once.
    #[test]
    fn tokenize_is_accepted() {
        assert!(PolicyCommand::validate(&guardrails_with_pii_mode("tokenize")).is_ok());
    }

    #[test]
    fn every_documented_mode_is_accepted() {
        for mode in ["redact", "mask", "block", "tokenize"] {
            assert!(
                PolicyCommand::validate(&guardrails_with_pii_mode(mode)).is_ok(),
                "{mode} should be a valid pii_detection.mode"
            );
        }
    }

    /// The check still has to reject something, or accepting `tokenize` proves
    /// nothing about the validator.
    #[test]
    fn an_unknown_mode_is_still_rejected() {
        let err = PolicyCommand::validate(&guardrails_with_pii_mode("obfuscate"))
            .expect_err("an unknown mode must not validate");
        assert!(err.to_string().contains("pii_detection.mode"));
    }
}
