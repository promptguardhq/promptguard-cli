//! Approvals Command - read or cancel an approval this credential asked for

use crate::api::{ApiResponse, PromptGuardClient};
use crate::auth::resolve_session;
use crate::error::{PromptGuardError, Result};
use crate::output::Output;
use crate::write_approval;
use serde_json::Value;

pub enum ApprovalsAction {
    Get,
    Cancel,
}

pub struct ApprovalsCommand {
    pub action: ApprovalsAction,
    pub id: String,
    pub json: bool,
}

impl ApprovalsCommand {
    pub fn execute(&self) -> Result<()> {
        let (api_key, base_url) = resolve_session()?;
        let client = PromptGuardClient::new(api_key, Some(base_url))?;
        let path = write_approval::path(&self.id);
        match self.action {
            ApprovalsAction::Get => {
                let response = client.read(&path)?;
                let mut report = body(&response)?;
                if let (Some(seconds), Value::Object(report)) =
                    (response.retry_after(), &mut report)
                {
                    report
                        .entry("retry_after")
                        .or_insert_with(|| seconds.into());
                }
                if self.json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    print_report(&self.id, &report);
                }
            },
            ApprovalsAction::Cancel => {
                let response = client.write(
                    &reqwest::Method::POST,
                    &format!("{path}/cancel"),
                    None,
                    None,
                )?;
                if self.json {
                    let report = if response.body.is_empty() {
                        serde_json::json!({ "id": self.id, "status": "cancelled" })
                    } else {
                        body(&response)?
                    };
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    Output::success(&format!("Cancelled the request for approval {}", self.id));
                }
            },
        }
        Ok(())
    }
}

fn body(response: &ApiResponse) -> Result<Value> {
    serde_json::from_slice(&response.body)
        .map_err(|e| PromptGuardError::Api(format!("Failed to parse response: {e}")))
}

fn print_report(id: &str, report: &Value) {
    let shown = |value: Option<&Value>| match value {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(Output::printable(text)),
        Some(other) => Some(Output::printable(&other.to_string())),
    };
    println!("Approval: {id}");
    for (label, value) in [
        ("Status", report.get("status")),
        ("Change", report.pointer("/change/title")),
        ("Details", report.pointer("/change/details")),
        ("Approve at", report.get("approval_url")),
        ("Expires", report.get("expires_at")),
    ] {
        if let Some(value) = shown(value) {
            println!("{label}: {value}");
        }
    }
}
