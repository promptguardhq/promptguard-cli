use crate::api::PromptGuardClient;
use crate::auth::{delete_credentials, load_credentials, SignIn};
use crate::error::Result;
use crate::output::Output;

pub struct LogoutCommand {
    pub json: bool,
}

impl LogoutCommand {
    pub fn execute(&self) -> Result<()> {
        // Every sign-in this machine holds is ended on the server; a pasted key
        // is only forgotten, because it may be in use elsewhere.
        let sign_ins = load_credentials()
            .ok()
            .flatten()
            .map(|creds| creds.sign_ins)
            .unwrap_or_default();
        let not_ended: Vec<&SignIn> = sign_ins.iter().filter(|s| end(s).is_err()).collect();
        delete_credentials()?;

        if self.json {
            let result = serde_json::json!({
                "status": "logged_out",
                "ended": sign_ins.len() - not_ended.len(),
                "not_ended": not_ended.iter().map(|s| serde_json::json!({
                    "organization": s.organization,
                    "expires_at": s.expires_at,
                })).collect::<Vec<_>>(),
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&result).unwrap_or_default()
            );
            return Ok(());
        }
        for sign_in in &not_ended {
            Output::warning(&format!(
                "The sign-in to {} could not be ended on the server. It works until {}, or \
                 until you revoke it on the API Keys page.",
                sign_in.organization.name,
                sign_in.expires_at.as_deref().unwrap_or("it expires")
            ));
        }
        Output::success("Logged out. Credentials removed from ~/.promptguard/credentials.json");
        Ok(())
    }
}

/// End a sign-in on its server. One the server no longer accepts has ended.
pub fn end(sign_in: &SignIn) -> Result<()> {
    let client = PromptGuardClient::new(sign_in.api_key.clone(), sign_in.base_url.clone())?;
    // A refusal is not an end: an IP allowlist answers 403 to a live sign-in.
    client.delete("/api-keys/self").or_else(|e| {
        if client.rejects_this_key() {
            Ok(())
        } else {
            Err(e)
        }
    })
}
