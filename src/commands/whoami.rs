use crate::api::PromptGuardClient;
use crate::auth::{load_credentials, resolve_api_key, resolve_session};
use crate::commands::keys::CallingKey;
use crate::error::Result;
use crate::output::Output;

pub struct WhoamiCommand {
    pub json: bool,
}

impl WhoamiCommand {
    // Exits the process with code 1 when unauthenticated (see below), so
    // shell/CI callers can gate on `whoami` succeeding.
    #[allow(clippy::exit)]
    pub fn execute(&self) -> Result<()> {
        // Not logged in at all: report gracefully but exit non-zero so
        // `promptguard whoami` can be used as an "am I authenticated?" gate.
        // The message uses a neutral ℹ tone (this is a state, not an error).
        // Any other resolve_session error (e.g. refusing a repo-configured
        // custom proxy) propagates as a normal error instead.
        if resolve_api_key().is_err() {
            if self.json {
                let result = serde_json::json!({
                    "authenticated": false,
                    "error": "Not logged in"
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&result).unwrap_or_default()
                );
            } else {
                Output::info("Not logged in. Run 'promptguard login' to authenticate.");
            }
            std::process::exit(1);
        }

        let (api_key, base_url) = resolve_session()?;
        let masked_key = Output::mask_api_key(&api_key);

        // Determine the source of the key, mirroring resolve_api_key's
        // precedence: env var > project config (only if its key is non-empty)
        // > global credentials.
        let env_key_set = std::env::var("PROMPTGUARD_API_KEY").is_ok_and(|v| !v.is_empty());
        let project_key_set = crate::config::ConfigManager::new(None)
            .ok()
            .and_then(|m| m.load().ok())
            .is_some_and(|cfg| !cfg.api_key.is_empty());

        let source = if env_key_set {
            "environment variable (PROMPTGUARD_API_KEY)"
        } else if project_key_set {
            "project config (.promptguard.json)"
        } else {
            "global credentials (~/.promptguard/credentials.json)"
        };

        let active_project = load_credentials()
            .ok()
            .flatten()
            .and_then(|c| c.active_project);

        // Check API connectivity
        let client = PromptGuardClient::new(api_key, Some(base_url.clone()))?;
        let connected = client.health_check().is_ok();
        // Where it acts, as the server has it. Absent when the key may not ask
        // (it needs `keys:read`).
        let calling = connected.then(|| CallingKey::of(&client)).flatten();
        // A key the server refuses is not a sign-in, whatever is stored here.
        if connected && calling.is_none() && client.rejects_this_key() {
            if self.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "authenticated": false,
                        "error": "The API refused this key",
                        "api_key": masked_key,
                        "source": source,
                        "base_url": base_url,
                        "api_reachable": true,
                    }))?
                );
            } else {
                Output::error(&format!("The API refused {masked_key}, from {source}."));
                Output::info("Run 'promptguard login' to sign in again.");
            }
            return Err(crate::error::PromptGuardError::AlreadyReported);
        }

        if self.json {
            let result = serde_json::json!({
                "authenticated": true,
                "api_key": masked_key,
                "source": source,
                "base_url": base_url,
                "active_project": active_project,
                "api_reachable": connected,
                "organization": calling.as_ref().map(|c| serde_json::json!({
                    "id": c.organization_id, "name": c.organization_name,
                })),
                "project": calling.as_ref().map(|c| serde_json::json!({
                    "id": c.project_id, "name": c.project_name,
                })),
                "scopes": calling.as_ref().map(CallingKey::scopes),
                "expires_at": calling.as_ref().and_then(|c| c.expires_at.clone()),
                "created_via": calling.as_ref().and_then(|c| c.created_via.clone()),
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&result).unwrap_or_default()
            );
        } else {
            Output::header("PromptGuard Identity");
            Output::step(&format!("API Key: {masked_key}"));
            Output::step(&format!("Source: {source}"));
            Output::step(&format!("API: {base_url}"));
            if let Some(calling) = &calling {
                Output::step(&format!("Key: {} ({})", calling.name, calling.id));
                Output::step(&format!(
                    "Organization: {} ({})",
                    calling.organization_name.as_deref().unwrap_or("unnamed"),
                    calling.organization_id
                ));
                Output::step(&format!(
                    "Project: {} ({})",
                    calling.project_name, calling.project_id
                ));
                Output::step(&format!("Scopes: {}", calling.scopes().join(", ")));
                if let Some(expires_at) = &calling.expires_at {
                    Output::step(&format!("Until: {expires_at}"));
                }
            }
            if let Some(ref proj) = active_project {
                Output::step(&format!("Active Project: {proj}"));
            }
            if connected {
                Output::success("API is reachable");
            } else {
                Output::warning("API is unreachable, check your network or key");
            }
        }

        Ok(())
    }
}
