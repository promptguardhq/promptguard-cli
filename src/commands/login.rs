use crate::api::PromptGuardClient;
use crate::approval::{self, Ask, Collect};
use crate::auth::{load_credentials, save_credentials, GlobalCredentials, Place, SignIn};
use crate::error::{PromptGuardError, Result};
use crate::output::Output;

/// What a CLI sign-in asks for: to scan, and to read what it works with,
/// `project_events` being the decisions on its project's requests and never
/// their text. It can never make a key, whatever is asked (platform ADR-0050).
const SIGN_IN_SCOPES: [&str; 7] = [
    "scan:write",
    "red_team:write",
    "usage:read",
    "policies:read",
    "projects:read",
    "keys:read",
    "project_events:read",
];

pub struct LoginCommand {
    /// A key to store instead of signing in. `-` reads it from stdin.
    pub api_key: Option<String>,
    pub base_url: Option<String>,
    /// Scopes to ask for beside `SIGN_IN_SCOPES`.
    pub scopes: Vec<String>,
    pub organization: Option<String>,
    pub project: Option<String>,
    pub collect: Collect,
    pub json: bool,
}

impl LoginCommand {
    pub fn execute(&self) -> Result<()> {
        match &self.api_key {
            // `--api-key -` reads the key from stdin
            Some(key) => self.store_key(super::resolve_api_key_flag(key)?),
            None => self.sign_in(),
        }
    }

    /// Sign in through the dashboard and keep what the User approved.
    fn sign_in(&self) -> Result<()> {
        let base_url = approval::sign_in_base_url(self.base_url.as_deref())?;
        let mut scopes: Vec<String> = SIGN_IN_SCOPES.map(str::to_string).to_vec();
        for scope in &self.scopes {
            // `policies:write` asked for beside `policies:read` is one scope.
            let group = scope.split(':').next().unwrap_or_default();
            scopes.retain(|held| held.split(':').next() != Some(group) || held.ends_with(":write"));
            if !scopes.contains(scope) {
                scopes.push(scope.clone());
            }
        }
        let granted = approval::request(
            &base_url,
            &Ask {
                kind: "sign_in",
                name: sign_in_name(),
                scopes,
                expires: None,
                monthly_cap: None,
                organization: self.organization.clone(),
                project: self.project.clone(),
            },
            &self.collect,
        )?;
        let key = &granted.key;
        let sign_in = SignIn {
            api_key: key.key.clone(),
            base_url: Some(base_url),
            organization: Place {
                id: key.organization_id.clone(),
                name: key
                    .organization_name
                    .clone()
                    .unwrap_or_else(|| key.organization_id.clone()),
            },
            project: Place {
                id: key.project_id.clone(),
                name: key.project_name.clone(),
            },
            expires_at: key.expires_at.clone(),
        };
        if let Err(e) = keep(&sign_in) {
            granted.take_back();
            return Err(e);
        }
        if self.json {
            let mut described = key.describe();
            described["status"] = "authenticated".into();
            described["credentials_path"] = "~/.promptguard/credentials.json".into();
            println!("{}", serde_json::to_string_pretty(&described)?);
        } else {
            Output::success("Signed in");
            Output::step(&format!("Organization: {}", key.organization_label()));
            Output::step(&format!("Project: {}", key.project_label()));
            Output::step(&format!("Scopes: {}", key.permissions.join(", ")));
            if let Some(expires_at) = &key.expires_at {
                Output::step(&format!("Until: {expires_at}"));
            }
        }
        if let Some(shadowed_by) = crate::auth::overriding_source() {
            eprintln!(
                "Commands here still use {shadowed_by}, which comes before this sign-in. \
                 Unset it to use the sign-in."
            );
        }
        Ok(())
    }

    /// Check a pasted key and store it.
    fn store_key(&self, api_key: String) -> Result<()> {
        if api_key.trim().is_empty() {
            return Err(PromptGuardError::Config(
                "API key cannot be empty".to_string(),
            ));
        }

        let base_url = self.base_url.clone();

        // Validate the key against an authenticated endpoint. `/health` is
        // unauthenticated and would "succeed" for any garbage key, so we hit
        // `validate_credentials` (GET /projects) which returns 401/403 on a
        // bad key. With --json nothing but the result goes to stdout.
        if !self.json {
            Output::info("Validating API key...");
        }
        let client = PromptGuardClient::new(api_key.clone(), base_url.clone())?;
        let unverified = match client.validate_credentials() {
            Ok(()) => None,
            // Authentication failure (401/403): the key is bad. Reject it,
            // do NOT save and do NOT claim success.
            Err(PromptGuardError::Auth(msg)) => {
                if self.json {
                    let result = serde_json::json!({
                        "status": "auth_failed",
                        "error": msg,
                    });
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&result).unwrap_or_default()
                    );
                } else {
                    Output::error(&format!("Authentication failed: {msg}"));
                    Output::info(
                        "Check your API key at https://app.promptguard.co/dashboard/api-keys",
                    );
                }
                // The styled error above is the user-facing report; return the
                // sentinel so main() exits non-zero without re-printing it
                // (matches the init key-rejection path).
                return Err(PromptGuardError::AlreadyReported);
            },
            // Network/other failure: the key may be fine but we can't reach the
            // API. It was passed on purpose, so save it, with a warning; don't
            // claim "Logged in".
            Err(e) => Some(e),
        };

        keep_pasted(api_key, base_url)?;

        match (unverified, self.json) {
            (None, true) => println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "authenticated",
                    "credentials_path": "~/.promptguard/credentials.json"
                }))?
            ),
            (None, false) => {
                Output::success("API key is valid");
                Output::success("Logged in. Credentials saved to ~/.promptguard/credentials.json");
            },
            (Some(_), true) => println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "saved_unverified",
                    "credentials_path": "~/.promptguard/credentials.json",
                    "warning": "API key saved without verification (network error)",
                }))?
            ),
            (Some(e), false) => {
                Output::warning(&format!(
                    "Could not reach PromptGuard to verify the key: {e}"
                ));
                Output::warning(
                    "Key saved unverified: run 'promptguard whoami' once your network is back.",
                );
            },
        }
        Ok(())
    }
}

/// `CLI on <machine>`, in the characters a key's name may hold.
fn sign_in_name() -> String {
    let machine: String = approval::machine_name()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(40)
        .collect();
    format!("CLI on {machine}")
}

/// Store a sign-in and use it, ending the one it replaces: one per Organization
/// and server on a machine.
fn keep(sign_in: &SignIn) -> Result<()> {
    let mut creds = load_credentials()?
        .unwrap_or_else(|| GlobalCredentials::pasted(sign_in.api_key.clone(), None));
    let replaced: Vec<SignIn> = {
        let (gone, kept) = creds.sign_ins.into_iter().partition(|held| {
            held.organization.id == sign_in.organization.id && held.base_url == sign_in.base_url
        });
        creds.sign_ins = kept;
        gone
    };
    creds.sign_ins.push(sign_in.clone());
    creds.activate(sign_in);
    save_credentials(&creds)?;
    for old in &replaced {
        // Best effort: one that cannot be ended now ends by its own expiry.
        let _ = super::logout::end(old);
    }
    Ok(())
}

/// Store a pasted key and use it. The sign-ins stay, for `org use` and for
/// `logout` to end: forgotten here they would live on with nothing to end them.
fn keep_pasted(api_key: String, base_url: Option<String>) -> Result<()> {
    let mut creds = GlobalCredentials::pasted(api_key, base_url);
    creds.sign_ins = load_credentials()
        .ok()
        .flatten()
        .map_or_default(|held| held.sign_ins);
    save_credentials(&creds)
}
