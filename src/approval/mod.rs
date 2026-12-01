//! Getting a key by its User's approval in the dashboard (platform ADR-0050).
//!
//! The CLI never holds the power to make a key, only to ask for one. It opens
//! a dashboard page saying what it wants; the User approves there; the browser
//! hands back a single-use code; and the code, with the PKCE verifier that
//! never left this process, is traded for the key. Nothing here prompts unless
//! a person is at the terminal.

mod loopback;
mod pending;
mod pkce;

use crate::error::{PromptGuardError, Result};
use serde::Deserialize;
use std::io::IsTerminal;
use std::time::Duration;

pub use pending::Pending;

/// How long the server keeps an approved code; also the longest wait.
pub const MAX_WAIT_SECS: u64 = 300;

/// Set by tests, and by anyone who wants the link but not the browser.
const NO_LAUNCH_ENV: &str = "PROMPTGUARD_NO_LAUNCH";

/// What the approval page is asked to show. Every field is a request: the User
/// sees each on the page and may change it.
#[derive(Debug, Clone)]
pub struct Ask {
    /// `sign_in` or `key`.
    pub kind: &'static str,
    pub name: String,
    pub scopes: Vec<String>,
    /// Seconds, or `never`. Ignored for a sign-in, whose length is the server's.
    pub expires: Option<String>,
    pub monthly_cap: Option<u64>,
    pub organization: Option<String>,
    pub project: Option<String>,
}

/// How to collect the code.
#[derive(Debug, Clone)]
pub struct Collect {
    /// Show the link and take the code by hand instead of on a local port.
    pub no_browser: bool,
    /// A code already in hand (`-` reads it from stdin), finishing an earlier
    /// `--no-browser` run.
    pub code: Option<String>,
    pub timeout_secs: u64,
}

/// A key, as the server made it.
#[derive(Debug, Clone, Deserialize)]
pub struct GrantedKey {
    pub key: String,
    pub id: String,
    pub name: String,
    pub prefix: String,
    pub project_id: String,
    pub project_name: String,
    pub organization_id: String,
    pub organization_name: Option<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
    pub expires_at: Option<String>,
}

impl GrantedKey {
    /// The key's facts, without the key.
    #[must_use]
    pub fn describe(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.id,
            "name": self.name,
            "prefix": self.prefix,
            "organization": { "id": self.organization_id, "name": self.organization_name },
            "project": { "id": self.project_id, "name": self.project_name },
            "scopes": self.permissions,
            "expires_at": self.expires_at,
        })
    }

    /// `Acme (12613a5a-...)`, or the id alone for an Organization with no name.
    #[must_use]
    pub fn organization_label(&self) -> String {
        place(self.organization_name.as_deref(), &self.organization_id)
    }

    #[must_use]
    pub fn project_label(&self) -> String {
        place(Some(&self.project_name), &self.project_id)
    }
}

fn place(name: Option<&str>, id: &str) -> String {
    name.map_or_else(|| id.to_string(), |name| format!("{name} ({id})"))
}

/// A key just granted, and what takes it back: the code it was collected with
/// disables the key when it is presented a second time.
pub struct Granted {
    pub key: GrantedKey,
    base_url: String,
    code: String,
    verifier: String,
}

impl Granted {
    /// Give the key up: it reached nobody. Whether it is disabled, as the
    /// server answers the key itself; the refusal of a code says only that.
    pub fn take_back(&self) -> bool {
        let _ = redeem(&self.base_url, &self.code, &self.verifier);
        crate::api::PromptGuardClient::new(self.key.key.clone(), Some(self.base_url.clone()))
            .is_ok_and(|client| client.rejects_this_key())
    }
}

#[derive(Deserialize)]
struct ServerConfig {
    dashboard_url: String,
    minting_key_max_seconds: Option<u64>,
}

/// The server a sign-in talks to: the flag, the environment, the saved one or
/// the default, and **never the repo config**. A cloned codebase supplies that
/// file, and a sign-in is worth more than one key.
pub fn sign_in_base_url(flag: Option<&str>) -> Result<String> {
    let chosen = flag
        .map(str::to_string)
        .or_else(|| {
            std::env::var("PROMPTGUARD_BASE_URL")
                .ok()
                .filter(|url| !url.is_empty())
        })
        .or_else(|| {
            crate::auth::load_credentials()
                .ok()
                .flatten()
                .and_then(|c| c.base_url)
        })
        .unwrap_or_else(|| crate::auth::DEFAULT_BASE_URL.to_string());
    crate::config::validate_proxy_url(&chosen)?;
    Ok(chosen.trim_end_matches('/').to_string())
}

/// Ask for `ask`, and wait for the User.
///
/// `Err(ApprovalPending)` is a `--no-browser` run with nobody at the terminal:
/// the link is out, and a second run with `--code` finishes it.
pub fn request(base_url: &str, ask: &Ask, collect: &Collect) -> Result<Granted> {
    if let Some(code) = &collect.code {
        let code = crate::commands::resolve_api_key_flag(code)?;
        let pending = Pending::take(ask.kind)?;
        return collect_key(&pending.base_url, &code, &pending.verifier);
    }

    let dashboard = dashboard_url(base_url)?;
    let pair = pkce::Pair::new()?;
    if collect.no_browser {
        return by_hand(base_url, &dashboard, ask, &pair);
    }

    let listener = loopback::Listener::bind()?;
    let state = pkce::random_token()?;
    let link = authorize_url(
        &dashboard,
        ask,
        &pair,
        Some((listener.port(), state.as_str())),
    )?;
    eprintln!("Approve this in your browser:\n\n  {link}\n");
    if std::env::var_os(NO_LAUNCH_ENV).is_none() && open::that_detached(&link).is_err() {
        eprintln!("Could not open a browser. Open the link yourself, or use --no-browser.");
    }
    let timeout = Duration::from_secs(collect.timeout_secs.clamp(1, MAX_WAIT_SECS));
    let code = listener.wait_for_code(&state, timeout)?;
    collect_key(base_url, &code, &pair.verifier)
}

/// The link on one screen and the code from another.
fn by_hand(base_url: &str, dashboard: &str, ask: &Ask, pair: &pkce::Pair) -> Result<Granted> {
    let link = authorize_url(dashboard, ask, pair, None)?;
    eprintln!("Open this in any browser, approve, and bring back the code it shows:\n\n  {link}\n");
    if !std::io::stdin().is_terminal() {
        Pending::save(ask.kind, base_url, &pair.verifier)?;
        return Err(PromptGuardError::ApprovalPending(link));
    }
    // On stderr, so that `--json` stays the only thing on stdout.
    eprint!("Code: ");
    let mut code = String::new();
    std::io::stdin().read_line(&mut code)?;
    collect_key(base_url, code.trim(), &pair.verifier)
}

fn collect_key(base_url: &str, code: &str, verifier: &str) -> Result<Granted> {
    if code.is_empty() {
        return Err(PromptGuardError::ApprovalNotGiven(
            "No code was given.".to_string(),
        ));
    }
    let key = match redeem(base_url, code, verifier) {
        Ok(key) => key,
        // Lost on the way: perhaps before it arrived, and then this is the
        // first; perhaps after, and then presenting the code again disables
        // the key whose answer never came.
        Err(PromptGuardError::Api(lost)) => match redeem(base_url, code, verifier) {
            Ok(key) => key,
            Err(e)
                if e.refusal().and_then(|r| r.api_code.as_deref()) == Some("cli_code_invalid") =>
            {
                return Err(PromptGuardError::Api(format!(
                    "{lost}. The key was made and its answer lost, so it was disabled. Run the \
                     command again"
                )))
            },
            Err(e) => return Err(e),
        },
        Err(e) => return Err(e),
    };
    Ok(Granted {
        key,
        base_url: base_url.to_string(),
        code: code.to_string(),
        verifier: verifier.to_string(),
    })
}

fn redeem(base_url: &str, code: &str, verifier: &str) -> Result<GrantedKey> {
    crate::api::post_public(
        base_url,
        "/public/cli/redeem",
        &serde_json::json!({ "code": code, "code_verifier": verifier }),
    )
}

/// How long a key that can make keys may last, as the server says it. A server
/// that does not say cannot make one for a CLI.
pub fn minting_key_limit(base_url: &str) -> Result<u64> {
    let unsaid = || {
        PromptGuardError::Config(format!(
            "{base_url} does not say how long a key that can create keys may last, so this CLI \
             will not make one there"
        ))
    };
    match server_config(base_url) {
        Ok(config) => config.minting_key_max_seconds.ok_or_else(unsaid),
        Err(PromptGuardError::Config(_)) => Err(unsaid()),
        Err(e) => Err(e),
    }
}

fn server_config(base_url: &str) -> Result<ServerConfig> {
    crate::api::get_public(base_url, "/public/cli/config").map_err(|e| match e {
        PromptGuardError::Api(message) if message.contains("404") => {
            PromptGuardError::Config(format!(
                "{base_url} cannot sign a CLI in: it has no dashboard, or is older than \
                 this CLI. Use 'promptguard login --api-key -' with a key from the dashboard."
            ))
        },
        other => other,
    })
}

/// Where the server says its dashboard is. Held to what a base URL is held to,
/// since the User is about to sign in there.
pub fn dashboard_url(base_url: &str) -> Result<String> {
    let config = server_config(base_url)?;
    crate::config::validate_proxy_url(&config.dashboard_url)?;
    Ok(config.dashboard_url.trim_end_matches('/').to_string())
}

fn authorize_url(
    dashboard: &str,
    ask: &Ask,
    pair: &pkce::Pair,
    listening: Option<(u16, &str)>,
) -> Result<String> {
    let mut url = url::Url::parse(&format!("{dashboard}/cli/authorize"))
        .map_err(|e| PromptGuardError::Config(format!("Invalid dashboard address: {e}")))?;
    {
        let mut query = url.query_pairs_mut();
        query
            .append_pair("kind", ask.kind)
            .append_pair("name", &ask.name)
            .append_pair("machine", &machine_name())
            .append_pair("scopes", &ask.scopes.join(" "))
            .append_pair("code_challenge", &pair.challenge);
        if let Some((port, state)) = listening {
            query
                .append_pair("port", &port.to_string())
                .append_pair("state", state);
        }
        for (name, value) in [
            ("expires", ask.expires.clone()),
            ("cap", ask.monthly_cap.map(|cap| cap.to_string())),
            ("org", ask.organization.clone()),
            ("project", ask.project.clone()),
        ] {
            if let Some(value) = value {
                query.append_pair(name, &value);
            }
        }
    }
    Ok(url.to_string())
}

/// This machine's name, for the approval page to show. A label and no more.
#[must_use]
pub fn machine_name() -> String {
    let name = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .filter(|name| !name.trim().is_empty())
        .or_else(|| {
            let output = std::process::Command::new("hostname").output().ok()?;
            String::from_utf8(output.stdout).ok()
        })
        .unwrap_or_default();
    let printable: String = name
        .trim()
        .chars()
        .filter(char::is_ascii_graphic)
        .take(64)
        .collect();
    if printable.is_empty() {
        "a terminal".to_string()
    } else {
        printable
    }
}

#[cfg(test)]
mod tests {
    use super::{authorize_url, pkce, Ask};

    #[test]
    fn the_link_carries_what_is_asked_and_never_the_verifier() {
        let pair = pkce::Pair::from_verifier("v".repeat(64));
        let ask = Ask {
            kind: "key",
            name: "batch scan".into(),
            scopes: vec!["scan:write".into(), "keys:read".into()],
            expires: Some("86400".into()),
            monthly_cap: Some(500),
            organization: Some("Acme & Co".into()),
            project: None,
        };
        let link = authorize_url(
            "https://app.example.com",
            &ask,
            &pair,
            Some((51234, "nonce")),
        )
        .unwrap_or_default();
        let url = url::Url::parse(&link).ok();
        let query: std::collections::HashMap<_, _> = url
            .as_ref()
            .map_or_else(std::collections::HashMap::new, |u| {
                u.query_pairs().into_owned().collect()
            });

        assert!(link.starts_with("https://app.example.com/cli/authorize?"));
        assert_eq!(query["kind"], "key");
        assert_eq!(query["scopes"], "scan:write keys:read");
        assert_eq!(query["expires"], "86400");
        assert_eq!(query["cap"], "500");
        assert_eq!(query["org"], "Acme & Co");
        assert_eq!(query["port"], "51234");
        assert_eq!(query["code_challenge"], pair.challenge);
        assert!(!link.contains(&pair.verifier));
        assert!(!query.contains_key("project"));
    }
}
