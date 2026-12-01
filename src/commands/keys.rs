//! `promptguard key create`, `list` and `delete`: API keys on the server.
//!
//! A key is made one of two ways. With a credential that holds `keys:write`,
//! which its User gave it on purpose, the API makes it. With any other, the
//! User approves it in the dashboard (`crate::approval`). Either way the secret
//! goes where the caller said before anything was asked for, and nowhere else.

use crate::api::PromptGuardClient;
use crate::approval::{self, Ask, Collect, Granted, GrantedKey};
use crate::auth::{resolve_api_key_with_source, resolve_session, CredentialSource};
use crate::error::{PromptGuardError, Result};
use crate::output::Output;
use crate::timestamp::Timestamp;
use serde::Deserialize;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// A key's lifetime unless the caller says otherwise.
const DEFAULT_EXPIRY: &str = "30d";
/// What app traffic needs, as a key made in the dashboard starts with.
const DEFAULT_SCOPES: [&str; 2] = ["scan:write", "proxy:write"];
const POLL: Duration = Duration::from_secs(2);

/// What `/api-keys/self` says of the credential in use.
#[derive(Debug, Clone, Deserialize)]
pub struct CallingKey {
    pub id: String,
    pub name: String,
    pub project_id: String,
    pub project_name: String,
    pub organization_id: String,
    pub organization_name: Option<String>,
    #[serde(default)]
    pub grants: Vec<Grant>,
    pub expires_at: Option<String>,
    pub created_via: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Grant {
    pub group: String,
    pub level: String,
}

impl CallingKey {
    /// Ask the server what this credential is. None when it may not ask
    /// (no `keys:read`) or the server is too old to say.
    pub fn of(client: &PromptGuardClient) -> Option<Self> {
        client.get("/api-keys/self").ok()
    }

    fn may_write_keys(&self) -> bool {
        self.grants
            .iter()
            .any(|g| g.group == "keys" && g.level == "write")
    }

    fn is_in(&self, organization: &str) -> bool {
        self.organization_id == organization
            || self
                .organization_name
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case(organization))
    }

    /// How long this key has left, short of it by a minute for the two clocks
    /// to differ in. None for one that never expires.
    fn seconds_left(&self) -> Option<u64> {
        let expires_at = Timestamp::parse(self.expires_at.as_deref()?).ok()?;
        let left = Timestamp::now().seconds_until(expires_at) - 60;
        Some(u64::try_from(left).unwrap_or(0).max(60))
    }

    #[must_use]
    pub fn scopes(&self) -> Vec<String> {
        self.grants
            .iter()
            .map(|g| format!("{}:{}", g.group, g.level))
            .collect()
    }
}

/// Where a new key's secret goes.
#[derive(Debug, Clone)]
pub enum Destination {
    File(PathBuf),
    EnvFile { path: PathBuf, name: String },
    Stdin(Vec<String>),
    Print,
}

impl Destination {
    /// The one the flags name. None of them, or two of them, is a refusal made
    /// before anything is asked for.
    pub fn from_flags(
        out: Option<String>,
        env_file: Option<String>,
        env_var: String,
        print: bool,
        command: Vec<String>,
    ) -> Result<Self> {
        let mut named = Vec::new();
        if let Some(path) = out {
            named.push(Self::File(PathBuf::from(path)));
        }
        if let Some(path) = env_file {
            named.push(Self::EnvFile {
                path: PathBuf::from(path),
                name: env_var,
            });
        }
        if print {
            named.push(Self::Print);
        }
        if !command.is_empty() {
            named.push(Self::Stdin(command));
        }
        match (named.pop(), named.is_empty()) {
            (Some(destination), true) => Ok(destination),
            _ => Err(PromptGuardError::Config(
                "Say where the new key goes, once: --out FILE, --env-file FILE, --print, or \
                 '-- COMMAND ...' to send it to a command's stdin"
                    .to_string(),
            )),
        }
    }

    /// Refuse now what would fail once there is a key to lose.
    fn check(&self) -> Result<()> {
        match self {
            Self::File(path) => {
                if path.exists() {
                    return Err(PromptGuardError::Config(format!(
                        "{} already exists. Choose another file",
                        path.display()
                    )));
                }
                parent_exists(path)
            },
            Self::EnvFile { path, name } => {
                crate::config::validate_env_file_path(&path.to_string_lossy())?;
                crate::config::validate_env_var_name(name)?;
                parent_exists(path)
            },
            Self::Stdin(command) => {
                // Where the key is going has to be a program; a typo found
                // after the approval costs the User another one.
                let program = command.first().map_or("", String::as_str);
                if program.is_empty() {
                    return Err(PromptGuardError::Config("No command to run".to_string()));
                }
                Ok(())
            },
            Self::Print => Ok(()),
        }
    }

    fn deliver(&self, key: &str) -> Result<()> {
        match self {
            Self::File(path) => {
                let mut options = std::fs::OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600);
                }
                let mut file = options.open(path)?;
                file.write_all(key.as_bytes())?;
                file.write_all(b"\n")?;
                Ok(())
            },
            Self::EnvFile { path, name } => {
                crate::env::EnvManager::add_or_update_key(path, name, key)
            },
            Self::Stdin(command) => send_to(command, key),
            Self::Print => {
                // Not println!, which panics on a closed pipe with a key in hand.
                let mut stdout = std::io::stdout();
                writeln!(stdout, "{key}")?;
                stdout.flush()?;
                Ok(())
            },
        }
    }

    fn label(&self) -> String {
        match self {
            Self::File(path) => path.display().to_string(),
            Self::EnvFile { path, name } => format!("{name} in {}", path.display()),
            Self::Stdin(command) => {
                format!(
                    "stdin of {}",
                    command.first().map_or("the command", String::as_str)
                )
            },
            Self::Print => "stdout".to_string(),
        }
    }
}

fn parent_exists(path: &Path) -> Result<()> {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() && !parent.is_dir() => Err(
            PromptGuardError::Config(format!("{} is not a directory", parent.display())),
        ),
        _ => Ok(()),
    }
}

/// Run `command` with the key on its stdin: no shell, no newline after it (a
/// secret store keeps every byte), and its output on stderr so that `--json`
/// stays the only thing on stdout.
fn send_to(command: &[String], key: &str) -> Result<()> {
    let Some((program, args)) = command.split_first() else {
        return Err(PromptGuardError::Config("No command to run".to_string()));
    };
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| PromptGuardError::Custom(format!("Could not run {program}: {e}")))?;
    let written = child
        .stdin
        .take()
        .map_or(Ok(()), |mut stdin| stdin.write_all(key.as_bytes()));
    let output = child.wait_with_output()?;
    std::io::stderr().write_all(&output.stdout)?;
    if !output.status.success() {
        return Err(PromptGuardError::Custom(format!(
            "{program} failed ({})",
            output.status
        )));
    }
    written.map_err(|e| PromptGuardError::Custom(format!("{program} did not read the key: {e}")))
}

/// Whether a key with these scopes can make keys, in either vocabulary the API
/// takes (its `makes_keys`, and full access).
fn makes_keys(scopes: &[String]) -> bool {
    const EITHER_WAY: [&str; 5] = ["keys:write", "manage", "write", "admin", "*"];
    scopes
        .iter()
        .any(|scope| EITHER_WAY.contains(&scope.as_str()))
}

/// A limit in seconds, as a person reads it.
fn days(seconds: u64) -> String {
    match (seconds % 86_400, seconds / 86_400) {
        (0, 1) => "1 day".to_string(),
        (0, days) => format!("{days} days"),
        _ => format!("{} minutes", seconds / 60),
    }
}

/// A limit in seconds, as `--expires` takes it.
fn expiry_flag(seconds: u64) -> String {
    if seconds.is_multiple_of(86_400) {
        format!("{}d", seconds / 86_400)
    } else {
        format!("{}m", seconds / 60)
    }
}

/// `1h`, `90m`, `7d` as seconds; `never` as None.
pub fn parse_expiry(raw: &str) -> Result<Option<u64>> {
    if raw == "never" {
        return Ok(None);
    }
    let bad = || {
        PromptGuardError::Config(format!(
            "Invalid --expires '{raw}': use minutes, hours or days (90m, 1h, 7d) or 'never'"
        ))
    };
    let unit = match raw.chars().last() {
        Some('m') => 60,
        Some('h') => 3600,
        Some('d') => 86_400,
        _ => return Err(bad()),
    };
    let count: u64 = raw[..raw.len() - 1].parse().map_err(|_| bad())?;
    match count.checked_mul(unit) {
        Some(seconds) if seconds > 0 && i64::try_from(seconds).is_ok() => Ok(Some(seconds)),
        _ => Err(bad()),
    }
}

pub struct KeyCreateCommand {
    pub name: Option<String>,
    pub organization: Option<String>,
    pub project: Option<String>,
    pub scopes: Vec<String>,
    pub expires: Option<String>,
    pub monthly_cap: Option<u64>,
    pub base_url: Option<String>,
    pub destination: Destination,
    pub collect: Collect,
    pub json: bool,
}

impl KeyCreateCommand {
    pub fn execute(&self) -> Result<()> {
        self.destination.check()?;
        let asked = parse_expiry(self.expires.as_deref().unwrap_or(DEFAULT_EXPIRY))?;
        let name = match (&self.name, &self.collect.code) {
            (Some(name), _) => name.clone(),
            (None, Some(_)) => String::new(),
            (None, None) => {
                return Err(PromptGuardError::Config(
                    "Name the key with --name".to_string(),
                ))
            },
        };

        if let Some((client, calling)) = self.minting_credential() {
            let (_, base_url) = resolve_session()?;
            let asked = self.within_the_callers(&calling, asked);
            let expires = self.held_to_the_limit(&base_url, asked, calling.seconds_left())?;
            let key = self.mint(&client, &calling, &name, expires)?;
            return self.hand_over(&key, || {
                client.delete(&format!("/api-keys/{}", key.id)).is_ok()
            });
        }

        let base_url = approval::sign_in_base_url(self.base_url.as_deref())?;
        let expires = if self.collect.code.is_some() {
            asked
        } else {
            self.held_to_the_limit(&base_url, asked, None)?
        };
        let granted = approval::request(
            &base_url,
            &Ask {
                kind: "key",
                name,
                scopes: self.wanted_scopes(),
                expires: Some(expires.map_or_else(|| "never".to_string(), |s| s.to_string())),
                monthly_cap: self.monthly_cap,
                organization: self.organization.clone(),
                project: self.project.clone(),
            },
            &self.collect,
        )?;
        let Granted { key, .. } = &granted;
        self.hand_over(key, || granted.take_back())
    }

    /// The default expiry, ended no later than the key making this one, whose
    /// children may not outlive it. An expiry that was named is sent as named,
    /// for the API to refuse.
    fn within_the_callers(&self, calling: &CallingKey, asked: Option<u64>) -> Option<u64> {
        match (asked, calling.seconds_left()) {
            (Some(seconds), Some(left)) if self.expires.is_none() => Some(seconds.min(left)),
            _ => asked,
        }
    }

    /// A key that can make keys ends within the server's limit, whichever way it
    /// is made. The server refuses one a User approves past it; one made with a
    /// key from the dashboard it cannot tell from any other caller's, so there
    /// this is what holds it.
    fn held_to_the_limit(
        &self,
        base_url: &str,
        asked: Option<u64>,
        callers: Option<u64>,
    ) -> Result<Option<u64>> {
        if !makes_keys(&self.wanted_scopes()) {
            return Ok(asked);
        }
        let limit = approval::minting_key_limit(base_url)?;
        if self.expires.is_none() {
            return Ok(Some(asked.map_or(limit, |seconds| seconds.min(limit))));
        }
        match asked {
            Some(seconds) if seconds <= limit => Ok(asked),
            _ => Err(PromptGuardError::Config(format!(
                "A key that can create other keys must expire within {}. Use --expires {}",
                days(limit),
                expiry_flag(callers.map_or(limit, |left| left.min(limit)))
            ))),
        }
    }

    fn wanted_scopes(&self) -> Vec<String> {
        if self.scopes.is_empty() {
            DEFAULT_SCOPES.map(str::to_string).to_vec()
        } else {
            self.scopes.clone()
        }
    }

    /// The credential in use, if it may make keys where this one is wanted.
    /// Everything else is asked of the User.
    fn minting_credential(&self) -> Option<(PromptGuardClient, CallingKey)> {
        if self.collect.no_browser || self.collect.code.is_some() || self.base_url.is_some() {
            return None;
        }
        // Never a key the repo config supplies. A cloned codebase could carry
        // its author's, and the key made would be in their Organization.
        let (_, source) = resolve_api_key_with_source().ok()?;
        if source == CredentialSource::ProjectConfig {
            return None;
        }
        let (api_key, base_url) = resolve_session().ok()?;
        let client = PromptGuardClient::new(api_key, Some(base_url)).ok()?;
        let calling = CallingKey::of(&client)?;
        let here = self
            .organization
            .as_deref()
            .is_none_or(|organization| calling.is_in(organization));
        (calling.may_write_keys() && here).then_some((client, calling))
    }

    fn mint(
        &self,
        client: &PromptGuardClient,
        calling: &CallingKey,
        name: &str,
        expires: Option<u64>,
    ) -> Result<GrantedKey> {
        let expires_at = expires.map(|seconds| {
            Timestamp::now()
                .plus_seconds(i64::try_from(seconds).unwrap_or(i64::MAX))
                .to_rfc3339()
        });
        client.post(
            "/api-keys",
            &serde_json::json!({
                "name": name,
                "project_id": self.project_id(client, calling)?,
                "permissions": self.wanted_scopes(),
                "expires_at": expires_at,
                "monthly_request_cap": self.monthly_cap,
            }),
        )
    }

    /// The project named, by id or name. With none named, the calling key's,
    /// unless there is more than one to have meant.
    fn project_id(&self, client: &PromptGuardClient, calling: &CallingKey) -> Result<String> {
        let projects: Vec<Project> = match client.get("/projects") {
            Ok(projects) => projects,
            // Without `projects:read` nothing can be looked up: an id is taken
            // as one, and a key that cannot list is not offered a guess.
            Err(_) => {
                return Ok(self
                    .project
                    .clone()
                    .unwrap_or_else(|| calling.project_id.clone()))
            },
        };
        let listed = || {
            projects
                .iter()
                .map(|p| format!("{} ({})", p.name, p.id))
                .collect::<Vec<_>>()
                .join(", ")
        };
        match &self.project {
            Some(named) => {
                let mut matches = projects
                    .iter()
                    .filter(|p| &p.id == named || p.name.eq_ignore_ascii_case(named));
                match (matches.next(), matches.next()) {
                    (Some(project), None) => Ok(project.id.clone()),
                    _ => Err(PromptGuardError::Config(format!(
                        "--project '{named}' is not one project. Yours are: {}",
                        listed()
                    ))),
                }
            },
            None if projects.len() > 1 => Err(PromptGuardError::Config(format!(
                "You have more than one project. Say which with --project: {}",
                listed()
            ))),
            None => Ok(calling.project_id.clone()),
        }
    }

    /// Put the key where it was going, or give it up.
    fn hand_over(&self, key: &GrantedKey, take_back: impl Fn() -> bool) -> Result<()> {
        if let Err(e) = self.destination.deliver(&key.key) {
            let fate = if take_back() {
                "The key was disabled"
            } else {
                "The key could NOT be disabled: revoke it on the API Keys page"
            };
            return Err(PromptGuardError::Custom(format!(
                "{e}. {fate} ({}, {}).",
                key.name, key.prefix
            )));
        }
        let to = self.destination.label();
        if self.json {
            let mut described = key.describe();
            described["destination"] = serde_json::Value::String(to);
            // With --print the key is the first line and this the rest, which
            // is what was asked for.
            println!("{}", serde_json::to_string_pretty(&described)?);
            return Ok(());
        }
        eprintln!("Created {} ({})", key.name, key.prefix);
        eprintln!("  Organization: {}", key.organization_label());
        eprintln!("  Project:      {}", key.project_label());
        eprintln!("  Scopes:       {}", key.permissions.join(", "));
        eprintln!(
            "  Expires:      {}",
            key.expires_at.as_deref().unwrap_or("never")
        );
        eprintln!("  Written to:   {to}");
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
struct Project {
    id: String,
    name: String,
}

#[derive(Debug, Deserialize)]
struct ListedKey {
    id: String,
    name: String,
    prefix: String,
    project_id: Option<String>,
    project_name: Option<String>,
    is_active: bool,
    last_used_at: Option<String>,
    expires_at: Option<String>,
    created_via: Option<String>,
    #[serde(default)]
    grants: Vec<Grant>,
}

pub struct KeyListCommand {
    pub json: bool,
}

impl KeyListCommand {
    pub fn execute(&self) -> Result<()> {
        let (api_key, base_url) = resolve_session()?;
        let client = PromptGuardClient::new(api_key, Some(base_url))?;
        let keys: serde_json::Value = client.get("/api-keys")?;
        let calling = CallingKey::of(&client);
        if self.json {
            let organization = calling.as_ref().map(
                |c| serde_json::json!({ "id": c.organization_id, "name": c.organization_name }),
            );
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &serde_json::json!({ "organization": organization, "keys": keys })
                )?
            );
            return Ok(());
        }
        let keys: Vec<ListedKey> = serde_json::from_value(keys)?;
        if let Some(calling) = &calling {
            Output::header(&format!(
                "API keys in {} ({})",
                calling
                    .organization_name
                    .as_deref()
                    .unwrap_or("this organization"),
                calling.organization_id
            ));
        } else {
            Output::header("API keys");
        }
        if keys.is_empty() {
            Output::info("No API keys. Make one with 'promptguard key create'.");
        }
        for key in keys {
            let mut facts = vec![
                key.project_name.or(key.project_id).unwrap_or_default(),
                key.grants
                    .iter()
                    .map(|g| format!("{}:{}", g.group, g.level))
                    .collect::<Vec<_>>()
                    .join(" "),
            ];
            if key.created_via.as_deref() == Some("cli_sign_in") {
                facts.push("CLI sign-in".to_string());
            }
            if !key.is_active {
                facts.push("disabled".to_string());
            }
            facts.push(
                key.expires_at
                    .map_or_else(|| "never expires".to_string(), |at| format!("expires {at}")),
            );
            facts.push(
                key.last_used_at
                    .map_or_else(|| "never used".to_string(), |at| format!("last used {at}")),
            );
            facts.retain(|fact| !fact.is_empty());
            Output::step(&format!("{} [{}] {}", key.name, key.prefix, key.id));
            println!("      {}", facts.join(", "));
        }
        Ok(())
    }
}

pub struct KeyDeleteCommand {
    /// An id, a prefix, or a name only one key has.
    pub key: String,
    pub yes: bool,
    pub timeout_secs: u64,
    pub json: bool,
}

impl KeyDeleteCommand {
    pub fn execute(&self) -> Result<()> {
        let (api_key, base_url) = resolve_session()?;
        let client = PromptGuardClient::new(api_key, Some(base_url))?;
        let key = self.find(&client)?;
        let calling = CallingKey::of(&client);
        let direct = calling.as_ref().is_some_and(CallingKey::may_write_keys);

        if direct {
            if !self.yes {
                if !std::io::stdin().is_terminal() {
                    return Err(PromptGuardError::Config(
                        "Deleting a key cannot be undone. Pass --yes to do it without asking"
                            .to_string(),
                    ));
                }
                if !Output::confirm(&format!("Delete {} ({})?", key.name, key.prefix), false)? {
                    return Err(PromptGuardError::ApprovalNotGiven(
                        "The key was kept.".to_string(),
                    ));
                }
            }
            client.delete(&format!("/api-keys/{}", key.id))?;
        } else {
            self.in_the_dashboard(&client, calling.as_ref(), &key)?;
        }
        if self.json {
            println!(
                "{}",
                serde_json::json!({ "status": "deleted", "id": key.id, "name": key.name })
            );
        } else {
            Output::success(&format!("Deleted {} ({})", key.name, key.prefix));
        }
        Ok(())
    }

    fn find(&self, client: &PromptGuardClient) -> Result<ListedKey> {
        let keys: Vec<ListedKey> = client.get("/api-keys")?;
        let mut matches = keys
            .into_iter()
            .filter(|k| k.id == self.key || k.prefix == self.key || k.name == self.key);
        match (matches.next(), matches.next()) {
            (Some(key), None) => Ok(key),
            (None, _) => Err(PromptGuardError::Config(format!(
                "No key here is '{}'. See 'promptguard key list'",
                self.key
            ))),
            (Some(_), Some(_)) => Err(PromptGuardError::Config(format!(
                "More than one key is named '{}'. Use its id or prefix",
                self.key
            ))),
        }
    }

    /// Open the key on the API Keys page, and wait for its User to revoke it.
    fn in_the_dashboard(
        &self,
        client: &PromptGuardClient,
        calling: Option<&CallingKey>,
        key: &ListedKey,
    ) -> Result<()> {
        // The server's own dashboard, and never one a repo config chose.
        let mut link = format!(
            "{}/dashboard/api-keys?revoke={}",
            approval::dashboard_url(&approval::sign_in_base_url(None)?)?,
            key.id
        );
        if let Some(calling) = calling {
            link.push_str("&org=");
            link.push_str(&calling.organization_id);
        }
        eprintln!("Revoke {} in your browser:\n\n  {link}\n", key.name);
        if std::env::var_os("PROMPTGUARD_NO_LAUNCH").is_none() {
            let _ = open::that_detached(&link);
        }
        let deadline = Instant::now()
            + Duration::from_secs(self.timeout_secs.clamp(1, approval::MAX_WAIT_SECS));
        loop {
            match client.get::<Vec<ListedKey>>("/api-keys") {
                Ok(keys) if keys.iter().any(|k| k.id == key.id) => {},
                Ok(_) => return Ok(()),
                // The key in use was the one to delete, and it is gone.
                Err(PromptGuardError::Auth(_))
                    if calling.is_some_and(|c| c.id == key.id) && client.rejects_this_key() =>
                {
                    return Ok(())
                },
                Err(e) => return Err(e),
            }
            if Instant::now() >= deadline {
                return Err(PromptGuardError::ApprovalNotGiven(format!(
                    "{} was not revoked in the dashboard.",
                    key.name
                )));
            }
            std::thread::sleep(POLL);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_expiry;

    #[test]
    fn expiries() {
        assert_eq!(parse_expiry("never").ok(), Some(None));
        assert_eq!(parse_expiry("90m").ok(), Some(Some(5400)));
        assert_eq!(parse_expiry("1h").ok(), Some(Some(3600)));
        assert_eq!(parse_expiry("7d").ok(), Some(Some(604_800)));
        for bad in [
            "",
            "d",
            "0h",
            "-1d",
            "1.5h",
            "1w",
            "7",
            "1\u{e9}",
            "99999999999999999999d",
        ] {
            assert!(parse_expiry(bad).is_err(), "{bad:?}");
        }
    }
}
