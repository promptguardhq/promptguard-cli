//! An approval asked for by one run and collected by the next.
//!
//! `--no-browser` with nobody at the terminal cannot wait for a code to be
//! typed, so it leaves the verifier here, owner-only, and `--code` takes it.

use crate::error::{PromptGuardError, Result};
use crate::timestamp::Timestamp;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Longer than a code lives: approving is not instant.
const LIFETIME_SECS: i64 = 600;

#[derive(Debug, Serialize, Deserialize)]
pub struct Pending {
    pub kind: String,
    pub base_url: String,
    pub verifier: String,
    pub expires_at: String,
}

fn path(kind: &str) -> Result<PathBuf> {
    Ok(crate::auth::credentials_dir()?.join(format!("pending-{kind}.json")))
}

impl Pending {
    pub fn save(kind: &str, base_url: &str, verifier: &str) -> Result<()> {
        let pending = Self {
            kind: kind.to_string(),
            base_url: base_url.to_string(),
            verifier: verifier.to_string(),
            expires_at: Timestamp::now().plus_seconds(LIFETIME_SECS).to_rfc3339(),
        };
        crate::auth::ensure_credentials_dir()?;
        crate::config::write_private_file(&path(kind)?, &serde_json::to_string(&pending)?)
    }

    /// Take the request waiting for a code. Once: the file goes either way.
    pub fn take(kind: &str) -> Result<Self> {
        let none = || {
            PromptGuardError::ApprovalNotGiven(
                "No request is waiting for a code on this machine, or it lapsed. Run the \
                 command with --no-browser first."
                    .to_string(),
            )
        };
        let path = path(kind)?;
        let content = std::fs::read_to_string(&path).map_err(|_| none())?;
        let _ = std::fs::remove_file(&path);
        let pending: Self = serde_json::from_str(&content).map_err(|_| none())?;
        match Timestamp::parse(&pending.expires_at) {
            Ok(expires_at) if expires_at > Timestamp::now() => Ok(pending),
            _ => Err(none()),
        }
    }
}
