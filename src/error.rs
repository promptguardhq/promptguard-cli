use thiserror::Error;

#[derive(Debug)]
#[allow(dead_code)]
pub struct QuotaExceededInfo {
    pub message: String,
    pub code: String,
    pub current_plan: Option<String>,
    pub requests_used: Option<u64>,
    pub requests_limit: Option<u64>,
    pub upgrade_url: Option<String>,
}

// NOTE ON MESSAGE STYLE: the top-level handler in `main` prints the raw
// `Display` of these errors WITHOUT an extra "Error: " prefix (dropping it
// avoids doubled prefixes like "Error: Configuration error: …"). Each
// categorized variant therefore carries its own human-readable category as
// the prefix. `Io` is the deliberate exception: its callers already wrap the
// message with friendly context (e.g. "File not found: <path>"), so it renders
// the message verbatim with no "IO error:" prefix.
#[derive(Error, Debug)]
pub enum PromptGuardError {
    #[error("{0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Parse error: {0}")]
    Parse(String),

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("API error: {0}")]
    Api(String),

    /// The API refused the request in its error envelope. It reads as the
    /// `Api` error always did, and keeps the envelope's `code` for a caller
    /// that hands the refusal on intact: the MCP server's tool errors.
    #[error("API error: API error ({status}): {message}")]
    ApiRefused {
        status: String,
        code: String,
        message: String,
    },

    #[error("{}", .0.message)]
    QuotaExceeded(Box<QuotaExceededInfo>),

    #[error("Not initialized. Run 'promptguard init' first")]
    NotInitialized,

    // Canonical "no credentials" error, shared by every command that resolves
    // an API key to talk to the API (logs/events/scan/redact/…). One variant =
    // one code ("no_credentials") and one message that names BOTH remedies, so
    // sibling commands can never drift to different guidance.
    #[error("No API key found. Run 'promptguard login' or set PROMPTGUARD_API_KEY")]
    NoCredentials,

    #[error("Invalid API key format. Must start with 'pg_live_'")]
    InvalidApiKey,

    #[error("Authentication failed: {0}")]
    Auth(String),

    /// A key or sign-in was asked for and its User did not approve it: denied,
    /// timed out, or no code. Exit code 3, so a script can tell "no" from broken.
    #[error("Not approved: {0}")]
    ApprovalNotGiven(String),

    /// The approval link is out and nobody is at this terminal to wait
    /// (`--no-browser`). Holds the link. Exit code 4.
    #[error(
        "Waiting for approval. Open the link, approve, then run the command again with --code"
    )]
    ApprovalPending(String),

    // Sentinel: the command has ALREADY rendered a fully-formatted, actionable
    // error to the user. The top-level handler exits non-zero WITHOUT printing
    // anything further, so the message is not shown twice. Its Display is never
    // surfaced.
    #[error("error already reported")]
    AlreadyReported,

    #[error("{0}")]
    Custom(String),
}

impl PromptGuardError {
    /// Stable machine-readable error code for `--json` error output.
    ///
    /// Preserves the category distinction (io/config/api/…) that the
    /// human-facing `Display` may fold into free text, so scripts can branch
    /// on `.code` regardless of the message wording.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io(_) => "io",
            Self::Json(_) => "json",
            Self::Parse(_) => "parse",
            Self::Config(_) => "config",
            Self::Api(_) | Self::ApiRefused { .. } => "api",
            Self::QuotaExceeded(_) => "quota_exceeded",
            Self::NotInitialized => "not_initialized",
            Self::NoCredentials => "no_credentials",
            Self::InvalidApiKey => "invalid_api_key",
            Self::Auth(_) => "auth",
            Self::ApprovalNotGiven(_) => "approval_not_given",
            Self::ApprovalPending(_) => "approval_pending",
            Self::AlreadyReported => "already_reported",
            Self::Custom(_) => "error",
        }
    }
}

impl PromptGuardError {
    /// The process exit code this error ends with. Documented, so stable: 1 is
    /// an error, 3 an approval not given, 4 an approval still to be collected.
    /// (2 is a command's own answer: `scan` and `verify` use it.)
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::ApprovalNotGiven(_) => 3,
            Self::ApprovalPending(_) => 4,
            _ => 1,
        }
    }
}

pub type Result<T> = std::result::Result<T, PromptGuardError>;

#[cfg(test)]
mod tests {
    use super::PromptGuardError;

    /// The canonical missing-credentials variant carries ONE stable code and a
    /// message naming both remedies, so sibling commands cannot drift.
    #[test]
    fn no_credentials_code_and_message() {
        let err = PromptGuardError::NoCredentials;
        assert_eq!(err.code(), "no_credentials");
        let msg = err.to_string();
        assert!(msg.contains("promptguard login"), "got: {msg}");
        assert!(msg.contains("PROMPTGUARD_API_KEY"), "got: {msg}");
    }

    /// The "already reported" sentinel maps to its own code; the top-level
    /// handler branches on the variant (not the code) to stay silent.
    #[test]
    fn already_reported_has_stable_code() {
        assert_eq!(PromptGuardError::AlreadyReported.code(), "already_reported");
    }
}
