use thiserror::Error;

/// What the API said when it refused a request, kept as it said it so `--json`
/// and the MCP server can hand it on. Every field but the message and status
/// is optional: an error that never reached the API's own handlers (a load
/// balancer's 502) carries none of them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApiRefusal {
    pub status: u16,
    pub message: String,
    /// The API's own `error.code`, e.g. `content_too_long`.
    pub api_code: Option<String>,
    /// The parameter at fault: `error.param`, or the first `details[].loc`.
    pub param: Option<String>,
    /// The error catalogue's entry for `api_code`.
    pub doc_url: Option<String>,
    /// `X-Request-ID`, or the body's `error_id`: what support asks for.
    pub request_id: Option<String>,
    /// Seconds to wait before retrying.
    pub retry_after: Option<u64>,
}

impl ApiRefusal {
    /// `422 Unprocessable Entity`, or the bare number for an unnamed status.
    fn status_line(&self) -> String {
        reqwest::StatusCode::from_u16(self.status)
            .map_or_else(|_| self.status.to_string(), |s| s.to_string())
    }

    /// Add the fields the API sent to a JSON error object, omitting the rest.
    pub fn add_to(&self, object: &mut serde_json::Map<String, serde_json::Value>) {
        object.insert("status".to_string(), self.status.into());
        for (name, value) in [
            ("api_code", &self.api_code),
            ("param", &self.param),
            ("doc_url", &self.doc_url),
            ("request_id", &self.request_id),
        ] {
            if let Some(value) = value {
                object.insert(name.to_string(), value.clone().into());
            }
        }
        if let Some(seconds) = self.retry_after {
            object.insert("retry_after".to_string(), seconds.into());
        }
    }
}

/// Why authentication failed. Reads and serializes as its message, whether the
/// CLI wrote it or the API did; `refusal` is what the API sent, when it
/// answered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthFailure {
    pub message: String,
    pub refusal: Option<Box<ApiRefusal>>,
}

impl std::fmt::Display for AuthFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl serde::Serialize for AuthFailure {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.message)
    }
}

impl From<String> for AuthFailure {
    fn from(message: String) -> Self {
        Self {
            message,
            refusal: None,
        }
    }
}

impl From<ApiRefusal> for AuthFailure {
    fn from(refusal: ApiRefusal) -> Self {
        Self {
            message: refusal.message.clone(),
            refusal: Some(Box::new(refusal)),
        }
    }
}

/// A write the server holds until its User approves it (platform ADR-0051).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApprovalAsk {
    pub message: String,
    /// What to send the same request again with.
    pub id: Option<String>,
    /// Where the User answers. From the server: shown, and opened only once
    /// checked.
    pub url: Option<String>,
    pub expires_at: Option<String>,
    /// The refusal itself, when this is one.
    pub refusal: Option<ApiRefusal>,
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

    /// The API did not answer: no connection, or a timeout. The same category
    /// as [`Api`](Self::Api), which it always was; told apart for the MCP
    /// server's errors.
    #[error("API error: {0}")]
    Network(String),

    /// The API answered with an error.
    #[error("API error: API error ({}): {}", .0.status_line(), .0.message)]
    ApiRefused(Box<ApiRefusal>),

    /// A 429 that clears by itself: a per-minute limit, not a spent quota.
    #[error("{}", .0.message)]
    RateLimited(Box<ApiRefusal>),

    /// A 429 that waiting a minute does not clear: a spent plan, spend cap or
    /// key cap.
    #[error("{}", .0.message)]
    QuotaExceeded(Box<ApiRefusal>),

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
    Auth(AuthFailure),

    /// The command line was wrong: a mistake clap reports, or one only the
    /// command can see.
    #[error("{0}")]
    Usage(String),

    /// A change was asked for with nobody there to confirm it.
    #[error("{0} needs a yes, and there is no terminal to ask. Re-run with --yes to confirm.")]
    ConfirmationRequired(String),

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

    /// The server wants its User's approval before it runs this write. Exit
    /// code 4: nothing failed, and the same request can be sent again.
    #[error("{}", .0.message)]
    ApprovalRequired(Box<ApprovalAsk>),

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
    /// on `.code` regardless of the message wording. It is a category of the
    /// CLI's own; the API's code is `api_code` in [`Self::to_json`].
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io(_) => "io",
            Self::Json(_) => "json",
            Self::Parse(_) => "parse",
            Self::Config(_) => "config",
            Self::Api(_) | Self::Network(_) | Self::ApiRefused(_) => "api",
            Self::RateLimited(_) => "rate_limited",
            Self::QuotaExceeded(_) => "quota_exceeded",
            Self::NotInitialized => "not_initialized",
            Self::NoCredentials => "no_credentials",
            Self::InvalidApiKey => "invalid_api_key",
            Self::Auth(_) => "auth",
            Self::Usage(_) => "usage",
            Self::ConfirmationRequired(_) => "confirmation_required",
            Self::ApprovalNotGiven(_) => "approval_not_given",
            Self::ApprovalPending(_) => "approval_pending",
            Self::ApprovalRequired(_) => "approval_required",
            Self::AlreadyReported => "already_reported",
            Self::Custom(_) => "error",
        }
    }

    /// The process exit code this error ends with. Documented, so stable: 1 is
    /// an error, 3 an approval not given, 4 an approval still to be collected,
    /// 64 (sysexits' `EX_USAGE`) a usage error. Never 2, which is a command's
    /// own answer: `scan` and `verify` use it.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::ApprovalNotGiven(_) => 3,
            Self::ApprovalPending(_) | Self::ApprovalRequired(_) => 4,
            Self::Usage(_) => 64,
            _ => 1,
        }
    }

    /// What the API sent, when the API is what refused.
    #[must_use]
    pub fn refusal(&self) -> Option<&ApiRefusal> {
        match self {
            Self::ApiRefused(refusal)
            | Self::RateLimited(refusal)
            | Self::QuotaExceeded(refusal) => Some(refusal),
            Self::Auth(failure) => failure.refusal.as_deref(),
            Self::ApprovalRequired(ask) => ask.refusal.as_ref(),
            _ => None,
        }
    }

    /// The `--json` error object: `error` and `code` always, and beside them
    /// whatever the API said (`api_code`, `status`, `param`, `doc_url`,
    /// `request_id`, `retry_after`), and where a held write is approved
    /// (`approval_id`, `approval_url`, `expires_at`).
    #[must_use]
    pub fn to_json(&self) -> serde_json::Map<String, serde_json::Value> {
        let mut object = serde_json::Map::new();
        object.insert("error".to_string(), self.to_string().into());
        object.insert("code".to_string(), self.code().into());
        if let Some(refusal) = self.refusal() {
            refusal.add_to(&mut object);
        }
        if let Self::ApprovalRequired(ask) = self {
            for (name, value) in [
                ("approval_id", &ask.id),
                ("approval_url", &ask.url),
                ("expires_at", &ask.expires_at),
            ] {
                if let Some(value) = value {
                    object.insert(name.to_string(), value.clone().into());
                }
            }
        }
        object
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
