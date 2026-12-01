//! Sending a risky write that its User must approve first (platform ADR-0051).
//!
//! The server refuses it with an approval to ask for; the User answers on a
//! dashboard page; the same request, naming the approval, then runs once.
//! Nothing here can approve anything: it can only show the link, read the
//! answer and send the request again. (`crate::approval` is the other kind: a
//! browser handing this machine a key.)

use crate::api::PromptGuardClient;
use crate::error::{ApprovalAsk, PromptGuardError, Result};
use crate::output::Output;
use crate::timestamp::Timestamp;
use serde::Deserialize;
use std::io::IsTerminal;
use std::time::{Duration, Instant};

/// What an approval is polled at when the server names no pace.
const DEFAULT_PACE: Duration = Duration::from_secs(2);
const MAX_PACE: Duration = Duration::from_secs(60);

/// The longest wait for an approval that says nothing of when it expires. The
/// server keeps one pending for 30 minutes.
const MAX_WAIT: Duration = Duration::from_mins(30);

/// Polls in a row that may fail before the wait does: an outage shorter than
/// this is not worth losing an approval over.
const MAX_FAILED_POLLS: u32 = 5;

/// Also read by `crate::approval`.
const NO_LAUNCH_ENV: &str = "PROMPTGUARD_NO_LAUNCH";

/// The flags of a command whose write the server may hold for approval.
#[allow(clippy::doc_markdown)]
#[derive(Debug, Clone, Default, clap::Args)]
pub struct WriteApproval {
    /// Send this change again under an approval its User has given: the
    /// approval_id of the earlier refusal
    #[arg(long, value_name = "ID", value_parser = parse_id)]
    pub approval: Option<String>,

    /// If the change needs approval, wait for it, then send the change again.
    /// Without this, such a change exits 4 at once. Nothing but the page's own
    /// button approves
    #[arg(long)]
    pub wait: bool,

    /// With --wait: give up after this many seconds (default: when the approval
    /// expires), leaving it to be approved and resumed with --approval
    #[arg(long, value_name = "SECONDS", requires = "wait",
          value_parser = clap::value_parser!(u64).range(1..))]
    pub timeout: Option<u64>,

    /// With --wait: print the link and do not open a browser. One is opened only
    /// when stdout is a terminal
    #[arg(long, requires = "wait")]
    pub no_browser: bool,
}

/// An approval's id goes in a header and a path, so it is held to a plain word.
pub fn parse_id(id: &str) -> std::result::Result<String, String> {
    if is_id(id) {
        Ok(id.to_string())
    } else {
        Err("an approval id is letters, digits, '-' and '_'".to_string())
    }
}

/// See [`parse_id`].
pub fn is_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// An approval as the server reports it.
#[derive(Debug, Deserialize)]
struct Report {
    status: String,
    approval_url: Option<String>,
    expires_at: Option<String>,
}

impl Report {
    /// What to say of an approval still waiting.
    fn ask(self, id: &str) -> ApprovalAsk {
        ApprovalAsk {
            message: "This change is still waiting for its approval".to_string(),
            id: Some(id.to_string()),
            url: self.approval_url.as_deref().map(Output::plain),
            expires_at: self.expires_at.as_deref().map(Output::plain),
            refusal: None,
        }
    }
}

/// The path an approval is read at.
pub fn path(id: &str) -> String {
    format!("/approvals/{id}")
}

impl WriteApproval {
    /// Whether any of the flags was given.
    pub fn is_given(&self) -> bool {
        self.approval.is_some() || self.wait
    }

    /// Send a write, under an approval if it needs one and has one. `send`
    /// makes the same request each time, with the approval it is given.
    pub fn run<T>(
        &self,
        client: &PromptGuardClient,
        mut send: impl FnMut(Option<&str>) -> Result<T>,
    ) -> Result<T> {
        if let Some(id) = &self.approval {
            if self.wait {
                self.wait_for(client, id, false)?;
            }
            return send(Some(id)).map_err(|e| explain(client, id, e));
        }
        match send(None) {
            Err(PromptGuardError::ApprovalRequired(ask)) if self.wait => match &ask.id {
                Some(id) => {
                    // Before the first poll: whatever becomes of the wait, the
                    // User can still approve.
                    if let Some(link) = &ask.url {
                        self.announce(id, link);
                    }
                    self.wait_for(client, id, ask.url.is_some())?;
                    send(Some(id)).map_err(|e| explain(client, id, e))
                },
                // Nothing to wait on.
                None => Err(PromptGuardError::ApprovalRequired(ask)),
            },
            result => result,
        }
    }

    /// Wait until the approval `id` is given.
    fn wait_for(&self, client: &PromptGuardClient, id: &str, mut announced: bool) -> Result<()> {
        let started = Instant::now();
        let limit = self.timeout.map(Duration::from_secs);
        let mut failed = 0;
        let left = || limit.map(|limit| limit.saturating_sub(started.elapsed()));
        let sleep = |pace: Duration| {
            std::thread::sleep(left().map_or(pace, |left| left.min(pace)));
        };
        loop {
            let (report, pace) = match read(client, id) {
                Ok(read) => read,
                Err(e)
                    if is_passing(&e)
                        && failed < MAX_FAILED_POLLS
                        && left().is_none_or(|left| !left.is_zero()) =>
                {
                    failed += 1;
                    sleep(crate::api::rate_limit_wait(&e).unwrap_or(DEFAULT_PACE));
                    continue;
                },
                Err(e) => return Err(e),
            };
            failed = 0;
            match report.status.as_str() {
                "approved" => return Ok(()),
                "pending" => {},
                "declined" => return Err(not_given("it was declined in the dashboard")),
                "expired" => return Err(not_given("nobody answered before it expired")),
                "cancelled" => return Err(not_given("the request for approval was cancelled")),
                "used" => {
                    return Err(PromptGuardError::Custom(format!(
                        "Approval {id} has already been used, so the change was not sent again"
                    )))
                },
                other => {
                    return Err(PromptGuardError::Api(format!(
                        "approval {id} is '{}', which this version does not know",
                        Output::plain(other)
                    )))
                },
            }
            if let Some(link) = report.approval_url.as_deref().filter(|_| !announced) {
                self.announce(id, link);
                announced = true;
            }
            let expired = match &report.expires_at {
                Some(at) => Timestamp::parse(at).is_ok_and(|at| Timestamp::now() >= at),
                None => started.elapsed() >= MAX_WAIT,
            };
            if expired {
                return Err(not_given("nobody answered before it expired"));
            }
            if left().is_some_and(|left| left.is_zero()) {
                return Err(PromptGuardError::ApprovalRequired(Box::new(report.ask(id))));
            }
            sleep(pace);
        }
    }

    /// Say where to approve, and open it if a person is watching.
    fn announce(&self, id: &str, link: &str) {
        eprintln!(
            "Waiting for your approval ({id}). Review this change and answer:\n\n  {}\n",
            Output::plain(link)
        );
        let watching = std::io::stdout().is_terminal()
            && !self.no_browser
            && std::env::var_os(NO_LAUNCH_ENV).is_none();
        if let Some(url) = openable(link).filter(|_| watching) {
            if open::that_detached(url.as_str()).is_err() {
                eprintln!("Could not open a browser. Open the link yourself.");
            }
        }
    }
}

/// Read the approval `id`, and how long to wait before reading it again.
fn read(client: &PromptGuardClient, id: &str) -> Result<(Report, Duration)> {
    let response = client.read(&path(id))?;
    let pace = response.retry_after().map_or(DEFAULT_PACE, |seconds| {
        Duration::from_secs(seconds).clamp(Duration::from_secs(1), MAX_PACE)
    });
    let report = serde_json::from_slice(&response.body)
        .map_err(|e| PromptGuardError::Api(format!("Failed to parse response: {e}")))?;
    Ok((report, pace))
}

/// Whether a failed read is worth another: no answer, a rate limit, or a server
/// error.
fn is_passing(error: &PromptGuardError) -> bool {
    match error {
        PromptGuardError::Network(_) | PromptGuardError::RateLimited(_) => true,
        PromptGuardError::ApiRefused(refusal) => refusal.status >= 500,
        _ => false,
    }
}

fn not_given(why: &str) -> PromptGuardError {
    PromptGuardError::ApprovalNotGiven(format!("{why}. Nothing was changed."))
}

/// A refusal to run under the approval `id`, with what became of it: the server
/// says only that it cannot be used.
fn explain(client: &PromptGuardClient, id: &str, error: PromptGuardError) -> PromptGuardError {
    let PromptGuardError::ApiRefused(mut refusal) = error else {
        return error;
    };
    if refusal.api_code.as_deref() == Some("approval_invalid") {
        if let Ok((report, _)) = read(client, id) {
            match report.status.as_str() {
                "declined" => return not_given("it was declined in the dashboard"),
                "pending" => {
                    return PromptGuardError::ApprovalRequired(Box::new(report.ask(id)));
                },
                // Right to use, so it is this request that does not match it.
                "approved" => {},
                status => {
                    refusal.message = format!(
                        "{} (the approval is {})",
                        refusal.message,
                        Output::plain(status)
                    );
                },
            }
        }
    }
    PromptGuardError::ApiRefused(refusal)
}

/// `link` as something safe to hand the system to open: HTTPS, or HTTP on this
/// machine, with no user name to disguise the host.
fn openable(link: &str) -> Option<url::Url> {
    let url = url::Url::parse(link).ok()?;
    let safe = match url.scheme() {
        "https" => url.host().is_some(),
        "http" => crate::config::is_loopback_host(&url),
        _ => false,
    };
    (safe && url.username().is_empty() && url.password().is_none()).then_some(url)
}

/// The command line that resumes the one in `args` under the approval `id`, for
/// a POSIX shell. A key given on it is replaced by the variable it belongs in,
/// since this is printed.
pub fn resume_command(args: impl Iterator<Item = String>, id: &str) -> String {
    let mut words = vec!["promptguard".to_string()];
    let mut rest = Vec::new();
    let mut args = args.peekable();
    while let Some(arg) = args.next() {
        let (flag, value) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(flag, value)| (flag, Some(value)));
        match flag {
            "--" => {
                rest.push(arg);
                rest.extend(args.by_ref().map(|a| quote(&a)));
            },
            "--wait" | "--no-browser" => {},
            "--approval" | "--timeout" => {
                if value.is_none() {
                    args.next();
                }
            },
            "--api-key" => {
                let value = value.map(str::to_string).or_else(|| args.next());
                words.push("--api-key".to_string());
                words.push(if value.as_deref() == Some("-") {
                    "-".to_string()
                } else {
                    "\"$PROMPTGUARD_API_KEY\"".to_string()
                });
            },
            _ => words.push(quote(&arg)),
        }
    }
    words.push("--approval".to_string());
    words.push(id.to_string());
    words.extend(rest);
    words.join(" ")
}

fn quote(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c));
    if plain {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::{openable, resume_command};

    #[test]
    fn only_https_or_this_machine_is_opened() {
        for link in [
            "https://app.example.com/approve/1",
            "http://127.0.0.1:3000/approve/1",
            "http://[::1]/a",
            "http://localhost/a",
        ] {
            assert!(openable(link).is_some(), "{link}");
        }
        for link in [
            "http://app.example.com/approve/1",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "vscode://x",
            "https://app.example.com@evil.example/",
            "https://u:p@evil.example/",
            "-a Calculator",
            "",
        ] {
            assert!(openable(link).is_none(), "{link}");
        }
    }

    #[test]
    fn a_resume_command_quotes_and_goes_before_a_double_dash() {
        let resume = |args: &[&str]| resume_command(args.iter().map(ToString::to_string), "a1");
        assert_eq!(
            resume(&["api", "PUT", "/x", "--data", "it's $HOME"]),
            "promptguard api PUT /x --data 'it'\\''s $HOME' --approval a1"
        );
        assert_eq!(
            resume(&[
                "api",
                "--approval=old",
                "DELETE",
                "--timeout",
                "5",
                "--",
                "/x y"
            ]),
            "promptguard api DELETE --approval a1 -- '/x y'"
        );
        assert_eq!(
            resume(&["policy", "apply", "--api-key", "-"]),
            "promptguard policy apply --api-key - --approval a1"
        );
    }
}
