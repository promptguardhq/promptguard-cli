//! Api Command - call any API route with the CLI's credentials
//!
//! For a route the CLI has no verb for, so an agent needs neither `curl` nor
//! the key in its shell. The key goes where [`resolve_session`] lets every
//! other command send it and nowhere else: PATH is relative to the API base,
//! and [`PromptGuardClient::resolve`] refuses one that names anything outside
//! it.

use crate::api::{ApiResponse, ApiUrl, Extra, PromptGuardClient};
use crate::auth::resolve_session;
use crate::error::{PromptGuardError, Result};
use crate::write_approval::WriteApproval;
use std::io::{Read, Write};
use std::time::Duration;

/// Longer than other commands': a route here may be one that calls a model.
const TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
#[value(rename_all = "UPPER")]
pub enum ApiMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl ApiMethod {
    fn http(self) -> reqwest::Method {
        match self {
            Self::Get => reqwest::Method::GET,
            Self::Post => reqwest::Method::POST,
            Self::Put => reqwest::Method::PUT,
            Self::Patch => reqwest::Method::PATCH,
            Self::Delete => reqwest::Method::DELETE,
        }
    }
}

/// Read a `--query` value.
pub fn parse_query(value: &str) -> std::result::Result<(String, String), String> {
    match value.split_once('=') {
        Some((name, value)) if !name.is_empty() => Ok((name.to_string(), value.to_string())),
        _ => Err("expected NAME=VALUE".to_string()),
    }
}

#[allow(clippy::doc_markdown)]
#[derive(Debug, clap::Args)]
pub struct ApiCommand {
    /// HTTP method
    #[arg(value_enum, ignore_case = true)]
    pub method: ApiMethod,

    /// Path relative to the API base, with or without a leading /api/v1. A full
    /// URL is refused: your key is only ever sent to the API
    pub path: String,

    /// Query parameter NAME=VALUE, percent-encoded for you (repeatable)
    #[arg(long, value_name = "NAME=VALUE", value_parser = parse_query)]
    pub query: Vec<(String, String)>,

    /// JSON request body: the JSON itself, @FILE, or - for stdin
    #[arg(long, value_name = "JSON|@FILE|-")]
    pub data: Option<String>,

    /// GET every page of a route that returns next_cursor and has_more, and
    /// print its items one per line (NDJSON). The last cursor goes to stderr
    #[arg(long, conflicts_with = "include")]
    pub paginate: bool,

    /// Idempotency-Key header, so a POST, PUT or PATCH can be sent again
    /// without being done twice. The API keeps the key and the response it
    /// gave, errors included, for 24 hours and answers any request to that path
    /// with it: use a new key for every distinct request, and none on a route
    /// whose response is a secret
    #[arg(long, value_name = "KEY")]
    pub idempotency_key: Option<String>,

    #[command(flatten)]
    pub approval: WriteApproval,

    /// Print the response status and headers before the body
    #[arg(short, long)]
    pub include: bool,

    /// On an HTTP error, print the API's error body to stdout as JSON
    #[arg(long)]
    pub json: bool,
}

impl ApiCommand {
    pub fn execute(&self) -> Result<()> {
        self.check_flags()?;
        let body = self.body()?;
        let (api_key, base_url) = resolve_session()?;
        let client = PromptGuardClient::new(api_key, Some(base_url))?;
        let url = client.resolve(&self.path, &self.query)?;

        if self.paginate {
            return self.print_pages(&client, url);
        }
        let response = self.approval.run(&client, |id| {
            let response = self.send(&client, &url, body.as_deref(), id)?;
            if response.status == reqwest::StatusCode::FORBIDDEN {
                let refusal = response.refusal();
                if is_about_approval(&refusal) {
                    return Err(refusal);
                }
            }
            Ok(response)
        })?;
        if self.include {
            print_head(&response);
        }
        self.checked(&response)?;
        write_stdout(&response.body);
        Ok(())
    }

    /// What clap cannot express: a flag that depends on the method.
    fn check_flags(&self) -> Result<()> {
        if self.paginate && self.method != ApiMethod::Get {
            return Err(PromptGuardError::Usage(
                "--paginate reads pages, so it goes with GET".to_string(),
            ));
        }
        if self.method == ApiMethod::Get && self.approval.is_given() {
            return Err(PromptGuardError::Usage(
                "--approval and --wait go with a request that changes something, not GET"
                    .to_string(),
            ));
        }
        if self.idempotency_key.is_some()
            && matches!(self.method, ApiMethod::Get | ApiMethod::Delete)
        {
            return Err(PromptGuardError::Usage(
                "--idempotency-key goes with POST, PUT or PATCH; the API ignores it on others"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// The request body, byte for byte as given.
    fn body(&self) -> Result<Option<Vec<u8>>> {
        let Some(data) = &self.data else {
            return Ok(None);
        };
        let body = if data == "-" {
            let mut bytes = Vec::new();
            std::io::stdin().read_to_end(&mut bytes)?;
            bytes
        } else if let Some(path) = data.strip_prefix('@') {
            super::read_file_friendly(path)?.into_bytes()
        } else {
            data.clone().into_bytes()
        };
        if let Err(e) = serde_json::from_slice::<serde::de::IgnoredAny>(&body) {
            return Err(PromptGuardError::Usage(format!("--data is not JSON: {e}")));
        }
        Ok(Some(body))
    }

    fn send(
        &self,
        client: &PromptGuardClient,
        url: &ApiUrl,
        body: Option<&[u8]>,
        approval: Option<&str>,
    ) -> Result<ApiResponse> {
        client.exchange(
            &self.method.http(),
            url,
            body,
            Extra {
                idempotency_key: self.idempotency_key.as_deref(),
                approval,
            },
            TIMEOUT,
        )
    }

    /// An HTTP error as this command reports it: the API's own body on stdout
    /// under `--json` (when it is JSON), else an error for `main` to print.
    fn checked(&self, response: &ApiResponse) -> Result<()> {
        if response.status.is_success() {
            return Ok(());
        }
        if self.json && serde_json::from_slice::<serde::de::IgnoredAny>(&response.body).is_ok() {
            write_stdout(&response.body);
            write_stdout(b"\n");
            return Err(PromptGuardError::AlreadyReported);
        }
        Err(response.refusal())
    }

    /// Follow `next_cursor` to the end, printing items as they arrive.
    fn print_pages(&self, client: &PromptGuardClient, mut url: ApiUrl) -> Result<()> {
        let mut items: usize = 0;
        let mut last_cursor: Option<String> = None;
        let outcome = loop {
            match self.page(client, &url) {
                Ok(page) => {
                    for item in &page.items {
                        write_stdout(format!("{item}\n").as_bytes());
                    }
                    items += page.items.len();
                    let moved = page.next_cursor != last_cursor;
                    if let Some(cursor) = page.next_cursor {
                        url = url.with_query("cursor", &cursor);
                        last_cursor = Some(cursor);
                        if page.has_more && moved {
                            continue;
                        }
                    }
                    break if page.has_more {
                        Err(PromptGuardError::Api(
                            "the API says there is another page but gave no new cursor to read it"
                                .to_string(),
                        ))
                    } else {
                        Ok(())
                    };
                },
                Err(e) => break Err(e),
            }
        };
        let place = last_cursor.map_or_else(String::new, |cursor| {
            format!(
                "; next_cursor: {}",
                crate::output::Output::printable(&cursor)
            )
        });
        eprintln!(
            "{items} {}{place}",
            super::pluralize(items, "item", "items")
        );
        outcome
    }

    /// One page, waiting out a rate limit.
    fn page(&self, client: &PromptGuardClient, url: &ApiUrl) -> Result<Page> {
        let mut attempt = 0;
        let response = loop {
            let response = self.send(client, url, None, None)?;
            if response.status == reqwest::StatusCode::TOO_MANY_REQUESTS
                && attempt < crate::api::MAX_RATE_LIMIT_RETRIES
            {
                if let Some(wait) = crate::api::rate_limit_wait(&response.refusal()) {
                    attempt += 1;
                    std::thread::sleep(wait);
                    continue;
                }
            }
            break response;
        };
        self.checked(&response)?;
        Page::read(&response.body).ok_or_else(|| {
            PromptGuardError::Custom(
                "This route is not paginated (no next_cursor and has_more beside one list of \
                 items). Run it without --paginate."
                    .to_string(),
            )
        })
    }
}

/// A page of an export route: one list of items beside `next_cursor` and
/// `has_more`.
struct Page {
    items: Vec<serde_json::Value>,
    next_cursor: Option<String>,
    has_more: bool,
}

impl Page {
    fn read(body: &[u8]) -> Option<Self> {
        let serde_json::Value::Object(page) = serde_json::from_slice(body).ok()? else {
            return None;
        };
        let has_more = page.get("has_more")?.as_bool()?;
        let next_cursor = match page.get("next_cursor")? {
            serde_json::Value::Null => None,
            cursor => Some(cursor.as_str()?.to_string()),
        };
        let mut lists = page.into_iter().filter_map(|(_, value)| match value {
            serde_json::Value::Array(items) => Some(items),
            _ => None,
        });
        let items = lists.next()?;
        // Two lists would leave it unclear which one the cursor pages.
        if lists.next().is_some() {
            return None;
        }
        Some(Self {
            items,
            next_cursor,
            has_more,
        })
    }
}

/// Whether a refusal is one the approval flow answers, so it is reported the
/// same way by every command rather than as this one reports an HTTP error.
fn is_about_approval(error: &PromptGuardError) -> bool {
    matches!(error, PromptGuardError::ApprovalRequired(_))
        || error.refusal().and_then(|r| r.api_code.as_deref()) == Some("approval_invalid")
}

fn print_head(response: &ApiResponse) {
    let mut head = format!("HTTP {}\n", response.status);
    for (name, value) in &response.headers {
        head.push_str(name.as_str());
        head.push_str(": ");
        head.push_str(&String::from_utf8_lossy(value.as_bytes()));
        head.push('\n');
    }
    head.push('\n');
    write_stdout(head.as_bytes());
}

/// Write to stdout without `println!`'s panic when the reader has gone, as
/// `| head` does.
fn write_stdout(bytes: &[u8]) {
    let mut stdout = std::io::stdout();
    let _ = stdout.write_all(bytes);
    let _ = stdout.flush();
}
