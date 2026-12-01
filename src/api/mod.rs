use crate::error::{ApiRefusal, ApprovalAsk, AuthFailure, PromptGuardError, Result};
use crate::output::Output;
use reqwest::blocking::Client;
use std::thread;
use std::time::Duration;

/// Maximum number of retry attempts for transient failures
const MAX_RETRIES: u32 = 3;

/// Base delay for exponential backoff (100ms)
const RETRY_BASE_DELAY_MS: u64 = 100;

/// Connection timeout in seconds
const CONNECT_TIMEOUT_SECS: u64 = 10;

/// Request timeout in seconds
const REQUEST_TIMEOUT_SECS: u64 = 30;

/// How often a request refused by a rate limit is sent again.
pub const MAX_RATE_LIMIT_RETRIES: u32 = 3;

/// The longest wait for a rate limit to clear. The API's windows are a minute.
const MAX_RATE_LIMIT_WAIT: Duration = Duration::from_secs(60);

/// How long to wait before retrying, when `error` is a rate limit that waiting
/// clears: what the API asked for, up to [`MAX_RATE_LIMIT_WAIT`]. `bot_detected`
/// is a 429 too, and the API asks callers not to retry it automatically.
pub fn rate_limit_wait(error: &PromptGuardError) -> Option<Duration> {
    match error {
        PromptGuardError::RateLimited(refusal)
            if refusal.api_code.as_deref() != Some("bot_detected") =>
        {
            Some(Duration::from_secs(refusal.retry_after.unwrap_or(1)).min(MAX_RATE_LIMIT_WAIT))
        },
        _ => None,
    }
}

/// Follow a redirect only where the key may go: the same host over the same
/// scheme and port, or that host over HTTPS. `reqwest` drops `Authorization`
/// when a redirect changes host, but `X-API-Key` would go along.
fn redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        let next = attempt.url();
        let trusted = attempt.previous().last().is_some_and(|from| {
            from.origin() == next.origin()
                || (from.host() == next.host() && next.scheme() == "https" && next.port().is_none())
        });
        if trusted && attempt.previous().len() < 10 {
            attempt.follow()
        } else {
            attempt.stop()
        }
    })
}

/// A URL under the API base: only [`PromptGuardClient::resolve`] makes one.
#[derive(Debug, Clone)]
pub struct ApiUrl(url::Url);

impl ApiUrl {
    /// The same URL with query parameter `name` set to `value`, replacing it.
    pub fn with_query(&self, name: &str, value: &str) -> Self {
        let kept: Vec<(String, String)> = self
            .0
            .query_pairs()
            .filter(|(n, _)| n != name)
            .map(|(n, v)| (n.into_owned(), v.into_owned()))
            .collect();
        let mut url = self.0.clone();
        url.query_pairs_mut()
            .clear()
            .extend_pairs(kept)
            .append_pair(name, value);
        Self(url)
    }
}

/// Headers a request carries beyond the key.
#[derive(Debug, Clone, Copy, Default)]
pub struct Extra<'a> {
    pub idempotency_key: Option<&'a str>,
    /// The approval a held write is sent again under.
    pub approval: Option<&'a str>,
}

/// An answer, whatever its status.
#[derive(Debug)]
pub struct ApiResponse {
    pub status: reqwest::StatusCode,
    pub headers: reqwest::header::HeaderMap,
    pub body: Vec<u8>,
}

impl ApiResponse {
    /// Seconds the API asks to be left alone for.
    pub fn retry_after(&self) -> Option<u64> {
        self.headers
            .get("retry-after")?
            .to_str()
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    /// This answer read as an error.
    pub fn refusal(&self) -> PromptGuardError {
        parse_refusal(
            self.status,
            &self.headers,
            &String::from_utf8_lossy(&self.body),
        )
    }
}

/// The host-level root of an API base URL: the base without its trailing
/// `/api/v1`, where root routes such as `/health` are served. A base without
/// that suffix (a proxy that mounts the API elsewhere) is returned as is.
fn api_root(base_url: &str) -> &str {
    let base = base_url.trim_end_matches('/');
    base.strip_suffix("/api/v1").unwrap_or(base)
}

/// Read an error response: its status, headers and body, whichever of the
/// API's shapes the body is in (the `{"error": {...}}` envelope, a refusal with
/// its fields at the top level, the `FastAPI` `detail`) or none of them.
fn parse_refusal(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
    body: &str,
) -> PromptGuardError {
    let parsed: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    let envelope = match parsed.get("error") {
        Some(error) if error.is_object() => error,
        _ => &parsed,
    };
    let text = |field: &str| {
        envelope
            .get(field)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
    };
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };

    let api_code = text("code");
    let error_type = text("type");
    let detail = parsed.get("detail");
    let message = text("message").or_else(|| detail?.as_str().map(str::to_string));
    let refusal = ApiRefusal {
        status: status.as_u16(),
        param: text("param").or_else(|| {
            envelope
                .get("details")
                .or(detail)
                .and_then(|details| details.get(0)?.get("loc")?.as_array())
                .and_then(|loc| param_path(loc))
        }),
        doc_url: text("doc_url"),
        request_id: header("x-request-id")
            .or_else(|| text("request_id"))
            .or_else(|| text("error_id")),
        // The header can also be an HTTP date, which the API never sends.
        retry_after: header("retry-after")
            .and_then(|v| v.trim().parse().ok())
            .or_else(|| envelope.get("retry_after")?.as_u64()),
        message: message.clone().unwrap_or_else(|| {
            if status.is_redirection() {
                "the API redirected to another host, where the API key is not sent".to_string()
            } else {
                body.to_string()
            }
        }),
        api_code,
    };

    // A key the server accepts, on a write it holds for approval: not `Auth`.
    if status == reqwest::StatusCode::FORBIDDEN {
        match refusal.api_code.as_deref() {
            Some("approval_required") => {
                return PromptGuardError::ApprovalRequired(Box::new(ApprovalAsk {
                    message: refusal.message.clone(),
                    id: text("approval_id").filter(|id| crate::write_approval::is_id(id)),
                    url: text("approval_url").map(|url| Output::plain(&url)),
                    expires_at: text("expires_at").map(|at| Output::plain(&at)),
                    refusal: Some(refusal),
                }))
            },
            Some("approval_invalid") => return PromptGuardError::ApiRefused(Box::new(refusal)),
            _ => {},
        }
    }
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        let mut failure = AuthFailure::from(refusal);
        if message.is_none() {
            failure.message = format!("API rejected the credentials ({status})");
        }
        return PromptGuardError::Auth(failure);
    }
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        let upgrade_url = text("upgrade_url");
        let spent = upgrade_url.is_some()
            || [error_type.as_deref(), refusal.api_code.as_deref()]
                .into_iter()
                .flatten()
                .any(|s| {
                    s.contains("quota")
                        || s.contains("spending_limit")
                        || s.contains("cap_exceeded")
                });
        let mut refusal = Box::new(refusal);
        if !spent {
            return PromptGuardError::RateLimited(refusal);
        }
        if let Some(url) = upgrade_url {
            refusal.message = format!("{}\n\nUpgrade your plan: {url}", refusal.message);
        }
        return PromptGuardError::QuotaExceeded(refusal);
    }
    PromptGuardError::ApiRefused(Box::new(refusal))
}

/// A validation error's `loc` as a dotted path, without the part of the
/// request it is in: `["body", "messages", 0]` is `messages.0`.
fn param_path(loc: &[serde_json::Value]) -> Option<String> {
    let mut parts: Vec<String> = loc
        .iter()
        .map(|part| {
            part.as_str()
                .map_or_else(|| part.to_string(), str::to_string)
        })
        .collect();
    if parts.len() > 1 && ["body", "query", "path", "header"].contains(&parts[0].as_str()) {
        parts.remove(0);
    }
    (!parts.is_empty()).then(|| parts.join("."))
}

/// `value` as one segment of an API path: percent-encoded, so it cannot name
/// another route, and refused where encoding cannot help (`.` and `..`).
pub fn path_segment(value: &str) -> Result<String> {
    if matches!(value, "" | "." | "..") {
        return Err(PromptGuardError::Custom(format!(
            "'{value}' is not a valid name for an API path"
        )));
    }
    Ok(value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                char::from(b).to_string()
            },
            _ => format!("%{b:02X}"),
        })
        .collect())
}

/// One request's outcome before any interpretation; see
/// [`PromptGuardClient::send_raw`].
#[derive(Debug)]
pub enum RawResponse {
    /// The API answered, with this status and body.
    Answered { status: u16, body: String },
    /// No answer: the connection failed, or the request timed out.
    NoAnswer(String),
}

pub struct PromptGuardClient {
    client: Client,
    base_url: String,
    api_key: String,
}

/// The CLI's HTTP client: bounded connects and requests.
fn http_client() -> Result<Client> {
    Client::builder()
        .connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS))
        .timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS))
        .redirect(redirect_policy())
        .build()
        .map_err(|e| PromptGuardError::Api(format!("Failed to build HTTP client: {e}")))
}

/// GET a route served at the host root that takes no API key.
pub fn get_public<T: serde::de::DeserializeOwned>(base_url: &str, path: &str) -> Result<T> {
    let url = format!("{}{path}", api_root(base_url));
    public_answer(http_client()?.get(&url))
}

/// POST to a route served at the host root that takes no API key. Never
/// retried: an approval code is spent by the first attempt to arrive.
pub fn post_public<T: serde::de::DeserializeOwned>(
    base_url: &str,
    path: &str,
    body: &serde_json::Value,
) -> Result<T> {
    let url = format!("{}{path}", api_root(base_url));
    public_answer(http_client()?.post(&url).json(body))
}

fn public_answer<T: serde::de::DeserializeOwned>(
    request: reqwest::blocking::RequestBuilder,
) -> Result<T> {
    let response = request
        .header(
            "User-Agent",
            format!("promptguard-cli/{}", env!("CARGO_PKG_VERSION")),
        )
        .send()
        .map_err(|e| PromptGuardError::Api(format!("Request failed: {e}")))?;
    let status = response.status();
    let headers = response.headers().clone();
    let text = response
        .text()
        .map_err(|e| PromptGuardError::Api(format!("Reading the response failed: {e}")))?;
    if status.is_success() {
        return serde_json::from_str(&text)
            .map_err(|e| PromptGuardError::Api(format!("Failed to parse response: {e}")));
    }
    // An answer the route itself did not give (a 404, a load balancer's 502)
    // reads as no answer: the caller may ask again.
    let enveloped = serde_json::from_str::<serde_json::Value>(&text)
        .is_ok_and(|body| body.pointer("/error/code").is_some());
    if status == reqwest::StatusCode::NOT_FOUND || !enveloped {
        return Err(PromptGuardError::Api(format!("API error ({status})")));
    }
    Err(match parse_refusal(status, &headers, &text) {
        // No key was sent, so a 401 or 403 is not about one.
        PromptGuardError::Auth(AuthFailure {
            refusal: Some(refusal),
            ..
        }) => PromptGuardError::ApiRefused(refusal),
        refused => refused,
    })
}

impl PromptGuardClient {
    pub fn new(api_key: String, base_url: Option<String>) -> Result<Self> {
        let client = http_client()?;

        let base_url = base_url.unwrap_or_else(|| "https://api.promptguard.co/api/v1".to_string());

        Ok(Self {
            client,
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key,
        })
    }

    /// Check if an error is retryable for an idempotent (GET) request
    /// (transient network issues, server errors).
    fn is_retryable_error(error: &reqwest::Error) -> bool {
        error.is_timeout() || error.is_connect() || error.is_request()
    }

    /// Check if an error is retryable for a mutating (POST/PUT) request.
    ///
    /// Only connection errors are safe: the request never reached the
    /// server. Timeouts and mid-request failures may have been processed
    /// server-side, so retrying delivers the mutation at-least-once
    /// (duplicated scans, redactions, red-team runs, ...).
    fn is_retryable_mutation_error(error: &reqwest::Error) -> bool {
        error.is_connect()
    }

    /// Check if an HTTP status code is retryable.
    /// 429 is NOT retried here; quota-exceeded responses are handled
    /// separately to avoid wasting attempts on a hard limit.
    fn is_retryable_status(status: reqwest::StatusCode) -> bool {
        status == reqwest::StatusCode::BAD_GATEWAY
            || status == reqwest::StatusCode::SERVICE_UNAVAILABLE
            || status == reqwest::StatusCode::GATEWAY_TIMEOUT
    }

    /// A request to `url` carrying the API key and the CLI's user agent.
    fn authenticated(
        &self,
        method: &reqwest::Method,
        url: &str,
    ) -> reqwest::blocking::RequestBuilder {
        self.client
            .request(method.clone(), url)
            .header("X-API-Key", &self.api_key)
            .header(
                "User-Agent",
                format!("promptguard-cli/{}", env!("CARGO_PKG_VERSION")),
            )
    }

    /// `path` under the API base, with `query` added to its own.
    ///
    /// The key goes with the request, so nothing in `path` may move it: a full
    /// or scheme-relative URL is refused, as is a path that climbs out of the
    /// base once the dot segments are resolved, encoded or not.
    pub fn resolve(&self, path: &str, query: &[(String, String)]) -> Result<ApiUrl> {
        let refuse = |why: &str| {
            PromptGuardError::Usage(format!(
                "PATH must be a path under the API base, such as /projects: {why}"
            ))
        };
        if path
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\\' | '#'))
        {
            return Err(refuse(
                "it has a space, backslash, '#' or control character",
            ));
        }
        if path.split('?').next().is_some_and(|p| p.contains("://")) {
            return Err(refuse(
                "a full URL is refused, so the API key stays with the API",
            ));
        }
        let path = path.strip_prefix('/').unwrap_or(path);
        let path = match path.strip_prefix("api/v1") {
            Some(rest) if rest.starts_with('/') => &rest[1..],
            _ => path,
        };
        if path.is_empty() || path.starts_with(['/', '?']) {
            return Err(refuse("it names no route"));
        }

        let invalid = |e: url::ParseError| PromptGuardError::Config(format!("Invalid URL: {e}"));
        let base = url::Url::parse(&format!("{}/", self.base_url)).map_err(invalid)?;
        let mut url = url::Url::parse(&format!("{base}{path}")).map_err(invalid)?;
        if url.origin() != base.origin()
            || url.username() != base.username()
            || !url.path().starts_with(base.path())
        {
            return Err(refuse("it leads outside the API"));
        }
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        Ok(ApiUrl(url))
    }

    /// Send `body` as is and return the answer, whatever its status. A GET is
    /// retried like any other command's; nothing else is, beyond a connection
    /// that never opened.
    pub fn exchange(
        &self,
        method: &reqwest::Method,
        url: &ApiUrl,
        body: Option<&[u8]>,
        extra: Extra<'_>,
        timeout: Duration,
    ) -> Result<ApiResponse> {
        let idempotent = *method == reqwest::Method::GET;
        let mut attempt = 0;
        loop {
            let mut request = self.authenticated(method, url.0.as_str()).timeout(timeout);
            if let Some(body) = body {
                request = request
                    .header("Content-Type", "application/json")
                    .body(body.to_vec());
            }
            if let Some(id) = extra.approval {
                request = request.header("PromptGuard-Approval", id);
            } else if let Some(key) = extra.idempotency_key {
                // Not beside an approval: the API replays what it answered a
                // key for 24 hours, and what it answered was the refusal. An
                // approval runs its request once by itself.
                request = request.header("Idempotency-Key", key);
            }
            let answer = request.send().and_then(|response| {
                let (status, headers) = (response.status(), response.headers().clone());
                let body = response.bytes()?.to_vec();
                Ok(ApiResponse {
                    status,
                    headers,
                    body,
                })
            });
            let retryable = match &answer {
                Ok(response) => idempotent && Self::is_retryable_status(response.status),
                Err(e) if idempotent => Self::is_retryable_error(e),
                Err(e) => Self::is_retryable_mutation_error(e),
            };
            if retryable && attempt < MAX_RETRIES {
                attempt += 1;
                thread::sleep(Duration::from_millis(
                    RETRY_BASE_DELAY_MS * (1 << (attempt - 1)),
                ));
                continue;
            }
            return answer.map_err(|e| PromptGuardError::Network(format!("Request failed: {e}")));
        }
    }

    /// Send one request and return what came back, uninterpreted.
    ///
    /// For a caller that must tell an outage apart from a refusal, which
    /// [`request`](Self::request) folds into one `PromptGuardError::Api`:
    /// `mcp-proxy` lets an outage follow its fail mode but must refuse a call
    /// when the key is rejected. Only connection failures are retried, as for
    /// any mutating request; nothing else is, so the caller's `timeout` bounds
    /// the wait.
    pub fn send_raw(
        &self,
        method: &reqwest::Method,
        endpoint: &str,
        body: Option<&serde_json::Value>,
        timeout: Duration,
    ) -> RawResponse {
        let url = format!("{}{}", self.base_url, endpoint);
        let mut attempt = 0;
        loop {
            let mut request = self.authenticated(method, &url).timeout(timeout);
            if let Some(body) = body {
                request = request.json(body);
            }
            match request.send() {
                Ok(response) => {
                    let status = response.status().as_u16();
                    return match response.text() {
                        Ok(body) => RawResponse::Answered { status, body },
                        Err(e) => {
                            RawResponse::NoAnswer(format!("reading the response failed: {e}"))
                        },
                    };
                },
                Err(e) if Self::is_retryable_mutation_error(&e) && attempt < MAX_RETRIES => {
                    attempt += 1;
                    thread::sleep(Duration::from_millis(
                        RETRY_BASE_DELAY_MS * (1 << (attempt - 1)),
                    ));
                },
                Err(e) => return RawResponse::NoAnswer(format!("request failed: {e}")),
            }
        }
    }

    #[allow(clippy::needless_pass_by_value)]
    fn request<T: serde::de::DeserializeOwned>(
        &self,
        method: &reqwest::Method,
        endpoint: &str,
        body: Option<serde_json::Value>,
    ) -> Result<T> {
        self.request_with_timeout(method, endpoint, body, None)
    }

    #[allow(clippy::needless_pass_by_value)]
    fn request_with_timeout<T: serde::de::DeserializeOwned>(
        &self,
        method: &reqwest::Method,
        endpoint: &str,
        body: Option<serde_json::Value>,
        timeout: Option<Duration>,
    ) -> Result<T> {
        let url = format!("{}{}", self.base_url, endpoint);
        let mut last_error: Option<PromptGuardError> = None;
        // Only GETs are idempotent in this API; mutating verbs get the
        // conservative retry policy (see is_retryable_mutation_error).
        let idempotent = *method == reqwest::Method::GET;

        for attempt in 0..=MAX_RETRIES {
            if attempt > 0 {
                // Exponential backoff: 100ms, 200ms, 400ms
                let delay_ms = RETRY_BASE_DELAY_MS * (1 << (attempt - 1));
                thread::sleep(Duration::from_millis(delay_ms));
            }

            let mut request = self.authenticated(method, &url);

            if let Some(ref body) = body {
                request = request.json(body);
            }

            if let Some(timeout) = timeout {
                request = request.timeout(timeout);
            }

            match request.send() {
                Ok(response) => {
                    let status = response.status();

                    if status.is_success() {
                        return response.json().map_err(|e| {
                            PromptGuardError::Api(format!("Failed to parse response: {e}"))
                        });
                    }

                    // Check if we should retry this status code. Retrying a
                    // status is only safe for idempotent requests: a 502/504
                    // response does not prove the upstream skipped the work.
                    if idempotent && Self::is_retryable_status(status) && attempt < MAX_RETRIES {
                        last_error = Some(PromptGuardError::Api(format!(
                            "Server returned {status}, retrying..."
                        )));
                        continue;
                    }

                    // Non-retryable error or out of retries. A 401/403 comes
                    // back as `Auth`, so callers like `login` can tell a
                    // rejected key apart from a network problem.
                    let headers = response.headers().clone();
                    let body = response
                        .text()
                        .unwrap_or_else(|_| "Unknown error".to_string());
                    return Err(parse_refusal(status, &headers, &body));
                },
                Err(e) => {
                    let retryable = if idempotent {
                        Self::is_retryable_error(&e)
                    } else {
                        Self::is_retryable_mutation_error(&e)
                    };
                    if retryable && attempt < MAX_RETRIES {
                        last_error = Some(PromptGuardError::Api(format!(
                            "Request failed: {e}, retrying..."
                        )));
                        continue;
                    }
                    return Err(PromptGuardError::Network(format!("Request failed: {e}")));
                },
            }
        }

        // All retries exhausted
        Err(last_error.unwrap_or_else(|| {
            PromptGuardError::Api("Request failed after all retries".to_string())
        }))
    }

    // Health Check

    /// Probe the API's `/health` route, which is served at the host root, not
    /// under the versioned API: `{base_url}/health` would ask for
    /// `/api/v1/health`, which does not exist, and report a reachable API as
    /// unreachable.
    pub fn health_check(&self) -> Result<()> {
        let url = format!("{}/health", api_root(&self.base_url));
        let response = self
            .authenticated(&reqwest::Method::GET, &url)
            .send()
            .map_err(|e| PromptGuardError::Network(format!("Request failed: {e}")))?;
        let status = response.status();
        if !status.is_success() {
            return Err(PromptGuardError::Api(format!(
                "GET {url} answered {}",
                status.as_u16()
            )));
        }
        Ok(())
    }

    /// Validate the configured API key against an *authenticated* endpoint.
    ///
    /// Unlike [`health_check`], which hits an unauthenticated reachability
    /// probe (`/health`) and therefore "succeeds" for any key, this calls the
    /// authenticated `GET /projects` endpoint. The backend rejects an invalid
    /// or deactivated key with 401/403, which `request` surfaces as
    /// [`PromptGuardError::Auth`], letting callers (e.g. `login`) distinguish
    /// a bad key from a transient network problem.
    ///
    /// `GET /projects` is chosen because it is a lightweight, side-effect-free
    /// read that every authenticated account can call; there is no dedicated
    /// `whoami`/`usage`/`account` endpoint in the API contract.
    pub fn validate_credentials(&self) -> Result<()> {
        // We only care whether the request is authorized, not the payload.
        let _: serde_json::Value = self.request(&reqwest::Method::GET, "/projects", None)?;

        Ok(())
    }

    pub fn get<T: serde::de::DeserializeOwned>(&self, endpoint: &str) -> Result<T> {
        self.request(&reqwest::Method::GET, endpoint, None)
    }

    pub fn post<T: serde::de::DeserializeOwned, B: serde::Serialize>(
        &self,
        endpoint: &str,
        body: &B,
    ) -> Result<T> {
        self.request(
            &reqwest::Method::POST,
            endpoint,
            Some(
                serde_json::to_value(body)
                    .map_err(|e| PromptGuardError::Api(format!("Failed to serialize body: {e}")))?,
            ),
        )
    }

    /// Whether the server refuses this key itself (401), as it does one that
    /// is disabled or deleted. A 403 is a key that works and may not ask.
    pub fn rejects_this_key(&self) -> bool {
        matches!(
            self.send_raw(
                &reqwest::Method::GET,
                "/api-keys/self",
                None,
                Duration::from_secs(REQUEST_TIMEOUT_SECS),
            ),
            RawResponse::Answered { status: 401, .. }
        )
    }

    /// DELETE, whose success has no body.
    pub fn delete(&self, endpoint: &str) -> Result<()> {
        let answer = self.exchange(
            &reqwest::Method::DELETE,
            &self.resolve(endpoint, &[])?,
            None,
            Extra::default(),
            Duration::from_secs(REQUEST_TIMEOUT_SECS),
        )?;
        if answer.status.is_success() {
            return Ok(());
        }
        Err(answer.refusal())
    }

    /// GET, keeping the answer's headers.
    pub fn read(&self, endpoint: &str) -> Result<ApiResponse> {
        self.write(&reqwest::Method::GET, endpoint, None, None)
    }

    /// Send `body` as JSON, under an approval when there is one, keeping the
    /// answer as it came.
    pub fn write(
        &self,
        method: &reqwest::Method,
        endpoint: &str,
        body: Option<&serde_json::Value>,
        approval: Option<&str>,
    ) -> Result<ApiResponse> {
        let body = body.map(serde_json::to_vec).transpose()?;
        let answer = self.exchange(
            method,
            &self.resolve(endpoint, &[])?,
            body.as_deref(),
            Extra {
                approval,
                ..Extra::default()
            },
            Duration::from_secs(REQUEST_TIMEOUT_SECS),
        )?;
        if answer.status.is_success() {
            return Ok(answer);
        }
        Err(answer.refusal())
    }
}
