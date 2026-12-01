use crate::error::{ApiRefusal, AuthFailure, PromptGuardError, Result};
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
        message: message.clone().unwrap_or_else(|| body.to_string()),
        api_code,
    };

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

impl PromptGuardClient {
    pub fn new(api_key: String, base_url: Option<String>) -> Result<Self> {
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS))
            .timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS))
            .build()
            .map_err(|e| PromptGuardError::Api(format!("Failed to build HTTP client: {e}")))?;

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
                    return Err(PromptGuardError::Api(format!("Request failed: {e}")));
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
            .map_err(|e| PromptGuardError::Api(format!("Request failed: {e}")))?;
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

    pub fn put<T: serde::de::DeserializeOwned, B: serde::Serialize>(
        &self,
        endpoint: &str,
        body: &B,
    ) -> Result<T> {
        self.request(
            &reqwest::Method::PUT,
            endpoint,
            Some(
                serde_json::to_value(body)
                    .map_err(|e| PromptGuardError::Api(format!("Failed to serialize body: {e}")))?,
            ),
        )
    }
}
