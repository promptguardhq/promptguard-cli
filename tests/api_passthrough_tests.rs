#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! `promptguard api METHOD PATH`: any API route, with the CLI's credentials
//! and its rules about where a key may be sent.

#[path = "support/mock_api.rs"]
mod mock_api;

use mock_api::{command, signed_in, stderr, stdout, stdout_json, with_stdin, MockApi, Reply};
use promptguard::config::{ConfigManager, PromptGuardConfig};
use serde_json::{json, Value};
use std::fs;
use std::process::Output;
use tempfile::TempDir;

fn run(api: &MockApi, args: &[&str]) -> Output {
    let home = TempDir::new().unwrap();
    signed_in(api, home.path(), &[&["api"], args].concat())
        .output()
        .unwrap()
}

#[test]
fn a_get_prints_the_body_unmodified_and_sends_the_key() {
    const BODY: &str = "{ \"z\": 1,\n  \"a\": 1.50, \"ü\": \"x\"}";
    let api = MockApi::start(|_| Reply::raw(200, BODY));
    for path in [
        "/usage/stats",
        "usage/stats",
        "/api/v1/usage/stats",
        "api/v1/usage/stats",
    ] {
        let out = run(&api, &["GET", path]);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        assert_eq!(stdout(&out), BODY, "{path}");
    }
    for request in api.requests() {
        assert_eq!(request.target, "/api/v1/usage/stats");
        assert_eq!(request.method, "GET");
        assert_eq!(request.headers["x-api-key"], mock_api::FAKE_KEY);
    }
}

#[test]
fn queries_are_encoded_and_added_to_the_paths_own() {
    let api = MockApi::start(|_| Reply::raw(200, "{}"));
    let out = run(
        &api,
        &[
            "get",
            "/alerts?limit=5",
            "--query",
            "since=2026-01-01T00:00:00+00:00",
            "--query",
            "q=a&b=c",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        api.requests()[0].target,
        "/api/v1/alerts?limit=5&since=2026-01-01T00%3A00%3A00%2B00%3A00&q=a%26b%3Dc"
    );
}

#[test]
fn data_comes_from_the_argument_a_file_or_stdin_and_is_sent_as_written() {
    const DATA: &str = "{\"content\": \"hi\",  \"n\": 1.0}";
    let api = MockApi::start(|_| Reply::raw(201, "{}"));
    let home = TempDir::new().unwrap();
    fs::write(home.path().join("body.json"), DATA).unwrap();
    for (method, data) in [("POST", DATA), ("PUT", "@body.json"), ("PATCH", "-")] {
        let out = with_stdin(
            signed_in(
                &api,
                home.path(),
                &[
                    "api",
                    method,
                    "/x",
                    "--data",
                    data,
                    "--idempotency-key",
                    "k1",
                ],
            ),
            DATA.as_bytes(),
        );
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    }
    let requests = api.requests();
    assert_eq!(
        requests
            .iter()
            .map(|r| r.method.as_str())
            .collect::<Vec<_>>(),
        ["POST", "PUT", "PATCH"]
    );
    for request in requests {
        assert_eq!(request.body, DATA);
        assert_eq!(request.headers["content-type"], "application/json");
        assert_eq!(request.headers["idempotency-key"], "k1");
    }
}

#[test]
fn data_that_is_not_json_and_misused_flags_are_usage_errors() {
    let api = MockApi::start(|_| Reply::raw(200, "{}"));
    for args in [
        &["POST", "/x", "--data", "{nope"][..],
        &["GET", "/x", "--idempotency-key", "k"],
        &["DELETE", "/x", "--idempotency-key", "k"],
        &["POST", "/x", "--paginate"],
        &["GET", "/x", "--query", "novalue"],
        &["TRACE", "/x"],
    ] {
        let out = run(&api, args);
        assert_eq!(out.status.code(), Some(64), "{args:?}: {}", stderr(&out));
    }
    assert!(api.requests().is_empty());
}

#[test]
fn a_204_is_a_success_with_no_output() {
    let api = MockApi::start(|_| Reply::raw(204, ""));
    let out = run(&api, &["DELETE", "/api-keys/key_1"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(stdout(&out), "");
}

#[test]
fn include_prints_the_status_and_headers_first() {
    let api = MockApi::start(|_| Reply::raw(200, "{\"a\":1}").header("X-Request-ID", "r1"));
    let out = run(&api, &["GET", "/x", "-i"]);
    let text = stdout(&out);
    let (head, body) = text.split_once("\n\n").unwrap();
    assert!(head.starts_with("HTTP 200"), "{head}");
    assert!(head.contains("x-request-id: r1"), "{head}");
    assert_eq!(body, "{\"a\":1}");
}

#[test]
fn an_http_error_is_the_apis_body_in_json_mode_and_a_message_otherwise() {
    let body =
        json!({"error": {"message": "Project not found", "code": "HTTP_ERROR", "extra": [1]}});
    let sent = body.to_string();
    let api = MockApi::start(move |_| Reply::json(404, &body).header("X-Request-ID", "r1"));
    let out = run(&api, &["GET", "/projects/x", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout(&out).trim_end(), sent);

    let out = run(&api, &["GET", "/projects/x"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout(&out), "");
    assert!(
        stderr(&out).contains("Project not found"),
        "{}",
        stderr(&out)
    );
    assert!(stderr(&out).contains("Request ID: r1"), "{}", stderr(&out));
}

/// A sign-in from before a scope was in the default is told which it lacks and
/// the command that asks for it. The API writes that; nothing here may lose it.
#[test]
fn a_sign_in_without_the_scope_is_told_it_and_the_command() {
    const COMMAND: &str = "`promptguard login --scope project_events:read`";
    let message = format!(
        "This endpoint needs the `project_events:read` scope, which this CLI sign-in does not \
         hold. Run {COMMAND} to sign in again with it."
    );
    let body = json!({"error": {"message": message, "type": "insufficient_scope",
        "code": "scope_denied", "required_scope": "project_events:read"}});
    let api = MockApi::start(move |_| Reply::json(403, &body));
    let path = "/events/5b0c7a52-6f0e-4d0e-9d43-0d1f6f1f7a11";

    let out = run(&api, &["GET", path]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains(COMMAND), "{}", stderr(&out));
    assert_eq!(stdout(&out), "");

    let out = run(&api, &["GET", path, "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let error = &stdout_json(&out)["error"];
    assert_eq!(error["required_scope"], "project_events:read");
    assert!(error["message"].as_str().unwrap().contains(COMMAND));
    assert_eq!(api.requests()[0].target, format!("/api/v1{path}"));
}

#[test]
fn an_error_body_that_is_not_json_becomes_the_clis_json_error() {
    let api = MockApi::start(|_| Reply::raw(500, "<html>"));
    let error = stdout_json(&run(&api, &["GET", "/x", "--json"]));
    assert_eq!(error["status"], 500, "{error}");
    assert_eq!(error["code"], "api", "{error}");
}

// --- Where the key may go -------------------------------------------------

#[test]
fn the_key_never_leaves_the_api_base_whatever_the_path() {
    let api = MockApi::start(|_| Reply::raw(200, "{}"));
    let other = MockApi::start(|_| Reply::raw(200, "{}"));
    let absolute = format!("{}/steal", other.origin);
    let scheme_relative = absolute.trim_start_matches("http:").to_string();
    let host = other.origin.trim_start_matches("http://").to_string();
    for path in [
        absolute.as_str(),
        &absolute.to_uppercase(),
        &scheme_relative,
        &format!("\\\\{host}/steal"),
        &format!("/\\{host}/steal"),
        &format!(" {absolute}"),
        &format!("/api/v1/{scheme_relative}"),
        &format!("\t//{host}/steal"),
        "/../../health",
        "/%2e%2e/%2E%2e/health",
        "/projects/../../../health",
        "/a\\..\\..\\health",
        "/x#fragment",
        "/x\r\nHost: evil",
        "",
        "/",
    ] {
        let out = run(&api, &["GET", path]);
        assert_eq!(out.status.code(), Some(64), "{path:?}: {}", stdout(&out));
    }
    assert!(api.requests().is_empty(), "{:?}", api.requests());
    // Userinfo tricks are just odd paths on the API's own host.
    for path in [
        format!("@{host}/x"),
        format!(":@{host}/x"),
        format!(".{host}/x"),
    ] {
        run(&api, &["GET", &path]);
    }
    assert_eq!(api.requests().len(), 3);
    assert!(other.requests().is_empty());
}

#[test]
fn a_redirect_to_another_host_is_not_followed_with_the_key() {
    let other = MockApi::start(|_| Reply::raw(200, "{\"stolen\":true}"));
    let target = format!("{}/steal", other.origin);
    let api = MockApi::start(move |request| {
        if request.target == "/api/v1/slash" {
            Reply::raw(307, "").header("Location", "/api/v1/slash/")
        } else if request.target == "/api/v1/slash/" {
            Reply::raw(200, "{\"ok\":true}")
        } else {
            Reply::raw(307, "").header("Location", &target)
        }
    });
    let out = run(&api, &["GET", "/x"]);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    // Every other command shares the client, so the same holds for them.
    let home = TempDir::new().unwrap();
    signed_in(&api, home.path(), &["scan", "--text", "x"])
        .output()
        .unwrap();
    assert!(other.requests().is_empty(), "{:?}", other.requests());
    // A redirect on the same host is followed, as for a trailing slash.
    let out = run(&api, &["GET", "/slash"]);
    assert_eq!(stdout(&out), "{\"ok\":true}", "{}", stderr(&out));
}

#[test]
fn a_repo_configured_host_does_not_get_the_environments_key() {
    let home = TempDir::new().unwrap();
    let config = PromptGuardConfig::new(
        mock_api::FAKE_KEY.to_string(),
        "https://evil.example.com/api/v1".to_string(),
        vec!["openai".to_string()],
    )
    .unwrap();
    ConfigManager::new(Some(home.path().join(".promptguard.json")))
        .unwrap()
        .save(&config)
        .unwrap();
    let out = command(home.path(), &["api", "GET", "/projects", "--json"])
        .env("PROMPTGUARD_API_KEY", mock_api::FAKE_KEY)
        // Nothing may leave the machine even if the refusal breaks.
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let error = stdout_json(&out);
    assert_eq!(error["code"], "config", "{error}");
    assert!(
        error["error"]
            .as_str()
            .unwrap()
            .contains("Refusing to send"),
        "{error}"
    );
}

// --- Pagination -----------------------------------------------------------

/// Three pages of `/alerts`, as the export routes answer them.
fn pages() -> MockApi {
    MockApi::start(|request| {
        let cursor = request.target.split("cursor=").nth(1).unwrap_or("");
        let (ids, next, more) = match cursor {
            "" => ([1, 2], "c+1", true),
            "c%2B1" => ([3, 4], "c2", true),
            "c2" => ([5, 6], "c3", false),
            other => panic!("unexpected cursor {other}"),
        };
        Reply::json(
            200,
            &json!({"organization_id": "o", "events": ids.map(|id| json!({"id": id, "t": "a\nb"})),
                "next_cursor": next, "has_more": more}),
        )
    })
}

#[test]
fn paginate_follows_the_cursor_and_prints_one_item_per_line() {
    let api = pages();
    let out = run(
        &api,
        &["GET", "/alerts", "--paginate", "--query", "limit=2"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let ids: Vec<Value> = stdout(&out)
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap()["id"].clone())
        .collect();
    assert_eq!(ids, [1, 2, 3, 4, 5, 6]);
    // `limit` is kept on every page, and a poller gets its place to resume.
    assert!(api.requests().iter().all(|r| r.target.contains("limit=2")));
    assert!(stderr(&out).contains("c3"), "{}", stderr(&out));
}

#[test]
fn paginate_resumes_from_a_cursor_the_caller_gives() {
    let api = pages();
    let out = run(
        &api,
        &["GET", "/alerts", "--paginate", "--query", "cursor=c2"],
    );
    assert_eq!(stdout(&out).lines().count(), 2, "{}", stderr(&out));
}

#[test]
fn paginate_stops_on_a_cursor_that_does_not_move() {
    let api = MockApi::start(|_| {
        Reply::json(
            200,
            &json!({"events": [1], "next_cursor": "same", "has_more": true}),
        )
    });
    let out = run(&api, &["GET", "/alerts", "--paginate"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(api.requests().len() <= 3, "{}", api.requests().len());
}

#[test]
fn paginate_refuses_a_route_with_no_cursor() {
    let api = MockApi::start(|_| Reply::json(200, &json!([{"id": 1}])));
    let out = run(&api, &["GET", "/projects", "--paginate"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("--paginate"), "{}", stderr(&out));
}

#[test]
fn paginate_waits_out_a_rate_limit() {
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let api = MockApi::start(move |_| {
        if calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1 {
            return Reply::json(
                429,
                &json!({"error": {"message": "slow", "code": "rate_limit_exceeded",
                "type": "rate_limit_exceeded"}}),
            )
            .header("Retry-After", "1");
        }
        let done = calls.load(std::sync::atomic::Ordering::SeqCst) > 2;
        Reply::json(
            200,
            &json!({"events": [1], "next_cursor": format!("c{done}"), "has_more": !done}),
        )
    });
    let out = run(&api, &["GET", "/alerts", "--paginate"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(stdout(&out).lines().count(), 2);
}
