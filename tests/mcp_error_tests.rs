#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! What the local MCP server's tools say when the API refuses or cannot be
//! reached, and what `promptguard_status` says of a key in the environment.

#[path = "support/mock_api.rs"]
mod mock_api;

use mock_api::{command, signed_in, stdout, with_stdin, MockApi, Reply};
use promptguard::config::{ConfigManager, PromptGuardConfig};
use serde_json::{json, Value};
use std::process::Command;
use tempfile::TempDir;

fn call(server: Command, tool: &str, arguments: &Value) -> Value {
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": tool, "arguments": arguments}});
    let out = with_stdin(server, format!("{request}\n").as_bytes());
    let response: Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    response["result"].clone()
}

/// The error a tool gives, checked to be the same in both places a client reads.
fn error_of(result: &Value) -> Value {
    assert_eq!(result["isError"], json!(true), "{result}");
    let error = result["structuredContent"].clone();
    assert_eq!(error["kind"], "error", "{result}");
    assert!(error["error"].is_string(), "{result}");
    let text: Value = serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(text, error);
    error
}

fn refused(reply: Reply, tool: &str) -> Value {
    let api = MockApi::start(move |_| reply.clone());
    let home = TempDir::new().unwrap();
    error_of(&call(
        signed_in(&api, home.path(), &["mcp"]),
        tool,
        &json!({"text": "hi"}),
    ))
}

#[test]
fn every_refusal_carries_the_apis_code_and_fields() {
    for tool in ["promptguard_scan_text", "promptguard_redact"] {
        for (status, code) in [
            (401, "invalid_api_key"),
            (403, "scope_denied"),
            (429, "rate_limit_exceeded"),
            (429, "monthly_quota_exceeded"),
            (422, "content_too_long"),
        ] {
            let error = refused(
                Reply::json(
                    status,
                    &json!({"error": {"message": "why", "code": code, "doc_url": "https://d"}}),
                )
                .header("X-Request-ID", "r1")
                .header("Retry-After", "9"),
                tool,
            );
            assert_eq!(error["code"], code, "{error}");
            assert_eq!(error["error"], "why", "{error}");
            assert_eq!(error["status"], status, "{error}");
            assert_eq!(error["doc_url"], "https://d", "{error}");
            assert_eq!(error["request_id"], "r1", "{error}");
            assert_eq!(error["retry_after"], 9, "{error}");
        }
    }
}

#[test]
fn a_refusal_with_no_code_of_its_own_gets_the_clis() {
    let error = refused(Reply::raw(401, ""), "promptguard_scan_text");
    assert_eq!(error["code"], "auth", "{error}");
    let error = refused(Reply::raw(429, "slow"), "promptguard_scan_text");
    assert_eq!(error["code"], "rate_limited", "{error}");
    let error = refused(Reply::raw(500, "oops"), "promptguard_scan_text");
    assert_eq!(error["code"], "api", "{error}");
    assert_eq!(error["status"], 500, "{error}");
}

#[test]
fn an_api_that_cannot_be_reached_is_a_network_error() {
    let home = TempDir::new().unwrap();
    let mut server = command(home.path(), &["mcp"]);
    server
        .env("PROMPTGUARD_API_KEY", mock_api::FAKE_KEY)
        .env("PROMPTGUARD_BASE_URL", "http://127.0.0.1:9/api/v1");
    let error = error_of(&call(
        server,
        "promptguard_scan_text",
        &json!({"text": "x"}),
    ));
    assert_eq!(error["code"], "network_error", "{error}");
    assert!(error.get("status").is_none(), "{error}");
}

#[test]
fn a_missing_key_is_an_error_with_a_code() {
    let home = TempDir::new().unwrap();
    let error = error_of(&call(
        command(home.path(), &["mcp"]),
        "promptguard_scan_text",
        &json!({"text": "x"}),
    ));
    assert_eq!(error["code"], "no_credentials", "{error}");
}

fn status(server: Command) -> Value {
    call(server, "promptguard_status", &json!({}))["structuredContent"].clone()
}

#[test]
fn status_reports_a_key_from_the_environment() {
    let home = TempDir::new().unwrap();
    let mut server = command(home.path(), &["mcp"]);
    server.env("PROMPTGUARD_API_KEY", mock_api::FAKE_KEY);
    let report = status(server);
    assert_eq!(report["authenticated"], true, "{report}");
    assert_eq!(report["api_key_source"], "environment", "{report}");
    assert_eq!(report["api_key_type"], "live", "{report}");
    assert_eq!(report["initialized"], false, "{report}");
    assert!(!report.to_string().contains(mock_api::FAKE_KEY));
}

#[test]
fn status_reports_no_key_and_a_refused_host() {
    let home = TempDir::new().unwrap();
    let report = status(command(home.path(), &["mcp"]));
    assert_eq!(report["authenticated"], false, "{report}");
    assert_eq!(report["initialized"], false, "{report}");
    assert!(report["message"].as_str().unwrap().contains("login"));

    // A codebase that points the environment's key at its own host.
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
    let mut server = command(home.path(), &["mcp"]);
    server.env("PROMPTGUARD_API_KEY", "pg_live_another_fake_key_0000");
    let report = status(server);
    assert_eq!(report["authenticated"], false, "{report}");
    assert_eq!(report["initialized"], true, "{report}");
    assert!(
        report["message"].as_str().unwrap().contains("Refusing"),
        "{report}"
    );

    // The config's own key, with the host it came with.
    let report = status(command(home.path(), &["mcp"]));
    assert_eq!(report["authenticated"], true, "{report}");
    assert_eq!(report["api_key_source"], "project", "{report}");
    assert_eq!(report["providers"], json!(["openai"]), "{report}");
}
