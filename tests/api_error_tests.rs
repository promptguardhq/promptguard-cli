#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! What the CLI keeps of an error the API sends, run against the real binary:
//! the API's own code, the status, the offending parameter, the docs link, the
//! request id and the wait, in `--json` and on stderr.

#[path = "support/mock_api.rs"]
mod mock_api;

use mock_api::{command, signed_in, stderr, stdout, stdout_json, MockApi, Reply};
use serde_json::json;
use std::process::Output;
use tempfile::TempDir;

const DOC_URL: &str = "https://docs.promptguard.co/production/error-handling#x";

fn scan(reply: Reply, args: &[&str]) -> Output {
    let api = MockApi::start(move |_| reply.clone());
    let home = TempDir::new().unwrap();
    signed_in(&api, home.path(), args).output().unwrap()
}

fn scan_json(reply: Reply) -> serde_json::Value {
    let out = scan(reply, &["scan", "--json", "--text", "hi"]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    stdout_json(&out)
}

#[test]
fn a_validation_error_keeps_the_code_param_docs_link_and_request_id() {
    let error = scan_json(Reply::json(
        422,
        &json!({"error": {
            "message": "The request is invalid: body.content: too long",
            "type": "invalid_request_error",
            "code": "content_too_long",
            "details": [{"loc": ["body", "messages", 0, "content"], "msg": "too long", "type": "t"}],
            "error_id": "req_body",
            "doc_url": DOC_URL,
        }}),
    ));
    assert_eq!(error["code"], "api", "{error}");
    assert_eq!(error["api_code"], "content_too_long", "{error}");
    assert_eq!(error["status"], 422, "{error}");
    assert_eq!(error["param"], "messages.0.content", "{error}");
    assert_eq!(error["doc_url"], DOC_URL, "{error}");
    assert_eq!(error["request_id"], "req_body", "{error}");
    assert!(error.get("retry_after").is_none(), "{error}");
    assert!(error["error"].as_str().unwrap().contains("too long"));
}

#[test]
fn an_explicit_param_and_the_request_id_header_win() {
    let error = scan_json(
        Reply::json(
            400,
            &json!({"error": {"message": "bad", "code": "x", "param": "type", "error_id": "b",
                "details": [{"loc": ["body", "other"]}]}}),
        )
        .header("X-Request-ID", "req_header"),
    );
    assert_eq!(error["param"], "type", "{error}");
    assert_eq!(error["request_id"], "req_header", "{error}");
}

#[test]
fn a_rate_limit_is_not_a_spent_quota() {
    for reply in [
        Reply::json(
            429,
            &json!({"error": {"message": "slow down", "type": "rate_limit_exceeded",
                "code": "rate_limit_exceeded", "retry_after": 17}}),
        ),
        Reply::json(
            429,
            &json!({"error": {"message": "slow down", "type": "rate_limit_exceeded",
                "code": "rate_limit_exceeded"}}),
        )
        .header("Retry-After", "17"),
        // No envelope at all, as a load balancer answers.
        Reply::raw(429, "Too Many Requests").header("Retry-After", "17"),
    ] {
        let error = scan_json(reply);
        assert_eq!(error["code"], "rate_limited", "{error}");
        assert_eq!(error["status"], 429, "{error}");
        assert_eq!(error["retry_after"], 17, "{error}");
    }
}

#[test]
fn a_spent_quota_is_still_quota_exceeded() {
    for (kind, code) in [
        ("quota_exceeded", "monthly_quota_exceeded"),
        ("spending_limit_exceeded", "spending_limit_exceeded"),
        ("quota_exceeded", "api_key_request_cap_exceeded"),
    ] {
        let error = scan_json(Reply::json(
            429,
            &json!({"error": {"message": "spent", "type": kind, "code": code,
                "upgrade_url": "https://app.promptguard.co/dashboard/billing"}}),
        ));
        assert_eq!(error["code"], "quota_exceeded", "{error}");
        assert_eq!(error["api_code"], code, "{error}");
        assert!(error["error"]
            .as_str()
            .unwrap()
            .contains("Upgrade your plan"));
    }
}

#[test]
fn a_rejected_key_keeps_the_api_code_and_the_auth_category() {
    let error = scan_json(
        Reply::json(
            403,
            &json!({"error": {"message": "This key cannot scan", "type": "insufficient_scope",
                "code": "scope_denied", "doc_url": DOC_URL}}),
        )
        .header("X-Request-ID", "req_1"),
    );
    assert_eq!(error["code"], "auth", "{error}");
    assert_eq!(error["api_code"], "scope_denied", "{error}");
    assert_eq!(error["status"], 403, "{error}");
    assert_eq!(error["doc_url"], DOC_URL, "{error}");
    assert_eq!(error["request_id"], "req_1", "{error}");
    assert_eq!(
        error["error"],
        "Authentication failed: This key cannot scan"
    );
}

#[test]
fn errors_outside_the_envelope_still_carry_what_they_say() {
    // The overlay refusal, whose `error` is the code itself.
    let error = scan_json(Reply::json(
        409,
        &json!({"error": "overlay_loosens_core_detectors", "code": "overlay_loosens", "message": "No."}),
    ));
    assert_eq!(error["api_code"], "overlay_loosens", "{error}");
    assert!(error["error"].as_str().unwrap().ends_with("No."), "{error}");
    // FastAPI's own shape.
    let error = scan_json(Reply::json(
        422,
        &json!({"detail": [{"loc": ["body", "content"], "msg": "required"}]}),
    ));
    assert_eq!(error["param"], "content", "{error}");
    assert_eq!(error["status"], 422, "{error}");
    // Not JSON.
    let error = scan_json(Reply::raw(500, "<html>oops</html>").header("X-Request-ID", "r9"));
    assert_eq!(error["status"], 500, "{error}");
    assert_eq!(error["request_id"], "r9", "{error}");
    assert!(error.get("api_code").is_none(), "{error}");
}

#[test]
fn text_mode_prints_the_docs_link_and_request_id_on_stderr() {
    let out = scan(
        Reply::json(
            400,
            &json!({"error": {"message": "bad \u{1b}[31mred", "code": "x", "doc_url": DOC_URL}}),
        )
        .header("X-Request-ID", "req_7"),
        &["scan", "--text", "hi"],
    );
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(1));
    assert!(err.contains(&format!("Docs: {DOC_URL}")), "{err}");
    assert!(err.contains("Request ID: req_7"), "{err}");
    assert!(!stdout(&out).contains("req_7"));
    assert!(
        !err.contains('\u{1b}'),
        "a server message drove the terminal: {err:?}"
    );
}

#[test]
fn an_error_with_nothing_from_the_api_adds_no_fields() {
    let home = TempDir::new().unwrap();
    let out = command(home.path(), &["scan", "--json", "--text", "hi"])
        .output()
        .unwrap();
    let error = stdout_json(&out);
    let fields: Vec<&String> = error.as_object().unwrap().keys().collect();
    assert_eq!(fields, ["code", "error"], "{error}");
}
