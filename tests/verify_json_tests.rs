#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! `verify --json` says which check failed, and why.

#[path = "support/mock_api.rs"]
mod mock_api;

use mock_api::{signed_in, stdout_json, MockApi, Reply};
use serde_json::{json, Value};
use std::process::Output;
use tempfile::TempDir;

fn verify(api: &MockApi) -> Output {
    let home = TempDir::new().unwrap();
    signed_in(api, home.path(), &["verify", "--json"])
        .output()
        .unwrap()
}

fn statuses(report: &Value) -> Vec<(String, String)> {
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["name"].as_str().unwrap().to_string(),
                c["status"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn every_check_is_listed_with_its_status() {
    let api = MockApi::start(|request| match request.target.as_str() {
        "/api/v1/security/scan" => Reply::json(200, &json!({"blocked": true})),
        "/api/v1/security/redact" => Reply::json(200, &json!({"piiFound": ["email"]})),
        _ => Reply::raw(200, "{}"),
    });
    let out = verify(&api);
    assert_eq!(out.status.code(), Some(0));
    let report = stdout_json(&out);
    assert_eq!(report["status"], "pass");
    assert_eq!(report["checks_passed"], 4);
    let expected = [
        "connectivity",
        "api_key_format",
        "threat_detection",
        "pii_redaction",
    ]
    .map(|name| (name.to_string(), "pass".to_string()));
    assert_eq!(statuses(&report), expected);
    assert!(report["checks"][0].get("error").is_none(), "{report}");
}

#[test]
fn a_failed_check_carries_the_apis_error() {
    let api = MockApi::start(|request| match request.target.as_str() {
        "/api/v1/security/scan" => Reply::json(
            403,
            &json!({"error": {"message": "no", "code": "scope_denied"}}),
        ),
        "/api/v1/security/redact" => Reply::json(200, &json!({"piiFound": []})),
        _ => Reply::raw(200, "{}"),
    });
    let out = verify(&api);
    assert_eq!(out.status.code(), Some(2));
    let report = stdout_json(&out);
    let check = &report["checks"][2];
    assert_eq!(check["name"], "threat_detection");
    assert_eq!(check["status"], "fail");
    assert_eq!(check["error"], "Authentication failed: no");
    assert_eq!(check["api_code"], "scope_denied");
    // Redaction ran and found nothing: a warning, which does not fail the run.
    assert_eq!(report["checks"][3]["status"], "warn");
    assert!(report["checks"][3]["message"].is_string());
    assert_eq!(report["checks_failed"], 1);
}

#[test]
fn checks_that_could_not_run_are_listed_as_skipped() {
    let api = MockApi::start(|_| Reply::raw(503, "down"));
    let out = verify(&api);
    assert_eq!(out.status.code(), Some(2));
    let report = stdout_json(&out);
    assert_eq!(report["checks_failed"], 1);
    let statuses: Vec<String> = statuses(&report).into_iter().map(|(_, s)| s).collect();
    assert_eq!(statuses, ["fail", "skipped", "skipped", "skipped"]);
    assert!(report["checks"][0]["error"].is_string(), "{report}");
}
