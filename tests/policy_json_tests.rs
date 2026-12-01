#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! `policy diff`, `apply` and `export` as JSON, and `diff --exit-code`.

#[path = "support/mock_api.rs"]
mod mock_api;

use mock_api::{signed_in, stderr, stdout, stdout_json, MockApi, Reply};
use serde_json::{json, Value};
use std::fs;
use std::process::Output;
use tempfile::TempDir;

const SAME: &str = "guardrails:\n  pii_detection:\n    level: strict\n";
const DIFFERENT: &str =
    "guardrails:\n  pii_detection:\n    level: moderate\n  toxicity:\n    threshold: 0.5\n";

fn live() -> Value {
    json!({"pii_detection": {"level": "strict"}})
}

fn api() -> MockApi {
    MockApi::start(|request| {
        let _ = request;
        Reply::json(200, &json!({"guardrails": live()}))
    })
}

fn policy(api: &MockApi, yaml: &str, args: &[&str]) -> Output {
    let home = TempDir::new().unwrap();
    fs::write(home.path().join("p.yaml"), yaml).unwrap();
    signed_in(
        api,
        home.path(),
        &[&["policy"], args, &["--project-id", "proj_1"]].concat(),
    )
    .output()
    .unwrap()
}

#[test]
fn diff_json_lists_the_differences_as_values() {
    let out = policy(&api(), DIFFERENT, &["diff", "p.yaml", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(
        stdout_json(&out),
        json!({"differs": true, "changes": [
            {"field": "pii_detection.level", "current": "strict", "desired": "moderate"},
            {"field": "toxicity", "desired": {"threshold": 0.5}},
        ]})
    );
    let out = policy(&api(), SAME, &["diff", "p.yaml", "--json"]);
    assert_eq!(stdout_json(&out), json!({"differs": false, "changes": []}));
}

#[test]
fn exit_code_makes_a_difference_exit_2() {
    for json_flag in [&[][..], &["--json"]] {
        let args = [&["diff", "p.yaml", "--exit-code"], json_flag].concat();
        assert_eq!(policy(&api(), DIFFERENT, &args).status.code(), Some(2));
        assert_eq!(policy(&api(), SAME, &args).status.code(), Some(0));
    }
    // Not asked for: the exit code is what it always was.
    let out = policy(&api(), DIFFERENT, &["diff", "p.yaml"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(
        stdout(&out).contains("- \"strict\"\n    + \"moderate\""),
        "{}",
        stdout(&out)
    );
}

#[test]
fn apply_json_says_what_it_changed() {
    let api = api();
    let out = policy(&api, DIFFERENT, &["apply", "p.yaml", "--json", "--dry-run"]);
    let dry = stdout_json(&out);
    assert_eq!(
        (&dry["applied"], &dry["dry_run"]),
        (&json!(false), &json!(true))
    );
    assert_eq!(dry["changes"].as_array().unwrap().len(), 2);
    assert!(api.requests().iter().all(|r| r.method == "GET"));

    let applied = stdout_json(&policy(&api, DIFFERENT, &["apply", "p.yaml", "--json"]));
    assert_eq!(
        (&applied["applied"], &applied["dry_run"]),
        (&json!(true), &json!(false))
    );
    assert!(api.requests().iter().any(|r| r.method == "PUT"));

    let same = stdout_json(&policy(&api, SAME, &["apply", "p.yaml", "--json"]));
    assert_eq!(
        (&same["applied"], &same["changes"]),
        (&json!(false), &json!([]))
    );
}

#[test]
fn export_json_is_a_policy_file_apply_accepts() {
    let out = policy(&api(), SAME, &["export", "--json"]);
    assert_eq!(stdout_json(&out), json!({"guardrails": live()}));
    let again = policy(&api(), &stdout(&out), &["diff", "p.yaml", "--exit-code"]);
    assert_eq!(again.status.code(), Some(0), "{}", stderr(&again));
}

#[test]
fn errors_are_json_too() {
    let out = policy(&api(), "nope: 1\n", &["diff", "p.yaml", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout_json(&out)["code"], "config");
    let api =
        MockApi::start(|_| Reply::json(404, &json!({"error": {"message": "no", "code": "X"}})));
    let out = policy(&api, SAME, &["export", "--json"]);
    assert_eq!(stdout_json(&out)["api_code"], "X");
}
