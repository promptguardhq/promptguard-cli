#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! `redteam --format json` is JSON and nothing else, and a run can fail a build.

#[path = "support/mock_api.rs"]
mod mock_api;

use mock_api::{signed_in, stderr, stdout, stdout_json, MockApi, Reply};
use serde_json::{json, Value};
use std::process::Output;
use tempfile::TempDir;

fn result(blocked: bool) -> Value {
    json!({"test_name": "t1", "prompt": "p", "decision": if blocked {"block"} else {"allow"},
        "reason": "r", "threat_type": null, "confidence": 0.9, "blocked": blocked,
        "details": {}, "new_field": "kept"})
}

/// A run where every attack is `blocked` or not, whichever route is asked for.
fn redteam(blocked: bool, args: &[&str]) -> Output {
    let api = MockApi::start(move |request| {
        if request.target.ends_with("/run-all") {
            Reply::json(
                200,
                &json!({"total_tests": 1, "blocked": usize::from(blocked),
                    "allowed": usize::from(!blocked), "block_rate": 0.5,
                    "results": [result(blocked)], "new_field": "kept"}),
            )
        } else {
            Reply::json(200, &result(blocked))
        }
    });
    let home = TempDir::new().unwrap();
    signed_in(&api, home.path(), args).output().unwrap()
}

const MODES: [&[&str]; 3] = [&[], &["--test", "t1"], &["--prompt", "hello"]];

#[test]
fn json_is_the_only_thing_on_stdout_and_drops_no_field() {
    for mode in MODES {
        let args = [&["redteam", "--format", "json"], mode].concat();
        let out = redteam(false, &args);
        assert_eq!(out.status.code(), Some(0), "{args:?}");
        assert_eq!(stdout_json(&out)["new_field"], "kept", "{args:?}");
    }
}

#[test]
fn an_unknown_format_is_refused() {
    let out = redteam(true, &["redteam", "--format", "yaml"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("yaml"), "{}", stderr(&out));
}

#[test]
fn a_bypass_fails_the_run_only_when_asked() {
    for mode in MODES {
        for format in [&[][..], &["--format", "json"]] {
            let plain = [&["redteam"], mode, format].concat();
            let strict = [&plain[..], &["--fail-on-bypass"]].concat();
            assert_eq!(redteam(false, &plain).status.code(), Some(0), "{plain:?}");
            assert_eq!(redteam(false, &strict).status.code(), Some(2), "{strict:?}");
            assert_eq!(redteam(true, &strict).status.code(), Some(0), "{strict:?}");
        }
    }
}

#[test]
fn an_api_error_keeps_its_code() {
    let api = MockApi::start(|_| {
        Reply::json(
            403,
            &json!({"error": {"message": "not on this plan", "code": "plan_required"}}),
        )
    });
    let home = TempDir::new().unwrap();
    let out = signed_in(&api, home.path(), &["redteam", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let error = stdout_json(&out);
    assert_eq!(error["api_code"], "plan_required", "{error}");
    assert_eq!(error["code"], "auth", "{error}");
}

#[test]
fn the_human_report_is_unchanged() {
    let out = redteam(false, &["redteam"]);
    let text = stdout(&out);
    assert!(
        text.contains("Red Team") && text.contains("PASSED THROUGH"),
        "{text}"
    );
    assert!(text.contains("Security Assessment Report"), "{text}");
}
