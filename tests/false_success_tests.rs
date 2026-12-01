#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! A command that failed says so with its exit code.

#[path = "support/mock_api.rs"]
mod mock_api;

use mock_api::{command, signed_in, stderr, stdout, MockApi, Reply};
use promptguard::config::{ConfigManager, PromptGuardConfig};
use serde_json::json;
use std::fs;
use std::process::Output;
use tempfile::TempDir;

/// `promptguard test` in a configured codebase, against an API that answers
/// `/health` with `health` and everything else with `projects`.
fn run_test(health: u16, projects: u16) -> Output {
    let api = MockApi::start(move |request| {
        if request.target == "/health" {
            Reply::json(health, &json!({}))
        } else {
            Reply::json(
                projects,
                &json!({"error": {"message": "no", "code": "invalid_api_key"}}),
            )
        }
    });
    let dir = TempDir::new().unwrap();
    let config = PromptGuardConfig::new(
        mock_api::FAKE_KEY.to_string(),
        "https://api.promptguard.co/api/v1".to_string(),
        vec!["openai".to_string()],
    )
    .unwrap();
    ConfigManager::new(Some(dir.path().join(".promptguard.json")))
        .unwrap()
        .save(&config)
        .unwrap();
    signed_in(&api, dir.path(), &["test"]).output().unwrap()
}

#[test]
fn test_fails_when_the_key_is_rejected() {
    for status in [401, 403] {
        let out = run_test(200, status);
        assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
        assert!(
            stderr(&out).contains("API key rejected"),
            "{}",
            stderr(&out)
        );
    }
}

#[test]
fn test_fails_when_it_could_not_check_the_key() {
    assert_eq!(run_test(200, 500).status.code(), Some(1));
    assert_eq!(run_test(500, 200).status.code(), Some(1));
}

#[test]
fn test_succeeds_when_the_key_is_valid() {
    assert_eq!(run_test(200, 200).status.code(), Some(0));
}

#[test]
fn init_fails_when_it_refuses_a_codebase_with_no_git() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("app.py"), "from openai import OpenAI\n").unwrap();
    for args in [&["init", "--yes"][..], &["init"]] {
        let out = command(dir.path(), args).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{args:?}: {}", stdout(&out));
        assert!(stdout(&out).contains("--force"), "{}", stdout(&out));
    }
    assert!(!dir.path().join(".promptguard.json").exists());
}
