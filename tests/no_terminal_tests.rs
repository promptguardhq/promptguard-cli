#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! With no terminal there is nobody to answer a question, so a command that
//! changes the codebase says it needs `--yes` and changes nothing.

#[path = "support/mock_api.rs"]
mod mock_api;

use mock_api::{command, signed_in, stderr, with_stdin, MockApi, Reply};
use promptguard::config::{ConfigManager, PromptGuardConfig};
use serde_json::json;
use std::fs;
use std::path::Path;
use std::process::Output;
use tempfile::TempDir;

const SOURCE: &str = "from openai import OpenAI\nclient = OpenAI()\n";

fn codebase(enabled: bool) -> TempDir {
    let dir = TempDir::new().unwrap();
    fs::create_dir(dir.path().join(".git")).unwrap();
    fs::write(dir.path().join("app.py"), SOURCE).unwrap();
    let mut config = PromptGuardConfig::new(
        mock_api::FAKE_KEY.to_string(),
        "https://api.promptguard.co/api/v1".to_string(),
        vec!["openai".to_string()],
    )
    .unwrap();
    config.enabled = enabled;
    ConfigManager::new(Some(dir.path().join(".promptguard.json")))
        .unwrap()
        .save(&config)
        .unwrap();
    dir
}

fn files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut found: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_type().unwrap().is_file())
        .map(|entry| {
            (
                entry.file_name().to_string_lossy().to_string(),
                fs::read(entry.path()).unwrap(),
            )
        })
        .collect();
    found.sort();
    found
}

fn refused(out: &Output) {
    assert_eq!(out.status.code(), Some(1), "{}", stderr(out));
    assert!(stderr(out).contains("--yes"), "{}", stderr(out));
}

#[test]
fn a_change_with_no_terminal_is_refused_and_names_the_flag() {
    for (name, enabled) in [
        ("revert", true),
        ("disable", true),
        ("enable", false),
        ("apply", true),
    ] {
        // Closed stdin, then a pipe that says yes: neither is a terminal.
        for input in [&b""[..], b"y\n"] {
            let dir = codebase(enabled);
            let before = files(dir.path());
            let out = with_stdin(command(dir.path(), &[name]), input);
            refused(&out);
            assert_eq!(before, files(dir.path()), "{name} changed files");
        }
    }
}

#[test]
fn the_same_changes_run_with_yes() {
    for (name, enabled) in [
        ("revert", true),
        ("disable", true),
        ("enable", false),
        ("apply", true),
    ] {
        let dir = codebase(enabled);
        let out = command(dir.path(), &[name, "--yes"]).output().unwrap();
        assert!(out.status.success(), "{name}: {}", stderr(&out));
    }
}

#[test]
fn init_with_no_terminal_is_refused_before_it_changes_anything() {
    let api = MockApi::start(|_| Reply::json(200, &json!([])));
    let dir = TempDir::new().unwrap();
    fs::create_dir(dir.path().join(".git")).unwrap();
    fs::write(dir.path().join("app.py"), SOURCE).unwrap();
    let before = files(dir.path());
    let out = signed_in(&api, dir.path(), &["init", "--base-url", &api.base_url])
        .output()
        .unwrap();
    refused(&out);
    assert_eq!(before, files(dir.path()));
}

#[test]
fn init_over_an_existing_setup_does_not_report_success_for_doing_nothing() {
    let dir = codebase(true);
    let out = command(dir.path(), &["init"]).output().unwrap();
    refused(&out);
}
