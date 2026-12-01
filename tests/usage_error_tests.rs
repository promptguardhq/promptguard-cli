#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! A mistyped command line exits 64, never 2 (findings), and is JSON when JSON
//! was asked for.

#[path = "support/mock_api.rs"]
mod mock_api;

use mock_api::{command, stderr, stdout, stdout_json};
use tempfile::TempDir;

const USAGE: Option<i32> = Some(64);

fn run(args: &[&str]) -> std::process::Output {
    let home = TempDir::new().unwrap();
    command(home.path(), args).output().unwrap()
}

#[test]
fn a_usage_error_exits_64_and_explains_itself_on_stderr() {
    for args in [
        &["scan", "--bogus"][..],
        &["nonsense"],
        &["redteam", "--format", "yaml"],
        &["policy"],
        &["scan", "--text", "a", "--file", "b"],
        // Arguments clap cannot require, so the command does.
        &["policy", "export"],
        &["redact"],
    ] {
        let out = run(args);
        assert_eq!(out.status.code(), USAGE, "{args:?}");
        assert!(!stderr(&out).is_empty(), "{args:?}");
        assert_eq!(stdout(&out), "", "{args:?}");
    }
}

#[test]
fn a_usage_error_is_json_when_json_was_asked_for() {
    for args in [
        &["scan", "--bogus", "--json"][..],
        &["scan", "--json", "--bogus"],
        &["redteam", "--format", "json", "--bogus"],
        &["redteam", "--bogus", "--format=json"],
    ] {
        let out = run(args);
        assert_eq!(out.status.code(), USAGE, "{args:?}");
        let error = stdout_json(&out);
        assert_eq!(error["code"], "usage", "{error}");
        assert!(
            error["error"].as_str().unwrap().contains("--bogus"),
            "{error}"
        );
        assert!(!error["error"].as_str().unwrap().contains('\u{1b}'));
    }
}

#[test]
fn a_flag_meant_for_the_wrapped_server_is_not_a_request_for_json() {
    let out = run(&["mcp-proxy", "--bogus", "--", "server", "--json"]);
    assert_eq!(out.status.code(), USAGE);
    assert_eq!(stdout(&out), "");
}

#[test]
fn help_and_version_still_exit_0() {
    for args in [
        &["--help"][..],
        &["--version"],
        &["scan", "--help"],
        &["help"],
        &["scan", "--help", "--json"],
    ] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(0), "{args:?}");
        assert!(!stdout(&out).is_empty(), "{args:?}");
    }
}
