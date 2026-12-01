#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! A risky write by a CLI sign-in (platform ADR-0051): refused with a link,
//! approved by its User in the dashboard, and sent again.

#[path = "support/mock_api.rs"]
mod mock_api;

use mock_api::{
    command, signed_in, stderr, stdout, stdout_json, with_stdin, MockApi, Reply, Request,
};
use serde_json::{json, Value};
use std::fs;
use std::process::Output;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;

const URL: &str = "https://app.promptguard.co/approve/apr_1";
const LATER: &str = "2099-01-01T00:00:00Z";
const BODY: &str = "{\"guardrails\": {\"a\":  1.0}}";
const CHANGE: &[&str] = &["PUT", "/projects/p1/guardrails", "--data", BODY];

/// A server holding one approval, `apr_1`. `statuses` are what reading it
/// answers, the last one for good; a write runs once it has read `approved`
/// or starts that way.
struct Server {
    api: MockApi,
    ran: Arc<Mutex<u32>>,
}

fn approval(status: &str, url: &str, expires: &str) -> Value {
    json!({"id": "apr_1", "status": status, "approval_url": url, "expires_at": expires,
        "change": {"title": "Turn PII detection off", "details": "Project Web"}})
}

fn required(url: &str, expires: &str) -> Reply {
    Reply::json(
        403,
        &json!({"error": {"code": "approval_required", "type": "approval_required",
            "message": "This change needs your approval", "doc_url": "https://docs/x",
            "approval_id": "apr_1", "approval_url": url, "expires_at": expires}}),
    )
    .header("X-Request-ID", "req_1")
}

fn invalid() -> Reply {
    Reply::json(
        403,
        &json!({"error": {"code": "approval_invalid", "type": "approval_invalid", "message": "Not usable"}}),
    )
}

fn server_with(statuses: &[&str], url: &'static str, expires: &'static str) -> Server {
    let left = Mutex::new(
        statuses
            .iter()
            .map(ToString::to_string)
            .rev()
            .collect::<Vec<_>>(),
    );
    let ran = Arc::new(Mutex::new(0));
    let runs = Arc::clone(&ran);
    let now = Mutex::new(statuses[0].to_string());
    let api = MockApi::start(move |request: &Request| {
        let path = request.target.trim_start_matches("/api/v1");
        match (request.method.as_str(), path) {
            ("GET", "/approvals/apr_1") => {
                let mut left = left.lock().unwrap();
                let status = if left.len() > 1 {
                    left.pop().unwrap()
                } else {
                    left[0].clone()
                };
                now.lock().unwrap().clone_from(&status);
                let reply = Reply::json(200, &approval(&status, url, expires));
                if status == "pending" {
                    reply.header("Retry-After", "1")
                } else {
                    reply
                }
            },
            ("POST", "/approvals/apr_1/cancel") => {
                Reply::json(200, &approval("cancelled", url, expires))
            },
            ("GET", "/projects/p1/guardrails") => Reply::json(200, &json!({"guardrails": {}})),
            ("GET", _) => Reply::json(
                404,
                &json!({"error": {"code": "HTTP_ERROR", "message": "Approval not found"}}),
            ),
            _ => match request
                .headers
                .get("promptguard-approval")
                .map(String::as_str)
            {
                None => required(url, expires),
                Some("apr_1") if *now.lock().unwrap() == "approved" => {
                    *runs.lock().unwrap() += 1;
                    Reply::raw(200, "{\"guardrails\":{},\"ok\":true}")
                },
                Some(_) => invalid(),
            },
        }
    });
    Server { api, ran }
}

fn server(statuses: &[&str]) -> Server {
    server_with(statuses, URL, LATER)
}

fn run(server: &Server, args: &[&str]) -> Output {
    let home = TempDir::new().unwrap();
    signed_in(&server.api, home.path(), args).output().unwrap()
}

fn api(server: &Server, extra: &[&str]) -> Output {
    run(server, &[&["api"], CHANGE, extra].concat())
}

fn writes(server: &Server) -> Vec<Request> {
    server
        .api
        .requests()
        .into_iter()
        .filter(|r| r.method == "PUT")
        .collect()
}

// --- Refused --------------------------------------------------------------

#[test]
fn a_write_that_needs_approval_exits_4_at_once_with_its_fields() {
    let server = server(&["pending"]);
    let out = api(&server, &["--json"]);
    assert_eq!(out.status.code(), Some(4), "{}", stderr(&out));
    let error = stdout_json(&out);
    assert_eq!(error["code"], "approval_required", "{error}");
    assert_eq!(error["api_code"], "approval_required", "{error}");
    assert_eq!(error["error"], "This change needs your approval", "{error}");
    assert_eq!(error["approval_id"], "apr_1", "{error}");
    assert_eq!(error["approval_url"], URL, "{error}");
    assert_eq!(error["expires_at"], LATER, "{error}");
    assert_eq!(error["status"], 403, "{error}");
    assert_eq!(error["doc_url"], "https://docs/x", "{error}");
    assert_eq!(error["request_id"], "req_1", "{error}");
    assert_eq!(server.api.requests().len(), 1, "it polled without --wait");
}

#[test]
fn text_mode_prints_the_link_and_a_resume_command_that_works() {
    let server = server(&["approved"]);
    let out = api(&server, &[]);
    assert_eq!(out.status.code(), Some(4));
    assert_eq!(stdout(&out), "");
    let text = stderr(&out);
    assert!(text.contains(URL), "{text}");
    let resume = text
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("promptguard api"))
        .unwrap_or_else(|| panic!("no resume command in {text}"));
    // Run exactly what was printed, through a shell.
    let home = TempDir::new().unwrap();
    let bin = std::path::Path::new(env!("CARGO_BIN_EXE_promptguard"))
        .parent()
        .unwrap();
    let mut shell = signed_in(&server.api, home.path(), &[]);
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let env: Vec<_> = shell
        .get_envs()
        .filter_map(|(k, v)| Some((k.to_owned(), v?.to_owned())))
        .collect();
    shell = std::process::Command::new("sh");
    let out = shell
        .args(["-c", resume])
        .env_clear()
        .envs(env)
        .env("PATH", path)
        .current_dir(home.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(*server.ran.lock().unwrap(), 1);
    assert_eq!(writes(&server)[0].body, writes(&server)[1].body);
}

#[test]
fn the_resume_command_never_shows_a_key_and_drops_the_wait() {
    let server = server(&["pending"]);
    let home = TempDir::new().unwrap();
    fs::write(
        home.path().join("p.yaml"),
        "guardrails:\n  toxicity:\n    threshold: 0.5\n",
    )
    .unwrap();
    for key in [
        &["--api-key", "pg_live_secret_secret_00"][..],
        &["--api-key=pg_live_secret_secret_00"],
    ] {
        let args = [
            &[
                "policy",
                "apply",
                "p.yaml",
                "--project-id",
                "p1",
                "--base-url",
                &server.api.base_url,
            ],
            key,
            &["--wait", "--timeout", "1", "--no-browser"],
        ]
        .concat();
        let out = command(home.path(), &args).output().unwrap();
        assert_eq!(out.status.code(), Some(4), "{}", stderr(&out));
        let text = stderr(&out);
        assert!(!text.contains("pg_live_secret"), "{text}");
        let resume = text
            .lines()
            .rev()
            .find(|l| l.contains("--approval apr_1"))
            .unwrap();
        for dropped in ["--wait", "--timeout", "--no-browser"] {
            assert!(!resume.contains(dropped), "{resume}");
        }
    }
}

#[test]
fn a_hostile_link_is_stripped_and_never_fatal() {
    for (url, shown) in [
        ("javascript:alert(1)\u{1b}[2J", "javascript:alert(1)[2J"),
        ("http://evil.example/\u{7}x", "http://evil.example/x"),
    ] {
        let server = server_with(
            &["pending"],
            Box::leak(url.to_string().into_boxed_str()),
            LATER,
        );
        let out = api(&server, &[]);
        assert_eq!(out.status.code(), Some(4));
        assert!(stderr(&out).contains(shown), "{}", stderr(&out));
        assert!(!stderr(&out).contains(['\u{1b}', '\u{7}']));
        let error = stdout_json(&api(&server, &["--json"]));
        assert_eq!(error["approval_url"], shown, "{error}");
    }
}

#[test]
fn yes_flags_and_piped_answers_approve_nothing() {
    let server = server(&["pending"]);
    let home = TempDir::new().unwrap();
    let out = with_stdin(
        signed_in(&server.api, home.path(), &[&["api"], CHANGE].concat()),
        b"y\nyes\n",
    );
    assert_eq!(out.status.code(), Some(4));
    assert_eq!(*server.ran.lock().unwrap(), 0);
    assert!(server.api.requests().iter().all(|r| r.method != "POST"));
}

#[test]
fn another_403_is_still_an_auth_error() {
    let api = MockApi::start(|_| {
        Reply::json(
            403,
            &json!({"error": {"code": "scope_denied", "message": "no"}}),
        )
    });
    let home = TempDir::new().unwrap();
    let out = signed_in(&api, home.path(), &["scan", "--json", "--text", "x"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout_json(&out)["code"], "auth");
}

// --- Resumed --------------------------------------------------------------

#[test]
fn approval_resumes_the_same_request() {
    let server = server(&["approved"]);
    let out = api(&server, &["--approval", "apr_1", "--idempotency-key", "k"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(stdout(&out), "{\"guardrails\":{},\"ok\":true}");
    let sent = &writes(&server)[0];
    assert_eq!(sent.body, BODY);
    assert_eq!(sent.headers["promptguard-approval"], "apr_1");
    // The API replays what it answered an Idempotency-Key, refusals included;
    // an approval is already single-use.
    assert!(!sent.headers.contains_key("idempotency-key"));
}

#[test]
fn an_approval_that_cannot_be_used_exits_1_unless_it_was_declined() {
    for (status, code) in [
        ("used", 1),
        ("expired", 1),
        ("cancelled", 1),
        ("declined", 3),
        ("pending", 4),
    ] {
        let server = server(&[status]);
        let out = api(&server, &["--approval", "apr_1", "--json"]);
        assert_eq!(out.status.code(), Some(code), "{status}: {}", stdout(&out));
        let error = stdout_json(&out);
        match code {
            1 => assert_eq!(error["api_code"], "approval_invalid", "{error}"),
            3 => assert_eq!(error["code"], "approval_not_given", "{error}"),
            _ => assert_eq!(error["approval_url"], URL, "{error}"),
        }
        assert_eq!(*server.ran.lock().unwrap(), 0);
    }
    // One this caller cannot read.
    let server = server(&["pending"]);
    assert_eq!(
        api(&server, &["--approval", "apr_9"]).status.code(),
        Some(1)
    );
}

#[test]
fn an_id_cannot_be_a_header_or_a_path() {
    let server = server(&["approved"]);
    for id in ["", "a b", "a\r\nX: y", "../projects", "a/b"] {
        let out = api(&server, &["--approval", id]);
        assert_eq!(out.status.code(), Some(64), "{id:?}");
    }
    assert!(server.api.requests().is_empty());
}

// --- Waited for -----------------------------------------------------------

#[test]
fn wait_polls_at_the_servers_pace_then_sends_the_identical_request_once() {
    let server = server(&["pending", "pending", "approved"]);
    let started = Instant::now();
    let out = api(&server, &["--wait", "--idempotency-key", "k"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        started.elapsed() >= Duration::from_secs(2),
        "ignored Retry-After"
    );
    assert_eq!(stdout(&out), "{\"guardrails\":{},\"ok\":true}");
    assert!(stderr(&out).contains(URL), "{}", stderr(&out));
    let sent = writes(&server);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].target, sent[1].target);
    assert_eq!(sent[0].body, sent[1].body);
    assert_eq!(*server.ran.lock().unwrap(), 1);
}

#[test]
fn wait_keeps_a_body_read_from_stdin() {
    let server = server(&["approved"]);
    let home = TempDir::new().unwrap();
    let out = with_stdin(
        signed_in(
            &server.api,
            home.path(),
            &["api", "PUT", "/x", "--data", "-", "--wait"],
        ),
        BODY.as_bytes(),
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(writes(&server)[1].body, BODY);
}

#[test]
fn wait_ends_with_3_when_the_answer_is_no_or_never_comes() {
    for status in ["declined", "expired", "cancelled"] {
        let server = server(&["pending", status]);
        let out = api(&server, &["--wait", "--json"]);
        assert_eq!(out.status.code(), Some(3), "{status}: {}", stdout(&out));
        let error = stdout_json(&out);
        assert_eq!(error["code"], "approval_not_given", "{error}");
        assert_eq!(*server.ran.lock().unwrap(), 0);
    }
    // Past its expires_at, whatever the server still calls it.
    let server = server_with(&["pending"], URL, "2020-01-01T00:00:00Z");
    let out = api(&server, &["--wait"]);
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
}

#[test]
fn an_approval_already_used_is_not_run_again() {
    let server = server(&["used"]);
    let out = api(&server, &["--wait"]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert_eq!(writes(&server).len(), 1);
}

#[test]
fn a_timeout_leaves_it_waiting() {
    let server = server(&["pending"]);
    let started = Instant::now();
    let out = api(&server, &["--wait", "--timeout", "1", "--json"]);
    assert_eq!(out.status.code(), Some(4), "{}", stdout(&out));
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(stdout_json(&out)["approval_id"], "apr_1");
}

#[test]
fn wait_with_an_approval_in_hand_waits_for_that_one() {
    let server = server(&["pending", "approved"]);
    let out = api(&server, &["--wait", "--approval", "apr_1"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(writes(&server).len(), 1);
}

#[test]
fn a_change_that_needs_no_approval_is_unaffected_by_the_flags() {
    let api = MockApi::start(|_| Reply::raw(200, "{}"));
    let home = TempDir::new().unwrap();
    let out = signed_in(&api, home.path(), &[&["api"], CHANGE, &["--wait"]].concat())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(api.requests().len(), 1);
}

#[test]
fn flags_that_make_no_sense_are_usage_errors() {
    let server = server(&["approved"]);
    for args in [
        &["api", "GET", "/x", "--wait"][..],
        &["api", "GET", "/x", "--approval", "apr_1"],
        &["api", "DELETE", "/x", "--timeout", "5"],
        &["api", "DELETE", "/x", "--no-browser"],
        &["api", "DELETE", "/x", "--wait", "--timeout", "0"],
        &["policy", "export", "--project-id", "p", "--wait"],
    ] {
        assert_eq!(run(&server, args).status.code(), Some(64), "{args:?}");
    }
}

// --- policy apply ---------------------------------------------------------

fn apply(server: &Server, extra: &[&str]) -> Output {
    let home = TempDir::new().unwrap();
    fs::write(
        home.path().join("p.yaml"),
        "guardrails:\n  toxicity:\n    threshold: 0.5\n",
    )
    .unwrap();
    signed_in(
        &server.api,
        home.path(),
        &[
            &["policy", "apply", "p.yaml", "--project-id", "p1", "--json"],
            extra,
        ]
        .concat(),
    )
    .output()
    .unwrap()
}

#[test]
fn policy_apply_is_refused_resumed_and_waited_for_alike() {
    let refused = server(&["pending"]);
    let out = apply(&refused, &[]);
    assert_eq!(out.status.code(), Some(4), "{}", stderr(&out));
    assert_eq!(stdout_json(&out)["code"], "approval_required");

    let resumed = server(&["approved"]);
    let out = apply(&resumed, &["--approval", "apr_1"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(stdout_json(&out)["applied"], true);

    let waited = server(&["pending", "approved"]);
    let out = apply(&waited, &["--wait"]);
    assert_eq!(stdout_json(&out)["applied"], true, "{}", stderr(&out));
    let sent = writes(&waited);
    assert_eq!(sent[0].body, sent[1].body);
}

// --- approvals ------------------------------------------------------------

#[test]
fn approvals_get_and_cancel() {
    let server = server(&["pending"]);
    let out = run(&server, &["approvals", "get", "apr_1", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let got = stdout_json(&out);
    assert_eq!(got["status"], "pending");
    assert_eq!(got["change"]["title"], "Turn PII detection off");
    assert_eq!(got["retry_after"], 1);

    let text = stdout(&run(&server, &["approvals", "get", "apr_1"]));
    for shown in ["pending", "Turn PII detection off", "Project Web", URL] {
        assert!(text.contains(shown), "{text}");
    }

    let out = run(&server, &["approvals", "cancel", "apr_1", "--json"]);
    assert_eq!(stdout_json(&out)["status"], "cancelled");
    let out = run(&server, &["approvals", "cancel", "apr_1"]);
    assert_eq!(out.status.code(), Some(0));

    let out = run(&server, &["approvals", "get", "apr_9", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout_json(&out)["status"], 404);
    for bad in ["../projects", ""] {
        assert_eq!(
            run(&server, &["approvals", "cancel", bad]).status.code(),
            Some(64)
        );
    }
}

#[test]
fn a_hostile_change_cannot_drive_the_terminal() {
    let api = MockApi::start(|_| {
        Reply::json(
            200,
            &json!({"id": "apr_1", "status": "pending\u{1b}[2J", "expires_at": LATER,
            "approval_url": "https://x/\u{1b}[31m", "change": {"title": "\u{1b}[31mHi", "details": {"a": "\u{7}"}}}),
        )
    });
    let home = TempDir::new().unwrap();
    let out = signed_in(&api, home.path(), &["approvals", "get", "apr_1"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(
        !stdout(&out).contains(['\u{1b}', '\u{7}']),
        "{:?}",
        stdout(&out)
    );
}

#[test]
fn a_wait_that_cannot_read_the_answer_still_shows_where_to_approve() {
    let api = MockApi::start(|request| {
        if request.method == "PUT" {
            required(URL, LATER)
        } else {
            Reply::json(500, &json!({"error": {"code": "X", "message": "down"}}))
        }
    });
    let home = TempDir::new().unwrap();
    let started = Instant::now();
    let out = signed_in(
        &api,
        home.path(),
        &[&["api"], CHANGE, &["--wait", "--timeout", "1"]].concat(),
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(stderr(&out).contains(URL), "{}", stderr(&out));
    assert!(stderr(&out).contains("apr_1"), "{}", stderr(&out));
    assert!(started.elapsed() < Duration::from_secs(8));
}
