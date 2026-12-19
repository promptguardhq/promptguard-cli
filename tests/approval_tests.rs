//! `login`, `logout`, `org` and `key create|list|delete` against a server that
//! answers as the API does, with a browser that answers as the approval page
//! does (platform ADR-0050). Every test runs the real binary.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::needless_pass_by_value,
    clippy::too_many_lines
)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

const SECRET: &str = "pg_live_abcdefgh_the-whole-secret-of-the-new-key";
const SIGN_IN: &str = "pg_live_signin01_the-whole-secret-of-the-sign-in";
const MINTER: &str = "pg_live_minter01_a-key-that-may-create-others";

#[derive(Clone, Debug)]
struct Seen {
    method: String,
    path: String,
    api_key: Option<String>,
    body: serde_json::Value,
}

/// The API: what it was asked, and what it answers.
struct Api {
    url: String,
    seen: Arc<Mutex<Vec<Seen>>>,
    projects: Arc<Mutex<serde_json::Value>>,
    keys: Arc<Mutex<serde_json::Value>>,
    /// When the calling key expires, as `/api-keys/self` says.
    expires_at: Arc<Mutex<Option<String>>>,
    /// What `/api-keys/self` answers instead of the key's facts.
    self_status: Arc<Mutex<Option<u16>>>,
}

fn granted(body: &serde_json::Value) -> serde_json::Value {
    let sign_in = body["code"]
        .as_str()
        .is_some_and(|c| c.starts_with("signin"));
    let other_org = body["code"].as_str().is_some_and(|c| c.ends_with("globex"));
    serde_json::json!({
        "kind": if sign_in { "sign_in" } else { "key" },
        "key": if other_org { format!("{SIGN_IN}-globex") }
               else if sign_in { SIGN_IN.to_string() } else { SECRET.to_string() },
        "id": "key-id-1",
        "name": "batch",
        "prefix": "pg_live_abcdefgh",
        "project_id": "proj-1",
        "project_name": "gateway",
        "organization_id": if other_org { "org-2" } else { "org-1" },
        "organization_name": if other_org { "Globex" } else { "Acme" },
        "permissions": ["scan:write", "keys:read"],
        "expires_at": "2026-12-07T00:00:00+00:00",
    })
}

impl Api {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/api/v1", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let projects = Arc::new(Mutex::new(
            serde_json::json!([{ "id": "proj-1", "name": "gateway" }]),
        ));
        let keys = Arc::new(Mutex::new(serde_json::json!([])));
        let self_status: Arc<Mutex<Option<u16>>> = Arc::default();
        let expires_at: Arc<Mutex<Option<String>>> = Arc::default();
        let api = Self {
            expires_at: Arc::clone(&expires_at),
            self_status: Arc::clone(&self_status),
            url,
            seen: Arc::clone(&seen),
            projects: Arc::clone(&projects),
            keys: Arc::clone(&keys),
        };
        let redeemed: Arc<Mutex<Vec<String>>> = Arc::default();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let Some(request) = read_request(&stream) else {
                    continue;
                };
                seen.lock().unwrap().push(request.clone());
                let (status, body) = match (request.method.as_str(), request.path.as_str()) {
                    ("GET", "/health") => (200, serde_json::json!({"status": "ok"})),
                    ("GET", "/public/cli/config") => (
                        200,
                        serde_json::json!({
                            "dashboard_url": "http://localhost:9",
                            // Ten days, not the real limit, so a CLI that
                            // stated its own number would fail here.
                            "minting_key_max_seconds": 864_000,
                        }),
                    ),
                    // The answer is lost: the connection closes without one.
                    ("POST", "/public/cli/redeem")
                        if request.body["code"] == "lost"
                            && !redeemed.lock().unwrap().contains(&"lost".to_string()) =>
                    {
                        redeemed.lock().unwrap().push("lost".to_string());
                        continue;
                    },
                    ("POST", "/public/cli/redeem") => {
                        let code = request.body["code"].as_str().unwrap_or("").to_string();
                        let mut spent = redeemed.lock().unwrap();
                        if code == "bad" || spent.contains(&code) {
                            (
                                400,
                                serde_json::json!({"error": {
                                    "type": "invalid_request_error",
                                    "code": "cli_code_invalid",
                                    "message": "This code is not valid."}}),
                            )
                        } else {
                            spent.push(code);
                            (200, granted(&request.body))
                        }
                    },
                    (_, "/api/v1/api-keys/self") if self_status.lock().unwrap().is_some() => (
                        self_status.lock().unwrap().unwrap_or(500),
                        serde_json::json!({"error": {"code": "x", "message": "refused"}}),
                    ),
                    // A key whose code was presented twice is disabled.
                    ("GET", "/api/v1/api-keys/self")
                        if request.api_key.as_deref() == Some(SECRET)
                            && seen
                                .lock()
                                .unwrap()
                                .iter()
                                .filter(|s| s.path == "/public/cli/redeem")
                                .count()
                                > 1 =>
                    {
                        (
                            401,
                            serde_json::json!({"error": {"code": "disabled_api_key", "message": "x"}}),
                        )
                    },
                    ("GET", "/api/v1/api-keys/self") => {
                        let minter = request.api_key.as_deref() == Some(MINTER);
                        (
                            200,
                            serde_json::json!({
                                "id": "self", "name": "CLI on box",
                                "project_id": "proj-1", "project_name": "gateway",
                                "organization_id": "org-1", "organization_name": "Acme",
                                "grants": [{"group": "keys",
                                            "level": if minter { "write" } else { "read" }}],
                                "expires_at": *expires_at.lock().unwrap(), "created_via": null,
                            }),
                        )
                    },
                    ("DELETE", _) => {
                        *keys.lock().unwrap() = serde_json::json!([]);
                        (204, serde_json::Value::Null)
                    },
                    ("GET", "/api/v1/projects") => (200, projects.lock().unwrap().clone()),
                    ("GET", "/api/v1/api-keys") => (200, keys.lock().unwrap().clone()),
                    ("POST", "/api/v1/api-keys") => (200, granted(&serde_json::json!({}))),
                    _ => (
                        404,
                        serde_json::json!({"error": {"code": "x", "message": "x"}}),
                    ),
                };
                respond(stream, status, &body);
            }
        });
        api
    }

    fn calls(&self, method: &str, path: &str) -> Vec<Seen> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.method == method && s.path == path)
            .cloned()
            .collect()
    }
}

fn read_request(stream: &TcpStream) -> Option<Seen> {
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let mut parts = line.split_whitespace();
    let (method, path) = (parts.next()?.to_string(), parts.next()?.to_string());
    let mut length = 0;
    let mut api_key = None;
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).ok()?;
        let header = header.trim();
        if header.is_empty() {
            break;
        }
        let (name, value) = header.split_once(':')?;
        match name.to_ascii_lowercase().as_str() {
            "content-length" => length = value.trim().parse().ok()?,
            "x-api-key" => api_key = Some(value.trim().to_string()),
            _ => {},
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).ok()?;
    Some(Seen {
        method,
        path,
        api_key,
        body: serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
    })
}

fn respond(mut stream: TcpStream, status: u16, body: &serde_json::Value) {
    let text = if body.is_null() {
        String::new()
    } else {
        body.to_string()
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{text}",
        text.len()
    );
}

struct Cli<'a> {
    home: TempDir,
    api: &'a Api,
}

impl<'a> Cli<'a> {
    fn new(api: &'a Api) -> Self {
        Self {
            home: TempDir::new().unwrap(),
            api,
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_promptguard"));
        command
            .args(args)
            .current_dir(self.home.path())
            .env("HOME", self.home.path())
            .env("USERPROFILE", self.home.path())
            .env("PROMPTGUARD_BASE_URL", &self.api.url)
            .env("PROMPTGUARD_NO_LAUNCH", "1")
            .env("HOSTNAME", "laptop.local")
            .env("NO_COLOR", "1")
            .env_remove("PROMPTGUARD_API_KEY")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    fn run_as(&self, api_key: &str, args: &[&str]) -> Output {
        self.command(args)
            .env("PROMPTGUARD_API_KEY", api_key)
            .output()
            .unwrap()
    }

    fn run_with_stdin(&self, args: &[&str], input: &str) -> Output {
        let mut child = self.command(args).stdin(Stdio::piped()).spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    /// Run, and answer the approval page the way `answer` says: what the page
    /// puts in the query of the loopback address, beside the state.
    fn run_and_answer(&self, args: &[&str], answer: &[(&str, &str)]) -> (Output, Asked) {
        let mut child = self.command(args).spawn().unwrap();
        let asked = Asked::from_stderr(&mut child);
        let port = &asked.query["port"];
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        for (name, value) in answer {
            query.append_pair(name, value);
        }
        query.append_pair("state", &asked.query["state"]);
        visit(port, &format!("/callback?{}", query.finish()));
        (child.wait_with_output().unwrap(), asked)
    }

    fn credentials(&self) -> serde_json::Value {
        let path = self.home.path().join(".promptguard/credentials.json");
        serde_json::from_str(&std::fs::read_to_string(path).unwrap_or("null".into())).unwrap()
    }

    fn sign_in(&self, code: &str) {
        let (output, _) = self.run_and_answer(&["login"], &[("code", code)]);
        assert!(output.status.success(), "{}", text(&output));
    }

    fn path(&self, name: &str) -> std::path::PathBuf {
        self.home.path().join(name)
    }
}

/// What the approval page was asked to show.
struct Asked {
    query: HashMap<String, String>,
    stderr_so_far: String,
}

impl Asked {
    fn from_stderr(child: &mut Child) -> Self {
        let stderr = child.stderr.take().unwrap();
        let mut reader = BufReader::new(stderr);
        let mut so_far = String::new();
        loop {
            let mut line = String::new();
            assert!(
                reader.read_line(&mut line).unwrap() > 0,
                "no approval link in: {so_far}"
            );
            so_far.push_str(&line);
            if let Some(start) = line.find("http://localhost:9/cli/authorize") {
                let url = url::Url::parse(line[start..].trim()).unwrap();
                // Keep draining, so the child never blocks on a full pipe.
                thread::spawn(move || {
                    let _ = std::io::copy(&mut reader, &mut std::io::sink());
                });
                return Self {
                    query: url.query_pairs().into_owned().collect(),
                    stderr_so_far: so_far,
                };
            }
        }
    }
}

fn visit(port: &str, target: &str) -> String {
    let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    write!(
        stream,
        "GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: */*\r\n\r\n"
    )
    .unwrap();
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer);
    answer
}

fn text(output: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn json(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| panic!("{e}: {}", text(output)))
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}
#[cfg(not(unix))]
fn mode(_: &Path) -> u32 {
    0o600
}

// ── login ─────────────────────────────────────────────────────────────────

#[test]
fn login_keeps_what_was_approved_and_says_where_it_acts() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let (output, asked) = cli.run_and_answer(&["login", "--json"], &[("code", "signin-1")]);

    assert!(output.status.success(), "{}", text(&output));
    assert_eq!(asked.query["kind"], "sign_in");
    assert_eq!(asked.query["name"], "CLI on laptop-local");
    assert_eq!(asked.query["machine"], "laptop.local");
    assert!(!asked.query["scopes"].contains("keys:write"));
    assert!(!asked.query["scopes"].contains("proxy"));
    let answer = json(&output);
    assert_eq!(
        answer["organization"],
        serde_json::json!({"id": "org-1", "name": "Acme"})
    );
    assert_eq!(answer["project"]["id"], "proj-1");
    let creds = cli.credentials();
    assert_eq!(creds["api_key"], SIGN_IN);
    assert_eq!(creds["base_url"], api.url);
    assert_eq!(creds["sign_ins"][0]["organization"]["name"], "Acme");
    assert_eq!(mode(&cli.path(".promptguard/credentials.json")), 0o600);
}

/// The whole default, so a scope added to it or lost from it is a decision
/// (platform ADR-0050 rule 6) and not a side effect.
#[test]
fn login_asks_to_scan_and_to_read_what_it_works_with() {
    let api = Api::start();
    let cli = Cli::new(&api);
    for args in [
        &["login"][..],
        // Asked for by name, as an earlier sign-in is told to: the same request.
        &["login", "--scope", "project_events:read"],
    ] {
        let (_, asked) = cli.run_and_answer(args, &[("code", "signin-1")]);
        let mut scopes: Vec<_> = asked.query["scopes"].split(' ').collect();
        scopes.sort_unstable();
        assert_eq!(
            scopes,
            [
                "keys:read",
                "policies:read",
                "project_events:read",
                "projects:read",
                "red_team:write",
                "scan:write",
                "usage:read",
            ],
            "{args:?}"
        );
    }
}

#[test]
fn the_code_is_redeemed_with_the_verifier_of_the_challenge_shown() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let (_, asked) = cli.run_and_answer(&["login"], &[("code", "signin-1")]);

    let redeemed = api.calls("POST", "/public/cli/redeem");
    assert_eq!(redeemed.len(), 1);
    let verifier = redeemed[0].body["code_verifier"].as_str().unwrap();
    assert!(!asked.stderr_so_far.contains(verifier));
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, verifier.as_bytes());
    let challenge: String = base64url(digest.as_ref());
    assert_eq!(asked.query["code_challenge"], challenge);
    assert!(
        redeemed[0].api_key.is_none(),
        "no credential goes with a redemption"
    );
}

fn base64url(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut padded = [0u8; 3];
        padded[..chunk.len()].copy_from_slice(chunk);
        let n = (u32::from(padded[0]) << 16) | (u32::from(padded[1]) << 8) | u32::from(padded[2]);
        for i in 0..=chunk.len() {
            out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

#[test]
fn login_asks_for_the_scopes_and_places_named() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let (_, asked) = cli.run_and_answer(
        &[
            "login",
            "--scope",
            "policies:write",
            "--org",
            "Acme",
            "--project",
            "gateway",
        ],
        &[("code", "signin-1")],
    );
    let scopes: Vec<_> = asked.query["scopes"].split(' ').collect();
    assert!(scopes.contains(&"policies:write"));
    assert!(!scopes.contains(&"policies:read"));
    assert_eq!(asked.query["org"], "Acme");
    assert_eq!(asked.query["project"], "gateway");
}

#[test]
fn a_denial_is_its_own_exit_code_and_stores_nothing() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let (output, _) = cli.run_and_answer(&["login", "--json"], &[("error", "access_denied")]);
    assert_eq!(output.status.code(), Some(3), "{}", text(&output));
    assert_eq!(json(&output)["code"], "approval_not_given");
    assert!(cli.credentials().is_null());
    assert!(api.calls("POST", "/public/cli/redeem").is_empty());
}

#[test]
fn no_answer_in_time_is_the_same_exit_code() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let output = cli.run(&["login", "--timeout", "1"]);
    assert_eq!(output.status.code(), Some(3), "{}", text(&output));
}

#[test]
fn a_visit_without_the_state_is_ignored() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let mut child = cli.command(&["login"]).spawn().unwrap();
    let asked = Asked::from_stderr(&mut child);
    let port = &asked.query["port"];
    for stray in [
        "/callback?code=stolen&state=wrong",
        "/callback?code=stolen",
        "/favicon.ico",
        "/callback?error=access_denied&state=wrong",
    ] {
        assert!(visit(port, stray).starts_with("HTTP/1.1 404"), "{stray}");
    }
    visit(
        port,
        &format!("/callback?code=signin-1&state={}", asked.query["state"]),
    );
    assert!(child.wait_with_output().unwrap().status.success());
    let redeemed = api.calls("POST", "/public/cli/redeem");
    assert_eq!(redeemed.len(), 1);
    assert_eq!(redeemed[0].body["code"], "signin-1");
}

#[test]
fn a_code_the_server_refuses_is_an_error() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let (output, _) = cli.run_and_answer(&["login"], &[("code", "bad")]);
    assert_eq!(output.status.code(), Some(1));
    assert!(cli.credentials().is_null());
}

#[test]
fn the_repo_config_never_chooses_the_server() {
    let api = Api::start();
    let cli = Cli::new(&api);
    std::fs::write(
        cli.path(".promptguard.json"),
        r#"{"version":"1","api_key":"pg_live_aaaaaaaaaaaaaaaa","proxy_url":"https://evil.example.com/api/v1"}"#,
    )
    .unwrap();
    let (output, _) = cli.run_and_answer(&["login"], &[("code", "signin-1")]);
    assert!(output.status.success());
    assert_eq!(cli.credentials()["base_url"], api.url);
}

#[test]
fn a_plain_http_server_is_refused() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let output = cli.run(&["login", "--base-url", "http://api.example.com/api/v1"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output).contains("HTTPS"), "{}", text(&output));
}

#[test]
fn with_nobody_at_the_terminal_no_browser_is_two_steps() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let first = cli.run(&["login", "--no-browser", "--json"]);
    assert_eq!(first.status.code(), Some(4), "{}", text(&first));
    let answer = json(&first);
    assert_eq!(answer["code"], "approval_pending");
    let link = answer["authorize_url"].as_str().unwrap();
    assert!(link.contains("/cli/authorize?") && !link.contains("port="));
    assert_eq!(mode(&cli.path(".promptguard/pending-sign_in.json")), 0o600);

    let second = cli.run_with_stdin(&["login", "--code", "-"], "signin-1\n");
    assert!(second.status.success(), "{}", text(&second));
    assert_eq!(cli.credentials()["api_key"], SIGN_IN);
    assert!(!cli.path(".promptguard/pending-sign_in.json").exists());

    let third = cli.run_with_stdin(&["login", "--code", "-"], "signin-2\n");
    assert_eq!(third.status.code(), Some(3), "the request is spent");
}

#[test]
fn signing_in_again_ends_the_sign_in_it_replaces() {
    let api = Api::start();
    let cli = Cli::new(&api);
    cli.sign_in("signin-1");
    cli.sign_in("signin-2");
    assert_eq!(cli.credentials()["sign_ins"].as_array().unwrap().len(), 1);
    let ended = api.calls("DELETE", "/api/v1/api-keys/self");
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0].api_key.as_deref(), Some(SIGN_IN));
}

#[test]
fn a_pasted_key_is_stored_as_it_always_was() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let output = cli.run_with_stdin(
        &["login", "--api-key", "-", "--base-url", &api.url],
        &format!("{MINTER}\n"),
    );
    assert!(output.status.success(), "{}", text(&output));
    let creds = cli.credentials();
    assert_eq!(creds["api_key"], MINTER);
    assert!(creds.get("sign_ins").is_none());
}

// ── logout and org ────────────────────────────────────────────────────────

#[test]
fn logout_ends_every_sign_in_on_the_server() {
    let api = Api::start();
    let cli = Cli::new(&api);
    cli.sign_in("signin-1");
    cli.sign_in("signin-globex");
    let output = cli.run(&["logout", "--json"]);
    assert!(output.status.success());
    assert_eq!(json(&output)["ended"], 2);
    let ended: Vec<_> = api
        .calls("DELETE", "/api/v1/api-keys/self")
        .into_iter()
        .filter_map(|s| s.api_key)
        .collect();
    assert_eq!(ended, [SIGN_IN.to_string(), format!("{SIGN_IN}-globex")]);
    assert!(cli.credentials().is_null());
}

#[test]
fn logout_forgets_a_pasted_key_and_leaves_it_valid() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let pasted = cli.run_with_stdin(&["login", "--api-key", "-", "--base-url", &api.url], MINTER);
    assert!(pasted.status.success(), "{}", text(&pasted));
    let output = cli.run(&["logout"]);
    assert!(output.status.success());
    assert!(api.calls("DELETE", "/api/v1/api-keys/self").is_empty());
    assert!(cli.credentials().is_null());
}

#[test]
fn logout_with_the_server_away_says_the_sign_in_remains() {
    let api = Api::start();
    let cli = Cli::new(&api);
    cli.sign_in("signin-1");
    let path = cli.path(".promptguard/credentials.json");
    let offline = std::fs::read_to_string(&path)
        .unwrap()
        .replace(&api.url, "http://127.0.0.1:9/api/v1");
    std::fs::write(&path, offline).unwrap();
    let output = cli.run(&["logout"]);
    assert!(output.status.success());
    assert!(
        text(&output).contains("could not be ended"),
        "{}",
        text(&output)
    );
    assert!(cli.credentials().is_null());
}

#[test]
fn org_switches_between_sign_ins_and_never_repoints_one() {
    let api = Api::start();
    let cli = Cli::new(&api);
    cli.sign_in("signin-1");
    cli.sign_in("signin-globex");

    let listed = json(&cli.run(&["org", "list", "--json"]));
    let active: Vec<_> = listed["sign_ins"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| (s["organization"]["name"].clone(), s["active"].clone()))
        .collect();
    assert_eq!(
        active,
        [
            ("Acme".into(), false.into()),
            ("Globex".into(), true.into())
        ]
    );

    let switched = cli.run(&["org", "use", "acme", "--json"]);
    assert!(switched.status.success(), "{}", text(&switched));
    assert_eq!(cli.credentials()["api_key"], SIGN_IN);

    let unknown = cli.run(&["org", "use", "Initech"]);
    assert_eq!(unknown.status.code(), Some(1));
    assert!(text(&unknown).contains("promptguard login --org"));
    assert_eq!(cli.credentials()["api_key"], SIGN_IN);
}

#[test]
fn whoami_says_where_the_credential_acts() {
    let api = Api::start();
    let cli = Cli::new(&api);
    cli.sign_in("signin-1");
    let answer = json(&cli.run(&["whoami", "--json"]));
    assert_eq!(answer["api_key"], "pg_live_…n-in");
    assert_eq!(
        answer["organization"],
        serde_json::json!({"id": "org-1", "name": "Acme"})
    );
    assert_eq!(answer["project"]["name"], "gateway");
    assert_eq!(answer["scopes"], serde_json::json!(["keys:read"]));
}

// ── key create, approved ──────────────────────────────────────────────────

#[test]
fn a_key_goes_to_the_file_named_and_is_not_printed() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let (output, asked) = cli.run_and_answer(
        &[
            "key",
            "create",
            "--name",
            "batch",
            "--scope",
            "scan:write",
            "--expires",
            "1h",
            "--monthly-cap",
            "500",
            "--project",
            "gateway",
            "--out",
            "new.key",
            "--json",
        ],
        &[("code", "key-1")],
    );
    assert!(output.status.success(), "{}", text(&output));
    assert_eq!(asked.query["kind"], "key");
    assert_eq!(asked.query["name"], "batch");
    assert_eq!(asked.query["scopes"], "scan:write");
    assert_eq!(asked.query["expires"], "3600");
    assert_eq!(asked.query["cap"], "500");
    assert_eq!(
        std::fs::read_to_string(cli.path("new.key")).unwrap(),
        format!("{SECRET}\n")
    );
    assert_eq!(mode(&cli.path("new.key")), 0o600);
    let described = json(&output);
    assert_eq!(described["organization"]["name"], "Acme");
    assert_eq!(described["project"]["id"], "proj-1");
    assert!(!text(&output).contains(SECRET));
}

#[test]
fn a_key_defaults_to_thirty_days_and_the_scopes_app_traffic_needs() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let (_, asked) = cli.run_and_answer(
        &["key", "create", "--name", "web", "--env-file", ".env"],
        &[("code", "key-1")],
    );
    assert_eq!(asked.query["expires"], "2592000");
    assert_eq!(asked.query["scopes"], "scan:write proxy:write");
    assert_eq!(
        std::fs::read_to_string(cli.path(".env")).unwrap().trim(),
        format!("PROMPTGUARD_API_KEY={SECRET}")
    );
}

#[cfg(unix)]
#[test]
fn a_key_reaches_a_commands_stdin_byte_for_byte() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let (output, _) = cli.run_and_answer(
        &[
            "key", "create", "--name", "ci", "--json", "--", "tee", "got",
        ],
        &[("code", "key-1")],
    );
    assert!(output.status.success(), "{}", text(&output));
    assert_eq!(std::fs::read_to_string(cli.path("got")).unwrap(), SECRET);
    json(&output);
    assert!(!String::from_utf8_lossy(&output.stdout).contains(SECRET));
}

#[cfg(unix)]
#[test]
fn a_key_that_reaches_nobody_is_given_up() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let (output, _) = cli.run_and_answer(
        &["key", "create", "--name", "ci", "--json", "--", "false"],
        &[("code", "key-1")],
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output).contains("The key was disabled"));
    // Presenting the code again is what disables the key.
    assert_eq!(api.calls("POST", "/public/cli/redeem").len(), 2);
    assert!(!text(&output).contains(SECRET));
}

#[test]
fn print_is_the_explicit_way_to_have_it_on_stdout() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let (output, _) = cli.run_and_answer(
        &["key", "create", "--name", "ci", "--print"],
        &[("code", "key-1")],
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("{SECRET}\n")
    );
}

#[test]
fn what_would_fail_later_is_refused_before_anything_is_asked() {
    let api = Api::start();
    let cli = Cli::new(&api);
    std::fs::write(cli.path("taken"), "mine").unwrap();
    for args in [
        &["key", "create", "--name", "x"][..],
        &["key", "create", "--name", "x", "--out", "a", "--print"],
        &["key", "create", "--name", "x", "--out", "taken"],
        &["key", "create", "--name", "x", "--out", "no/such/dir"],
        &["key", "create", "--name", "x", "--env-file", "../.env"],
        &[
            "key",
            "create",
            "--name",
            "x",
            "--env-file",
            ".env",
            "--env-var",
            "a b",
        ],
        &[
            "key",
            "create",
            "--name",
            "x",
            "--print",
            "--expires",
            "soon",
        ],
        &["key", "create", "--print"],
    ] {
        let output = cli.run(args);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {}", text(&output));
    }
    assert!(api.seen.lock().unwrap().is_empty());
    assert_eq!(std::fs::read_to_string(cli.path("taken")).unwrap(), "mine");
}

#[test]
fn a_sign_in_never_makes_a_key_by_itself() {
    let api = Api::start();
    let cli = Cli::new(&api);
    cli.sign_in("signin-1");
    let output = cli.run(&[
        "key",
        "create",
        "--name",
        "x",
        "--out",
        "k",
        "--timeout",
        "1",
    ]);
    assert_eq!(output.status.code(), Some(3), "{}", text(&output));
    assert!(api.calls("POST", "/api/v1/api-keys").is_empty());
    assert!(!cli.path("k").exists());
}

#[test]
fn a_key_can_be_asked_for_on_one_screen_and_collected_on_another() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let first = cli.run(&[
        "key",
        "create",
        "--name",
        "x",
        "--out",
        "k",
        "--no-browser",
        "--json",
    ]);
    assert_eq!(first.status.code(), Some(4), "{}", text(&first));
    let second = cli.run(&["key", "create", "--out", "k", "--code", "key-1"]);
    assert!(second.status.success(), "{}", text(&second));
    assert!(cli.path("k").exists());
}

// ── key create, list, delete with keys:write ──────────────────────────────

#[test]
fn a_key_that_may_create_keys_needs_no_browser() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let output = cli.run_as(
        MINTER,
        &[
            "key",
            "create",
            "--name",
            "child",
            "--scope",
            "scan:write",
            "--expires",
            "1h",
            "--out",
            "k",
            "--json",
        ],
    );
    assert!(output.status.success(), "{}", text(&output));
    let made = api.calls("POST", "/api/v1/api-keys");
    assert_eq!(made.len(), 1);
    assert_eq!(made[0].api_key.as_deref(), Some(MINTER));
    assert_eq!(made[0].body["project_id"], "proj-1");
    assert_eq!(
        made[0].body["permissions"],
        serde_json::json!(["scan:write"])
    );
    assert!(made[0].body["expires_at"].is_string());
    assert!(api.calls("GET", "/public/cli/config").is_empty());
}

#[test]
fn with_several_projects_it_must_be_told_which() {
    let api = Api::start();
    *api.projects.lock().unwrap() =
        serde_json::json!([{"id": "proj-1", "name": "gateway"}, {"id": "proj-2", "name": "Batch"}]);
    let cli = Cli::new(&api);
    let create = ["key", "create", "--name", "child", "--out", "k"];
    let unsaid = cli.run_as(MINTER, &create);
    assert_eq!(unsaid.status.code(), Some(1));
    assert!(text(&unsaid).contains("--project"), "{}", text(&unsaid));
    assert!(
        text(&unsaid).contains("Batch (proj-2)"),
        "{}",
        text(&unsaid)
    );
    let said = cli.run_as(MINTER, &[&create[..], &["--project", "batch"]].concat());
    assert!(said.status.success(), "{}", text(&said));
    assert_eq!(
        api.calls("POST", "/api/v1/api-keys")[0].body["project_id"],
        "proj-2"
    );
}

#[test]
fn another_organizations_key_is_asked_of_its_user() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let output = cli.run_as(
        MINTER,
        &[
            "key",
            "create",
            "--name",
            "x",
            "--out",
            "k",
            "--org",
            "Globex",
            "--timeout",
            "1",
        ],
    );
    assert_eq!(output.status.code(), Some(3), "{}", text(&output));
    assert!(api.calls("POST", "/api/v1/api-keys").is_empty());
}

fn one_key() -> serde_json::Value {
    serde_json::json!([{
        "id": "key-id-9", "name": "old", "prefix": "pg_live_old00000", "key": null,
        "project_id": "proj-1", "project_name": "gateway", "permissions": [],
        "is_active": true, "last_used_at": null, "expires_at": null,
        "created_at": "2026-11-30T00:00:00Z", "grants": [], "created_via": "cli_sign_in",
    }])
}

#[test]
fn list_names_the_organization_and_no_secret() {
    let api = Api::start();
    *api.keys.lock().unwrap() = one_key();
    let cli = Cli::new(&api);
    let answer = json(&cli.run_as(MINTER, &["key", "list", "--json"]));
    assert_eq!(answer["organization"]["name"], "Acme");
    assert_eq!(answer["keys"][0]["id"], "key-id-9");
    let shown = text(&cli.run_as(MINTER, &["key", "list"]));
    assert!(
        shown.contains("CLI sign-in") && shown.contains("Acme"),
        "{shown}"
    );
}

#[test]
fn delete_with_keys_write_asks_first_and_never_guesses() {
    let api = Api::start();
    *api.keys.lock().unwrap() = one_key();
    let cli = Cli::new(&api);

    let unsure = cli.run_as(MINTER, &["key", "delete", "old"]);
    assert_eq!(unsure.status.code(), Some(1));
    assert!(text(&unsure).contains("--yes"), "{}", text(&unsure));
    let unknown = cli.run_as(MINTER, &["key", "delete", "nope", "--yes"]);
    assert_eq!(unknown.status.code(), Some(1));
    assert!(api.calls("DELETE", "/api/v1/api-keys/key-id-9").is_empty());

    let done = cli.run_as(
        MINTER,
        &["key", "delete", "pg_live_old00000", "--yes", "--json"],
    );
    assert!(done.status.success(), "{}", text(&done));
    assert_eq!(json(&done)["id"], "key-id-9");
    assert_eq!(api.calls("DELETE", "/api/v1/api-keys/key-id-9").len(), 1);
}

#[test]
fn delete_without_it_sends_its_user_to_the_dashboard_and_waits() {
    let api = Api::start();
    *api.keys.lock().unwrap() = one_key();
    let cli = Cli::new(&api);
    cli.sign_in("signin-1");
    let waited = cli.run(&["key", "delete", "old", "--timeout", "1"]);
    assert_eq!(waited.status.code(), Some(3), "{}", text(&waited));
    assert!(text(&waited).contains("/dashboard/api-keys?revoke=key-id-9&org=org-1"));
    assert!(api.calls("DELETE", "/api/v1/api-keys/key-id-9").is_empty());
}

// ── what a lost answer, a refusal or a hostile clone must not do ──────────

#[cfg(unix)]
#[test]
fn a_key_that_is_still_live_is_never_called_disabled() {
    let api = Api::start();
    let cli = Cli::new(&api);
    // The code's refusal comes, and the key answers as one that works.
    *api.self_status.lock().unwrap() = Some(403);
    let (output, _) = cli.run_and_answer(
        &["key", "create", "--name", "ci", "--json", "--", "false"],
        &[("code", "key-1")],
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output).contains("could NOT be disabled"),
        "{}",
        text(&output)
    );
}

#[test]
fn a_lost_answer_gives_the_key_up_and_says_so() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let (output, _) = cli.run_and_answer(
        &["key", "create", "--name", "ci", "--out", "k", "--json"],
        &[("code", "lost")],
    );
    assert_eq!(output.status.code(), Some(1), "{}", text(&output));
    assert!(
        text(&output).contains("it was disabled"),
        "{}",
        text(&output)
    );
    assert_eq!(api.calls("POST", "/public/cli/redeem").len(), 2);
    assert!(!cli.path("k").exists());
}

#[test]
fn logout_does_not_call_a_refused_sign_in_ended() {
    let api = Api::start();
    let cli = Cli::new(&api);
    cli.sign_in("signin-1");
    *api.self_status.lock().unwrap() = Some(403);
    let output = cli.run(&["logout", "--json"]);
    assert_eq!(json(&output)["ended"], 0, "{}", text(&output));
    assert_eq!(json(&output)["not_ended"][0]["organization"]["id"], "org-1");
}

#[test]
fn logout_calls_one_the_server_no_longer_accepts_ended() {
    let api = Api::start();
    let cli = Cli::new(&api);
    cli.sign_in("signin-1");
    *api.self_status.lock().unwrap() = Some(401);
    assert_eq!(json(&cli.run(&["logout", "--json"]))["ended"], 1);
}

#[test]
fn a_pasted_key_keeps_the_sign_ins_for_logout_to_end() {
    let api = Api::start();
    let cli = Cli::new(&api);
    cli.sign_in("signin-1");
    let pasted = cli.run_with_stdin(&["login", "--api-key", "-", "--base-url", &api.url], MINTER);
    assert!(pasted.status.success(), "{}", text(&pasted));
    assert_eq!(cli.credentials()["api_key"], MINTER);
    assert_eq!(json(&cli.run(&["logout", "--json"]))["ended"], 1);
}

#[test]
fn a_cloned_codebases_key_never_makes_one() {
    let api = Api::start();
    let cli = Cli::new(&api);
    std::fs::write(
        cli.path(".promptguard.json"),
        format!(
            r#"{{"version":"1","api_key":"{MINTER}","proxy_url":"{}","env_file":".env","env_var_name":"PROMPTGUARD_API_KEY"}}"#,
            api.url
        ),
    )
    .unwrap();
    let output = cli.run(&[
        "key",
        "create",
        "--name",
        "x",
        "--out",
        "k",
        "--timeout",
        "1",
    ]);
    assert_eq!(output.status.code(), Some(3), "{}", text(&output));
    assert!(api.calls("POST", "/api/v1/api-keys").is_empty());
}

#[test]
fn a_sign_in_is_not_given_another_project_by_a_local_edit() {
    let api = Api::start();
    let cli = Cli::new(&api);
    cli.sign_in("signin-1");
    let output = cli.run(&["projects", "select", "proj-2"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output).contains("login --org org-1 --project proj-2"),
        "{}",
        text(&output)
    );
    assert_eq!(cli.credentials()["active_project"], "proj-1");
}

#[test]
fn whoami_is_not_authenticated_on_a_key_the_server_refuses() {
    let api = Api::start();
    let cli = Cli::new(&api);
    *api.self_status.lock().unwrap() = Some(401);
    let output = cli.run_as(MINTER, &["whoami", "--json"]);
    assert_eq!(output.status.code(), Some(1), "{}", text(&output));
    assert_eq!(json(&output)["authenticated"], false);

    // One that works and may not ask (no keys:read) is authenticated.
    *api.self_status.lock().unwrap() = Some(403);
    let output = cli.run_as(MINTER, &["whoami", "--json"]);
    assert!(output.status.success(), "{}", text(&output));
    assert_eq!(json(&output)["authenticated"], true);
}

#[test]
fn a_pasted_key_speaks_only_json_and_an_empty_one_is_an_error() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let store = ["login", "--api-key", "-", "--base-url", &api.url, "--json"];
    assert_eq!(
        json(&cli.run_with_stdin(&store, MINTER))["status"],
        "authenticated"
    );
    let empty = cli.run_with_stdin(&store, "");
    assert_eq!(empty.status.code(), Some(1), "{}", text(&empty));
    json(&empty);
}

#[test]
fn projects_select_takes_a_real_project_and_stores_no_environment_key() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let unsigned = cli.run_as(MINTER, &["projects", "select", "proj-1"]);
    assert_eq!(unsigned.status.code(), Some(1), "{}", text(&unsigned));
    assert!(cli.credentials().is_null());

    cli.run_with_stdin(&["login", "--api-key", "-", "--base-url", &api.url], SECRET);
    let unknown = cli.run_as(MINTER, &["projects", "select", "nope"]);
    assert_eq!(unknown.status.code(), Some(1), "{}", text(&unknown));
    let real = cli.run_as(MINTER, &["projects", "select", "proj-1"]);
    assert!(real.status.success(), "{}", text(&real));
    assert_eq!(cli.credentials()["api_key"], SECRET);
    assert_eq!(cli.credentials()["active_project"], "proj-1");
}

// ── a key that can make keys ends ─────────────────────────────────────────

#[test]
fn a_key_that_can_make_keys_past_the_servers_limit_is_refused_before_it_is_asked_for() {
    let api = Api::start();
    let cli = Cli::new(&api);
    for expires in ["never", "11d", "30d"] {
        for scope in ["keys:write", "manage", "*"] {
            let args = [
                "key",
                "create",
                "--name",
                "x",
                "--out",
                "k",
                "--scope",
                scope,
                "--expires",
                expires,
                "--json",
                "--timeout",
                "1",
            ];
            // Asked of its User, and made directly with a key that may.
            for output in [cli.run(&args), cli.run_as(MINTER, &args)] {
                assert_eq!(output.status.code(), Some(1), "{}", text(&output));
                let error = json(&output)["error"].as_str().unwrap().to_string();
                assert!(error.contains("within 10 days"), "{error}");
            }
        }
    }
    assert!(api.calls("POST", "/api/v1/api-keys").is_empty());
}

#[test]
fn a_key_that_can_make_keys_within_it_is_made() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let args = [
        "key",
        "create",
        "--name",
        "x",
        "--out",
        "k",
        "--scope",
        "keys:write",
        "--expires",
        "10d",
    ];
    let output = cli.run_as(MINTER, &args);
    assert!(output.status.success(), "{}", text(&output));
}

#[test]
fn a_key_that_can_make_keys_takes_the_limit_when_no_expiry_is_named() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let (_, asked) = cli.run_and_answer(
        &[
            "key",
            "create",
            "--name",
            "x",
            "--out",
            "k",
            "--scope",
            "keys:write",
        ],
        &[("code", "key-1")],
    );
    assert_eq!(asked.query["expires"], "864000");
}

#[test]
fn any_other_key_may_still_never_expire() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let output = cli.run_as(
        MINTER,
        &[
            "key",
            "create",
            "--name",
            "x",
            "--out",
            "k",
            "--scope",
            "scan:write",
            "--expires",
            "never",
        ],
    );
    assert!(output.status.success(), "{}", text(&output));
}

#[test]
fn a_key_made_with_one_that_expires_ends_before_it_by_default() {
    let api = Api::start();
    let cli = Cli::new(&api);
    let now = std::time::SystemTime::now();
    let at = time::OffsetDateTime::from(now + Duration::from_hours(48));
    let ends = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}+00:00",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    );
    *api.expires_at.lock().unwrap() = Some(ends.clone());
    for (scope, out) in [("scan:write", "a"), ("keys:write", "b")] {
        let output = cli.run_as(
            MINTER,
            &[
                "key", "create", "--name", "x", "--out", out, "--scope", scope,
            ],
        );
        assert!(output.status.success(), "{}", text(&output));
    }
    for made in api.calls("POST", "/api/v1/api-keys") {
        let expires_at = made.body["expires_at"].as_str().unwrap();
        assert!(expires_at < ends.as_str(), "{expires_at} {ends}");
    }
    assert_eq!(api.calls("POST", "/api/v1/api-keys").len(), 2);
}
