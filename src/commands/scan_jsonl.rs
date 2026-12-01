//! `scan --jsonl`: many texts, one API scan each, one NDJSON result per input
//! line, in input order.
//!
//! A reader thread parses lines and hands each to one of N workers over a
//! bounded channel; the main thread prints. Order comes from a queue of one
//! single-use channel per line, which the main thread empties front to back.
//! The queue is bounded, so a slow line holds the reader back rather than
//! filling memory, and a result is printed as soon as the ones before it are.

use super::scan::{ScanVerdict, SecurityScanResponse, EXIT_CLEAN, EXIT_FINDINGS};
use crate::api::{rate_limit_wait, PromptGuardClient, MAX_RATE_LIMIT_RETRIES};
use crate::error::{PromptGuardError, Result};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

/// Results the main thread may be waiting for, beyond the ones in flight.
const WINDOW: usize = 64;

/// How often a worker waiting out a rate limit looks for a stop.
const POLL: Duration = Duration::from_millis(50);

/// What came of one line.
struct Outcome {
    /// The NDJSON line to print.
    line: Map<String, Value>,
    kind: Kind,
}

enum Kind {
    Clean,
    Flagged,
    Blocked,
    Error,
    /// An error every other line would get too, as a person reads it.
    Fatal(String),
}

struct Job {
    line: u64,
    id: Option<Value>,
    content: String,
    done: SyncSender<Outcome>,
}

/// What the workers share: whether to stop, and until when to hold off.
struct Gate {
    stopped: AtomicBool,
    resume_at: Mutex<Instant>,
}

impl Gate {
    fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
    }

    fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// Hold every worker off for `wait`: the limit is the key's, not a line's.
    fn pause(&self, wait: Duration) {
        let until = Instant::now() + wait;
        let mut resume_at = self
            .resume_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *resume_at = (*resume_at).max(until);
    }

    /// Wait until requests may be sent. False if the run stopped instead.
    fn open(&self) -> bool {
        loop {
            if self.is_stopped() {
                return false;
            }
            let resume_at = *self
                .resume_at
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let left = resume_at.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return true;
            }
            thread::sleep(left.min(POLL));
        }
    }
}

/// Scan every line of `input` and print a result for each. Returns the process
/// exit code: 1 if any line errored, else 2 if any was blocked, else 0.
pub fn run(
    client: PromptGuardClient,
    input: Box<dyn BufRead + Send>,
    concurrency: usize,
) -> Result<i32> {
    let client = Arc::new(client);
    let gate = Arc::new(Gate {
        stopped: AtomicBool::new(false),
        resume_at: Mutex::new(Instant::now()),
    });
    let (queue, results) = sync_channel::<Receiver<Outcome>>(WINDOW);
    let (jobs, waiting) = sync_channel::<Job>(0);
    let waiting = Arc::new(Mutex::new(waiting));

    for _ in 0..concurrency {
        let (client, gate, waiting) =
            (Arc::clone(&client), Arc::clone(&gate), Arc::clone(&waiting));
        thread::Builder::new()
            .name("scan-jsonl-worker".to_string())
            .spawn(move || work(&client, &gate, &waiting))
            .map_err(PromptGuardError::Io)?;
    }
    let reader_gate = Arc::clone(&gate);
    thread::Builder::new()
        .name("scan-jsonl-reader".to_string())
        .spawn(move || read(input, &reader_gate, &queue, &jobs))
        .map_err(PromptGuardError::Io)?;

    Ok(print_results(&results, &gate))
}

/// Print results in order until the input ends, or, once the run stops, until
/// the lines already handed to a worker are printed: those were paid for. The
/// reader may be blocked on a stdin that never closes, so a stopped run does
/// not wait for it.
fn print_results(results: &Receiver<Receiver<Outcome>>, gate: &Gate) -> i32 {
    let (mut scanned, mut blocked, mut flagged, mut errors) = (0_u64, 0_u64, 0_u64, 0_u64);
    let mut stopped_by = None;
    let mut stdout = std::io::stdout();
    loop {
        // A worker that stops the run has its line in this queue already, so
        // a blocking read here always ends.
        let next = if gate.is_stopped() {
            results.try_recv().ok()
        } else {
            results.recv().ok()
        };
        let Some(result) = next else { break };
        let Ok(outcome) = result.recv() else {
            // A line the stop overtook has no result. Any other is a worker
            // that died, which is not a clean run.
            if !gate.is_stopped() {
                errors += 1;
            }
            continue;
        };
        match outcome.kind {
            Kind::Clean => scanned += 1,
            Kind::Flagged => {
                scanned += 1;
                flagged += 1;
            },
            Kind::Blocked => {
                scanned += 1;
                blocked += 1;
            },
            Kind::Error => errors += 1,
            Kind::Fatal(message) => {
                errors += 1;
                if stopped_by.is_none() {
                    stopped_by = Some((outcome.line["line"].clone(), message));
                }
            },
        }
        if writeln!(stdout, "{}", Value::Object(outcome.line)).is_err() {
            // The reader of our output has gone, as `| head` does.
            gate.stop();
            errors += 1;
            break;
        }
    }
    if let Some((line, message)) = stopped_by {
        eprintln!(
            "Stopped at line {line}: {}",
            crate::output::Output::printable(&message)
        );
    }
    eprintln!(
        "{scanned} scanned: {blocked} blocked, {flagged} flagged; {errors} {}",
        super::pluralize(
            usize::try_from(errors).unwrap_or(usize::MAX),
            "error",
            "errors"
        )
    );
    if errors > 0 {
        1
    } else if blocked > 0 {
        EXIT_FINDINGS
    } else {
        EXIT_CLEAN
    }
}

/// Parse lines and hand them out until the input ends or the run stops.
fn read(
    mut input: Box<dyn BufRead + Send>,
    gate: &Gate,
    queue: &SyncSender<Receiver<Outcome>>,
    jobs: &SyncSender<Job>,
) {
    let mut line: u64 = 0;
    loop {
        let mut bytes = Vec::new();
        let read = input.read_until(b'\n', &mut bytes);
        line += 1;
        if gate.is_stopped() || matches!(read, Ok(0)) {
            return;
        }
        let failed = read.is_err();
        let parsed = match read {
            Ok(_) => parse(&bytes, line == 1),
            Err(e) => Err(Invalid::new("io", format!("Could not read the input: {e}"))),
        };
        // The line's place in the order is taken before its work starts.
        let (done, result) = sync_channel(1);
        let (job, invalid) = match parsed {
            Ok(None) => continue,
            Ok(Some((id, content))) => (Some((id, content)), None),
            Err(invalid) => (None, Some(invalid)),
        };
        if queue.send(result).is_err() {
            return;
        }
        if let Some(invalid) = invalid {
            let _ = done.send(invalid.outcome(line));
        } else if let Some((id, content)) = job {
            let job = Job {
                line,
                id,
                content,
                done,
            };
            if jobs.send(job).is_err() {
                return;
            }
        }
        if failed {
            return;
        }
    }
}

/// A line that names no text to scan.
struct Invalid {
    code: &'static str,
    message: String,
    id: Option<Value>,
}

impl Invalid {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            id: None,
        }
    }

    fn outcome(self, line: u64) -> Outcome {
        let mut object = start(line, self.id);
        object.insert("error".to_string(), self.message.into());
        object.insert("code".to_string(), self.code.into());
        Outcome {
            line: object,
            kind: Kind::Error,
        }
    }
}

/// The id and text of a line; `None` for a blank one.
#[allow(clippy::type_complexity)]
fn parse(
    bytes: &[u8],
    first: bool,
) -> std::result::Result<Option<(Option<Value>, String)>, Invalid> {
    const EXPECTED: &str = "expected a JSON string, or an object with a string 'text' or 'content'";
    let invalid = |message: String| Invalid::new("invalid_line", message);

    let mut text = std::str::from_utf8(bytes).map_err(|_| invalid("not UTF-8".to_string()))?;
    if first {
        text = text.strip_prefix('\u{feff}').unwrap_or(text);
    }
    if text.trim().is_empty() {
        return Ok(None);
    }
    match serde_json::from_str(text) {
        Ok(Value::String(content)) => Ok(Some((None, content))),
        Ok(Value::Object(mut object)) => {
            let id = object.remove("id").filter(|id| !id.is_null());
            match object.remove("text").or_else(|| object.remove("content")) {
                Some(Value::String(content)) => Ok(Some((id, content))),
                _ => Err(Invalid {
                    id,
                    ..invalid(EXPECTED.to_string())
                }),
            }
        },
        Ok(_) => Err(invalid(EXPECTED.to_string())),
        Err(e) => Err(invalid(format!("not JSON: {e}"))),
    }
}

/// A result line's first fields.
fn start(line: u64, id: Option<Value>) -> Map<String, Value> {
    let mut object = Map::new();
    object.insert("line".to_string(), line.into());
    if let Some(id) = id {
        object.insert("id".to_string(), id);
    }
    object
}

/// Scan lines until there are none, or the run stops.
fn work(client: &PromptGuardClient, gate: &Gate, waiting: &Mutex<Receiver<Job>>) {
    loop {
        let job = waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .recv();
        let Ok(job) = job else { return };
        // After a stop, lines are taken and dropped, so the reader never waits
        // on a worker that has gone.
        if let Some(result) = scan(client, gate, &job.content) {
            let _ = job.done.send(outcome(job.line, job.id, result, gate));
        }
    }
}

/// Scan one text, waiting out a rate limit. `None` if the run stopped first.
fn scan(client: &PromptGuardClient, gate: &Gate, content: &str) -> Option<Result<Value>> {
    let mut attempt = 0;
    if !gate.open() {
        return None;
    }
    loop {
        let result = super::scan::post(client, content);
        let Some(wait) = result.as_ref().err().and_then(rate_limit_wait) else {
            return Some(result);
        };
        if attempt == MAX_RATE_LIMIT_RETRIES {
            return Some(result);
        }
        attempt += 1;
        gate.pause(wait);
        if !gate.open() {
            return Some(result);
        }
    }
}

fn outcome(line: u64, id: Option<Value>, result: Result<Value>, gate: &Gate) -> Outcome {
    let mut object = start(line, id);
    let result = result.and_then(|answer| {
        let verdict = SecurityScanResponse::deserialize(&answer)
            .map_err(|e| PromptGuardError::Api(format!("Failed to parse response: {e}")))?
            .verdict();
        Ok((verdict, answer))
    });
    let kind = match result {
        Ok((verdict, answer)) => {
            object.insert("result".to_string(), answer);
            match verdict {
                ScanVerdict::Blocked => Kind::Blocked,
                ScanVerdict::Flagged => Kind::Flagged,
                ScanVerdict::Clean => Kind::Clean,
            }
        },
        Err(e) => {
            object.append(&mut e.to_json());
            if stops_the_run(&e) {
                gate.stop();
                Kind::Fatal(e.to_string())
            } else {
                Kind::Error
            }
        },
    };
    Outcome { line: object, kind }
}

/// Whether every other line would fail the same way: the key is refused, the
/// quota is spent, or the API has asked this caller to stop.
fn stops_the_run(error: &PromptGuardError) -> bool {
    match error {
        PromptGuardError::Auth(_) | PromptGuardError::QuotaExceeded(_) => true,
        PromptGuardError::RateLimited(_) => rate_limit_wait(error).is_none(),
        _ => false,
    }
}
