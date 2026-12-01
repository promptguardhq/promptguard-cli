//! The port on this machine an approval comes back to (RFC 8252 section 7.3).

use crate::error::{PromptGuardError, Result};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

const POLL: Duration = Duration::from_millis(50);
/// A browser sends its request line at once; anything slower is not one.
const READ_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_REQUEST: usize = 8 * 1024;

pub struct Listener {
    listener: TcpListener,
    port: u16,
}

/// What one request to the port said.
enum Answer {
    Code(String),
    Denied,
    /// Not from the page this run opened: a probe, a stale tab, a favicon.
    Ignored,
}

impl Listener {
    /// The loopback address itself, never a name something could re-point, and
    /// a port the system picks.
    pub fn bind() -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| {
            PromptGuardError::Custom(format!(
                "Could not listen for the approval on this machine ({e}). Use --no-browser."
            ))
        })?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        Ok(Self { listener, port })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Wait for the page opened with `state` to answer.
    pub fn wait_for_code(&self, state: &str, timeout: Duration) -> Result<String> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            match self.listener.accept() {
                Ok((stream, _)) => match answer(stream, state) {
                    Answer::Code(code) => return Ok(code),
                    Answer::Denied => {
                        return Err(PromptGuardError::ApprovalNotGiven(
                            "The request was denied in the browser.".to_string(),
                        ))
                    },
                    Answer::Ignored => {},
                },
                Err(e) if e.kind() == ErrorKind::WouldBlock => std::thread::sleep(POLL),
                Err(e) => return Err(e.into()),
            }
        }
        Err(PromptGuardError::ApprovalNotGiven(format!(
            "No approval came within {} seconds.",
            timeout.as_secs()
        )))
    }
}

fn answer(mut stream: TcpStream, state: &str) -> Answer {
    let Some(target) = request_target(&mut stream) else {
        return Answer::Ignored;
    };
    let answer = read_answer(&target, state);
    let (status, text) = match &answer {
        Answer::Code(_) => ("200 OK", "Approved. Return to your terminal."),
        Answer::Denied => ("200 OK", "Not approved. Return to your terminal."),
        Answer::Ignored => ("404 Not Found", "Nothing here."),
    };
    let body = format!(
        "<!doctype html><meta charset=\"utf-8\"><title>PromptGuard</title>\
         <body style=\"font-family:system-ui;margin:4rem;text-align:center\"><p>{text}</p>\
         <p>You can close this tab.</p>"
    );
    // The browser's copy of the code stays out of a Referer and a cache.
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.flush();
    answer
}

/// The path and query of a GET, once its headers have arrived.
fn request_target(stream: &mut TcpStream) -> Option<String> {
    stream.set_nonblocking(false).ok()?;
    stream.set_read_timeout(Some(READ_TIMEOUT)).ok()?;
    let mut request = Vec::new();
    let mut chunk = [0u8; 1024];
    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
        let read = stream.read(&mut chunk).ok()?;
        if read == 0 || request.len() + read > MAX_REQUEST {
            return None;
        }
        request.extend_from_slice(&chunk[..read]);
    }
    let text = String::from_utf8_lossy(&request);
    let mut line = text.lines().next()?.split(' ');
    (line.next()? == "GET").then_some(())?;
    line.next().map(str::to_string)
}

fn read_answer(target: &str, state: &str) -> Answer {
    let Ok(url) = url::Url::parse(&format!("http://127.0.0.1{target}")) else {
        return Answer::Ignored;
    };
    let param = |name: &str| {
        url.query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    };
    if url.path() != "/callback" || param("state").as_deref() != Some(state) {
        return Answer::Ignored;
    }
    match param("code") {
        Some(code) if !code.is_empty() => Answer::Code(code),
        _ if param("error").is_some() => Answer::Denied,
        _ => Answer::Ignored,
    }
}

#[cfg(test)]
mod tests {
    use super::{read_answer, Answer};

    #[test]
    fn only_the_page_this_run_opened_is_answered() {
        assert!(
            matches!(read_answer("/callback?code=abc&state=s", "s"), Answer::Code(c) if c == "abc")
        );
        assert!(matches!(
            read_answer("/callback?error=access_denied&state=s", "s"),
            Answer::Denied
        ));
        for stray in [
            "/callback?code=abc&state=other",
            "/callback?code=abc",
            "/callback?error=access_denied",
            "/callback?code=&state=s",
            "/favicon.ico?code=abc&state=s",
            "/",
            "",
        ] {
            assert!(
                matches!(read_answer(stray, "s"), Answer::Ignored),
                "{stray}"
            );
        }
    }
}
