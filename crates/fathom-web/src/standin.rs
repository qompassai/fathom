//! The stand-in backend: record a site's network answers
//! into a versioned `standin.json`, verify the recording's
//! integrity, and replay it as a local mock server so
//! behaviour checks for web-backed targets can run offline
//! against recorded state.
//!
//! Design (adapted from the craft-anything `analysis/standin`
//! mechanism, re-implemented in fathom idiom; no upstream code
//! is carried):
//!
//! - **Record** (`web_standin_record`, Observe): an owned
//!   `curl` child under a fixed flag template fetches a
//!   caller-named bounded list of requests from one base URL
//!   (HTTPS, or HTTP on a loopback host only — the fixture
//!   route). Each answer is stored as method, path-and-query,
//!   status, response headers, and the exact body bytes
//!   (base64), with a per-body SHA-256. Credential-shaped
//!   response headers (`authorization`, `cookie`,
//!   `set-cookie`, `www-authenticate`, `proxy-authorization`)
//!   are dropped at record time and counted, never stored.
//! - **Format** (`fathom-standin/1`): the file carries a
//!   `digest` — a SHA-256 over the canonical per-entry lines
//!   (method, path, status, kept headers, body digest). Any
//!   mutation of a recorded answer breaks either its body
//!   digest or the file digest.
//! - **Verify** (`web_standin_verify`, Read): re-reads the
//!   file, checks format + version, recomputes every body
//!   digest and the file digest, and reports entry counts.
//!   A mutated recording fails here, typed — it never reaches
//!   replay.
//! - **Replay** (`web_standin_start` / `web_standin_stop`,
//!   Execute): start verifies the recording first, then binds
//!   a loopback-only HTTP server on an ephemeral port and
//!   serves the recorded answers: exact method + path-and-
//!   query match, repeated answers to one key served in
//!   recorded order (the last repeats), unknown keys answered
//!   404 with the nearest recorded paths named. Non-loopback
//!   `Host` headers are refused (DNS-rebinding discipline).
//!   Bodies are served byte-for-byte as recorded; only the
//!   framing headers (`content-length`, `connection`,
//!   `transfer-encoding`) are recomputed, never stored.
//!
//! Every bound is a named cap in `fathom_core::limits`.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::json;

use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::sha256_hex;
use fathom_core::limits::{
    WEB_FETCH_TIMEOUT_SECS, WEB_STANDIN_BODY_BYTES_MAX, WEB_STANDIN_ENTRIES_MAX,
    WEB_STANDIN_FILE_BYTES_MAX, WEB_STANDIN_REQUEST_BYTES_MAX, WEB_STANDIN_REQUESTS_MAX,
};
use fathom_core::process::{ProcessSpec, run};

/// The recording format name, carried in every file.
pub const STANDIN_FORMAT: &str = "fathom-standin";

/// The recording format version this implementation writes
/// and reads. A file with any other version is refused.
pub const STANDIN_VERSION: u32 = 1;

/// Response headers dropped at record time (credential
/// material must never reach the recording), compared
/// case-insensitively.
const DROPPED_RESPONSE_HEADERS: &[&str] = &[
    "authorization",
    "cookie",
    "proxy-authorization",
    "set-cookie",
    "www-authenticate",
];

/// Framing headers never stored and never replayed verbatim;
/// the replay server recomputes them from the body it sends.
const FRAMING_HEADERS: &[&str] = &["connection", "content-length", "transfer-encoding"];

/// One request the caller asks the recorder to make.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RecordRequest {
    /// HTTP method, upper-case ASCII (`GET`, `POST`, …).
    pub method: String,
    /// Path-and-query beginning with `/`, on the base URL.
    pub path: String,
    /// Optional request body (UTF-8 text), for writes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
}

/// One recorded answer.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct StandInEntry {
    /// HTTP method of the request this answered.
    pub method: String,
    /// Path-and-query the request was made to.
    pub path: String,
    /// HTTP status the site answered with.
    pub status: u16,
    /// Kept response headers, `(name, value)` in wire order,
    /// names lower-cased; credential and framing headers are
    /// absent (see the module docs).
    pub headers: Vec<(String, String)>,
    /// The exact body bytes, base64 (standard alphabet).
    pub body_base64: String,
    /// SHA-256 of the exact body bytes, hex.
    pub body_sha256: String,
    /// Position in the recording (0-based, recording order).
    pub order: u64,
}

/// One versioned stand-in recording.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct StandIn {
    /// [`STANDIN_FORMAT`].
    pub format: String,
    /// [`STANDIN_VERSION`].
    pub version: u32,
    /// The base URL every request was made against.
    pub base_url: String,
    /// Recorded answers, in recording order.
    pub entries: Vec<StandInEntry>,
    /// Credential-shaped response headers dropped while
    /// recording (count only; the values are nowhere here).
    pub dropped_headers: u64,
    /// SHA-256 over the canonical entry lines (see
    /// [`StandIn::compute_digest`]).
    pub digest: String,
}

impl StandIn {
    /// The canonical line one entry contributes to the file
    /// digest: every field that defines the answer, in a
    /// fixed order, so any mutation changes the digest.
    fn canonical_line(entry: &StandInEntry) -> String {
        let mut line = format!(
            "{}\n{}\n{}\n{}\n",
            entry.method, entry.path, entry.status, entry.body_sha256
        );
        for (name, value) in &entry.headers {
            line.push_str(name);
            line.push(':');
            line.push_str(value);
            line.push('\n');
        }
        line.push_str(&entry.body_base64);
        line
    }

    /// Recompute the file digest from the entries as held.
    pub fn compute_digest(&self) -> String {
        let mut material = format!("{STANDIN_FORMAT}/{STANDIN_VERSION}\n{}\n", self.base_url);
        for entry in &self.entries {
            material.push_str(&Self::canonical_line(entry));
            material.push_str("\n--\n");
        }
        sha256_hex(material.as_bytes())
    }

    /// Verify the recording's integrity: format, version,
    /// caps, every body digest against its stored bytes, and
    /// the file digest against the entries. Any mismatch is a
    /// typed refusal — a mutated recording fails here and is
    /// never replayed.
    pub fn verify(&self) -> Result<(), FathomError> {
        if self.format != STANDIN_FORMAT {
            return Err(invalid(format!(
                "not a {STANDIN_FORMAT} recording (format is {:?})",
                self.format
            )));
        }
        if self.version != STANDIN_VERSION {
            return Err(invalid(format!(
                "stand-in recording version {} is not supported (this build reads version {STANDIN_VERSION})",
                self.version
            )));
        }
        if self.entries.len() > WEB_STANDIN_ENTRIES_MAX {
            return Err(invalid(format!(
                "stand-in recording holds {} entries, over the cap of {WEB_STANDIN_ENTRIES_MAX}",
                self.entries.len()
            )));
        }
        for entry in &self.entries {
            let body = decode_body(entry)?;
            if body.len() > WEB_STANDIN_BODY_BYTES_MAX {
                return Err(invalid(format!(
                    "recorded body for {} {} is {} bytes, over the cap of {WEB_STANDIN_BODY_BYTES_MAX}",
                    entry.method,
                    entry.path,
                    body.len()
                )));
            }
            let actual = sha256_hex(&body);
            if actual != entry.body_sha256 {
                return Err(invalid(format!(
                    "recorded body for {} {} does not match its body_sha256 (recorded {}, recomputed {actual}): the recording has been mutated",
                    entry.method, entry.path, entry.body_sha256
                )));
            }
        }
        let digest = self.compute_digest();
        if digest != self.digest {
            return Err(invalid(format!(
                "stand-in file digest mismatch (recorded {}, recomputed {digest}): the recording has been mutated",
                self.digest
            )));
        }
        Ok(())
    }

    /// Serialize deterministically (sorted keys are serde's
    /// struct order; entries stay in recording order).
    pub fn to_bytes(&self) -> Result<Vec<u8>, FathomError> {
        serde_json::to_vec_pretty(self).map_err(|e| {
            FathomError::new(
                ErrorCode::ExecutionFailure,
                format!("cannot serialize the stand-in recording: {e}"),
            )
        })
    }

    /// Parse and verify a recording from its file bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FathomError> {
        if bytes.len() > WEB_STANDIN_FILE_BYTES_MAX {
            return Err(invalid(format!(
                "stand-in file is {} bytes, over the cap of {WEB_STANDIN_FILE_BYTES_MAX}",
                bytes.len()
            )));
        }
        let standin: StandIn = serde_json::from_slice(bytes).map_err(|e| {
            invalid(format!(
                "stand-in file is not valid {STANDIN_FORMAT} JSON: {e}"
            ))
        })?;
        standin.verify()?;
        Ok(standin)
    }

    /// Read, parse, and verify a recording from disk.
    pub fn load(path: &Path) -> Result<Self, FathomError> {
        let bytes = std::fs::read(path).map_err(|e| {
            FathomError::new(
                ErrorCode::ExecutionFailure,
                format!("cannot read the stand-in file {}: {e}", path.display()),
            )
        })?;
        Self::from_bytes(&bytes)
    }

    /// Find the recorded answer for one request. Repeated
    /// answers to the same key are served in recording order
    /// (the `turn`-th answer; past the end, the last repeats).
    pub fn answer(&self, method: &str, path: &str, turn: u64) -> Option<&StandInEntry> {
        let matches: Vec<&StandInEntry> = self
            .entries
            .iter()
            .filter(|e| e.method == method && e.path == path)
            .collect();
        if matches.is_empty() {
            return None;
        }
        let idx = usize::try_from(turn)
            .unwrap_or(usize::MAX)
            .min(matches.len() - 1);
        Some(matches[idx])
    }

    /// Recorded paths nearest to an unrecorded one (same
    /// first segment preferred), for the 404 answer.
    pub fn nearest_paths(&self, path: &str) -> Vec<String> {
        let first = path.split('/').nth(1).unwrap_or("");
        let mut paths: Vec<String> = self.entries.iter().map(|e| e.path.clone()).collect();
        paths.sort();
        paths.dedup();
        paths.sort_by_key(|p| {
            let same_head = p.split('/').nth(1).unwrap_or("") == first;
            !same_head
        });
        paths.truncate(5);
        paths
    }
}

fn invalid(message: String) -> FathomError {
    FathomError::new(ErrorCode::InvalidRequest, message)
}

fn decode_body(entry: &StandInEntry) -> Result<Vec<u8>, FathomError> {
    base64::engine::general_purpose::STANDARD
        .decode(&entry.body_base64)
        .map_err(|e| {
            invalid(format!(
                "recorded body for {} {} is not valid base64: {e}",
                entry.method, entry.path
            ))
        })
}

/// The decoded body bytes of one entry (post-verification).
pub fn entry_body(entry: &StandInEntry) -> Result<Vec<u8>, FathomError> {
    decode_body(entry)
}

/// Validate the base URL for recording: HTTPS anywhere, HTTP
/// only on a loopback host (the offline fixture route). No
/// user-info, no query, no fragment.
pub fn validate_base_url(url: &str) -> Result<String, FathomError> {
    if url.contains(char::is_whitespace) || url.contains('@') {
        return Err(invalid(format!(
            "stand-in base URL {url:?} must not contain whitespace or user-info"
        )));
    }
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| invalid(format!("stand-in base URL {url:?} has no scheme")))?;
    let authority = rest.split('/').next().unwrap_or("");
    let host = authority
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(authority)
        .trim_matches(|c| c == '[' || c == ']');
    let loopback = matches!(host, "127.0.0.1" | "localhost" | "::1");
    match scheme {
        "https" => {}
        "http" if loopback => {}
        "http" => {
            return Err(invalid(format!(
                "stand-in recording over plain HTTP is loopback-only (fixtures); {url:?} is not a loopback URL — use HTTPS"
            )));
        }
        other => {
            return Err(invalid(format!(
                "stand-in base URL scheme {other:?} is not http or https"
            )));
        }
    }
    if rest.contains('?') || rest.contains('#') {
        return Err(invalid(format!(
            "stand-in base URL {url:?} must not carry a query or fragment"
        )));
    }
    Ok(url.trim_end_matches('/').to_string())
}

/// Validate one request path: absolute path-and-query only,
/// no scheme, no whitespace or control characters.
pub fn validate_request_path(path: &str) -> Result<(), FathomError> {
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(invalid(format!(
            "stand-in request path {path:?} must be an absolute path-and-query beginning with a single '/' and contain no whitespace"
        )));
    }
    Ok(())
}

/// One fetched answer, before it becomes a recording entry.
pub struct FetchedAnswer {
    /// HTTP status.
    pub status: u16,
    /// Response headers in wire order, names lower-cased.
    pub headers: Vec<(String, String)>,
    /// Exact body bytes.
    pub body: Vec<u8>,
}

/// The fetch seam: the production implementation is the
/// owned `curl` child; tests may inject another.
pub trait Fetcher {
    /// Fetch one request from `url` (base + path already
    /// joined and validated).
    fn fetch(
        &self,
        method: &str,
        url: &str,
        body: Option<&str>,
    ) -> Result<FetchedAnswer, FathomError>;
}

/// The production fetcher: an owned `curl` child under a
/// fixed flag template (the transport.rs discipline) —
/// `--disable`, protocols pinned to http/https, no cookies,
/// no config, no proxy flags, no credential slot; headers
/// and body and status all read from the one capture.
pub struct CurlFetcher {
    /// The fetcher program (config's `web.fetcher_program`).
    pub program: PathBuf,
    /// Scratch dir the child runs in (its `HOME`).
    pub scratch: PathBuf,
}

const HEADER_TRAILER: &str = "\n<<<FATHOM-STANDIN-STATUS:";

impl CurlFetcher {
    fn args(&self, method: &str, url: &str, body: Option<&str>) -> Vec<String> {
        let mut args = vec![
            "--disable".to_string(),
            "--silent".to_string(),
            "--show-error".to_string(),
            "--proto".to_string(),
            "=http,https".to_string(),
            "--max-time".to_string(),
            format!("{}", WEB_FETCH_TIMEOUT_SECS.saturating_sub(5).max(5)),
            "--include".to_string(),
            "--request".to_string(),
            method.to_string(),
        ];
        if let Some(body) = body {
            args.push("--data-binary".to_string());
            args.push(body.to_string());
        }
        args.push("--write-out".to_string());
        args.push(format!("{HEADER_TRAILER}%{{http_code}}>>>"));
        args.push(url.to_string());
        args
    }
}

impl Fetcher for CurlFetcher {
    fn fetch(
        &self,
        method: &str,
        url: &str,
        body: Option<&str>,
    ) -> Result<FetchedAnswer, FathomError> {
        let spec = ProcessSpec {
            args: self.args(method, url, body),
            cwd: Some(self.scratch.clone()),
            env: vec![(
                "HOME".to_string(),
                self.scratch.to_string_lossy().into_owned(),
            )],
            output_cap: WEB_STANDIN_BODY_BYTES_MAX + WEB_STANDIN_REQUEST_BYTES_MAX,
            program: self.program.to_string_lossy().into_owned(),
            timeout: Duration::from_secs(WEB_FETCH_TIMEOUT_SECS),
        };
        let outcome = run(&spec)?;
        if outcome.timed_out {
            return Err(FathomError::new(
                ErrorCode::ProviderTimeout,
                format!(
                    "the stand-in fetch of {url} exceeded its {WEB_FETCH_TIMEOUT_SECS}s bound and was killed"
                ),
            ));
        }
        if outcome.stdout_truncated {
            return Err(invalid(format!(
                "the answer from {url} exceeds the stand-in body cap of {WEB_STANDIN_BODY_BYTES_MAX} bytes"
            )));
        }
        parse_curl_capture(&outcome.stdout)
    }
}

/// Parse the `--include` capture: header block, blank line,
/// body, then the status trailer appended after the body.
pub fn parse_curl_capture(stdout: &[u8]) -> Result<FetchedAnswer, FathomError> {
    let trailer_at = stdout
        .windows(HEADER_TRAILER.len())
        .rposition(|w| w == HEADER_TRAILER.as_bytes())
        .ok_or_else(|| invalid("the fetch capture has no status trailer".to_string()))?;
    let status_text = String::from_utf8_lossy(&stdout[trailer_at + HEADER_TRAILER.len()..])
        .trim_end_matches('>')
        .trim()
        .to_string();
    let status: u16 = status_text.parse().map_err(|_| {
        invalid(format!(
            "the fetch capture's status {status_text:?} is not a number"
        ))
    })?;
    let head_and_body = &stdout[..trailer_at];
    // Header block ends at the first blank line (CRLF or LF).
    let (head, body) = split_head(head_and_body)?;
    let mut headers = Vec::new();
    for line in head.lines().skip(1) {
        // Skip the status line; continuation lines (folded
        // headers) are joined by curl rarely — treat a line
        // without ':' as part of the previous value.
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        } else if let Some(last) = headers.last_mut() {
            last.1.push(' ');
            last.1.push_str(line.trim());
        }
    }
    Ok(FetchedAnswer {
        status,
        headers,
        body: body.to_vec(),
    })
}

fn split_head(bytes: &[u8]) -> Result<(String, &[u8]), FathomError> {
    if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
        Ok((
            String::from_utf8_lossy(&bytes[..pos]).into_owned(),
            &bytes[pos + 4..],
        ))
    } else if let Some(pos) = bytes.windows(2).position(|w| w == b"\n\n") {
        Ok((
            String::from_utf8_lossy(&bytes[..pos]).into_owned(),
            &bytes[pos + 2..],
        ))
    } else {
        Err(invalid(
            "the fetch capture has no header/body separator".to_string(),
        ))
    }
}

/// Record a set of requests against `base_url` through
/// `fetcher` into a verified-in-memory [`StandIn`]. Refuses
/// before any fetch if a path or the request count is out of
/// bounds; a fetch failure aborts the recording whole (a
/// partial recording is never written as if complete).
pub fn record(
    fetcher: &dyn Fetcher,
    base_url: &str,
    requests: &[RecordRequest],
) -> Result<StandIn, FathomError> {
    let base = validate_base_url(base_url)?;
    if requests.is_empty() || requests.len() > WEB_STANDIN_REQUESTS_MAX {
        return Err(invalid(format!(
            "a stand-in recording takes 1..={WEB_STANDIN_REQUESTS_MAX} requests (got {})",
            requests.len()
        )));
    }
    for request in requests {
        validate_request_path(&request.path)?;
        if request.method.is_empty()
            || !request
                .method
                .chars()
                .all(|c| c.is_ascii_uppercase() || c == '-')
        {
            return Err(invalid(format!(
                "stand-in request method {:?} must be upper-case ASCII",
                request.method
            )));
        }
    }
    let mut entries = Vec::new();
    let mut dropped_headers = 0_u64;
    for (i, request) in requests.iter().enumerate() {
        let url = format!("{base}{}", request.path);
        let answer = fetcher.fetch(&request.method, &url, request.body.as_deref())?;
        if answer.body.len() > WEB_STANDIN_BODY_BYTES_MAX {
            return Err(invalid(format!(
                "the answer to {} {} is {} bytes, over the stand-in body cap of {WEB_STANDIN_BODY_BYTES_MAX}",
                request.method,
                request.path,
                answer.body.len()
            )));
        }
        let mut headers = Vec::new();
        for (name, value) in answer.headers {
            if DROPPED_RESPONSE_HEADERS.contains(&name.as_str()) {
                dropped_headers += 1;
            } else if !FRAMING_HEADERS.contains(&name.as_str()) {
                headers.push((name, value));
            }
        }
        entries.push(StandInEntry {
            method: request.method.clone(),
            path: request.path.clone(),
            status: answer.status,
            headers,
            body_base64: base64::engine::general_purpose::STANDARD.encode(&answer.body),
            body_sha256: sha256_hex(&answer.body),
            order: i as u64,
        });
    }
    let mut standin = StandIn {
        format: STANDIN_FORMAT.to_string(),
        version: STANDIN_VERSION,
        base_url: base,
        entries,
        dropped_headers,
        digest: String::new(),
    };
    standin.digest = standin.compute_digest();
    standin.verify()?;
    Ok(standin)
}

/// Shared replay state: the verified recording plus the
/// per-key turn counters and the served/refused tallies.
struct ReplayState {
    standin: StandIn,
    turns: Mutex<std::collections::HashMap<(String, String), u64>>,
    served: AtomicU64,
    refused: AtomicU64,
}

/// A running replay server. Dropping it (or calling
/// [`ReplayServer::stop`]) shuts the listener down.
pub struct ReplayServer {
    state: Arc<ReplayState>,
    shutdown: Arc<AtomicBool>,
    port: u16,
    join: Option<std::thread::JoinHandle<()>>,
}

impl ReplayServer {
    /// Bind `127.0.0.1` on an ephemeral port and serve
    /// `standin` (which the caller has already verified;
    /// this re-verifies so a mutated recording cannot be
    /// served through any route).
    pub fn start(standin: StandIn) -> Result<Self, FathomError> {
        standin.verify()?;
        let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| {
            FathomError::new(
                ErrorCode::ExecutionFailure,
                format!("cannot bind the stand-in replay server on loopback: {e}"),
            )
        })?;
        let port = listener.local_addr().map(|a| a.port()).map_err(|e| {
            FathomError::new(
                ErrorCode::ExecutionFailure,
                format!("cannot read the replay server's bound address: {e}"),
            )
        })?;
        listener.set_nonblocking(true).map_err(|e| {
            FathomError::new(
                ErrorCode::ExecutionFailure,
                format!("cannot set the replay listener nonblocking: {e}"),
            )
        })?;
        let state = Arc::new(ReplayState {
            standin,
            turns: Mutex::new(std::collections::HashMap::new()),
            served: AtomicU64::new(0),
            refused: AtomicU64::new(0),
        });
        let shutdown = Arc::new(AtomicBool::new(false));
        let join = {
            let state = Arc::clone(&state);
            let shutdown = Arc::clone(&shutdown);
            std::thread::spawn(move || accept_loop(&listener, &state, &shutdown))
        };
        Ok(Self {
            state,
            shutdown,
            port,
            join: Some(join),
        })
    }

    /// The loopback URL the mock is served on.
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// The bound port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Answers served so far.
    pub fn served(&self) -> u64 {
        self.state.served.load(Ordering::SeqCst)
    }

    /// Requests refused so far (bad Host, unparseable).
    pub fn refused(&self) -> u64 {
        self.state.refused.load(Ordering::SeqCst)
    }

    /// Stop serving and join the accept thread.
    pub fn stop(mut self) -> (u64, u64) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
        (self.served(), self.refused())
    }
}

impl Drop for ReplayServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }
}

fn accept_loop(listener: &TcpListener, state: &Arc<ReplayState>, shutdown: &Arc<AtomicBool>) {
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let state = Arc::clone(state);
                std::thread::spawn(move || handle_connection(stream, &state));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(_) => break,
        }
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Recorded",
    }
}

fn host_is_loopback(host: &str) -> bool {
    let host = host
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(host)
        .trim_matches(|c| c == '[' || c == ']');
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

fn handle_connection(mut stream: TcpStream, state: &Arc<ReplayState>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut raw = Vec::new();
    let mut chunk = [0_u8; 8192];
    // Read until the header block is complete and the
    // declared content-length of body bytes has arrived.
    loop {
        // (header-block length, declared body length), once
        // the header block is in hand.
        let framing = split_head(&raw).ok().map(|(head, body)| {
            let mut want = 0_usize;
            for line in head.lines().skip(1) {
                if let Some((name, value)) = line.split_once(':')
                    && name.trim().eq_ignore_ascii_case("content-length")
                {
                    want = value.trim().parse().unwrap_or(0);
                }
            }
            (raw.len() - body.len(), want)
        });
        if let Some((head_len, want)) = framing
            && raw.len() - head_len >= want
        {
            break;
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() > WEB_STANDIN_REQUEST_BYTES_MAX {
                    state.refused.fetch_add(1, Ordering::SeqCst);
                    return;
                }
            }
            Err(_) => return,
        }
    }
    let Ok((head, _body)) = split_head(&raw) else {
        state.refused.fetch_add(1, Ordering::SeqCst);
        return;
    };
    let mut lines = head.lines();
    let Some(request_line) = lines.next() else {
        state.refused.fetch_add(1, Ordering::SeqCst);
        return;
    };
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        state.refused.fetch_add(1, Ordering::SeqCst);
        return;
    };
    let method = method.to_string();
    let target = target.to_string();
    let mut host_ok = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("host")
        {
            host_ok = host_is_loopback(value.trim());
        }
    }
    if !host_ok {
        state.refused.fetch_add(1, Ordering::SeqCst);
        let _ = write_response(
            &mut stream,
            403,
            &[("content-type", "application/json")],
            br#"{"error":"host_not_loopback"}"#,
            &method,
        );
        return;
    }
    // The request target may be an absolute URI from a proxy-
    // shaped client; reduce it to path-and-query.
    let path = if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        match rest.find('/') {
            Some(at) => rest[at..].to_string(),
            None => "/".to_string(),
        }
    } else {
        target
    };
    let turn = {
        let mut turns = state.turns.lock().unwrap_or_else(|p| p.into_inner());
        let counter = turns.entry((method.clone(), path.clone())).or_insert(0);
        let turn = *counter;
        *counter += 1;
        turn
    };
    match state.standin.answer(&method, &path, turn) {
        Some(entry) => {
            let Ok(body) = decode_body(entry) else {
                state.refused.fetch_add(1, Ordering::SeqCst);
                return;
            };
            let headers: Vec<(&str, &str)> = entry
                .headers
                .iter()
                .map(|(n, v)| (n.as_str(), v.as_str()))
                .collect();
            if write_response(&mut stream, entry.status, &headers, &body, &method).is_ok() {
                state.served.fetch_add(1, Ordering::SeqCst);
            }
        }
        None => {
            let nearest = state.standin.nearest_paths(&path);
            let body = json!({
                "error": "no_recorded_answer",
                "method": method,
                "path": path,
                "nearest_recorded_paths": nearest,
            })
            .to_string();
            if write_response(
                &mut stream,
                404,
                &[("content-type", "application/json")],
                body.as_bytes(),
                &method,
            )
            .is_ok()
            {
                state.served.fetch_add(1, Ordering::SeqCst);
            }
        }
    }
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    headers: &[(&str, &str)],
    body: &[u8],
    method: &str,
) -> std::io::Result<()> {
    let status = if (200..=599).contains(&status) {
        status
    } else {
        500
    };
    let mut head = format!("HTTP/1.1 {status} {}\r\n", reason_phrase(status));
    for (name, value) in headers {
        // Header values with CR/LF would split the response;
        // a recorded value carrying them is not sent.
        if value.contains('\r') || value.contains('\n') {
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    let bodiless = method == "HEAD" || matches!(status, 204 | 304);
    head.push_str(&format!(
        "content-length: {}\r\nconnection: close\r\n\r\n",
        if bodiless { 0 } else { body.len() }
    ));
    stream.write_all(head.as_bytes())?;
    if !bodiless {
        stream.write_all(body)?;
    }
    stream.flush()
}

/// Resolve a caller-named recording inside the stand-in
/// directory. The name must be a plain file name (no path
/// separators, no traversal), so a tool argument can never
/// point the reader outside the directory.
pub fn standin_file(dir: &Path, name: &str) -> Result<PathBuf, FathomError> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || !name.ends_with(".json")
    {
        return Err(invalid(format!(
            "stand-in file name {name:?} must be a plain *.json file name with no path separators"
        )));
    }
    Ok(dir.join(name))
}

/// The one running replay server, for the start/stop tools.
/// The MCP/CLI process owns it; a second start is refused
/// until the first is stopped.
static RUNNING: Mutex<Option<ReplayServer>> = Mutex::new(None);

/// Start the process-wide replay server from a verified
/// recording.
pub fn start_running(standin: StandIn) -> Result<(String, u16, usize), FathomError> {
    let mut guard = RUNNING.lock().unwrap_or_else(|p| p.into_inner());
    if guard.is_some() {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            "a stand-in replay server is already running; call web_standin_stop first".to_string(),
        ));
    }
    let entries = standin.entries.len();
    let server = ReplayServer::start(standin)?;
    let url = server.url();
    let port = server.port();
    *guard = Some(server);
    Ok((url, port, entries))
}

/// Stop the process-wide replay server, returning
/// (served, refused).
pub fn stop_running() -> Result<(u64, u64), FathomError> {
    let mut guard = RUNNING.lock().unwrap_or_else(|p| p.into_inner());
    match guard.take() {
        Some(server) => Ok(server.stop()),
        None => Err(FathomError::new(
            ErrorCode::InvalidRequest,
            "no stand-in replay server is running".to_string(),
        )),
    }
}

/// Whether the process-wide replay server is running, and
/// its URL if so.
pub fn running_url() -> Option<String> {
    RUNNING
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_ref()
        .map(|s| s.url())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixtureFetcher;
    impl Fetcher for FixtureFetcher {
        fn fetch(
            &self,
            method: &str,
            url: &str,
            _body: Option<&str>,
        ) -> Result<FetchedAnswer, FathomError> {
            let path = url.split("127.0.0.1:9").nth(1).unwrap_or("/");
            let (status, body) = match (method, path) {
                ("GET", "/hello") => (200, b"hello stand-in".to_vec()),
                ("GET", "/bin") => (200, (0_u8..=255).collect()),
                _ => (404, b"nope".to_vec()),
            };
            Ok(FetchedAnswer {
                status,
                headers: vec![
                    ("content-type".to_string(), "text/plain".to_string()),
                    ("set-cookie".to_string(), "session=secret".to_string()),
                ],
                body,
            })
        }
    }

    fn recorded() -> StandIn {
        record(
            &FixtureFetcher,
            "http://127.0.0.1:9",
            &[
                RecordRequest {
                    method: "GET".to_string(),
                    path: "/hello".to_string(),
                    body: None,
                },
                RecordRequest {
                    method: "GET".to_string(),
                    path: "/bin".to_string(),
                    body: None,
                },
            ],
        )
        .unwrap()
    }

    #[test]
    fn record_drops_credential_headers_and_verifies() {
        let standin = recorded();
        assert_eq!(standin.dropped_headers, 2);
        assert!(
            standin
                .entries
                .iter()
                .all(|e| e.headers.iter().all(|(n, _)| n != "set-cookie"))
        );
        standin.verify().unwrap();
    }

    #[test]
    fn adversarial_mutated_body_fails_verification() {
        let mut standin = recorded();
        standin.entries[0].body_base64 =
            base64::engine::general_purpose::STANDARD.encode(b"tampered");
        let err = standin.verify().unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest);
    }

    #[test]
    fn adversarial_mutated_status_fails_the_file_digest() {
        let mut standin = recorded();
        standin.entries[0].status = 500;
        assert!(standin.verify().is_err());
    }

    #[test]
    fn adversarial_non_loopback_http_base_is_refused() {
        let err = validate_base_url("http://example.com").unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest);
        assert!(validate_base_url("https://example.com").is_ok());
        assert!(validate_base_url("http://127.0.0.1:8080").is_ok());
    }

    #[test]
    fn adversarial_file_name_traversal_is_refused() {
        assert!(standin_file(Path::new("/tmp/x"), "../evil.json").is_err());
        assert!(standin_file(Path::new("/tmp/x"), "a/b.json").is_err());
        assert!(standin_file(Path::new("/tmp/x"), "ok.json").is_ok());
    }

    #[test]
    fn round_trip_through_bytes_verifies() {
        let standin = recorded();
        let bytes = standin.to_bytes().unwrap();
        let back = StandIn::from_bytes(&bytes).unwrap();
        assert_eq!(back.digest, standin.digest);
        assert_eq!(back.entries.len(), 2);
    }
}
