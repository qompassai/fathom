//! Gate battery for the stand-in backend (ITEM 6 of the
//! craft-anything adoption programme).
//!
//! Fixture: a local loopback origin server with known,
//! constant answers. The gate records the fixture's answers
//! through the production curl fetcher, shuts the origin
//! down, replays the recording offline, and diffs the
//! replayed answers against the fixture ground truth
//! BYTE-FOR-BYTE (status, content type, body bytes). The
//! planted control — a mutated recording — must fail
//! verification and must be refused by the replay server:
//! that control is expected to TRIP, and this test asserts
//! that it does.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine;
use fathom_web::standin::{CurlFetcher, RecordRequest, ReplayServer, StandIn, record};

const HELLO_BODY: &[u8] = b"hello stand-in\n";
const JSON_BODY: &[u8] = b"{\"answer\":42,\"ok\":true}";
const MISSING_BODY: &[u8] = b"no such page";
const CREATED_BODY: &[u8] = b"{\"created\":true}";
const SEQ_FIRST: &[u8] = b"first";
const SEQ_SECOND: &[u8] = b"second";

fn bin_body() -> Vec<u8> {
    (0_u8..=255).collect()
}

struct FixtureOrigin {
    port: u16,
    shutdown: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

fn fixture_answer(
    method: &str,
    path: &str,
    seq: &AtomicUsize,
) -> (u16, &'static str, Vec<u8>, Vec<(String, String)>) {
    match (method, path) {
        ("GET", "/hello") => (
            200,
            "OK",
            HELLO_BODY.to_vec(),
            vec![
                ("content-type".to_string(), "text/plain".to_string()),
                ("x-fixture".to_string(), "alpha".to_string()),
                // Credential-shaped: the recorder must drop
                // this; it must never reach the recording or
                // the replay.
                (
                    "set-cookie".to_string(),
                    "session=fixture-secret".to_string(),
                ),
            ],
        ),
        ("GET", "/data.json") => (
            200,
            "OK",
            JSON_BODY.to_vec(),
            vec![("content-type".to_string(), "application/json".to_string())],
        ),
        ("GET", "/bin") => (
            200,
            "OK",
            bin_body(),
            vec![(
                "content-type".to_string(),
                "application/octet-stream".to_string(),
            )],
        ),
        ("GET", "/missing") => (
            404,
            "Not Found",
            MISSING_BODY.to_vec(),
            vec![("content-type".to_string(), "text/plain".to_string())],
        ),
        ("POST", "/submit") => (
            201,
            "Created",
            CREATED_BODY.to_vec(),
            vec![("content-type".to_string(), "application/json".to_string())],
        ),
        ("GET", "/seq") => {
            let n = seq.fetch_add(1, Ordering::SeqCst);
            (
                200,
                "OK",
                if n == 0 {
                    SEQ_FIRST.to_vec()
                } else {
                    SEQ_SECOND.to_vec()
                },
                vec![("content-type".to_string(), "text/plain".to_string())],
            )
        }
        _ => (
            404,
            "Not Found",
            MISSING_BODY.to_vec(),
            vec![("content-type".to_string(), "text/plain".to_string())],
        ),
    }
}

fn start_fixture() -> FixtureOrigin {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let join = {
        let shutdown = Arc::clone(&shutdown);
        std::thread::spawn(move || {
            let seq = AtomicUsize::new(0);
            while !shutdown.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let mut raw = Vec::new();
                        let mut chunk = [0_u8; 4096];
                        loop {
                            match stream.read(&mut chunk) {
                                Ok(0) => break,
                                Ok(n) => {
                                    raw.extend_from_slice(&chunk[..n]);
                                    let text = String::from_utf8_lossy(&raw);
                                    if text.contains("\r\n\r\n") {
                                        let head_len = text.find("\r\n\r\n").unwrap() + 4;
                                        let mut want = 0_usize;
                                        for line in text[..head_len].lines().skip(1) {
                                            if let Some((k, v)) = line.split_once(':')
                                                && k.trim().eq_ignore_ascii_case("content-length")
                                            {
                                                want = v.trim().parse().unwrap_or(0);
                                            }
                                        }
                                        if raw.len() - head_len >= want {
                                            break;
                                        }
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        let text = String::from_utf8_lossy(&raw).into_owned();
                        let mut parts = text.split_whitespace();
                        let method = parts.next().unwrap_or("GET").to_string();
                        let path = parts.next().unwrap_or("/").to_string();
                        let (status, reason, body, headers) = fixture_answer(&method, &path, &seq);
                        let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
                        for (k, v) in &headers {
                            head.push_str(&format!("{k}: {v}\r\n"));
                        }
                        head.push_str(&format!(
                            "content-length: {}\r\nconnection: close\r\n\r\n",
                            body.len()
                        ));
                        let _ = stream.write_all(head.as_bytes());
                        let _ = stream.write_all(&body);
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        })
    };
    FixtureOrigin {
        port,
        shutdown,
        join: Some(join),
    }
}

impl FixtureOrigin {
    fn stop(mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// One raw HTTP round trip; returns (status, headers, body).
fn raw_request(
    port: u16,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut request =
        format!("{method} {path} HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\nconnection: close\r\n");
    if let Some(body) = body {
        request.push_str(&format!("content-length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).unwrap();
    if let Some(body) = body {
        stream.write_all(body).unwrap();
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("response has a header block");
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| {
            line.split_once(':')
                .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        })
        .collect();
    (status, headers, raw[split + 4..].to_vec())
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

#[test]
fn record_replay_byte_for_byte_and_mutated_control_trips() {
    let scratch = std::env::temp_dir().join(format!("fathom-standin-gate-{}", std::process::id()));
    std::fs::create_dir_all(&scratch).unwrap();

    // ---- Record the fixture site through the real fetcher.
    let origin = start_fixture();
    let base_url = format!("http://127.0.0.1:{}", origin.port);
    let requests = vec![
        RecordRequest {
            method: "GET".to_string(),
            path: "/hello".to_string(),
            body: None,
        },
        RecordRequest {
            method: "GET".to_string(),
            path: "/data.json".to_string(),
            body: None,
        },
        RecordRequest {
            method: "GET".to_string(),
            path: "/bin".to_string(),
            body: None,
        },
        RecordRequest {
            method: "GET".to_string(),
            path: "/missing".to_string(),
            body: None,
        },
        RecordRequest {
            method: "POST".to_string(),
            path: "/submit".to_string(),
            body: Some("name=fixture".to_string()),
        },
        RecordRequest {
            method: "GET".to_string(),
            path: "/seq".to_string(),
            body: None,
        },
        RecordRequest {
            method: "GET".to_string(),
            path: "/seq".to_string(),
            body: None,
        },
    ];
    let fetcher = CurlFetcher {
        program: "curl".into(),
        scratch: scratch.clone(),
    };
    let recorded = record(&fetcher, &base_url, &requests).unwrap();
    assert_eq!(recorded.entries.len(), 7);
    // The fixture's set-cookie was dropped at record time.
    assert_eq!(recorded.dropped_headers, 1);
    assert!(
        recorded
            .entries
            .iter()
            .all(|e| e.headers.iter().all(|(n, _)| n != "set-cookie"))
    );

    // Persist + reload: verification passes on the true file.
    let file = scratch.join("standin.json");
    std::fs::write(&file, recorded.to_bytes().unwrap()).unwrap();
    let loaded = StandIn::load(&file).unwrap();
    assert_eq!(loaded.digest, recorded.digest);

    // ---- The origin goes away: replay is fully offline.
    origin.stop();

    let server = ReplayServer::start(loaded).unwrap();
    let port = server.port();

    // ---- Byte-for-byte diff, replayed vs ground truth.
    // (method, path, request body, want status, want content-type, want body)
    type Case<'a> = (&'a str, &'a str, Option<&'a [u8]>, u16, &'a str, Vec<u8>);
    let cases: Vec<Case<'_>> = vec![
        (
            "GET",
            "/hello",
            None,
            200,
            "text/plain",
            HELLO_BODY.to_vec(),
        ),
        (
            "GET",
            "/data.json",
            None,
            200,
            "application/json",
            JSON_BODY.to_vec(),
        ),
        (
            "GET",
            "/bin",
            None,
            200,
            "application/octet-stream",
            bin_body(),
        ),
        (
            "GET",
            "/missing",
            None,
            404,
            "text/plain",
            MISSING_BODY.to_vec(),
        ),
        (
            "POST",
            "/submit",
            Some(b"name=fixture"),
            201,
            "application/json",
            CREATED_BODY.to_vec(),
        ),
        ("GET", "/seq", None, 200, "text/plain", SEQ_FIRST.to_vec()),
        ("GET", "/seq", None, 200, "text/plain", SEQ_SECOND.to_vec()),
    ];
    let mut compared = 0_usize;
    let mut mismatches = 0_usize;
    for (method, path, body, want_status, want_type, want_body) in &cases {
        let (status, headers, got_body) = raw_request(port, method, path, *body);
        compared += 1;
        if status != *want_status
            || header(&headers, "content-type") != Some(want_type)
            || got_body != *want_body
        {
            mismatches += 1;
            eprintln!(
                "MISMATCH {method} {path}: status {status} (want {want_status}), \
                 content-type {:?} (want {want_type}), body {} bytes (want {})",
                header(&headers, "content-type"),
                got_body.len(),
                want_body.len()
            );
        }
        // The dropped credential header never reappears.
        assert_eq!(header(&headers, "set-cookie"), None);
    }
    assert_eq!(compared, 7, "fixture responses compared");
    assert_eq!(mismatches, 0, "replayed vs recorded must be byte-for-byte");

    // Unknown paths get a named 404, not a silent wrong answer.
    let (status, _headers, body) = raw_request(port, "GET", "/never-recorded", None);
    assert_eq!(status, 404);
    assert!(String::from_utf8_lossy(&body).contains("no_recorded_answer"));

    let (served, refused) = server.stop();
    assert_eq!(served, 8);
    assert_eq!(refused, 0);

    // ---- PLANTED CONTROL: a mutated recording must FAIL
    // verification and must be refused by the replay server.
    let mut mutated = StandIn::load(&file).unwrap();
    mutated.entries[0].body_base64 =
        base64::engine::general_purpose::STANDARD.encode(b"tampered body");
    let control_tripped = mutated.verify().is_err();
    assert!(control_tripped, "mutated body must fail verification");
    assert!(
        ReplayServer::start(mutated).is_err(),
        "a mutated recording must not be served"
    );

    // A mutation of the file bytes on disk is caught by load.
    let mut on_disk = std::fs::read(&file).unwrap();
    // The /hello body is stored base64 ("aGVsbG8g..." for
    // "hello stand-in\n"); flipping its first character
    // changes the decoded body without touching any digest.
    let at = on_disk
        .windows(7)
        .position(|w| w == b"aGVsbG8")
        .expect("recorded base64 body is findable in the file");
    on_disk[at] = b'b';
    std::fs::write(&file, &on_disk).unwrap();
    assert!(
        StandIn::load(&file).is_err(),
        "a byte-flipped recording file must fail verification on load"
    );

    let _ = std::fs::remove_dir_all(&scratch);
}
