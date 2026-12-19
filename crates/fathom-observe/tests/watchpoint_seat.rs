//! Integration gates for the watchpoint family (lane
//! L4): hardware watchpoints over the estate fixture
//! binary (`fathom_watch_fixture`) running under a seat
//! session — exact writer/reader censuses, hit-count
//! determinism across repeated runs, and the refusal
//! controls of design §5.
//!
//! The fixture is spawned as a child of this test
//! process and grants PR_SET_PTRACER_ANY, which is what
//! admits the watch agent (a sibling process) under the
//! seat's Yama scope. The agent path is pinned through
//! FATHOM_WATCH_AGENT to the cargo-built agent binary.

use serde_json::{Value, json};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use fathom_core::config::{Config, ConfigFile};
use fathom_core::error::ErrorCode;
use fathom_core::registry::Registry;
use fathom_core::seat::issue_seat_session;

const TOOLS: [&str; 3] = ["watch_set", "watch_hits", "watch_clear"];

struct Fixture {
    child: Child,
    control: PathBuf,
    state_dir: PathBuf,
    seat_session: String,
    config: Config,
    registry: Registry,
    addr: Value,
}

impl Fixture {
    fn spawn(tag: &str) -> Fixture {
        // Pin the agent binary for this process (the
        // same value for every fixture; set before any
        // watch is armed).
        unsafe {
            std::env::set_var(
                "FATHOM_WATCH_AGENT",
                env!("CARGO_BIN_EXE_fathom_watch_agent"),
            );
        }
        let root =
            std::env::temp_dir().join(format!("fathom-watch-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let control = root.join("control.txt");
        std::fs::write(&control, "").unwrap();
        let fixture_bin = env!("CARGO_BIN_EXE_fathom_watch_fixture");
        let mut child = Command::new(fixture_bin)
            .arg(&control)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("fixture spawns");
        let stdout = child.stdout.take().unwrap();
        let mut line = String::new();
        BufReader::new(stdout).read_line(&mut line).unwrap();
        let addr: Value = serde_json::from_str(&line).expect("fixture prints its addresses");
        let pid = addr["pid"].as_u64().unwrap() as u32;
        assert_eq!(pid, child.id());
        let state_dir = root.join("state");
        let config = Config::from_file_form(ConfigFile {
            state_dir: Some(state_dir.clone()),
            allow_tools: Some(TOOLS.iter().map(|s| s.to_string()).collect()),
            ..ConfigFile::default()
        })
        .unwrap();
        let seat_root = Path::new(fixture_bin).parent().unwrap().to_path_buf();
        let record = issue_seat_session(&config, pid, &seat_root, "L4 watchpoint gate fixture")
            .expect("seat session issues for the fixture");
        let mut registry = Registry::new();
        fathom_observe::register_watchpoint(&mut registry);
        Fixture {
            child,
            control,
            state_dir,
            seat_session: record.session_id,
            config,
            registry,
            addr,
        }
    }

    fn call(&self, tool: &str, args: Value) -> Result<Value, fathom_core::error::FathomError> {
        self.registry.call(&self.config, tool, &args)
    }

    fn facts(&self, tool: &str, args: Value) -> Value {
        let result = self
            .call(tool, args)
            .unwrap_or_else(|e| panic!("{tool} failed: {e:?}"));
        result["findings"][0]["facts"].clone()
    }

    fn command(&self, text: &str) {
        std::fs::write(&self.control, text).unwrap();
    }

    fn field(&self) -> u64 {
        self.addr["field_addr"].as_u64().unwrap()
    }

    fn set_watch(&self, kind: &str, address: u64) -> String {
        let facts = self.facts(
            "watch_set",
            json!({
                "target": self.seat_session,
                "address": address,
                "kind": kind,
                "size": 8,
            }),
        );
        assert_eq!(facts["mechanism"], "hardware");
        facts["watch_id"].as_str().unwrap().to_string()
    }

    /// Poll `watch_hits` until the census shows at
    /// least `expected` total hits, or the deadline
    /// passes; returns the census facts.
    fn wait_hits(&self, watch_id: &str, expected: u64) -> Value {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let facts = self.facts("watch_hits", json!({"watch_id": watch_id}));
            if facts["total_hits"].as_u64().unwrap_or(0) >= expected {
                return facts;
            }
            assert!(
                Instant::now() < deadline,
                "census never reached {expected} hits: {facts}"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    fn clear(&self, watch_id: &str) -> Value {
        self.facts("watch_clear", json!({"watch_id": watch_id}))
    }

    fn quit(mut self) {
        self.command("quit");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                _ => {
                    assert!(Instant::now() < deadline, "fixture did not quit");
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The write gate scenario, shared by the exactness and
/// determinism gates: arm a write watch, command six
/// writes, return the census facts.
fn write_scenario(tag: &str) -> Value {
    let fx = Fixture::spawn(tag);
    let watch = fx.set_watch("write", fx.field());
    fx.command("write:6");
    let census = fx.wait_hits(&watch, 6);
    fx.clear(&watch);
    fx.quit();
    census
}

#[test]
fn gate_write_census_exact() {
    let fx = Fixture::spawn("write");
    let watch = fx.set_watch("write", fx.field());
    fx.command("write:5");
    let census = fx.wait_hits(&watch, 5);
    assert_eq!(census["total_hits"], 5);
    assert_eq!(census["state"], "live");
    let instructions = census["instructions"].as_array().unwrap();
    assert_eq!(
        instructions.len(),
        1,
        "exactly the writer instruction: {instructions:?}"
    );
    let writer = &instructions[0];
    assert_eq!(writer["count"], 5);
    assert_eq!(writer["at_rip"], false);
    let disasm = writer["disassembly"].as_str().unwrap();
    assert!(disasm.contains("mov"), "writer disassembly: {disasm}");
    // The instruction sits inside the fixture's writer
    // function (a handful of instructions at most).
    let address = writer["address"].as_u64().unwrap();
    let writer_fn = fx.addr["writer_fn"].as_u64().unwrap();
    assert!(
        address >= writer_fn && address < writer_fn + 64,
        "writer instruction {address:#x} outside writer fn {writer_fn:#x}"
    );
    let snapshots = writer["snapshots"].as_array().unwrap();
    assert_eq!(snapshots.len(), 5);
    let first = &snapshots[0];
    // The trap RIP is the instruction after the writer.
    assert!(first["rip"].as_u64().unwrap() > address);
    assert!(first["registers"]["rip"].as_u64().unwrap() > address);
    assert!(first["registers"].get("rsp").is_some());
    // Reads must not fire a write watch: command reads
    // and confirm the count does not move.
    fx.command("read:4");
    std::thread::sleep(Duration::from_millis(400));
    let census = fx.facts("watch_hits", json!({"watch_id": watch}));
    assert_eq!(census["total_hits"], 5);
    // Clear persists the final census; a later hits call
    // serves the closed artefact with the same counts.
    let closed = fx.clear(&watch);
    assert_eq!(closed["total_hits"], 5);
    let after = fx.facts("watch_hits", json!({"watch_id": watch}));
    assert_eq!(after["state"], "closed");
    assert_eq!(after["total_hits"], 5);
    fx.quit();
}

#[test]
fn gate_access_census_counts_and_identity() {
    let fx = Fixture::spawn("access");
    // Learn the writer instruction under a write watch.
    let write_watch = fx.set_watch("write", fx.field());
    fx.command("write:2");
    let census = fx.wait_hits(&write_watch, 2);
    let writer_addr = census["instructions"][0]["address"].as_u64().unwrap();
    fx.clear(&write_watch);
    // Now the access watch: 3 writes + 4 reads must
    // census as exactly two instructions with those
    // counts, the writer identical to the one above.
    let access_watch = fx.set_watch("access", fx.field());
    fx.command("write:3");
    fx.wait_hits(&access_watch, 3);
    fx.command("read:4");
    let census = fx.wait_hits(&access_watch, 7);
    assert_eq!(census["total_hits"], 7);
    let instructions = census["instructions"].as_array().unwrap();
    assert_eq!(
        instructions.len(),
        2,
        "exactly writer + reader: {instructions:?}"
    );
    let by_count = |count: u64| {
        instructions
            .iter()
            .find(|entry| entry["count"].as_u64() == Some(count))
            .unwrap_or_else(|| panic!("no instruction with count {count}: {instructions:?}"))
    };
    assert_eq!(by_count(3)["address"].as_u64().unwrap(), writer_addr);
    let reader = by_count(4);
    let reader_addr = reader["address"].as_u64().unwrap();
    let reader_fn = fx.addr["reader_fn"].as_u64().unwrap();
    assert!(
        reader_addr >= reader_fn && reader_addr < reader_fn + 64,
        "reader instruction {reader_addr:#x} outside reader fn {reader_fn:#x}"
    );
    assert!(reader["disassembly"].as_str().unwrap().contains("mov"));
    fx.clear(&access_watch);
    fx.quit();
}

#[test]
fn gate_determinism_repeated_runs() {
    let first = write_scenario("det-a");
    let second = write_scenario("det-b");
    assert_eq!(first["total_hits"], 6);
    assert_eq!(second["total_hits"], 6);
    // Determinism is judged modulo ASLR: the writer's
    // disassembly embeds the field's absolute address,
    // which differs between processes. Normalize any
    // long hex run in the text to a placeholder; counts
    // and instruction shapes must match exactly.
    let normalize = |text: &str| -> String {
        let mut out = String::new();
        let mut run = String::new();
        let flush = |run: &mut String, out: &mut String| {
            if run.len() >= 5 {
                out.push_str("ADDR");
            } else {
                out.push_str(run.as_str());
            }
            run.clear();
        };
        for ch in text.chars() {
            if ch.is_ascii_hexdigit() {
                run.push(ch);
            } else {
                flush(&mut run, &mut out);
                out.push(ch);
            }
        }
        flush(&mut run, &mut out);
        out
    };
    let shape = |census: &Value| {
        census["instructions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                (
                    normalize(entry["disassembly"].as_str().unwrap()),
                    entry["count"].as_u64().unwrap(),
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(shape(&first), shape(&second));
}

#[test]
fn gate_refusals() {
    let fx = Fixture::spawn("refuse");
    let pid = fx.child.id();
    // A bare PID is never a target.
    let err = fx
        .call(
            "watch_set",
            json!({"target": pid.to_string(), "address": fx.field(), "kind": "write", "size": 8}),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    // An unknown seat handle refuses.
    let err = fx
        .call(
            "watch_set",
            json!({"target": "seat-0000000000000000", "address": fx.field(), "kind": "write", "size": 8}),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::AccessDenied);
    // Bad size and misalignment refuse by name.
    let err = fx
        .call(
            "watch_set",
            json!({"target": fx.seat_session, "address": fx.field(), "kind": "write", "size": 3}),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    let err = fx
        .call(
            "watch_set",
            json!({"target": fx.seat_session, "address": fx.field() + 1, "kind": "write", "size": 8}),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    // An unknown watch id refuses.
    let err = fx
        .call("watch_hits", json!({"watch_id": "watch-0000000000000000"}))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    // A dead target refuses at validation.
    let session = fx.seat_session.clone();
    let field = fx.field();
    let state_dir = fx.state_dir.clone();
    fx.quit();
    let config = Config::from_file_form(ConfigFile {
        state_dir: Some(state_dir),
        allow_tools: Some(TOOLS.iter().map(|s| s.to_string()).collect()),
        ..ConfigFile::default()
    })
    .unwrap();
    let mut registry = Registry::new();
    fathom_observe::register_watchpoint(&mut registry);
    let err = registry
        .call(
            &config,
            "watch_set",
            &json!({"target": session, "address": field, "kind": "write", "size": 8}),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::TargetUnavailable);
}

#[test]
fn gate_slot_exhaustion_and_reuse() {
    let fx = Fixture::spawn("slots");
    let field = fx.field();
    let mut watches = Vec::new();
    for offset in [0u64, 8, 16, 24] {
        watches.push(fx.set_watch("write", field + offset));
    }
    // The fifth watch on the same target refuses: all
    // four hardware slots are in use.
    let err = fx
        .call(
            "watch_set",
            json!({"target": fx.seat_session, "address": field + 32, "kind": "write", "size": 8}),
        )
        .unwrap_err();
    assert!(
        format!("{err:?}").contains("slots"),
        "exhaustion refusal names the slots: {err:?}"
    );
    // Clearing one frees its slot for a new watch.
    fx.clear(&watches[0]);
    let reused = fx.set_watch("write", field + 32);
    fx.clear(&reused);
    for watch in &watches[1..] {
        fx.clear(watch);
    }
    fx.quit();
}
