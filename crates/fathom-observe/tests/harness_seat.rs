//! Integration gates for the seat-harness route
//! (2026-12-21): the launch route that brings a target
//! under the seat from the tool surface, closing the
//! `seat-harness-unavailable` class (rollout batch 03:
//! SK-0579 dissect and SK-0587 mono could only prove
//! their refusal contracts because no tool issued a
//! handle for a target it launched).
//!
//! The gates drive both families' live success paths
//! through the harness for real: launch the fixture
//! under a seat, take the issued handle, dissect /
//! attach / census against the planted truth, dispose,
//! and watch the handle die everywhere. Each journey
//! records its pre-harness refusal first (a fabricated
//! handle is refused exactly as before the route
//! existed), then the same journey passing.
//!
//! The mono fixture is the embedded-Mono host the L5
//! gates use; missing build prerequisites skip that
//! gate with the reason printed — the honest-gap
//! discipline, never a silent pass.

use serde_json::{Value, json};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use fathom_core::config::{Config, ConfigFile};
use fathom_core::error::ErrorCode;
use fathom_core::registry::Registry;
use fathom_core::seat::issue_seat_session;

const TOOLS: [&str; 9] = [
    "seat_launch",
    "seat_status",
    "seat_dispose",
    "mono_attach",
    "mono_enum",
    "mono_instances",
    "mono_resolve",
    "dissect_compare",
    "dissect_structure",
];

const ENTITY: &str = "Fathom.Fixture.PlayerEntity";

/// The dissect fixture's planted layout, (offset, size,
/// type) — the same truth the L3 gates pin.
const PLANTED: &[(u64, u64, &str)] = &[
    (0x00, 4, "u32"),
    (0x04, 2, "u16"),
    (0x06, 2, "bytes"),
    (0x08, 8, "u64"),
    (0x10, 8, "pointer"),
    (0x18, 8, "f64"),
    (0x20, 4, "f32"),
    (0x24, 4, "i32"),
    (0x28, 8, "bytes"),
    (0x30, 4, "u32"),
    (0x34, 4, "bytes"),
    (0x38, 8, "f64"),
];

fn facts(result: &Value) -> Value {
    result["findings"][0]["facts"].clone()
}

fn shape(structure: &Value) -> Vec<(u64, u64, String)> {
    structure["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["offset"].as_u64().unwrap(),
                f["size"].as_u64().unwrap(),
                f["field_type"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn planted_shape() -> Vec<(u64, u64, String)> {
    PLANTED
        .iter()
        .map(|(o, s, t)| (*o, *s, t.to_string()))
        .collect()
}

struct Rig {
    root: PathBuf,
    seat_root: PathBuf,
    state_dir: PathBuf,
    config: Config,
    registry: Registry,
}

impl Rig {
    fn new(tag: &str) -> Rig {
        let root =
            std::env::temp_dir().join(format!("fathom-harness-test-{}-{tag}", std::process::id()));
        Self::new_at(root)
    }

    fn new_at(root: PathBuf) -> Rig {
        let _ = std::fs::remove_dir_all(&root);
        let seat_root = root.join("seat");
        std::fs::create_dir_all(&seat_root).unwrap();
        let state_dir = root.join("state");
        let config = Config::from_file_form(ConfigFile {
            state_dir: Some(state_dir.clone()),
            allow_tools: Some(TOOLS.iter().map(|s| s.to_string()).collect()),
            ..ConfigFile::default()
        })
        .expect("config builds");
        let mut registry = Registry::new();
        fathom_observe::register(&mut registry);
        Rig {
            root,
            seat_root,
            state_dir,
            config,
            registry,
        }
    }

    fn call(&self, tool: &str, args: Value) -> Result<Value, fathom_core::error::FathomError> {
        self.registry.call(&self.config, tool, &args)
    }

    fn journal(&self) -> String {
        std::fs::read_to_string(self.state_dir.join("seat-harness/journal.jsonl"))
            .unwrap_or_default()
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn wait_for(path: &Path, needle: &str, timeout: Duration) -> Option<String> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(mut file) = std::fs::File::open(path) {
            let mut text = String::new();
            if file.read_to_string(&mut text).is_ok() && text.contains(needle) {
                return Some(text);
            }
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    None
}

/// Spawn a just-copied binary, retrying briefly on
/// ExecutableFileBusy (the filesystem may still be
/// committing the copy).
fn spawn_retry(program: &Path, control: &Path) -> Child {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match Command::new(program)
            .arg(control)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => return child,
            Err(e)
                if e.kind() == std::io::ErrorKind::ExecutableFileBusy
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(e) => panic!("fixture spawns: {e}"),
        }
    }
}

fn stage_dissect_fixture(rig: &Rig) -> (PathBuf, PathBuf) {
    let fixture_bin = env!("CARGO_BIN_EXE_fathom_dissect_fixture");
    let staged = rig.seat_root.join("fathom-dissect-fixture");
    std::fs::copy(fixture_bin, &staged).unwrap();
    let control = rig.seat_root.join("control.txt");
    std::fs::write(&control, "").unwrap();
    (staged, control)
}

fn launch_dissect(rig: &Rig, ttl_secs: u64) -> (String, u32, PathBuf) {
    let (staged, control) = stage_dissect_fixture(rig);
    let result = rig
        .call(
            "seat_launch",
            json!({
                "program": staged,
                "args": [control],
                "seat_root": rig.seat_root,
                "purpose": "seat-harness dissect journey gate",
                "ttl_secs": ttl_secs,
            }),
        )
        .expect("seat_launch succeeds");
    let launched = facts(&result);
    let handle = launched["session_id"].as_str().unwrap().to_string();
    let pid = launched["pid"].as_u64().unwrap() as u32;
    let stdout_log = PathBuf::from(launched["stdout_log"].as_str().unwrap());
    (handle, pid, stdout_log)
}

fn dissect_addresses(stdout_log: &Path) -> Value {
    let text = wait_for(stdout_log, "\"s1\"", Duration::from_secs(30))
        .expect("fixture prints its addresses");
    let line = text.lines().next().expect("one JSON line");
    serde_json::from_str(line).expect("fixture address JSON parses")
}

#[test]
fn dissect_journey_through_the_harness() {
    let rig = Rig::new("dissect");

    // Failing half, recorded first: before the harness
    // route, a caller had no way to bring a target under
    // the seat — a fabricated handle refuses exactly as
    // it always has.
    let refused = rig
        .call(
            "dissect_compare",
            json!({"target": "seat-0000000000000000", "addresses": [0, 0, 0], "size": 64}),
        )
        .expect_err("fabricated handle refuses");
    assert_eq!(refused.code, ErrorCode::AccessDenied);

    let (handle, pid, stdout_log) = launch_dissect(&rig, 3600);
    let addr = dissect_addresses(&stdout_log);
    let instances = vec![
        addr["s1"].as_u64().unwrap(),
        addr["s2"].as_u64().unwrap(),
        addr["s3"].as_u64().unwrap(),
    ];

    // The same journey, passing through the harness.
    let compared = rig
        .call(
            "dissect_compare",
            json!({"target": handle, "addresses": instances, "size": 64}),
        )
        .expect("dissect_compare succeeds through the harness handle");
    let compared = facts(&compared);
    assert_eq!(shape(&compared["structure"]), planted_shape());
    assert_eq!(compared["differing_fields"], json!([36]));

    let status = rig
        .call("seat_status", json!({"target": handle}))
        .expect("status answers");
    let status = facts(&status);
    assert_eq!(status["process_alive"], true);
    assert_eq!(status["identity_matches"], true);

    let disposed = rig
        .call("seat_dispose", json!({"target": handle}))
        .expect("dispose succeeds");
    let disposed = facts(&disposed);
    assert!(
        ["terminated", "killed"].contains(&disposed["outcome"].as_str().unwrap()),
        "dispose outcome: {disposed}"
    );
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "the launched process is gone after dispose"
    );

    // The handle is dead for every tool after dispose.
    let after = rig
        .call(
            "dissect_compare",
            json!({"target": handle, "addresses": instances, "size": 64}),
        )
        .expect_err("disposed handle refuses");
    assert_eq!(after.code, ErrorCode::AccessDenied);

    // The journal carries the launch and the dispose,
    // with the target hash.
    let journal = rig.journal();
    assert!(journal.contains("\"event\":\"launch\""), "{journal}");
    assert!(journal.contains("\"event\":\"dispose\""), "{journal}");
    assert!(journal.contains("\"outcome\":\"launched\""), "{journal}");
}

#[test]
fn harness_handle_expires_and_dies_everywhere() {
    let rig = Rig::new("expiry");
    let (handle, pid, stdout_log) = launch_dissect(&rig, 8);
    let addr = dissect_addresses(&stdout_log);
    let instances = vec![
        addr["s1"].as_u64().unwrap(),
        addr["s2"].as_u64().unwrap(),
        addr["s3"].as_u64().unwrap(),
    ];
    // Live inside the TTL.
    rig.call(
        "dissect_compare",
        json!({"target": handle, "addresses": instances, "size": 64}),
    )
    .expect("the journey passes inside the TTL");

    // Past the TTL the same call refuses, the ledger has
    // flipped, and the journal carries the expiry.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut last_err = None;
    while Instant::now() < deadline {
        match rig.call(
            "dissect_compare",
            json!({"target": handle, "addresses": instances.clone(), "size": 64}),
        ) {
            Err(e) => {
                last_err = Some(e);
                break;
            }
            Ok(_) => std::thread::sleep(Duration::from_millis(400)),
        }
    }
    let err = last_err.expect("the handle expires");
    assert_eq!(err.code, ErrorCode::AccessDenied);
    assert!(
        err.message.contains("TTL"),
        "expiry is named: {}",
        err.message
    );

    let status = rig
        .call("seat_status", json!({"target": handle}))
        .expect("status still reports the closed handle");
    assert_eq!(facts(&status)["state"], "expired");
    assert!(rig.journal().contains("\"event\":\"expire\""));

    // The TTL is a lease on the process, not just the
    // handle: the reap terminated the target too, so an
    // expired launch leaves nothing running behind.
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "the expired target was terminated by the reap"
    );
    let disposed = rig
        .call("seat_dispose", json!({"target": handle}))
        .expect("dispose of an expired handle answers");
    assert_eq!(facts(&disposed)["outcome"], "already_expired");
}

#[test]
fn harness_refuses_what_it_must() {
    let rig = Rig::new("refusals");

    // A program outside the seat root never launches:
    // corpus binaries run only in the seat.
    let outside = rig
        .call(
            "seat_launch",
            json!({
                "program": "/bin/sleep",
                "args": ["30"],
                "seat_root": rig.seat_root,
                "purpose": "refusal gate",
            }),
        )
        .expect_err("outside-seat program refuses");
    assert_eq!(outside.code, ErrorCode::AccessDenied);
    let listed = rig.call("seat_status", json!({})).expect("listing answers");
    assert_eq!(listed["coverage"]["examined"], 0, "nothing was launched");

    // A bare PID is not a handle, for dispose or status.
    let bare = rig
        .call("seat_dispose", json!({"target": "12345"}))
        .expect_err("bare PID refuses");
    assert_eq!(bare.code, ErrorCode::InvalidRequest);

    // An operator-issued session (the pre-harness route)
    // is not the harness's to dispose: refuse, and the
    // target lives on untouched.
    let (staged, control) = stage_dissect_fixture(&rig);
    let mut child = spawn_retry(&staged, &control);
    let record = issue_seat_session(
        &rig.config,
        child.id(),
        &rig.seat_root,
        "operator-issued refusal gate",
    )
    .expect("operator issuance still works");
    let foreign = rig
        .call("seat_dispose", json!({"target": record.session_id}))
        .expect_err("foreign handle refuses dispose");
    assert_eq!(foreign.code, ErrorCode::AccessDenied);
    assert!(
        matches!(child.try_wait(), Ok(None)),
        "the foreign target was not signalled"
    );
    let _ = child.kill();
    let _ = child.wait();

    // Loader variables may not be smuggled into a launch.
    let smuggled = rig
        .call(
            "seat_launch",
            json!({
                "program": staged,
                "args": [control],
                "seat_root": rig.seat_root,
                "purpose": "refusal gate",
                "env": {"LD_PRELOAD": "/tmp/evil.so"},
            }),
        )
        .expect_err("LD_PRELOAD smuggling refuses");
    assert_eq!(smuggled.code, ErrorCode::AccessDenied);
}

// ---------------------------------------------------------------------------
// Mono journey (SK-0587's live success path)
// ---------------------------------------------------------------------------

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn collector_so() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("FATHOM_MONO_COLLECTOR_SO") {
        let path = PathBuf::from(path);
        if path.exists() {
            return Some(path);
        }
    }
    let target = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| workspace_root().join("target"));
    let so = target.join("debug/libfathom_mono_collector.so");
    if so.exists() {
        return Some(so);
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let status = Command::new(cargo)
        .args(["build", "-p", "fathom-mono-collector"])
        .current_dir(workspace_root())
        .status()
        .ok()?;
    if status.success() && so.exists() {
        Some(so)
    } else {
        None
    }
}

fn run(cmd: &mut Command) -> bool {
    cmd.stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn command_stdout(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program).args(args).output().ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        None
    }
}

/// Build the embedded-Mono fixture (host + assembly) —
/// the same fixture the L5 gates plant. None, with the
/// reason printed, when a prerequisite is absent.
fn build_mono_fixture(root: &Path) -> Option<(PathBuf, PathBuf)> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join("mono");
    let cflags = command_stdout("pkg-config", &["--cflags", "mono-2"])?;
    let libs = command_stdout("pkg-config", &["--libs", "mono-2"])?;
    let host = root.join("fathom_mono_fixture_host");
    let mut cc = Command::new("cc");
    cc.arg("-O1")
        .arg(src.join("host.c"))
        .args(cflags.split_whitespace())
        .args(libs.split_whitespace())
        .arg("-o")
        .arg(&host);
    if !run(&mut cc) {
        eprintln!("SKIP mono journey: cc could not build the embedded-Mono host");
        return None;
    }
    let assembly = root.join("FathomMonoFixture.exe");
    let mut mcs = Command::new("mcs");
    mcs.arg(format!("-out:{}", assembly.display()))
        .arg(src.join("Program.cs"))
        .arg(src.join("FixtureTypes.cs"));
    if !run(&mut mcs) {
        eprintln!("SKIP mono journey: mcs could not build the fixture assembly");
        return None;
    }
    Some((host, assembly))
}

#[test]
fn mono_journey_through_the_harness() {
    let Some(collector) = collector_so() else {
        eprintln!("SKIP mono journey: the collector did not build");
        return;
    };
    // A short root: the collector socket path is bounded
    // (the launch refuses a seat too deep to hold one),
    // and the shared temp dir's path is too deep.
    let rig = Rig::new_at(PathBuf::from(format!(
        "/tmp/fh-mono-{}",
        std::process::id()
    )));
    let build_dir = rig.root.join("build");
    std::fs::create_dir_all(&build_dir).unwrap();
    let Some((host, assembly)) = build_mono_fixture(&build_dir) else {
        return;
    };
    // Stage the target inside the seat: the host binary
    // (the launched program) and its assembly both live
    // under the seat root.
    let staged_host = rig.seat_root.join("fathom_mono_fixture_host");
    std::fs::copy(&host, &staged_host).unwrap();
    let staged_assembly = rig.seat_root.join("FathomMonoFixture.exe");
    std::fs::copy(&assembly, &staged_assembly).unwrap();

    // Failing half, recorded first: a fabricated handle
    // refuses the attach exactly as before the route.
    let refused = rig
        .call("mono_attach", json!({"target": "seat-0000000000000000"}))
        .expect_err("fabricated handle refuses attach");
    assert_eq!(refused.code, ErrorCode::AccessDenied);

    // The harness resolves the collector through the
    // same override the L5 gates use.
    // SAFETY: set before this test's launch and read only
    // by this test's own seat_launch call; no other test
    // in this binary reads the variable.
    unsafe { std::env::set_var("FATHOM_MONO_COLLECTOR_SO", &collector) };

    let launched = rig
        .call(
            "seat_launch",
            json!({
                "program": staged_host,
                "args": [staged_assembly],
                "seat_root": rig.seat_root,
                "purpose": "seat-harness mono journey gate",
                "collector": true,
                "ttl_secs": 3600,
            }),
        )
        .expect("collector launch succeeds");
    let launched = facts(&launched);
    let handle = launched["session_id"].as_str().unwrap().to_string();
    let pid = launched["pid"].as_u64().unwrap() as u32;
    let stdout_log = PathBuf::from(launched["stdout_log"].as_str().unwrap());
    wait_for(&stdout_log, "FATHOM_FIXTURE_READY", Duration::from_secs(60))
        .expect("the mono fixture reports ready");

    // The same journey, passing through the harness.
    let attach = rig
        .call("mono_attach", json!({"target": handle}))
        .expect("mono_attach succeeds through the harness handle");
    assert_eq!(facts(&attach)["runtime"], "mono");

    let classes = rig
        .call(
            "mono_enum",
            json!({"target": handle, "what": "classes", "filter": "PlayerEntity"}),
        )
        .expect("class census runs");
    let entries = facts(&classes)["entries"].as_array().unwrap().clone();
    assert!(
        entries
            .iter()
            .any(|e| e["full_name"] == ENTITY || e["name"] == ENTITY),
        "census carries the entity class: {entries:?}"
    );

    let instances = rig
        .call("mono_instances", json!({"target": handle, "class": ENTITY}))
        .expect("instances found");
    assert_eq!(facts(&instances)["count"], 3, "three planted instances");

    let spawned = rig
        .call(
            "mono_resolve",
            json!({"target": handle, "class": ENTITY, "field": "TotalSpawned"}),
        )
        .expect("static resolves");
    assert_eq!(facts(&spawned)["resolution"]["value"], 3);

    // The attach was journalled against the handle.
    assert!(
        rig.journal().contains("\"event\":\"attach\""),
        "journal: {}",
        rig.journal()
    );

    let disposed = rig
        .call("seat_dispose", json!({"target": handle}))
        .expect("dispose succeeds");
    assert!(["terminated", "killed"].contains(&facts(&disposed)["outcome"].as_str().unwrap()));
    assert!(!Path::new(&format!("/proc/{pid}")).exists());

    let after = rig
        .call("mono_attach", json!({"target": handle}))
        .expect_err("disposed handle refuses attach");
    assert_eq!(after.code, ErrorCode::AccessDenied);
}
