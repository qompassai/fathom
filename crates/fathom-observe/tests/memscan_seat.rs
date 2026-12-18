//! Integration gates for the memory-scan family (lane L1):
//! every scan option against the estate fixture binary
//! (`fathom-scan-fixture`) running under a seat session, the
//! differential adversarial cases, determinism of the session
//! artefact, and the refusal controls of design §5.
//!
//! The fixture is spawned as a child of this test process,
//! which is what grants ptrace read access to its memory
//! under the seat's Yama scope.

use serde_json::{Value, json};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use fathom_core::config::{Config, ConfigFile};
use fathom_core::error::ErrorCode;
use fathom_core::registry::Registry;
use fathom_core::seat::issue_seat_session;

const TOOLS: [&str; 4] = ["scan_new", "scan_next", "scan_results", "scan_aob"];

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
        let root =
            std::env::temp_dir().join(format!("fathom-memscan-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let control = root.join("control.txt");
        std::fs::write(&control, "").unwrap();
        let fixture_bin = env!("CARGO_BIN_EXE_fathom_scan_fixture");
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
        let record = issue_seat_session(&config, pid, &seat_root, "L1 memscan gate fixture")
            .expect("seat session issues for the fixture");
        let mut registry = Registry::new();
        fathom_observe::register_memscan(&mut registry);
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

    fn set_counter(&self, value: u64) {
        std::fs::write(&self.control, format!("set:{value}")).unwrap();
    }

    fn command(&self, text: &str) {
        std::fs::write(&self.control, text).unwrap();
    }

    /// Poll `scan_results` until the counter address shows
    /// `expected`, or the deadline passes (the fixture polls
    /// its control file every 10 ms).
    fn wait_counter(&self, scan_id: &str, expected: u64) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let facts = self.facts(
                "scan_results",
                json!({"session": scan_id, "offset": 0, "count": 1000}),
            );
            let counter_addr = self.addr["counter_addr"].as_u64().unwrap();
            let seen = facts["results"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["address"].as_u64() == Some(counter_addr))
                .map(|r| r["value"].as_u64());
            if seen == Some(Some(expected)) {
                return;
            }
            assert!(Instant::now() < deadline, "counter never became {expected}");
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    fn result_addresses(&self, scan_id: &str) -> Vec<u64> {
        let facts = self.facts(
            "scan_results",
            json!({"session": scan_id, "offset": 0, "count": 1000}),
        );
        facts["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["address"].as_u64().unwrap())
            .collect()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn validation_exact_scan_finds_planted_values() {
    let fx = Fixture::spawn("exact");
    let facts = fx.facts(
        "scan_new",
        json!({
            "target": fx.seat_session,
            "value_type": "u32",
            "scan_option": "exact",
            "value": 12_345_678,
        }),
    );
    assert!(facts["hit_count"].as_u64().unwrap() >= 1);
    let addrs = fx.result_addresses(facts["scan_id"].as_str().unwrap());
    assert!(
        addrs.contains(&fx.addr["u32_addr"].as_u64().unwrap()),
        "planted u32 address must be a hit: {addrs:?}"
    );
    // The heap-planted value is found in heap regions too.
    let facts = fx.facts(
        "scan_new",
        json!({
            "target": fx.seat_session,
            "value_type": "u32",
            "scan_option": "exact",
            "value": 424_242,
        }),
    );
    let addrs = fx.result_addresses(facts["scan_id"].as_str().unwrap());
    assert!(addrs.contains(&fx.addr["heap_u32_addr"].as_u64().unwrap()));
}

#[test]
fn validation_between_bigger_smaller() {
    let fx = Fixture::spawn("ranges");
    let planted = fx.addr["u32_addr"].as_u64().unwrap();
    let between = fx.facts(
        "scan_new",
        json!({
            "target": fx.seat_session,
            "value_type": "u32",
            "scan_option": "between",
            "range": {"min": 12_345_670, "max": 12_345_680},
        }),
    );
    assert!(
        fx.result_addresses(between["scan_id"].as_str().unwrap())
            .contains(&planted)
    );
    let bigger = fx.facts(
        "scan_new",
        json!({
            "target": fx.seat_session,
            "value_type": "u32",
            "scan_option": "bigger_than",
            "value": 12_345_678,
        }),
    );
    assert!(
        !fx.result_addresses(bigger["scan_id"].as_str().unwrap())
            .contains(&planted)
    );
    let smaller = fx.facts(
        "scan_new",
        json!({
            "target": fx.seat_session,
            "value_type": "u32",
            "scan_option": "smaller_than",
            "value": 12_345_679,
        }),
    );
    assert!(
        fx.result_addresses(smaller["scan_id"].as_str().unwrap())
            .contains(&planted)
    );
}

#[test]
fn validation_float_exact_and_unknown_initial_chain() {
    let fx = Fixture::spawn("float");
    let facts = fx.facts(
        "scan_new",
        json!({
            "target": fx.seat_session,
            "value_type": "f64",
            "scan_option": "exact",
            "value": std::f64::consts::E,
        }),
    );
    assert!(
        fx.result_addresses(facts["scan_id"].as_str().unwrap())
            .contains(&fx.addr["f64_addr"].as_u64().unwrap())
    );

    // unknown_initial records everything; a next exact scan
    // must narrow it to the planted value's address.
    let unknown = fx.facts(
        "scan_new",
        json!({
            "target": fx.seat_session,
            "value_type": "u32",
            "scan_option": "unknown_initial",
        }),
    );
    let unknown_id = unknown["scan_id"].as_str().unwrap().to_string();
    assert!(unknown["hit_count"].as_u64().unwrap() > 100);
    let narrowed = fx.facts(
        "scan_next",
        json!({"session": unknown_id, "scan_option": "exact", "value": 12_345_678}),
    );
    assert!(
        fx.result_addresses(&unknown_id)
            .contains(&fx.addr["u32_addr"].as_u64().unwrap())
    );
    assert!(narrowed["hit_count"].as_u64().unwrap() < unknown["hit_count"].as_u64().unwrap());
}

#[test]
fn validation_differential_scans_track_the_counter() {
    let fx = Fixture::spawn("diff");
    let counter_addr = fx.addr["counter_addr"].as_u64().unwrap();
    let facts = fx.facts(
        "scan_new",
        json!({
            "target": fx.seat_session,
            "value_type": "u64",
            "scan_option": "exact",
            "value": 0,
        }),
    );
    let scan_id = facts["scan_id"].as_str().unwrap().to_string();
    assert!(fx.result_addresses(&scan_id).contains(&counter_addr));

    // Increase: the counter survives `increased`, dies under
    // a following `decreased` (its value only went up).
    fx.set_counter(5);
    fx.wait_counter(&scan_id, 5);
    let inc = fx.facts(
        "scan_next",
        json!({"session": scan_id, "scan_option": "increased"}),
    );
    assert!(fx.result_addresses(&scan_id).contains(&counter_addr));
    assert!(inc["hit_count"].as_u64().unwrap() >= 1);
    fx.facts(
        "scan_next",
        json!({"session": scan_id, "scan_option": "unchanged"}),
    );
    assert!(fx.result_addresses(&scan_id).contains(&counter_addr));

    // +4 exactly: increased_by 4 keeps it, increased_by 3
    // (fresh session chain below) would not.
    fx.set_counter(9);
    fx.wait_counter(&scan_id, 9);
    fx.facts(
        "scan_next",
        json!({"session": scan_id, "scan_option": "increased_by", "value": 4}),
    );
    assert!(fx.result_addresses(&scan_id).contains(&counter_addr));

    // Decrease by exactly 9 back to 0.
    fx.set_counter(0);
    fx.wait_counter(&scan_id, 0);
    fx.facts(
        "scan_next",
        json!({"session": scan_id, "scan_option": "decreased_by", "value": 9}),
    );
    assert!(fx.result_addresses(&scan_id).contains(&counter_addr));
    let dec = fx.facts(
        "scan_next",
        json!({"session": scan_id, "scan_option": "decreased"}),
    );
    assert!(!fx.result_addresses(&scan_id).contains(&counter_addr));
    assert_eq!(dec["hit_count"].as_u64().unwrap(), 0);
}

#[test]
fn adversarial_unmapped_page_mid_workflow_drops_the_hit() {
    let fx = Fixture::spawn("unmap");
    let scratch = fx.addr["scratch_addr"].as_u64().unwrap();
    let facts = fx.facts(
        "scan_new",
        json!({
            "target": fx.seat_session,
            "value_type": "u32",
            "scan_option": "exact",
            "value": 777_777,
        }),
    );
    let scan_id = facts["scan_id"].as_str().unwrap().to_string();
    assert!(fx.result_addresses(&scan_id).contains(&scratch));
    fx.command("unmap");
    std::thread::sleep(Duration::from_millis(300));
    let next = fx.facts(
        "scan_next",
        json!({"session": scan_id, "scan_option": "unchanged"}),
    );
    assert!(!fx.result_addresses(&scan_id).contains(&scratch));
    assert!(next["hits_vanished"].as_u64().unwrap() >= 1);
}

#[test]
fn validation_aob_exact_wildcard_module_region_unique() {
    let fx = Fixture::spawn("aob");
    let sig = fx.addr["sig_addr"].as_u64().unwrap();
    let facts = fx.facts(
        "scan_aob",
        json!({"target": fx.seat_session, "pattern": "DE AD BE EF 01 02 03 04"}),
    );
    let addrs: Vec<u64> = facts["addresses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_u64().unwrap())
        .collect();
    assert!(addrs.contains(&sig), "sig address in hits: {addrs:?}");
    let wild = fx.facts(
        "scan_aob",
        json!({"target": fx.seat_session, "pattern": "DE AD ?? EF 01"}),
    );
    assert!(
        wild["addresses"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a.as_u64() == Some(sig))
    );
    // Region-confined to the signature's neighbourhood: the
    // full pattern resolves uniquely there.
    let region = format!("{:#x}-{:#x}", sig - 16, sig + 16);
    let confined = fx.facts(
        "scan_aob",
        json!({
            "target": fx.seat_session,
            "pattern": "DE AD BE EF 01 02 03 04",
            "region": region,
            "unique": true,
        }),
    );
    assert_eq!(confined["addresses"].as_array().unwrap().len(), 1);
    // Module-confined scan still finds it (the signature is a
    // static in the fixture binary's own mapping).
    let moduled = fx.facts(
        "scan_aob",
        json!({
            "target": fx.seat_session,
            "pattern": "DE AD BE EF 01 02 03 04",
            "module": "fathom_scan_fixture",
        }),
    );
    assert!(
        moduled["addresses"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a.as_u64() == Some(sig))
    );
    // A two-byte pattern is everywhere: unique must error.
    let err = fx
        .call(
            "scan_aob",
            json!({"target": fx.seat_session, "pattern": "DE AD", "unique": true}),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
}

#[test]
fn validation_determinism_identical_state_identical_artefact() {
    let fx = Fixture::spawn("determ");
    let args = json!({
        "target": fx.seat_session,
        "value_type": "u32",
        "scan_option": "exact",
        "value": 12_345_678,
    });
    let a = fx.facts("scan_new", args.clone());
    let b = fx.facts("scan_new", args);
    assert_eq!(a["scan_id"], b["scan_id"]);
    assert_eq!(a["artefact_sha256"], b["artefact_sha256"]);
    // The artefact on disk hashes to the reported value.
    let path = fx
        .state_dir
        .join("scan-sessions")
        .join(format!("{}.json", a["scan_id"].as_str().unwrap()));
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(
        fathom_core::evidence::sha256_hex(&bytes),
        a["artefact_sha256"].as_str().unwrap()
    );
}

#[test]
fn validation_results_paging() {
    let fx = Fixture::spawn("paging");
    let facts = fx.facts(
        "scan_new",
        json!({
            "target": fx.seat_session,
            "value_type": "u32",
            "scan_option": "unknown_initial",
        }),
    );
    let scan_id = facts["scan_id"].as_str().unwrap();
    let total = facts["hit_count"].as_u64().unwrap();
    assert!(total > 10);
    let page = fx.facts(
        "scan_results",
        json!({"session": scan_id, "offset": 5, "count": 3}),
    );
    assert_eq!(page["results"].as_array().unwrap().len(), 3);
    assert_eq!(page["total_hits"].as_u64().unwrap(), total);
}

#[test]
fn adversarial_refusals_bare_pid_unknown_handle_outside_seat_dead_target() {
    let fx = Fixture::spawn("refuse");
    // A bare PID is never a target.
    let err = fx
        .call(
            "scan_new",
            json!({
                "target": fx.child.id().to_string(),
                "value_type": "u32",
                "scan_option": "exact",
                "value": 1,
            }),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    // An unknown handle is refused.
    let err = fx
        .call(
            "scan_aob",
            json!({"target": "seat-0000000000000000", "pattern": "DE AD"}),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::AccessDenied);
    // Issuance for a process whose binary lives outside the
    // seat root is refused: /bin/sleep under the fixture dir.
    let mut sleep = Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("sleep spawns");
    let fixture_dir = Path::new(env!("CARGO_BIN_EXE_fathom_scan_fixture"))
        .parent()
        .unwrap()
        .to_path_buf();
    // sleep's exe may itself live in the target dir on some
    // hosts; only assert refusal when it does not.
    let sleep_exe = std::fs::read_link(format!("/proc/{}/exe", sleep.id())).unwrap();
    if !sleep_exe.starts_with(&fixture_dir) {
        let err =
            issue_seat_session(&fx.config, sleep.id(), &fixture_dir, "refusal probe").unwrap_err();
        assert_eq!(err.code, ErrorCode::AccessDenied);
    }
    let _ = sleep.kill();
    let _ = sleep.wait();
}

#[test]
fn adversarial_dead_target_fails_closed() {
    let mut fx = Fixture::spawn("dead");
    let facts = fx.facts(
        "scan_new",
        json!({
            "target": fx.seat_session,
            "value_type": "u32",
            "scan_option": "exact",
            "value": 12_345_678,
        }),
    );
    let scan_id = facts["scan_id"].as_str().unwrap().to_string();
    fx.child.kill().unwrap();
    fx.child.wait().unwrap();
    let err = fx
        .call(
            "scan_next",
            json!({"session": scan_id, "scan_option": "unchanged"}),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::TargetUnavailable);
}
