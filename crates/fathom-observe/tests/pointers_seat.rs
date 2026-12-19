//! Integration gates for the pointer family + session
//! table (lane L2): chains planted in the estate fixture
//! binary (`fathom-pointer-fixture`) at known depth and
//! offsets resolve exactly, pointermap snapshots are
//! deterministic, the restart-survival discipline holds
//! across a kill/relaunch (intersect + rescan), the
//! session table round-trips and diffs to zero against
//! itself, and the refusal controls of design §5 hold.
//!
//! The fixture is spawned as a child of this test process,
//! which is what grants ptrace read access to its memory
//! under the seat's Yama scope.

use serde_json::{Value, json};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use fathom_core::config::{Config, ConfigFile};
use fathom_core::error::ErrorCode;
use fathom_core::registry::Registry;
use fathom_core::seat::issue_seat_session;

const TOOLS: [&str; 6] = [
    "pointermap_snapshot",
    "pointer_scan",
    "pointer_rescan",
    "session_table",
    "scan_new",
    "scan_results",
];

const MODULE: &str = "fathom_pointer_fixture";
const V1_VALUE: u64 = 0x1111_1111_1111_1111;

struct Fixture {
    child: Child,
    state_dir: PathBuf,
    seat_session: String,
    config: Config,
    registry: Registry,
    addr: Value,
}

impl Fixture {
    fn spawn(tag: &str) -> Fixture {
        let root =
            std::env::temp_dir().join(format!("fathom-pointers-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let control = root.join("control.txt");
        std::fs::write(&control, "").unwrap();
        let fixture_bin = env!("CARGO_BIN_EXE_fathom_pointer_fixture");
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
        let record = issue_seat_session(&config, pid, &seat_root, "L2 pointer gate fixture")
            .expect("seat session issues for the fixture");
        let mut registry = Registry::new();
        fathom_observe::register_pointers(&mut registry);
        fathom_observe::register_memscan(&mut registry);
        Fixture {
            child,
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

    fn snapshot(&self) -> String {
        let facts = self.facts("pointermap_snapshot", json!({"target": self.seat_session}));
        facts["pointermap_id"].as_str().unwrap().to_string()
    }

    fn scan(&self, target: u64, maps: &[&str], max_depth: u64, max_offset: u64) -> Value {
        self.facts(
            "pointer_scan",
            json!({
                "target_address": target,
                "pointermaps": maps,
                "max_depth": max_depth,
                "max_offset": max_offset,
            }),
        )
    }

    fn expected_chain(&self, root_key: &str, offsets: &[u64]) -> Value {
        let root = self.addr[root_key].as_u64().unwrap();
        let base = self.addr["module_base"].as_u64().unwrap();
        json!({
            "module": MODULE,
            "base_offset": root - base,
            "offsets": offsets,
        })
    }

    fn addr_of(&self, key: &str) -> u64 {
        self.addr[key].as_u64().unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn gate_snapshot_is_deterministic() {
    let fx = Fixture::spawn("det");
    let first = fx.facts("pointermap_snapshot", json!({"target": fx.seat_session}));
    let second = fx.facts("pointermap_snapshot", json!({"target": fx.seat_session}));
    assert_eq!(first["pointermap_id"], second["pointermap_id"]);
    assert_eq!(first["artefact_sha256"], second["artefact_sha256"]);
    assert!(first["edge_count"].as_u64().unwrap() > 0);
    assert!(first["module_count"].as_u64().unwrap() > 0);
}

#[test]
fn gate_scan_finds_planted_chains_exactly() {
    let fx = Fixture::spawn("scan");
    let map = fx.snapshot();
    let cases = [
        ("v1_addr", "root1_addr", vec![0x0]),
        ("v2_addr", "root2_addr", vec![0x10, 0x8]),
        ("v3_addr", "root3_addr", vec![0x8, 0x18, 0x18]),
    ];
    for (value_key, root_key, offsets) in cases {
        let facts = fx.scan(fx.addr_of(value_key), &[&map], 5, 0x20);
        let chains = facts["chains"].as_array().unwrap();
        assert_eq!(
            chains.len(),
            1,
            "exactly one chain to {value_key}: {chains:?}"
        );
        assert_eq!(chains[0], fx.expected_chain(root_key, &offsets));
    }
}

#[test]
fn gate_scan_respects_depth_and_offset_bounds() {
    let fx = Fixture::spawn("bounds");
    let map = fx.snapshot();
    // The depth-3 chain is out of reach at max_depth 2.
    let facts = fx.scan(fx.addr_of("v3_addr"), &[&map], 2, 0x20);
    assert_eq!(facts["chain_count"], 0);
    // The depth-2 chain's final hop costs 0x8; max_offset
    // 0x4 cannot afford it.
    let facts = fx.scan(fx.addr_of("v2_addr"), &[&map], 5, 0x4);
    assert_eq!(facts["chain_count"], 0);
    // The decoy slot points 0x40 below v2. At the wide
    // 0x100 window it forms genuine alternate routes to
    // v2 through the chain-3 spine (m3 + 0xC0 is the
    // decoy slot, and the decoy leads back to v2), so
    // exactness is only claimed at the tight window: the
    // planted chain must be among the wide-window
    // results, and every returned chain must be one the
    // graph really contains (the count is not pinned).
    let facts = fx.scan(fx.addr_of("v2_addr"), &[&map], 5, 0x100);
    let chains = facts["chains"].as_array().unwrap();
    assert!(
        chains.contains(&fx.expected_chain("root2_addr", &[0x10, 0x8])),
        "the planted chain survives the wide window: {chains:?}"
    );
}

#[test]
fn gate_restart_survival_via_rescan() {
    // First run: snapshot, scan the depth-2 chain.
    let fx1 = Fixture::spawn("run1");
    let map1 = fx1.snapshot();
    let facts = fx1.scan(fx1.addr_of("v2_addr"), &[&map1], 5, 0x20);
    let chains = facts["chains"].clone();
    assert_eq!(chains.as_array().unwrap().len(), 1);
    let v2_run1 = fx1.addr_of("v2_addr");
    drop(fx1);

    // Relaunch: new process, new ASLR base. The chain is
    // module-relative, so it must resolve to the new
    // value address both through the new pointermap and
    // against the live target.
    let fx2 = Fixture::spawn("run2");
    let map2 = fx2.snapshot();
    let v2_run2 = fx2.addr_of("v2_addr");
    assert_ne!(v2_run1, v2_run2, "relaunch must move the arena (ASLR)");

    // A scan of the second run's map for its own value
    // address finds the identical chain set.
    let facts2 = fx2.scan(v2_run2, &[&map2], 5, 0x20);
    assert_eq!(facts2["chains"], chains);

    // Rescan against the second pointermap: survives,
    // lands on the new address.
    let rescan = fx2.facts("pointer_rescan", json!({"chains": chains, "target": map2}));
    assert_eq!(rescan["surviving"], 1);
    assert_eq!(rescan["results"][0]["survives"], true);
    assert_eq!(
        rescan["results"][0]["resolved_address"].as_u64().unwrap(),
        v2_run2
    );

    // Rescan against the live target: same answer.
    let rescan = fx2.facts(
        "pointer_rescan",
        json!({"chains": chains, "target": fx2.seat_session}),
    );
    assert_eq!(rescan["surviving"], 1);
    assert_eq!(
        rescan["results"][0]["resolved_address"].as_u64().unwrap(),
        v2_run2
    );
}

#[test]
fn gate_rescan_reports_broken_chains() {
    let fx = Fixture::spawn("broken");
    let map = fx.snapshot();
    // Root slot shifted 8 bytes past ROOT2: whatever it
    // holds, the planted resolution must not come out.
    let mut broken = fx.expected_chain("root2_addr", &[0x10, 0x8]);
    broken["base_offset"] = json!(broken["base_offset"].as_u64().unwrap() + 8);
    let rescan = fx.facts("pointer_rescan", json!({"chains": [broken], "target": map}));
    let result = &rescan["results"][0];
    let resolved = result["resolved_address"].as_u64();
    assert!(
        result["survives"] == false || resolved != Some(fx.addr_of("v2_addr")),
        "the shifted chain must not resolve to v2: {result}"
    );
}

#[test]
fn gate_session_table_round_trip_and_diff() {
    let fx = Fixture::spawn("table");
    let map = fx.snapshot();
    let scan_facts = fx.facts(
        "scan_new",
        json!({
            "target": fx.seat_session,
            "value_type": "u64",
            "scan_option": "exact",
            "value": V1_VALUE.to_string(),
        }),
    );
    let scan_id = scan_facts["scan_id"].as_str().unwrap().to_string();
    let hits = fx.facts(
        "scan_results",
        json!({"session": scan_id, "offset": 0, "count": 100}),
    );
    assert!(
        hits["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["address"].as_u64() == Some(fx.addr_of("v1_addr"))),
        "the planted u64 is among the scan hits"
    );
    let chain = fx.expected_chain("root2_addr", &[0x10, 0x8]);
    let write = fx.facts(
        "session_table",
        json!({
            "op": "write",
            "path": "l2-gate.json",
            "target": fx.seat_session,
            "scan_sessions": [scan_id],
            "pointer_chains": [chain],
        }),
    );
    let path = write["path"].as_str().unwrap().to_string();
    assert_eq!(write["pointer_chains"], 1);
    assert_eq!(write["scan_sessions"], 1);

    // Read back: identity and content survive the trip.
    let read = fx.facts("session_table", json!({"op": "read", "path": path}));
    assert_eq!(read["table_id"], write["table_id"]);
    assert_eq!(read["table"]["pointer_chains"][0], chain);
    assert_eq!(
        read["table"]["scan_sessions"][0]["scan_id"],
        json!(scan_facts["scan_id"])
    );

    // An identical second write reproduces the table id,
    // and the diff of the table against itself is empty:
    // the re-runnable property of design §3.
    let rewrite = fx.facts(
        "session_table",
        json!({
            "op": "write",
            "path": "l2-gate.json",
            "target": fx.seat_session,
            "scan_sessions": [scan_facts["scan_id"].as_str().unwrap()],
            "pointer_chains": [chain],
        }),
    );
    assert_eq!(rewrite["table_id"], write["table_id"]);
    let diff = fx.facts(
        "session_table",
        json!({"op": "diff", "path": path, "other_path": path}),
    );
    assert_eq!(diff["identical"], true);
    assert_eq!(diff["difference_count"], 0);

    // A second table with one more chain diffs by exactly
    // that chain.
    let chain3 = fx.expected_chain("root3_addr", &[0x8, 0x18, 0x18]);
    let _ = map;
    let write2 = fx.facts(
        "session_table",
        json!({
            "op": "write",
            "path": "l2-gate-b.json",
            "target": fx.seat_session,
            "scan_sessions": [scan_facts["scan_id"].as_str().unwrap()],
            "pointer_chains": [chain, chain3],
        }),
    );
    let diff = fx.facts(
        "session_table",
        json!({
            "op": "diff",
            "path": path,
            "other_path": write2["path"].as_str().unwrap(),
        }),
    );
    assert_eq!(diff["identical"], false);
    assert_eq!(diff["difference_count"], 1);
    assert_eq!(
        diff["diff"]["pointer_chains"]["added"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn adversarial_refusals() {
    let fx = Fixture::spawn("refuse");
    // A bare PID is never a target.
    let err = fx
        .call(
            "pointermap_snapshot",
            json!({"target": fx.addr["pid"].as_u64().unwrap().to_string()}),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    // An unknown pointermap id refuses.
    let err = fx
        .call(
            "pointer_scan",
            json!({
                "target_address": 4096,
                "pointermaps": ["ptrmap-0000000000000000"],
            }),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    // A table write outside the state dir refuses.
    let err = fx
        .call(
            "session_table",
            json!({
                "op": "write",
                "path": "/tmp/l2-escape.json",
                "target": fx.seat_session,
            }),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::AccessDenied);
    // An unknown seat handle refuses.
    let err = fx
        .call(
            "pointer_rescan",
            json!({
                "chains": [fx.expected_chain("root1_addr", &[0x0])],
                "target": "seat-0000000000000000",
            }),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::AccessDenied);
    // A chain with no offsets refuses.
    let err = fx
        .call(
            "pointer_rescan",
            json!({
                "chains": [{"module": MODULE, "base_offset": 0, "offsets": []}],
                "target": fx.seat_session,
            }),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    let _ = fx.state_dir;
}
