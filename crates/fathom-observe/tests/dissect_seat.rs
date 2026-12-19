//! Integration gates for the dissect family (lane L3):
//! a fixture binary (`fathom-dissect-fixture`) plants
//! three instances of one known 64-byte structure,
//! identical in every byte except the i32 counter at
//! +0x24. The gates: multi-instance compare recovers
//! the planted layout field-for-field and isolates the
//! counter as the one differing field; dissect_structure
//! with a second instance is equally exact; the
//! single-instance autoguess rate is measured (11 of 12
//! — the counter at value 100 narrows, the named miss);
//! dissection is deterministic; the recovered structure
//! round-trips through the session table in its typed
//! shape and diffs by name; and the refusal controls of
//! design §5 hold.
//!
//! The fixture is spawned as a child of this test
//! process, which is what grants ptrace read access to
//! its memory under the seat's Yama scope.

use serde_json::{Value, json};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use fathom_core::config::{Config, ConfigFile};
use fathom_core::error::ErrorCode;
use fathom_core::registry::Registry;
use fathom_core::seat::issue_seat_session;

const TOOLS: [&str; 3] = ["dissect_structure", "dissect_compare", "session_table"];

/// The planted layout as (offset, size, type).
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
            std::env::temp_dir().join(format!("fathom-dissect-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let control = root.join("control.txt");
        std::fs::write(&control, "").unwrap();
        let fixture_bin = env!("CARGO_BIN_EXE_fathom_dissect_fixture");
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
        let record = issue_seat_session(&config, pid, &seat_root, "L3 dissect gate fixture")
            .expect("seat session issues for the fixture");
        let mut registry = Registry::new();
        fathom_observe::register_dissect(&mut registry);
        fathom_observe::register_pointers(&mut registry);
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

    fn addr_of(&self, key: &str) -> u64 {
        self.addr[key].as_u64().unwrap()
    }

    fn instances(&self) -> Vec<u64> {
        vec![self.addr_of("s1"), self.addr_of("s2"), self.addr_of("s3")]
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The (offset, size, type) shape of a returned layout.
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

#[test]
fn gate_compare_recovers_the_plant_field_for_field() {
    let fx = Fixture::spawn("compare");
    let facts = fx.facts(
        "dissect_compare",
        json!({
            "target": fx.seat_session,
            "addresses": fx.instances(),
            "size": 64,
        }),
    );
    assert_eq!(shape(&facts["structure"]), planted_shape());
    // The counter at 0x24 is the one differing field,
    // and the differing bytes are exactly its span.
    assert_eq!(facts["differing_fields"], json!([36]));
    assert_eq!(facts["differing_ranges"], json!([{"start": 36, "end": 40}]));
    assert_eq!(facts["identical"], false);
    assert_eq!(facts["field_count"], 12);
    // The pointer field's evidence names its source; the
    // counter's names the comparison.
    let fields = facts["structure"]["fields"].as_array().unwrap();
    let pointer = &fields[4];
    assert!(
        pointer["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t == "points_into_mapped_region")
    );
    let counter = &fields[7];
    assert!(
        counter["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t == "cross_instance_varies")
    );
}

#[test]
fn gate_structure_with_second_instance_is_exact_and_deterministic() {
    let fx = Fixture::spawn("pair");
    let args = json!({
        "target": fx.seat_session,
        "address": fx.addr_of("s1"),
        "compare_address": fx.addr_of("s3"),
        "size": 64,
    });
    let first = fx.facts("dissect_structure", args.clone());
    assert_eq!(shape(&first["structure"]), planted_shape());
    // The default name is the content id, and a second
    // dissection of the same state reproduces the
    // identical structure, name included.
    let name = first["structure"]["name"].as_str().unwrap();
    assert!(name.starts_with("struct-"), "{name}");
    let second = fx.facts("dissect_structure", args);
    assert_eq!(first["structure"], second["structure"]);
}

#[test]
fn gate_single_instance_accuracy_is_measured() {
    let fx = Fixture::spawn("single");
    let facts = fx.facts(
        "dissect_structure",
        json!({
            "target": fx.seat_session,
            "address": fx.addr_of("s1"),
            "size": 64,
        }),
    );
    let recovered = shape(&facts["structure"]);
    let planted = planted_shape();
    let matched = planted.iter().filter(|p| recovered.contains(p)).count();
    // The measured rate: 11 of 12. The one miss is the
    // counter at value 100 — no instance shows a
    // significant high byte, so it narrows to u8 + a
    // zero run (the documented narrowing class). The
    // byte segmentation still covers the window
    // exactly; only the type label narrows.
    assert_eq!(matched, 11, "recovered: {recovered:?}");
    assert!(recovered.contains(&(36, 1, "u8".to_string())));
    assert!(recovered.contains(&(37, 3, "bytes".to_string())));
    let covered: u64 = recovered.iter().map(|f| f.1).sum();
    assert_eq!(covered, 64);
}

#[test]
fn gate_structure_round_trips_through_the_session_table() {
    let fx = Fixture::spawn("table");
    let facts = fx.facts(
        "dissect_compare",
        json!({
            "target": fx.seat_session,
            "addresses": fx.instances(),
            "size": 64,
            "name": "planted",
        }),
    );
    let structure = facts["structure"].clone();
    assert_eq!(structure["name"], "planted");
    let write = fx.facts(
        "session_table",
        json!({
            "op": "write",
            "path": "l3-gate.json",
            "target": fx.seat_session,
            "structures": [structure],
        }),
    );
    assert_eq!(write["structures"], 1);
    let path = write["path"].as_str().unwrap().to_string();
    let read = fx.facts("session_table", json!({"op": "read", "path": path}));
    assert_eq!(read["table"]["structures"][0], structure);

    // The same name with a moved layout diffs as one
    // changed structure — the cross-build update report.
    let mut moved = structure.clone();
    moved["fields"][7]["field_type"] = json!("u32");
    let write2 = fx.facts(
        "session_table",
        json!({
            "op": "write",
            "path": "l3-gate-b.json",
            "target": fx.seat_session,
            "structures": [moved],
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
    assert_eq!(diff["diff"]["structures"]["changed"], json!(["planted"]));
}

#[test]
fn gate_named_hint_recovers_the_counter_single_instance() {
    let fx = Fixture::spawn("hint");
    let facts = fx.facts(
        "dissect_structure",
        json!({
            "target": fx.seat_session,
            "address": fx.addr_of("s1"),
            "size": 64,
            "name": "planted",
            "guess": [{"offset": 36, "type": "i32", "name": "counter"}],
        }),
    );
    assert_eq!(shape(&facts["structure"]), planted_shape());
    assert_eq!(facts["structure"]["name"], "planted");
    let counter = &facts["structure"]["fields"][7];
    assert_eq!(counter["name"], "counter");
    assert!(
        counter["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t == "caller_hint")
    );
}

#[test]
fn adversarial_refusals() {
    let fx = Fixture::spawn("refuse");
    let s1 = fx.addr_of("s1");
    // A bare PID is never a target.
    let err = fx
        .call(
            "dissect_structure",
            json!({
                "target": fx.addr["pid"].as_u64().unwrap().to_string(),
                "address": s1,
                "size": 64,
            }),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    // An unknown seat handle refuses.
    let err = fx
        .call(
            "dissect_compare",
            json!({
                "target": "seat-0000000000000000",
                "addresses": [s1, fx.addr_of("s2")],
                "size": 64,
            }),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::AccessDenied);
    // A zero or over-cap window refuses.
    for size in [0, 1_048_577] {
        let err = fx
            .call(
                "dissect_structure",
                json!({"target": fx.seat_session, "address": s1, "size": size}),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest, "size {size}");
    }
    // An unmapped window refuses (the read fails closed).
    let err = fx
        .call(
            "dissect_structure",
            json!({"target": fx.seat_session, "address": 4096, "size": 64}),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::TargetUnavailable);
    // Compare needs at least two instances.
    let err = fx
        .call(
            "dissect_compare",
            json!({"target": fx.seat_session, "addresses": [s1], "size": 64}),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    // A guess outside the window, or of an unknown type,
    // refuses.
    for guess in [
        json!([{"offset": 64, "type": "u8"}]),
        json!([{"offset": 36, "type": "string"}]),
        json!([{"offset": 38, "type": "u16"}]),
    ] {
        let err = fx
            .call(
                "dissect_structure",
                json!({
                    "target": fx.seat_session,
                    "address": s1,
                    "size": 64,
                    "guess": guess,
                }),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest, "guess {guess}");
    }
    // A malformed structure entry refuses a table write.
    let err = fx
        .call(
            "session_table",
            json!({
                "op": "write",
                "path": "l3-bad.json",
                "target": fx.seat_session,
                "structures": [{"name": 5}],
            }),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    // A pointer field at the wrong width for the target
    // refuses a table write.
    let err = fx
        .call(
            "session_table",
            json!({
                "op": "write",
                "path": "l3-bad2.json",
                "target": fx.seat_session,
                "structures": [{
                    "name": "bad",
                    "size": 8,
                    "fields": [{"offset": 0, "size": 4, "field_type": "pointer"}],
                }],
            }),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    let _ = fx.state_dir;
}
