//! Integration gates for the patch-script family (lane
//! L6): the estate fixture binary (`fathom-patch-fixture`)
//! running under a seat session — byte-exact enable /
//! disable cycles over all three site kinds, the design
//! §6 fail-closed cases (assert failure, AOB miss), the
//! state-conflict discipline, and the refusal controls
//! of design §5.
//!
//! The fixture is spawned as a child of this test
//! process, which is what grants ptrace access to its
//! memory under the seat's Yama scope. The harness reads
//! and (for the conflict case) writes the fixture's
//! memory directly through /proc, independently of the
//! tools under test.

use serde_json::{Value, json};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use fathom_core::config::{Config, ConfigFile};
use fathom_core::error::ErrorCode;
use fathom_core::evidence::sha256_hex;
use fathom_core::registry::Registry;
use fathom_core::seat::issue_seat_session;

const TOOLS: [&str; 3] = ["patch_check", "patch_apply", "session_table"];
const PURPOSE: &str = "L6 patchscript gate fixture";
const BIN_NAME: &str = "fathom_patch_fixture";
const TABLE_NAME: &str = "l6-test-table.json";

const DATA_ORIGINAL: [u8; 16] = [
    0xF0, 0x9F, 0xA5, 0xB6, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC,
];
const DATA_WRITTEN: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
];
const RO_ORIGINAL: [u8; 8] = [0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04];
const RO_WRITTEN: [u8; 8] = [0xCA, 0xFE, 0xBA, 0xBE, 0x05, 0x06, 0x07, 0x08];
const CHAIN_ORIGINAL: [u8; 8] = [0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58];
const CHAIN_WRITTEN: [u8; 8] = [0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct Fixture {
    child: Child,
    control: PathBuf,
    state_dir: PathBuf,
    seat_session: String,
    config: Config,
    registry: Registry,
    addr: Value,
    module_base: u64,
}

impl Fixture {
    fn spawn(tag: &str) -> Fixture {
        let root =
            std::env::temp_dir().join(format!("fathom-patch-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let control = root.join("control.txt");
        std::fs::write(&control, "").unwrap();
        let fixture_bin = env!("CARGO_BIN_EXE_fathom_patch_fixture");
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
        let module_base = module_base(pid, BIN_NAME).expect("fixture module is mapped");
        let state_dir = root.join("state");
        let config = Config::from_file_form(ConfigFile {
            state_dir: Some(state_dir.clone()),
            allow_tools: Some(TOOLS.iter().map(|s| s.to_string()).collect()),
            ..ConfigFile::default()
        })
        .unwrap();
        let seat_root = Path::new(fixture_bin).parent().unwrap().to_path_buf();
        let record = issue_seat_session(&config, pid, &seat_root, PURPOSE)
            .expect("seat session issues for the fixture");
        let mut registry = Registry::new();
        fathom_observe::register_patchscript(&mut registry);
        fathom_observe::register_pointers(&mut registry);
        Fixture {
            child,
            control,
            state_dir,
            seat_session: record.session_id,
            config,
            registry,
            addr,
            module_base,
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

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn at(&self, key: &str) -> u64 {
        self.addr[key].as_u64().unwrap()
    }

    fn read_mem(&self, address: u64, len: usize) -> Vec<u8> {
        let file = File::open(format!("/proc/{}/mem", self.pid())).unwrap();
        let mut buf = vec![0u8; len];
        file.read_exact_at(&mut buf, address).unwrap();
        buf
    }

    fn write_mem(&self, address: u64, bytes: &[u8]) {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(format!("/proc/{}/mem", self.pid()))
            .unwrap();
        file.write_all_at(bytes, address).unwrap();
    }

    fn window_hash(&self, address: u64, len: usize) -> String {
        sha256_hex(&self.read_mem(address, len))
    }

    fn table_path(&self) -> PathBuf {
        self.state_dir.join("session-tables").join(TABLE_NAME)
    }

    fn table_records(&self) -> Vec<Value> {
        let facts = self.facts(
            "session_table",
            json!({"op": "read", "path": self.table_path().display().to_string()}),
        );
        facts["table"]["patch_records"].as_array().unwrap().clone()
    }

    fn data_script(&self) -> String {
        json!({
            "format": "fathom-patch-script/1",
            "name": "data-site-cycle",
            "patches": [{
                "name": "data-site",
                "site": {"kind": "aob", "pattern": "F0 9F A5 B6 11 22 33 44"},
                "expect": hex(&DATA_ORIGINAL),
                "write": hex(&DATA_WRITTEN),
            }],
        })
        .to_string()
    }

    fn ro_script(&self) -> String {
        json!({
            "format": "fathom-patch-script/1",
            "name": "ro-site-cycle",
            "patches": [{
                "name": "ro-site",
                "site": {"kind": "module_offset", "module": BIN_NAME,
                         "offset": self.at("ro_addr") - self.module_base},
                "expect": hex(&RO_ORIGINAL),
                "write": hex(&RO_WRITTEN),
            }],
        })
        .to_string()
    }

    fn chain_script(&self) -> String {
        json!({
            "format": "fathom-patch-script/1",
            "name": "chain-site-cycle",
            "patches": [{
                "name": "chain-site",
                "site": {"kind": "pointer_chain",
                         "chain": {"module": BIN_NAME,
                                   "base_offset": self.at("root_addr") - self.module_base,
                                   "offsets": [0, 8]}},
                "expect": hex(&CHAIN_ORIGINAL),
                "write": hex(&CHAIN_WRITTEN),
            }],
        })
        .to_string()
    }

    fn apply(&self, script: &str, mode: &str) -> Result<Value, fathom_core::error::FathomError> {
        self.call(
            "patch_apply",
            json!({
                "target": self.seat_session,
                "script": script,
                "mode": mode,
                "path": TABLE_NAME,
            }),
        )
    }

    fn apply_facts(&self, script: &str, mode: &str) -> Value {
        let result = self
            .apply(script, mode)
            .unwrap_or_else(|e| panic!("patch_apply {mode} failed: {e:?}"));
        result["findings"][0]["facts"].clone()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The fixture module's load base from the child's maps:
/// the lowest mapping start among its file-backed spans.
fn module_base(pid: u32, name: &str) -> Option<u64> {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
    let mut base: Option<u64> = None;
    for line in maps.lines() {
        let mut parts = line.split_whitespace();
        let range = parts.next()?;
        let pathname = parts.last();
        let named = pathname
            .map(|p| {
                Path::new(p)
                    .file_name()
                    .map(|f| f.to_string_lossy() == name)
                    .unwrap_or(false)
            })
            .unwrap_or(false);
        if !named {
            continue;
        }
        let start = u64::from_str_radix(range.split('-').next()?, 16).ok()?;
        base = Some(base.map_or(start, |b: u64| b.min(start)));
    }
    base
}

#[test]
fn validation_aob_enable_disable_byte_exact() {
    let fx = Fixture::spawn("aob");
    let data = fx.at("data_addr");
    // Unrelated state the patch cycle must not disturb.
    std::fs::write(&fx.control, "set:7").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(100));
    let window_before = fx.window_hash(data - 16, 64);

    let check = fx.facts(
        "patch_check",
        json!({"target": fx.seat_session, "script": fx.data_script()}),
    );
    assert_eq!(check["ok"], json!(true));
    assert_eq!(check["patches"][0]["address"].as_u64().unwrap(), data);

    let enable = fx.apply_facts(&fx.data_script(), "enable");
    assert_eq!(enable["mode"], json!("enable"));
    assert_eq!(fx.read_mem(data, 16), DATA_WRITTEN.to_vec());
    // The counter is untouched by the patch.
    assert_eq!(
        fx.read_mem(fx.at("counter_addr"), 8),
        7u64.to_le_bytes().to_vec()
    );

    let disable = fx.apply_facts(&fx.data_script(), "disable");
    assert_eq!(disable["reverts_seq"], json!(1));
    assert_eq!(fx.read_mem(data, 16), DATA_ORIGINAL.to_vec());
    // Byte-exact: the whole window hashes to its pre-apply
    // value, not just the patched bytes.
    assert_eq!(fx.window_hash(data - 16, 64), window_before);
}

#[test]
fn validation_module_offset_ro_site_cycle() {
    let fx = Fixture::spawn("ro");
    let ro = fx.at("ro_addr");
    let check = fx.facts(
        "patch_check",
        json!({"target": fx.seat_session, "script": fx.ro_script()}),
    );
    assert_eq!(check["ok"], json!(true));
    assert_eq!(check["patches"][0]["address"].as_u64().unwrap(), ro);
    fx.apply_facts(&fx.ro_script(), "enable");
    assert_eq!(fx.read_mem(ro, 8), RO_WRITTEN.to_vec());
    fx.apply_facts(&fx.ro_script(), "disable");
    assert_eq!(fx.read_mem(ro, 8), RO_ORIGINAL.to_vec());
}

#[test]
fn validation_pointer_chain_site_cycle() {
    let fx = Fixture::spawn("chain");
    let site = fx.at("chain_site_addr");
    let check = fx.facts(
        "patch_check",
        json!({"target": fx.seat_session, "script": fx.chain_script()}),
    );
    assert_eq!(check["ok"], json!(true));
    assert_eq!(check["patches"][0]["address"].as_u64().unwrap(), site);
    fx.apply_facts(&fx.chain_script(), "enable");
    assert_eq!(fx.read_mem(site, 8), CHAIN_WRITTEN.to_vec());
    fx.apply_facts(&fx.chain_script(), "disable");
    assert_eq!(fx.read_mem(site, 8), CHAIN_ORIGINAL.to_vec());
}

#[test]
fn validation_check_writes_nothing_and_accepts_object_form() {
    let fx = Fixture::spawn("dryrun");
    let data = fx.at("data_addr");
    let before = fx.read_mem(data, 16);
    // The script as a JSON object, not text.
    let script: Value = serde_json::from_str(&fx.data_script()).unwrap();
    let check = fx.facts(
        "patch_check",
        json!({"target": fx.seat_session, "script": script}),
    );
    assert_eq!(check["ok"], json!(true));
    assert_eq!(fx.read_mem(data, 16), before);
    // No session table was created by a check.
    assert!(!fx.state_dir.join("session-tables").exists());
}

#[test]
fn validation_records_land_in_the_session_table() {
    let fx = Fixture::spawn("records");
    let check = fx.facts(
        "patch_check",
        json!({"target": fx.seat_session, "script": fx.data_script()}),
    );
    fx.apply_facts(&fx.data_script(), "enable");
    fx.apply_facts(&fx.data_script(), "disable");
    let records = fx.table_records();
    assert_eq!(records.len(), 2);
    // The table sorts opaque entries by canonical
    // identity, so section position carries no meaning:
    // records are found by their seq, never by index.
    let enable = records
        .iter()
        .find(|r| r["action"] == json!("enable"))
        .unwrap();
    assert_eq!(enable["format"], json!("fathom-patch-record/1"));
    assert_eq!(enable["action"], json!("enable"));
    assert_eq!(enable["seq"], json!(1));
    assert_eq!(enable["script_id"], check["script_id"]);
    // The named-gap authorisation is the seat session's
    // purpose, recorded in the table (design §5).
    assert_eq!(enable["authorisation"], json!(PURPOSE));
    assert_eq!(enable["sites"][0]["patch"], json!("data-site"));
    assert_eq!(
        enable["sites"][0]["original_bytes"],
        json!(hex(&DATA_ORIGINAL))
    );
    assert_eq!(
        enable["sites"][0]["written_bytes"],
        json!(hex(&DATA_WRITTEN))
    );
    let disable = records
        .iter()
        .find(|r| r["action"] == json!("disable"))
        .unwrap();
    assert_eq!(disable["action"], json!("disable"));
    assert_eq!(disable["seq"], json!(2));
    assert_eq!(disable["reverts_seq"], json!(1));
    // A disable record states the inverse transition.
    assert_eq!(
        disable["sites"][0]["original_bytes"],
        json!(hex(&DATA_WRITTEN))
    );
    assert_eq!(
        disable["sites"][0]["written_bytes"],
        json!(hex(&DATA_ORIGINAL))
    );
}

#[test]
fn validation_check_is_deterministic() {
    let fx = Fixture::spawn("determ");
    let args = json!({"target": fx.seat_session, "script": fx.data_script()});
    let a = fx.facts("patch_check", args.clone());
    let b = fx.facts("patch_check", args);
    assert_eq!(a, b);
}

#[test]
fn adversarial_assert_failure_writes_nothing() {
    let fx = Fixture::spawn("assert");
    let data = fx.at("data_addr");
    let script = json!({
        "format": "fathom-patch-script/1",
        "name": "one-good-one-bad",
        "patches": [
            {"name": "good",
             "site": {"kind": "aob", "pattern": "F0 9F A5 B6 11 22 33 44"},
             "expect": hex(&DATA_ORIGINAL), "write": hex(&DATA_WRITTEN)},
            {"name": "bad",
             "site": {"kind": "module_offset", "module": BIN_NAME,
                      "offset": fx.at("ro_addr") - fx.module_base},
             "expect": "0000000000000000", "write": "1111111111111111"},
        ],
    })
    .to_string();
    // Check reports the failure per patch, by name.
    let check = fx.facts(
        "patch_check",
        json!({"target": fx.seat_session, "script": script}),
    );
    assert_eq!(check["ok"], json!(false));
    assert_eq!(check["patches"][0]["expect_match"], json!(true));
    assert_eq!(check["patches"][1]["expect_match"], json!(false));
    assert!(
        check["patches"][1]["failure"]
            .as_str()
            .unwrap()
            .contains("assert failed")
    );
    // Apply refuses and the good patch's site is untouched:
    // an enable that cannot complete writes nothing.
    let err = fx.apply(&script, "enable").unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    assert_eq!(fx.read_mem(data, 16), DATA_ORIGINAL.to_vec());
    assert!(!fx.table_path().exists());
}

#[test]
fn adversarial_aob_miss_fails_closed() {
    let fx = Fixture::spawn("aobmiss");
    let data = fx.at("data_addr");
    // The data site's pattern with its last byte changed:
    // a near miss that must resolve to zero hits.
    let script = json!({
        "format": "fathom-patch-script/1",
        "name": "miss",
        "patches": [{
            "name": "nowhere",
            "site": {"kind": "aob", "pattern": "F0 9F A5 B6 11 22 33 45"},
            "expect": hex(&DATA_ORIGINAL), "write": hex(&DATA_WRITTEN),
        }],
    })
    .to_string();
    let check = fx.facts(
        "patch_check",
        json!({"target": fx.seat_session, "script": script}),
    );
    assert_eq!(check["ok"], json!(false));
    assert!(
        check["patches"][0]["failure"]
            .as_str()
            .unwrap()
            .contains("no hit")
    );
    let err = fx.apply(&script, "enable").unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    assert_eq!(fx.read_mem(data, 16), DATA_ORIGINAL.to_vec());
    assert!(!fx.table_path().exists());
}

#[test]
fn adversarial_disable_without_enable_refused() {
    let fx = Fixture::spawn("noenable");
    let err = fx.apply(&fx.data_script(), "disable").unwrap_err();
    assert_eq!(err.code, ErrorCode::RevisionConflict);
    // A disable for a different script than the open
    // enable is likewise refused.
    fx.apply_facts(&fx.data_script(), "enable");
    let err = fx.apply(&fx.ro_script(), "disable").unwrap_err();
    assert_eq!(err.code, ErrorCode::RevisionConflict);
    fx.apply_facts(&fx.data_script(), "disable");
}

#[test]
fn adversarial_double_enable_refused() {
    let fx = Fixture::spawn("double");
    fx.apply_facts(&fx.data_script(), "enable");
    let err = fx.apply(&fx.data_script(), "enable").unwrap_err();
    assert_eq!(err.code, ErrorCode::RevisionConflict);
    fx.apply_facts(&fx.data_script(), "disable");
    // And a second disable has nothing left to revert.
    let err = fx.apply(&fx.data_script(), "disable").unwrap_err();
    assert_eq!(err.code, ErrorCode::RevisionConflict);
    // The full cycle is repeatable after a clean disable.
    fx.apply_facts(&fx.data_script(), "enable");
    fx.apply_facts(&fx.data_script(), "disable");
    assert_eq!(fx.table_records().len(), 4);
}

#[test]
fn adversarial_disable_state_conflict_refuses_and_recovers() {
    let fx = Fixture::spawn("conflict");
    let data = fx.at("data_addr");
    fx.apply_facts(&fx.data_script(), "enable");
    // The target changes underneath: one written byte is
    // overwritten by someone else.
    fx.write_mem(data + 3, &[0xEE]);
    let err = fx.apply(&fx.data_script(), "disable").unwrap_err();
    assert_eq!(err.code, ErrorCode::RevisionConflict);
    // The conflicting byte is left exactly as the other
    // writer left it: disable forced nothing over it.
    assert_eq!(fx.read_mem(data + 3, 1), vec![0xEE]);
    // Restoring the recorded state by hand unblocks the
    // revert, which then lands byte-exactly.
    fx.write_mem(data + 3, &[DATA_WRITTEN[3]]);
    fx.apply_facts(&fx.data_script(), "disable");
    assert_eq!(fx.read_mem(data, 16), DATA_ORIGINAL.to_vec());
}

#[test]
fn adversarial_bare_pid_and_malformed_scripts_refused() {
    let fx = Fixture::spawn("refuse");
    // A bare PID is never a target.
    let err = fx
        .call(
            "patch_check",
            json!({"target": fx.pid().to_string(), "script": fx.data_script()}),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    // Malformed script text.
    let err = fx
        .call(
            "patch_check",
            json!({"target": fx.seat_session, "script": "{not json"}),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    // A length-mismatched patch (would shift layout).
    let bad = json!({
        "format": "fathom-patch-script/1", "name": "shift",
        "patches": [{"name": "p",
            "site": {"kind": "module_offset", "module": BIN_NAME, "offset": 0},
            "expect": "aabb", "write": "cc"}],
    })
    .to_string();
    let err = fx
        .call(
            "patch_check",
            json!({"target": fx.seat_session, "script": bad}),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    // An unknown mode.
    let err = fx
        .call(
            "patch_apply",
            json!({"target": fx.seat_session, "script": fx.data_script(),
                   "mode": "sideways", "path": TABLE_NAME}),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidRequest);
    // A table path climbing out of the artefact home.
    let err = fx
        .call(
            "patch_apply",
            json!({"target": fx.seat_session, "script": fx.data_script(),
                   "mode": "enable", "path": "../escape.json"}),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::AccessDenied);
}
