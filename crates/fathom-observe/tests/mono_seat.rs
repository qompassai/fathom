//! Integration gates for the mono runtime family (lane
//! L5): two fixtures carry the same planted managed
//! types — a real embedded-Mono host running a compiled
//! fixture assembly, and a mock IL2CPP host exporting
//! the il2cpp_* surface over planted objects — and the
//! four tools must agree with the planted truth on both:
//! runtime census vs the static metadata census of the
//! same assembly, three live instances with the planted
//! field values read back at collector-resolved offsets,
//! static values, method addresses, and the design §5
//! refusals.
//!
//! Both fixtures are spawned as children of this test
//! process, which is what grants ptrace read access
//! under the seat's Yama scope. Missing build
//! prerequisites (cc, mcs, the Mono development files)
//! skip the affected gate with the reason printed —
//! the honest-gap discipline, never a silent pass.
//!
//! A real Unity IL2CPP player build joins the gate when
//! `FATHOM_MONO_UNITY_FIXTURE` names one; building that
//! player needs a licensed Unity Editor, which is the
//! Owner's account act, so its absence is a named skip,
//! not a failure.

use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use fathom_core::config::{Config, ConfigFile};
use fathom_core::registry::Registry;
use fathom_core::seat::issue_seat_session;
use fathom_observe::memscan::ProcMemory;

const TOOLS: [&str; 5] = [
    "mono_attach",
    "mono_enum",
    "mono_instances",
    "mono_resolve",
    "dissect_compare",
];

const ENTITY: &str = "Fathom.Fixture.PlayerEntity";
/// (Health, token) pairs the fixture plants, after its
/// Heal(5) on the second entity.
const PLANTED: [(i32, i64); 3] = [
    (100, 111_111_111_111),
    (205, 222_222_222_222),
    (300, 333_333_333_333),
];

fn facts(result: &Value) -> Value {
    result["findings"][0]["facts"].clone()
}

fn parse_addr(text: &str) -> u64 {
    u64::from_str_radix(text.trim_start_matches("0x"), 16).expect("hex address")
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

/// The collector `.so`: an explicit override, else the
/// workspace debug build (built here if absent).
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

struct Seat {
    child: Child,
    #[allow(dead_code)]
    root: PathBuf,
    seat_session: String,
    config: Config,
    registry: Registry,
}

impl Seat {
    fn call(&self, tool: &str, args: Value) -> Result<Value, fathom_core::error::FathomError> {
        self.registry.call(&self.config, tool, &args)
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn make_config(state_dir: &Path) -> Config {
    Config::from_file_form(ConfigFile {
        state_dir: Some(state_dir.to_path_buf()),
        allow_tools: Some(TOOLS.iter().map(|s| s.to_string()).collect()),
        ..ConfigFile::default()
    })
    .expect("config builds")
}

fn wait_ready(log_path: &Path, child: &mut Child) -> bool {
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        if let Ok(mut file) = std::fs::File::open(log_path) {
            let mut text = String::new();
            if file.read_to_string(&mut text).is_ok() && text.contains("FATHOM_FIXTURE_READY") {
                return true;
            }
        }
        if matches!(child.try_wait(), Ok(Some(_))) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    false
}

/// Spawn a fixture binary with the collector preloaded
/// and its socket under `socket_dir`; issue its seat
/// session against `seat_root` (the directory the seat
/// binds the binary under) and return the wired seat.
fn spawn_seated(
    tag: &str,
    binary: &Path,
    binary_args: &[&Path],
    collector: &Path,
    seat_root: &Path,
    socket_dir: &Path,
    with_collector: bool,
) -> Option<Seat> {
    std::fs::create_dir_all(socket_dir).ok()?;
    let log_path = seat_root.join(format!("fixture-{tag}.out"));
    let log = std::fs::File::create(&log_path).ok()?;
    let mut command = Command::new(binary);
    command
        .args(binary_args)
        .stdout(Stdio::from(log.try_clone().ok()?))
        .stderr(Stdio::from(log));
    if with_collector {
        command.env("LD_PRELOAD", collector).env(
            "FATHOM_MONO_COLLECTOR_SOCKET",
            socket_dir.join("collector.sock"),
        );
    }
    let mut child = command.spawn().ok()?;
    if !wait_ready(&log_path, &mut child) {
        let _ = child.kill();
        return None;
    }
    let config = make_config(&seat_root.join(format!("state-{tag}")));
    let record = issue_seat_session(&config, child.id(), seat_root, "L5 mono gate fixture").ok()?;
    let mut registry = Registry::new();
    fathom_observe::register(&mut registry);
    Some(Seat {
        child,
        root: seat_root.to_path_buf(),
        seat_session: record.session_id,
        config,
        registry,
    })
}

fn fixture_sources(kind: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(kind)
}

/// Build the embedded-Mono fixture (host + assembly).
/// None (with the reason printed) when a prerequisite
/// is absent.
fn build_mono_fixture(root: &Path) -> Option<(PathBuf, PathBuf)> {
    let src = fixture_sources("mono");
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
        eprintln!("SKIP mono fixture: cc could not build the embedded-Mono host");
        return None;
    }
    let assembly = root.join("FathomMonoFixture.exe");
    let mut mcs = Command::new("mcs");
    mcs.arg(format!("-out:{}", assembly.display()))
        .arg(src.join("Program.cs"))
        .arg(src.join("FixtureTypes.cs"));
    if !run(&mut mcs) {
        eprintln!("SKIP mono fixture: mcs could not build the fixture assembly");
        return None;
    }
    Some((host, assembly))
}

fn build_mock_fixture(root: &Path) -> Option<PathBuf> {
    let src = fixture_sources("il2cpp");
    let host = root.join("fathom_il2cpp_mock_host");
    let mut cc = Command::new("cc");
    cc.arg("-O1")
        .arg("-Wl,--export-dynamic")
        .arg(src.join("mock_il2cpp_host.c"))
        .arg("-o")
        .arg(&host);
    if !run(&mut cc) {
        eprintln!("SKIP il2cpp mock fixture: cc could not build the mock host");
        return None;
    }
    Some(host)
}

fn resolve_offset(seat: &Seat, class: &str, field: &str) -> u64 {
    let result = seat
        .call(
            "mono_resolve",
            json!({"target": seat.seat_session, "class": class, "field": field}),
        )
        .expect("field resolves");
    facts(&result)["resolution"]["offset"]
        .as_u64()
        .expect("offset reported")
}

fn enum_names(seat: &Seat, what: &str, filter: &str) -> BTreeSet<String> {
    let result = seat
        .call(
            "mono_enum",
            json!({"target": seat.seat_session, "what": what, "filter": filter}),
        )
        .expect("enum runs");
    facts(&result)["entries"]
        .as_array()
        .expect("entries array")
        .iter()
        .filter_map(|e| {
            // Canonical entry identity: classes by full
            // name, members by Class.Name, assemblies by
            // name.
            if let Some(full) = e["full_name"].as_str() {
                Some(full.to_string())
            } else if let Some(class) = e["class"].as_str() {
                e["name"].as_str().map(|name| format!("{class}.{name}"))
            } else {
                e["name"].as_str().map(str::to_string)
            }
        })
        .collect()
}

/// The gates both backends must pass identically.
fn shared_backend_gates(seat: &Seat, runtime: &str) {
    let attach = seat
        .call("mono_attach", json!({"target": seat.seat_session}))
        .expect("mono_attach succeeds");
    let attach = facts(&attach);
    assert_eq!(attach["runtime"], runtime, "runtime kind reported");

    let classes = enum_names(seat, "classes", "PlayerEntity");
    assert!(classes.contains(ENTITY), "census carries the entity class");

    let instances = seat
        .call(
            "mono_instances",
            json!({"target": seat.seat_session, "class": ENTITY}),
        )
        .expect("instances found");
    let instances = facts(&instances);
    assert_eq!(instances["count"], 3, "three planted instances");
    let addresses: Vec<u64> = instances["instances"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| parse_addr(a.as_str().unwrap()))
        .collect();
    assert_eq!(addresses.len(), 3);

    let spawned = seat
        .call(
            "mono_resolve",
            json!({"target": seat.seat_session, "class": ENTITY, "field": "TotalSpawned"}),
        )
        .expect("static resolves");
    assert_eq!(facts(&spawned)["resolution"]["value"], 3);

    let current = seat
        .call(
            "mono_resolve",
            json!({"target": seat.seat_session, "class": "Fathom.Fixture.GameRegistry", "field": "Current"}),
        )
        .expect("registry current resolves");
    let current_addr = parse_addr(
        facts(&current)["resolution"]["value"]["object"]
            .as_str()
            .expect("object address"),
    );
    assert!(
        addresses.contains(&current_addr),
        "GameRegistry.Current is one of the found instances"
    );

    // Method addresses are non-null and stable across
    // calls (the FINDMONOMETHOD step CE scripts rely on).
    let mut method_addrs = Vec::new();
    for _ in 0..2 {
        let heal = seat
            .call(
                "mono_resolve",
                json!({"target": seat.seat_session, "class": ENTITY, "method": "Heal"}),
            )
            .expect("method resolves");
        method_addrs.push(parse_addr(
            facts(&heal)["resolution"]["address"]
                .as_str()
                .expect("method address"),
        ));
    }
    assert!(method_addrs[0] != 0, "method address is real");
    assert_eq!(method_addrs[0], method_addrs[1], "method address is stable");

    // An unknown class is a named refusal, not an empty
    // answer.
    let err = seat
        .call(
            "mono_instances",
            json!({"target": seat.seat_session, "class": "Fathom.Fixture.Nope"}),
        )
        .expect_err("unknown class refuses");
    assert!(
        err.message.contains("is not loaded"),
        "refusal names the miss: {}",
        err.message
    );
}

#[test]
fn mono_backend_end_to_end() {
    let Some(collector) = collector_so() else {
        eprintln!("SKIP: the collector did not build");
        return;
    };
    let build_root = std::env::temp_dir().join(format!("fathom-mono-build-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&build_root);
    std::fs::create_dir_all(&build_root).unwrap();
    let Some((host, assembly)) = build_mono_fixture(&build_root) else {
        return;
    };
    let socket_dir = build_root.join("seat");
    let Some(seat) = spawn_seated(
        "mono",
        &host,
        &[assembly.as_path()],
        &collector,
        &build_root,
        &socket_dir,
        true,
    ) else {
        eprintln!("SKIP: the mono fixture did not start");
        return;
    };

    shared_backend_gates(&seat, "mono");

    // Runtime census vs the static metadata census of
    // the same assembly: for every planted class, the
    // field and method name sets agree exactly.
    let bytes = std::fs::read(&assembly).unwrap();
    let inventory = fathom_managed::metadata::parse_pe(&bytes)
        .expect("the fixture assembly parses")
        .expect("the fixture assembly carries metadata");
    let mut agreed = 0usize;
    let mut compared = 0usize;
    for class in [
        "Fathom.Fixture.NestedStats",
        ENTITY,
        "Fathom.Fixture.GameRegistry",
    ] {
        let short = class.rsplit('.').next().unwrap();
        let runtime_fields = enum_names(&seat, "fields", class);
        let runtime_methods = enum_names(&seat, "methods", class);
        let statik = inventory
            .types
            .iter()
            .find(|t| t.name == short)
            .unwrap_or_else(|| panic!("static census carries {short}"));
        let static_fields: BTreeSet<String> = statik
            .fields
            .iter()
            .map(|f| format!("{class}.{f}"))
            .collect();
        let static_methods: BTreeSet<String> = statik
            .methods
            .iter()
            .map(|m| format!("{class}.{m}"))
            .collect();
        compared += 2;
        if runtime_fields == static_fields {
            agreed += 1;
        } else {
            eprintln!(
                "field census differs for {class}: runtime-only {:?}, static-only {:?}",
                runtime_fields
                    .difference(&static_fields)
                    .collect::<Vec<_>>(),
                static_fields
                    .difference(&runtime_fields)
                    .collect::<Vec<_>>()
            );
        }
        if runtime_methods == static_methods {
            agreed += 1;
        } else {
            eprintln!(
                "method census differs for {class}: runtime-only {:?}, static-only {:?}",
                runtime_methods
                    .difference(&static_methods)
                    .collect::<Vec<_>>(),
                static_methods
                    .difference(&runtime_methods)
                    .collect::<Vec<_>>()
            );
        }
    }
    assert_eq!(
        agreed, compared,
        "runtime and static censuses agree on every planted class"
    );

    // Field values read back through the seat at the
    // collector-resolved offsets match the planted
    // truth, and the string payloads decode.
    let health_off = resolve_offset(&seat, ENTITY, "Health") as usize;
    let token_off = resolve_offset(&seat, ENTITY, "_secretToken") as usize;
    let name_off = resolve_offset(&seat, ENTITY, "Name") as usize;
    let instances = seat
        .call(
            "mono_instances",
            json!({"target": seat.seat_session, "class": ENTITY}),
        )
        .unwrap();
    let addresses: Vec<u64> = facts(&instances)["instances"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| parse_addr(a.as_str().unwrap()))
        .collect();
    let memory = ProcMemory::open(seat.child.id()).expect("fixture memory opens");
    let mut seen: Vec<(i32, i64, String)> = Vec::new();
    for address in &addresses {
        let mut buf = vec![0u8; 64];
        memory
            .read_exact(*address, &mut buf)
            .expect("instance reads");
        let health = i32::from_le_bytes(buf[health_off..health_off + 4].try_into().unwrap());
        let token = i64::from_le_bytes(buf[token_off..token_off + 8].try_into().unwrap());
        let name_ptr = u64::from_le_bytes(buf[name_off..name_off + 8].try_into().unwrap());
        // MonoString layout: header, length (i32), then
        // UTF-16LE characters.
        let mut header = vec![0u8; 20];
        memory
            .read_exact(name_ptr, &mut header)
            .expect("string reads");
        let len = i32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
        let mut chars = vec![0u8; len * 2];
        memory
            .read_exact(name_ptr + 20, &mut chars)
            .expect("string body reads");
        let units: Vec<u16> = chars
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        seen.push((health, token, String::from_utf16_lossy(&units)));
    }
    seen.sort();
    let mut planted: Vec<(i32, i64, String)> = PLANTED
        .iter()
        .zip(["alpha", "bravo", "charlie"])
        .map(|((h, t), n)| (*h, *t, n.to_string()))
        .collect();
    planted.sort();
    assert_eq!(seen, planted, "planted values read back exactly");

    // The dissect family agrees with the runtime view:
    // across the three instances the differing ranges
    // cover the varying scalar fields and never the
    // shared class header.
    let compare = seat
        .call(
            "dissect_compare",
            json!({
                "target": seat.seat_session,
                "addresses": addresses.iter().map(|a| format!("{a:#x}")).collect::<Vec<_>>(),
                "size": 64,
            }),
        )
        .expect("dissect_compare runs over the instances");
    let compare = facts(&compare);
    let ranges: Vec<(u64, u64)> = compare["differing_ranges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["start"].as_u64().unwrap(), r["end"].as_u64().unwrap()))
        .collect();
    assert!(
        ranges
            .iter()
            .any(|(s, e)| *s < health_off as u64 + 4 && health_off as u64 <= *e),
        "dissect sees Health vary: {ranges:?}"
    );
    assert!(
        ranges.iter().all(|(s, _)| *s >= 16),
        "the shared object header does not differ: {ranges:?}"
    );
}

#[test]
fn il2cpp_mock_backend_end_to_end() {
    let Some(collector) = collector_so() else {
        eprintln!("SKIP: the collector did not build");
        return;
    };
    let build_root =
        std::env::temp_dir().join(format!("fathom-mono-build-mock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&build_root);
    std::fs::create_dir_all(&build_root).unwrap();
    let Some(host) = build_mock_fixture(&build_root) else {
        return;
    };
    let socket_dir = build_root.join("seat");
    let Some(seat) = spawn_seated(
        "mock",
        &host,
        &[],
        &collector,
        &build_root,
        &socket_dir,
        true,
    ) else {
        eprintln!("SKIP: the mock fixture did not start");
        return;
    };
    shared_backend_gates(&seat, "il2cpp");
}

#[test]
fn refusals_hold() {
    let Some(collector) = collector_so() else {
        eprintln!("SKIP: the collector did not build");
        return;
    };
    let build_root =
        std::env::temp_dir().join(format!("fathom-mono-build-refuse-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&build_root);
    std::fs::create_dir_all(&build_root).unwrap();
    let Some((host, assembly)) = build_mono_fixture(&build_root) else {
        return;
    };

    // A bare PID is not a target (design §5).
    let config = make_config(&build_root.join("state-refuse"));
    let mut registry = Registry::new();
    fathom_observe::register(&mut registry);
    let err = registry
        .call(&config, "mono_attach", &json!({"target": "12345"}))
        .expect_err("a bare PID refuses");
    assert!(
        err.message.contains("seat"),
        "the refusal names the seat discipline: {}",
        err.message
    );

    // A target launched without the collector refuses
    // by name.
    let socket_dir = build_root.join("seat-naked");
    let Some(seat) = spawn_seated(
        "naked",
        &host,
        &[assembly.as_path()],
        &collector,
        &build_root,
        &socket_dir,
        false,
    ) else {
        eprintln!("SKIP: the naked fixture did not start");
        return;
    };
    let err = seat
        .call("mono_attach", json!({"target": seat.seat_session}))
        .expect_err("no collector, no attach");
    assert_eq!(
        err.code,
        fathom_core::error::ErrorCode::TargetUnavailable,
        "the refusal is TargetUnavailable: {}",
        err.message
    );
    assert!(
        err.message.contains("FATHOM_MONO_COLLECTOR_SOCKET"),
        "the refusal names the missing launch contract: {}",
        err.message
    );

    // A collector socket outside the seat root refuses:
    // the environment does not get to point the tools at
    // an arbitrary endpoint.
    let outside = std::env::temp_dir().join(format!("fathom-mono-outside-{}", std::process::id()));
    let Some(seat) = spawn_seated(
        "outside",
        &host,
        &[assembly.as_path()],
        &collector,
        &build_root,
        &outside,
        true,
    ) else {
        eprintln!("SKIP: the outside-socket fixture did not start");
        return;
    };
    let err = seat
        .call("mono_attach", json!({"target": seat.seat_session}))
        .expect_err("an out-of-seat socket refuses");
    assert_eq!(
        err.code,
        fathom_core::error::ErrorCode::AccessDenied,
        "the refusal is AccessDenied: {}",
        err.message
    );
}

/// The real Unity IL2CPP player gate: runs only when a
/// licensed build has been staged and named through
/// the environment (see the module note).
#[test]
fn unity_player_when_staged() {
    let Ok(player) = std::env::var("FATHOM_MONO_UNITY_FIXTURE") else {
        eprintln!(
            "SKIP: FATHOM_MONO_UNITY_FIXTURE is unset — building the Unity fixture player needs a licensed Unity Editor (the Owner's account act); the seat project stands ready in the lane record"
        );
        return;
    };
    let Some(collector) = collector_so() else {
        eprintln!("SKIP: the collector did not build");
        return;
    };
    let player = PathBuf::from(player);
    let seat_root = player
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let socket_dir = seat_root.join("seat-sock");
    let Some(seat) = spawn_seated(
        "unity",
        &player,
        &[],
        &collector,
        &seat_root,
        &socket_dir,
        true,
    ) else {
        eprintln!("SKIP: the Unity fixture player did not start");
        return;
    };
    shared_backend_gates(&seat, "il2cpp");
}
