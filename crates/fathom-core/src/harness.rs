//! Seat-harness lifecycle (Cheat Engine programme design
//! §5 follow-on, 2026-12-21): the launch route the seat
//! spine always assumed. Until this module, a seat session
//! could only be *issued* against a process somebody else
//! had already launched (the CLI's `seat issue` act, or a
//! test's own spawn), so no fathom tool could bring a
//! target under the seat — the runtime families' live
//! success paths were unreachable from the tool surface
//! (rollout batch 03, class `seat-harness-unavailable`).
//!
//! The harness is the missing half, under the spine's own
//! rules:
//!
//! - `launch_target` spawns the target itself, confined
//!   to the seat: the binary canonicalizes under the seat
//!   root (the issuance rule), its working directory is
//!   a per-launch run directory under the seat root, its
//!   environment is built from empty (plus the seat
//!   collector wiring when the launch asks for it), and
//!   it starts in its own process group. Only then is a
//!   seat session issued, through [`crate::seat`] itself.
//! - A harness ledger (this module's own records, beside
//!   the journal) binds every harness handle to the exact
//!   process instance it launched: PID + start ticks +
//!   binary hash, the same identity the seat spine
//!   re-derives. Handles the harness did not issue are
//!   never the harness's to close.
//! - Handles expire: a launch carries a bounded TTL — a
//!   lease on the process, not just the handle — and seat
//!   validation refuses an expired harness handle (the
//!   seat record is removed as the refusal lands, so an
//!   expired handle is dead for every tool, not just the
//!   harness's own). The reap terminates the target under
//!   the same identity verification as dispose: an
//!   expired launch never leaves an unmanageable process
//!   behind, and an unverifiable one is never signalled.
//! - `dispose_target` closes a handle: identity is
//!   re-verified from `/proc` and the filesystem before
//!   any signal is sent, and only the verified instance —
//!   its process group when it still leads one — is
//!   signalled. A mismatch refuses and signals nothing:
//!   the harness kills only what it started, never a
//!   process by name, never a bare PID.
//! - Every launch, attach (journalled by the mono family
//!   for harness handles), expiry, and dispose appends
//!   one line to the harness journal: handle, target
//!   binary hash, and outcome. The journal is the audit
//!   of record for harness state changes.
//!
//! Confinement here is the seat's own discipline — path
//! binding, identity binding, a built-from-empty
//! environment, and a private process group — not an OS
//! sandbox: a launched target is a full process that can
//! call any syscall its user may. The seat rules (corpus
//! binaries run only in the isolated seat, only for named
//! gaps) are enforced as launch preconditions, and the
//! named purpose rides in both records.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::config::Config;
use crate::error::{ErrorCode, FathomError};
use crate::evidence::sha256_hex;
use crate::limits::{
    SEAT_DISPOSE_GRACE_MS, SEAT_LAUNCH_SETTLE_MS, SEAT_TTL_SECS_MAX, SEAT_TTL_SECS_MIN,
};
use crate::seat::{
    SeatSessionRecord, is_seat_session_id, issue_seat_session, proc_exe_path,
    proc_start_time_ticks, remove_seat_session,
};

/// On-disk format tag of a harness ledger record.
pub const HARNESS_RECORD_FORMAT: &str = "fathom-seat-harness/1";

/// On-disk format tag of one harness journal line.
pub const HARNESS_JOURNAL_FORMAT: &str = "fathom-seat-harness-journal/1";

/// State subdirectory holding harness records + journal.
pub const HARNESS_DIR_NAME: &str = "seat-harness";

/// Journal file name inside the harness directory.
pub const HARNESS_JOURNAL_NAME: &str = "journal.jsonl";

/// Directory name created under the seat root holding one
/// launch's run directory (socket, logs).
pub const HARNESS_RUN_PARENT: &str = ".fathom-harness";

/// Environment variable naming the collector `.so`
/// override (the same override the mono seat gates use).
pub const COLLECTOR_SO_ENV: &str = "FATHOM_MONO_COLLECTOR_SO";

/// The collector socket variable (mirrors the mono
/// family's constant; the harness sets it, the collector
/// and the mono tools read it).
pub const COLLECTOR_SOCKET_ENV: &str = "FATHOM_MONO_COLLECTOR_SOCKET";

/// The collector diagnostic-log variable.
pub const COLLECTOR_LOG_ENV: &str = "FATHOM_MONO_COLLECTOR_LOG";

/// Longest collector socket path the launch accepts: Unix
/// socket paths are capped near 108 bytes by the kernel,
/// and a socket that cannot bind is a launch that cannot
/// serve the mono family — refused up front, named.
pub const SOCKET_PATH_BYTES_MAX: usize = 100;

/// One harness-issued launch, as stored on disk. Unlike
/// the seat-session record (deterministic by design), the
/// ledger carries wall-clock fields: expiry is a property
/// of the harness route, so the times live here, not in
/// the seat spine.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct HarnessRecord {
    /// Format tag ([`HARNESS_RECORD_FORMAT`]).
    pub format: String,
    /// The seat-session handle this launch issued.
    pub session_id: String,
    /// Process id of the launched target.
    pub pid: u32,
    /// Kernel start-time ticks of that process instance.
    pub start_time_ticks: u64,
    /// Canonical path of the launched binary.
    pub exe_path: String,
    /// SHA-256 of the binary's bytes at launch.
    pub exe_sha256: String,
    /// Canonical seat root the launch is confined to.
    pub seat_root: String,
    /// The named gap / purpose the launch serves.
    pub purpose: String,
    /// Arguments the target was launched with.
    pub args: Vec<String>,
    /// Whether the mono collector was preloaded.
    pub collector: bool,
    /// Collector socket path, when `collector` is set.
    pub collector_socket: Option<String>,
    /// Per-launch run directory under the seat root.
    pub run_dir: String,
    /// Working directory the target was launched in.
    pub cwd: String,
    /// Launch instant, Unix milliseconds.
    pub issued_unix_ms: u64,
    /// Time-to-live granted at launch, seconds.
    pub ttl_secs: u64,
    /// Lifecycle state: `live`, `disposed`, or `expired`.
    pub state: String,
    /// Close instant, once the handle is closed.
    pub closed_unix_ms: Option<u64>,
    /// Close outcome, once the handle is closed.
    pub close_outcome: Option<String>,
}

/// What a launch asks for. The tool layer parses and
/// bounds the caller's arguments; this module enforces
/// the seat rules on them again (fail closed at the
/// lifecycle boundary, not only at the schema).
#[derive(Clone, Debug)]
pub struct LaunchSpec {
    /// Program path; must canonicalize under `seat_root`.
    pub program: PathBuf,
    /// Arguments (bounded by the tool layer).
    pub args: Vec<String>,
    /// Seat root the launch is confined to.
    pub seat_root: PathBuf,
    /// Named gap / purpose (issuance requires one).
    pub purpose: String,
    /// Preload the mono collector into the target.
    pub collector: bool,
    /// TTL in seconds, within the limits' bounds.
    pub ttl_secs: u64,
    /// Extra environment pairs (validated here: no
    /// loader or collector variables may be smuggled).
    pub env: Vec<(String, String)>,
    /// Working directory; must live under the seat root.
    /// `None` launches in the per-launch run directory.
    pub cwd: Option<PathBuf>,
}

/// What a successful launch established.
#[derive(Clone, Debug)]
pub struct LaunchOutcome {
    /// The harness ledger record as written.
    pub record: HarnessRecord,
    /// The seat-session record issuance returned.
    pub seat: SeatSessionRecord,
}

/// How a dispose ended.
#[derive(Clone, Debug)]
pub struct DisposeOutcome {
    /// The ledger record after the close.
    pub record: HarnessRecord,
    /// The outcome line (also journalled): `terminated`,
    /// `killed`, `already_exited`, `already_disposed`, or
    /// `already_expired`.
    pub outcome: String,
}

/// Live process facts re-derived for one harness handle.
#[derive(Clone, Debug)]
pub struct HarnessStatus {
    /// The ledger record.
    pub record: HarnessRecord,
    /// Whether the bound process instance is alive now.
    pub process_alive: bool,
    /// Whether the live process still matches the
    /// ledger's identity (start ticks + exe path + hash).
    /// `None` when the process is gone.
    pub identity_matches: Option<bool>,
    /// Seconds of TTL remaining (0 once past expiry).
    pub seconds_remaining: u64,
}

fn invalid(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::InvalidRequest, message)
}

fn denied(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::AccessDenied, message)
}

fn unavailable(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::TargetUnavailable, message)
}

fn op_failed(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::ArtifactOperationFailed, message)
}

/// Current wall clock, Unix milliseconds.
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Directory holding harness records + the journal.
pub fn harness_dir(config: &Config) -> PathBuf {
    config.state_dir.join(HARNESS_DIR_NAME)
}

fn record_path(config: &Config, session_id: &str) -> PathBuf {
    harness_dir(config).join(format!("{session_id}.json"))
}

/// Path of the harness journal.
pub fn journal_path(config: &Config) -> PathBuf {
    harness_dir(config).join(HARNESS_JOURNAL_NAME)
}

fn write_record(config: &Config, record: &HarnessRecord) -> Result<(), FathomError> {
    let dir = harness_dir(config);
    fs::create_dir_all(&dir)
        .map_err(|e| op_failed(format!("cannot create harness dir {} ({e})", dir.display())))?;
    let body = serde_json::to_string_pretty(record)
        .map_err(|e| op_failed(format!("cannot serialize harness record ({e})")))?;
    fs::write(record_path(config, &record.session_id), format!("{body}\n")).map_err(|e| {
        op_failed(format!(
            "cannot write harness record {} ({e})",
            record.session_id
        ))
    })
}

/// Load the harness ledger record for a handle, when the
/// harness issued it. `None` is a first-class answer (the
/// seat session, if any, is operator-issued and not the
/// harness's); a present-but-malformed record is an
/// integrity error, never a silent `None`.
pub fn load_harness_record(
    config: &Config,
    session_id: &str,
) -> Result<Option<HarnessRecord>, FathomError> {
    if !is_seat_session_id(session_id) {
        return Ok(None);
    }
    let path = record_path(config, session_id);
    let body = match fs::read_to_string(&path) {
        Ok(body) => body,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(op_failed(format!(
                "cannot read harness record {} ({e})",
                path.display()
            )));
        }
    };
    let record: HarnessRecord = serde_json::from_str(&body).map_err(|e| {
        FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("harness record '{session_id}' is malformed ({e}); refused"),
        )
    })?;
    if record.format != HARNESS_RECORD_FORMAT || record.session_id != session_id {
        return Err(FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!(
                "harness record at {session_id}.json does not name '{session_id}' under {HARNESS_RECORD_FORMAT}; refused"
            ),
        ));
    }
    Ok(Some(record))
}

/// Every harness ledger record on disk, ordered by
/// handle. Malformed records fail the listing (named),
/// never vanish from it.
pub fn list_harness_records(config: &Config) -> Result<Vec<HarnessRecord>, FathomError> {
    let dir = harness_dir(config);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(op_failed(format!(
                "cannot read harness dir {} ({e})",
                dir.display()
            )));
        }
    };
    let mut records = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| op_failed(format!("cannot read harness dir ({e})")))?;
        let name = entry.file_name().to_string_lossy().to_string();
        let Some(session_id) = name.strip_suffix(".json") else {
            continue;
        };
        if let Some(record) = load_harness_record(config, session_id)? {
            records.push(record);
        }
    }
    records.sort_by(|a, b| a.session_id.cmp(&b.session_id));
    Ok(records)
}

/// Append one line to the harness journal. The journal is
/// the audit of record for harness state changes: a
/// failed append on a state-changing path is an error
/// the caller must surface, never a swallowed note.
pub fn append_journal(
    config: &Config,
    event: &str,
    session_id: Option<&str>,
    exe_sha256: Option<&str>,
    pid: Option<u32>,
    outcome: &str,
) -> Result<(), FathomError> {
    let dir = harness_dir(config);
    fs::create_dir_all(&dir)
        .map_err(|e| op_failed(format!("cannot create harness dir {} ({e})", dir.display())))?;
    let line = serde_json::json!({
        "format": HARNESS_JOURNAL_FORMAT,
        "unix_ms": now_unix_ms(),
        "event": event,
        "session_id": session_id,
        "exe_sha256": exe_sha256,
        "pid": pid,
        "outcome": outcome,
    });
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(journal_path(config))
        .map_err(|e| op_failed(format!("cannot open harness journal ({e})")))?;
    file.write_all(format!("{line}\n").as_bytes())
        .and_then(|()| file.flush())
        .map_err(|e| op_failed(format!("cannot append to harness journal ({e})")))
}

/// The instant a record's TTL runs out, Unix ms.
fn expiry_unix_ms(record: &HarnessRecord) -> u64 {
    record
        .issued_unix_ms
        .saturating_add(record.ttl_secs.saturating_mul(1000))
}

/// Whether a record's TTL has run out at `now_ms`. Pure;
/// the state machine around it is what the tests pin.
pub fn is_expired(record: &HarnessRecord, now_ms: u64) -> bool {
    record.state == "live" && now_ms >= expiry_unix_ms(record)
}

/// Close an expired handle: flip the ledger, remove the
/// seat record (so every seat tool refuses the handle),
/// terminate the target under the dispose identity
/// rules, and journal the expiry with the process fate.
/// Returns whether a reap happened. Called from seat
/// validation and from the harness's own status/dispose
/// paths.
pub fn reap_if_expired(config: &Config, session_id: &str) -> Result<bool, FathomError> {
    let Some(mut record) = load_harness_record(config, session_id)? else {
        return Ok(false);
    };
    if !is_expired(&record, now_unix_ms()) {
        return Ok(false);
    }
    let held = live_children()
        .lock()
        .expect("live-children lock")
        .remove(session_id);
    let fate = terminate_verified(&record, held);
    let fate_note = match &fate {
        Termination::AlreadyExited => "process already exited".to_string(),
        Termination::Terminated => "process terminated".to_string(),
        Termination::Killed => "process killed".to_string(),
        Termination::Refused(reason) => format!("termination refused: {reason}"),
        Termination::Failed(reason) => format!("termination failed: {reason}"),
    };
    record.state = "expired".to_string();
    record.closed_unix_ms = Some(now_unix_ms());
    record.close_outcome = Some(format!("expired ({fate_note})"));
    write_record(config, &record)?;
    remove_seat_session(config, session_id)?;
    append_journal(
        config,
        "expire",
        Some(session_id),
        Some(&record.exe_sha256),
        Some(record.pid),
        &format!("expired ({fate_note})"),
    )?;
    Ok(true)
}

/// The expiry gate seat validation runs for every handle:
/// operator-issued sessions (no ledger) pass untouched;
/// a harness handle past its TTL is reaped and refused.
pub fn enforce_harness_expiry(config: &Config, session_id: &str) -> Result<(), FathomError> {
    if reap_if_expired(config, session_id)? {
        return Err(denied(format!(
            "seat session '{session_id}' was issued by the seat harness and its TTL has expired; refused"
        )));
    }
    if let Some(record) = load_harness_record(config, session_id)?
        && record.state != "live"
    {
        return Err(denied(format!(
            "seat session '{session_id}' is {} under the seat harness; refused",
            record.state
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Launch
// ---------------------------------------------------------------------------

/// Children this process launched and still holds a
/// handle for, keyed by seat-session handle. Holding the
/// `Child` is what lets a same-process dispose reap the
/// target instead of leaving a zombie; a later process
/// disposes by the ledger identity instead (see
/// [`dispose_target`]).
static LIVE_CHILDREN: OnceLock<Mutex<BTreeMap<String, Child>>> = OnceLock::new();

fn live_children() -> &'static Mutex<BTreeMap<String, Child>> {
    LIVE_CHILDREN.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// The collector `.so` a collector launch preloads:
/// the named override first, then beside the running
/// executable (the deploy layout). Absence refuses the
/// launch before anything is spawned.
pub fn collector_so_path() -> Result<PathBuf, FathomError> {
    if let Ok(path) = std::env::var(COLLECTOR_SO_ENV) {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Ok(path);
        }
        return Err(unavailable(format!(
            "{COLLECTOR_SO_ENV} names {} but it is not a file; refused",
            path.display()
        )));
    }
    let exe = std::env::current_exe()
        .map_err(|e| unavailable(format!("cannot locate the running executable ({e})")))?;
    let dir = exe
        .parent()
        .ok_or_else(|| unavailable("the running executable has no parent directory".to_string()))?;
    for candidate in [
        dir.join("libfathom_mono_collector.so"),
        dir.join("../lib/libfathom_mono_collector.so"),
    ] {
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    Err(unavailable(format!(
        "the mono collector library (libfathom_mono_collector.so) is not beside the executable and {COLLECTOR_SO_ENV} is unset; a collector launch cannot be wired"
    )))
}

/// Validate one caller-supplied environment pair: keys
/// are upper-case shell names, and no loader or
/// collector variable may ride a launch — those are the
/// harness's own wiring, recorded in the ledger, never
/// smuggled past it.
fn validate_env_pair(key: &str, value: &str) -> Result<(), FathomError> {
    let key_ok = !key.is_empty()
        && key.len() <= 128
        && key
            .bytes()
            .enumerate()
            .all(|(i, b)| b == b'_' || b.is_ascii_uppercase() || (i > 0 && b.is_ascii_digit()));
    if !key_ok {
        return Err(invalid(format!(
            "environment key '{key}' is not an upper-case shell name"
        )));
    }
    if key.starts_with("LD_") || key == COLLECTOR_SOCKET_ENV || key == COLLECTOR_LOG_ENV {
        return Err(denied(format!(
            "environment key '{key}' is the harness's own wiring and may not be supplied by the caller; refused"
        )));
    }
    if value.len() > 4096 {
        return Err(invalid(format!(
            "environment value for '{key}' exceeds 4096 bytes"
        )));
    }
    Ok(())
}

fn hash_file_bytes(path: &Path) -> Result<String, FathomError> {
    let bytes =
        fs::read(path).map_err(|e| op_failed(format!("cannot read {} ({e})", path.display())))?;
    Ok(sha256_hex(&bytes))
}

/// Signal one process, or its process group when `group`
/// is set, through the system `kill` — the route
/// `fathom_core::process` established (no unsafe code in
/// this workspace; the `--` separator is load-bearing,
/// see `kill_owned`). Returns whether `kill` ran clean.
fn signal(pid: u32, group: bool, sig: &str) -> bool {
    let target = if group {
        format!("-{pid}")
    } else {
        pid.to_string()
    };
    Command::new("kill")
        .args([&format!("-{sig}"), "--", &target])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// The process group a process leads, when it leads one:
/// parsed from `/proc/<pid>/stat` (fields after comm:
/// state, ppid, pgrp). `Some(pid)` only when the process
/// is its own group leader — the launch arrangement
/// (`process_group(0)`) — so a group signal can only
/// ever name a group the launch created.
fn led_group(pid: u32) -> Option<u32> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_comm = stat.rsplit(')').next()?;
    let mut fields = after_comm.split_whitespace();
    let _state = fields.next()?;
    let _ppid = fields.next()?;
    let pgrp: u32 = fields.next()?.parse().ok()?;
    if pgrp == pid { Some(pgrp) } else { None }
}

/// Whether the ledger's process instance is still the
/// live process at its PID: start ticks and exe path
/// re-derived from `/proc`, hash re-read from the file.
/// Any divergence — including the process being gone —
/// is `false`: identity is proven, never assumed.
fn identity_matches(record: &HarnessRecord) -> bool {
    let Ok(ticks) = proc_start_time_ticks(record.pid) else {
        return false;
    };
    if ticks != record.start_time_ticks {
        return false;
    }
    let Ok(exe) = proc_exe_path(record.pid) else {
        return false;
    };
    if exe.display().to_string() != record.exe_path {
        return false;
    }
    hash_file_bytes(&exe)
        .map(|h| h == record.exe_sha256)
        .unwrap_or(false)
}

/// Whether any process instance exists at `pid`.
fn process_alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

/// Launch a target under the seat and issue its handle.
/// Every refusal before the spawn leaves nothing running;
/// every failure after it kills the child before the
/// error returns — a launch never leaks an unrecorded
/// process.
pub fn launch_target(config: &Config, spec: &LaunchSpec) -> Result<LaunchOutcome, FathomError> {
    if spec.purpose.trim().is_empty() {
        return Err(invalid(
            "a seat launch requires a named purpose (the gap it serves)",
        ));
    }
    if !(SEAT_TTL_SECS_MIN..=SEAT_TTL_SECS_MAX).contains(&spec.ttl_secs) {
        return Err(invalid(format!(
            "ttl_secs {} is outside {SEAT_TTL_SECS_MIN}..={SEAT_TTL_SECS_MAX}",
            spec.ttl_secs
        )));
    }
    for (key, value) in &spec.env {
        validate_env_pair(key, value)?;
    }
    let seat_root = spec.seat_root.canonicalize().map_err(|e| {
        invalid(format!(
            "seat root {} does not canonicalize ({e})",
            spec.seat_root.display()
        ))
    })?;
    let program = spec.program.canonicalize().map_err(|e| {
        invalid(format!(
            "program {} does not canonicalize ({e})",
            spec.program.display()
        ))
    })?;
    if !program.starts_with(&seat_root) {
        return Err(denied(format!(
            "program {} is outside seat root {}; corpus binaries run only in the seat — refused",
            program.display(),
            seat_root.display()
        )));
    }
    if !program.is_file() {
        return Err(invalid(format!(
            "program {} is not a file",
            program.display()
        )));
    }
    let exe_sha256 = hash_file_bytes(&program)?;

    // The per-launch run directory: socket + captured
    // output live here, under the seat root (the mono
    // family's collector rule requires the socket under
    // the root).
    let nonce = {
        let seed = format!(
            "{exe_sha256}\n{}\n{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        sha256_hex(seed.as_bytes())[..16].to_string()
    };
    let run_dir = seat_root
        .join(HARNESS_RUN_PARENT)
        .join(format!("run-{nonce}"));
    fs::create_dir_all(&run_dir).map_err(|e| {
        op_failed(format!(
            "cannot create run directory {} ({e})",
            run_dir.display()
        ))
    })?;
    let cwd = match &spec.cwd {
        Some(cwd) => {
            let cwd = cwd.canonicalize().map_err(|e| {
                invalid(format!("cwd {} does not canonicalize ({e})", cwd.display()))
            })?;
            if !cwd.starts_with(&seat_root) {
                return Err(denied(format!(
                    "cwd {} is outside seat root {}; refused",
                    cwd.display(),
                    seat_root.display()
                )));
            }
            cwd
        }
        None => run_dir.clone(),
    };

    let mut env: Vec<(String, String)> = vec![
        (
            "PATH".to_string(),
            "/usr/local/bin:/usr/bin:/bin".to_string(),
        ),
        ("HOME".to_string(), run_dir.display().to_string()),
    ];
    let mut collector_socket = None;
    if spec.collector {
        let so = collector_so_path()?;
        let socket = run_dir.join("collector.sock");
        if socket.display().to_string().len() > SOCKET_PATH_BYTES_MAX {
            return Err(invalid(format!(
                "collector socket path {} exceeds {SOCKET_PATH_BYTES_MAX} bytes; the seat root is too deep for a collector launch",
                socket.display()
            )));
        }
        env.push(("LD_PRELOAD".to_string(), so.display().to_string()));
        env.push((
            COLLECTOR_SOCKET_ENV.to_string(),
            socket.display().to_string(),
        ));
        env.push((
            COLLECTOR_LOG_ENV.to_string(),
            run_dir.join("collector.log").display().to_string(),
        ));
        collector_socket = Some(socket.display().to_string());
    }
    env.extend(spec.env.iter().cloned());

    let stdout_file = fs::File::create(run_dir.join("stdout.log"))
        .map_err(|e| op_failed(format!("cannot open the launch stdout log ({e})")))?;
    let stderr_file = fs::File::create(run_dir.join("stderr.log"))
        .map_err(|e| op_failed(format!("cannot open the launch stderr log ({e})")))?;

    use std::os::unix::process::CommandExt;
    let mut attempts = 0u32;
    let mut command = Command::new(&program);
    command
        .args(&spec.args)
        .current_dir(&cwd)
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file))
        .process_group(0);
    // Spawn, with a bounded retry on ExecutableFileBusy:
    // a binary staged into the seat moments earlier can
    // still read as busy while the filesystem commits the
    // copy. The retry is on the spawn only — any other
    // start failure refuses at once.
    let mut child = loop {
        match command.spawn() {
            Ok(child) => break child,
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(Duration::from_millis(200));
                attempts += 1;
                if attempts > 5 {
                    let _ = append_journal(
                        config,
                        "launch",
                        None,
                        Some(&exe_sha256),
                        None,
                        &format!("refused: cannot start {} ({e})", program.display()),
                    );
                    return Err(FathomError::new(
                        ErrorCode::ProviderUnavailable,
                        format!("cannot start {}: {e}", program.display()),
                    ));
                }
            }
            Err(e) => {
                let _ = append_journal(
                    config,
                    "launch",
                    None,
                    Some(&exe_sha256),
                    None,
                    &format!("refused: cannot start {} ({e})", program.display()),
                );
                return Err(FathomError::new(
                    ErrorCode::ProviderUnavailable,
                    format!("cannot start {}: {e}", program.display()),
                ));
            }
        }
    };
    let pid = child.id();

    // Settle: a target that dies during the settle window
    // can never serve a journey; refuse with its exit
    // facts instead of issuing a handle to a corpse.
    std::thread::sleep(Duration::from_millis(SEAT_LAUNCH_SETTLE_MS));
    if let Ok(Some(status)) = child.try_wait() {
        let outcome =
            format!("refused: target exited during launch settle ({status}); no handle issued");
        let _ = append_journal(
            config,
            "launch",
            None,
            Some(&exe_sha256),
            Some(pid),
            &outcome,
        );
        return Err(unavailable(outcome));
    }

    let seat = match issue_seat_session(config, pid, &seat_root, &spec.purpose) {
        Ok(record) => record,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = append_journal(
                config,
                "launch",
                None,
                Some(&exe_sha256),
                Some(pid),
                &format!("refused: seat issuance failed: {}", e.message),
            );
            return Err(e);
        }
    };

    let record = HarnessRecord {
        format: HARNESS_RECORD_FORMAT.to_string(),
        session_id: seat.session_id.clone(),
        pid,
        start_time_ticks: seat.start_time_ticks,
        exe_path: seat.exe_path.clone(),
        exe_sha256: seat.exe_sha256.clone(),
        seat_root: seat.seat_root.clone(),
        purpose: spec.purpose.clone(),
        args: spec.args.clone(),
        collector: spec.collector,
        collector_socket,
        run_dir: run_dir.display().to_string(),
        cwd: cwd.display().to_string(),
        issued_unix_ms: now_unix_ms(),
        ttl_secs: spec.ttl_secs,
        state: "live".to_string(),
        closed_unix_ms: None,
        close_outcome: None,
    };
    if let Err(e) = write_record(config, &record) {
        let _ = child.kill();
        let _ = child.wait();
        let _ = remove_seat_session(config, &seat.session_id);
        return Err(e);
    }
    live_children()
        .lock()
        .expect("live-children lock")
        .insert(seat.session_id.clone(), child);
    append_journal(
        config,
        "launch",
        Some(&seat.session_id),
        Some(&seat.exe_sha256),
        Some(pid),
        "launched",
    )?;
    Ok(LaunchOutcome { record, seat })
}

// ---------------------------------------------------------------------------
// Status + dispose
// ---------------------------------------------------------------------------

/// Re-derived status for one harness handle.
pub fn status_target(config: &Config, session_id: &str) -> Result<HarnessStatus, FathomError> {
    if !is_seat_session_id(session_id) {
        return Err(invalid(format!(
            "'{session_id}' is not a seat-session handle (seat-<16 hex>); runtime tools take a seat-session handle, never a bare PID"
        )));
    }
    // Reap a held child that has exited, so its state is
    // reported as exited rather than as a live zombie.
    if let Some(child) = live_children()
        .lock()
        .expect("live-children lock")
        .get_mut(session_id)
    {
        let _ = child.try_wait();
    }
    let _ = reap_if_expired(config, session_id)?;
    let record = load_harness_record(config, session_id)?.ok_or_else(|| {
        denied(format!(
            "seat session '{session_id}' was not issued by the seat harness; no harness status exists for it"
        ))
    })?;
    let alive = record.state == "live" && process_alive(record.pid);
    let identity = if alive {
        Some(identity_matches(&record))
    } else {
        None
    };
    let remaining = expiry_unix_ms(&record).saturating_sub(now_unix_ms()) / 1000;
    Ok(HarnessStatus {
        record,
        process_alive: alive,
        identity_matches: identity,
        seconds_remaining: remaining,
    })
}

fn close_record(
    config: &Config,
    record: &mut HarnessRecord,
    state: &str,
    outcome: &str,
) -> Result<(), FathomError> {
    record.state = state.to_string();
    record.closed_unix_ms = Some(now_unix_ms());
    record.close_outcome = Some(outcome.to_string());
    write_record(config, record)?;
    remove_seat_session(config, &record.session_id)?;
    append_journal(
        config,
        "dispose",
        Some(&record.session_id),
        Some(&record.exe_sha256),
        Some(record.pid),
        outcome,
    )
}

/// How a verified termination ended.
#[derive(Debug)]
pub enum Termination {
    /// The process was already gone (or already reaped).
    AlreadyExited,
    /// TERM sufficed.
    Terminated,
    /// KILL was required.
    Killed,
    /// Identity did not verify; nothing was signalled.
    Refused(String),
    /// The process survived TERM + KILL.
    Failed(String),
}

/// Terminate the exact process instance a ledger record
/// binds — the one termination path dispose and expiry
/// share. Identity (start ticks + exe path + binary
/// hash) is verified from `/proc` and the filesystem
/// before any signal; only the verified instance, and
/// its launch process group when it still leads one, is
/// signalled (TERM, grace, KILL — with identity
/// re-verified before the escalation when the caller
/// holds no `Child`). A held `Child` is the spawn handle
/// itself and reaps what it waits on.
pub fn terminate_verified(record: &HarnessRecord, mut held: Option<Child>) -> Termination {
    if let Some(child) = held.as_mut() {
        match child.try_wait() {
            Ok(Some(_)) => return Termination::AlreadyExited,
            Ok(None) => {}
            Err(e) => return Termination::Failed(format!("cannot wait on the target ({e})")),
        }
    }
    if !process_alive(record.pid) {
        return Termination::AlreadyExited;
    }
    // The fail-closed gate: the live process must be the
    // exact instance the harness launched. Any mismatch
    // refuses and signals nothing.
    if held.is_none() && !identity_matches(record) {
        return Termination::Refused(
            "the live process at the recorded PID is not the instance the harness launched (start ticks, exe path, or binary hash diverge)".to_string(),
        );
    }
    let group = led_group(record.pid).is_some();
    let _ = signal(record.pid, group, "TERM");
    let deadline = std::time::Instant::now() + Duration::from_millis(SEAT_DISPOSE_GRACE_MS);
    if let Some(child) = held.as_mut() {
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return Termination::Terminated,
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        let _ = signal(record.pid, group, "KILL");
                        let _ = child.kill();
                        let _ = child.wait();
                        return Termination::Killed;
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Termination::Killed;
                }
            }
        }
    }
    while process_alive(record.pid) && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    if !process_alive(record.pid) {
        return Termination::Terminated;
    }
    // Re-verify before the KILL: the TERM window is long
    // enough for a PID to be recycled, and a recycled PID
    // must never receive the escalation.
    if !identity_matches(record) {
        return Termination::Refused(
            "the process changed identity during the dispose grace; the KILL escalation was not sent".to_string(),
        );
    }
    let _ = signal(record.pid, group, "KILL");
    let deadline = std::time::Instant::now() + Duration::from_millis(SEAT_DISPOSE_GRACE_MS);
    while process_alive(record.pid) && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    if process_alive(record.pid) && identity_matches(record) {
        Termination::Failed(format!(
            "seat target {} did not die under TERM + KILL",
            record.pid
        ))
    } else {
        Termination::Killed
    }
}

/// Dispose of one harness handle: verify the bound
/// instance, signal only it (its launch group when it
/// still leads one), reap it, close the records. A
/// handle the harness did not issue is refused — the
/// harness disposes only what it launched.
pub fn dispose_target(config: &Config, session_id: &str) -> Result<DisposeOutcome, FathomError> {
    if !is_seat_session_id(session_id) {
        return Err(invalid(format!(
            "'{session_id}' is not a seat-session handle (seat-<16 hex>); runtime tools take a seat-session handle, never a bare PID"
        )));
    }
    if reap_if_expired(config, session_id)? {
        let record = load_harness_record(config, session_id)?.expect("reaped record exists");
        return Ok(DisposeOutcome {
            record,
            outcome: "already_expired".to_string(),
        });
    }
    let mut record = load_harness_record(config, session_id)?.ok_or_else(|| {
        denied(format!(
            "seat session '{session_id}' was not issued by the seat harness; the harness disposes only targets it launched — refused"
        ))
    })?;
    if record.state != "live" {
        let outcome = format!("already_{}", record.state);
        append_journal(
            config,
            "dispose",
            Some(session_id),
            Some(&record.exe_sha256),
            Some(record.pid),
            &outcome,
        )?;
        return Ok(DisposeOutcome { record, outcome });
    }

    let held = live_children()
        .lock()
        .expect("live-children lock")
        .remove(session_id);
    let outcome = match terminate_verified(&record, held) {
        Termination::AlreadyExited => "already_exited".to_string(),
        Termination::Terminated => "terminated".to_string(),
        Termination::Killed => "killed".to_string(),
        Termination::Refused(reason) => {
            let outcome = format!("refused: {reason}; nothing was signalled");
            append_journal(
                config,
                "dispose",
                Some(session_id),
                Some(&record.exe_sha256),
                Some(record.pid),
                &outcome,
            )?;
            return Err(denied(outcome));
        }
        Termination::Failed(reason) => {
            return Err(FathomError::new(
                ErrorCode::ExecutionFailure,
                format!("{reason}; the handle stays live"),
            ));
        }
    };
    close_record(config, &mut record, "disposed", &outcome)?;
    Ok(DisposeOutcome { record, outcome })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ConfigFile;

    fn config(state_dir: PathBuf) -> Config {
        Config::from_file_form(ConfigFile {
            state_dir: Some(state_dir),
            ..ConfigFile::default()
        })
        .unwrap()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("fathom-harness-test-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn live_record(session_id: &str, issued_unix_ms: u64, ttl_secs: u64) -> HarnessRecord {
        HarnessRecord {
            format: HARNESS_RECORD_FORMAT.to_string(),
            session_id: session_id.to_string(),
            pid: 999_999_998,
            start_time_ticks: 1,
            exe_path: "/seat/target".to_string(),
            exe_sha256: "a".repeat(64),
            seat_root: "/seat".to_string(),
            purpose: "unit-test gap".to_string(),
            args: Vec::new(),
            collector: false,
            collector_socket: None,
            run_dir: "/seat/.fathom-harness/run-x".to_string(),
            cwd: "/seat/.fathom-harness/run-x".to_string(),
            issued_unix_ms,
            ttl_secs,
            state: "live".to_string(),
            closed_unix_ms: None,
            close_outcome: None,
        }
    }

    #[test]
    fn validation_expiry_math() {
        let record = live_record("seat-0123456789abcdef", 1_000_000, 60);
        assert!(!is_expired(&record, 1_059_999));
        assert!(is_expired(&record, 1_060_000));
        assert!(is_expired(&record, 2_000_000));
        let mut closed = record.clone();
        closed.state = "disposed".to_string();
        assert!(!is_expired(&closed, 2_000_000));
    }

    #[test]
    fn validation_ledger_round_trip() {
        let root = temp_dir("ledger");
        let cfg = config(root.join("state"));
        let record = live_record("seat-0123456789abcdef", 1_000_000, 60);
        write_record(&cfg, &record).unwrap();
        let loaded = load_harness_record(&cfg, "seat-0123456789abcdef")
            .unwrap()
            .expect("record loads");
        assert_eq!(loaded, record);
        assert!(
            load_harness_record(&cfg, "seat-0000000000000000")
                .unwrap()
                .is_none()
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn validation_journal_appends_parseable_lines() {
        let root = temp_dir("journal");
        let cfg = config(root.join("state"));
        append_journal(
            &cfg,
            "launch",
            Some("seat-0123456789abcdef"),
            Some(&"a".repeat(64)),
            Some(42),
            "launched",
        )
        .unwrap();
        append_journal(
            &cfg,
            "dispose",
            Some("seat-0123456789abcdef"),
            Some(&"a".repeat(64)),
            Some(42),
            "terminated",
        )
        .unwrap();
        let body = fs::read_to_string(journal_path(&cfg)).unwrap();
        let lines: Vec<serde_json::Value> = body
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["format"], HARNESS_JOURNAL_FORMAT);
        assert_eq!(lines[0]["event"], "launch");
        assert_eq!(lines[1]["outcome"], "terminated");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn validation_env_pair_rules() {
        assert!(validate_env_pair("SDL_VIDEODRIVER", "dummy").is_ok());
        assert!(validate_env_pair("A", "").is_ok());
        assert!(validate_env_pair("lowercase", "x").is_err());
        assert!(validate_env_pair("1ST", "x").is_err());
        assert!(validate_env_pair("LD_PRELOAD", "/tmp/x.so").is_err());
        assert!(validate_env_pair("LD_LIBRARY_PATH", "/tmp").is_err());
        assert!(validate_env_pair(COLLECTOR_SOCKET_ENV, "/tmp/s").is_err());
    }

    #[test]
    fn adversarial_expired_handle_is_reaped_and_refused() {
        let root = temp_dir("expiry");
        let cfg = config(root.join("state"));
        // A live seat record for the handle, as issuance
        // would have written it.
        let seat_dir = crate::seat::seat_sessions_dir(&cfg);
        fs::create_dir_all(&seat_dir).unwrap();
        let seat_body = serde_json::json!({
            "format": crate::seat::SEAT_SESSION_FORMAT,
            "session_id": "seat-0123456789abcdef",
            "pid": 999_999_998,
            "start_time_ticks": 1,
            "exe_path": "/seat/target",
            "exe_sha256": "a".repeat(64),
            "seat_root": "/seat",
            "purpose": "unit-test gap",
        });
        fs::write(
            seat_dir.join("seat-0123456789abcdef.json"),
            format!("{seat_body}\n"),
        )
        .unwrap();
        let record = live_record("seat-0123456789abcdef", 1_000, 5);
        write_record(&cfg, &record).unwrap();
        let err = enforce_harness_expiry(&cfg, "seat-0123456789abcdef").unwrap_err();
        assert_eq!(err.code, ErrorCode::AccessDenied);
        // The seat record is gone and the ledger flipped:
        // the handle is dead for every tool, not just
        // refused at this gate.
        assert!(!seat_dir.join("seat-0123456789abcdef.json").exists());
        let after = load_harness_record(&cfg, "seat-0123456789abcdef")
            .unwrap()
            .unwrap();
        assert_eq!(after.state, "expired");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn adversarial_dispose_of_foreign_handle_refused() {
        let root = temp_dir("foreign");
        let cfg = config(root.join("state"));
        let err = dispose_target(&cfg, "seat-0000000000000000").unwrap_err();
        assert_eq!(err.code, ErrorCode::AccessDenied);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn adversarial_dispose_identity_mismatch_signals_nothing() {
        // A forged ledger binding THIS process (which must
        // survive) under a wrong start-time: dispose must
        // refuse before any signal.
        let root = temp_dir("mismatch");
        let cfg = config(root.join("state"));
        let mut record = live_record("seat-0123456789abcdef", now_unix_ms(), 3600);
        record.pid = std::process::id();
        record.start_time_ticks = proc_start_time_ticks(record.pid).unwrap() + 1;
        record.exe_path = std::env::current_exe().unwrap().display().to_string();
        write_record(&cfg, &record).unwrap();
        let err = dispose_target(&cfg, "seat-0123456789abcdef").unwrap_err();
        assert_eq!(err.code, ErrorCode::AccessDenied);
        // We are, demonstrably, still alive.
        assert!(process_alive(std::process::id()));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn adversarial_bare_pid_is_not_a_handle() {
        let root = temp_dir("bare");
        let cfg = config(root.join("state"));
        let err = dispose_target(&cfg, "12345").unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest);
        let err = status_target(&cfg, "12345").unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest);
        let _ = fs::remove_dir_all(&root);
    }
}
