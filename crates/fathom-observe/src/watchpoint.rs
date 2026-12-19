//! Watchpoint census family (Cheat Engine programme
//! design §2, lane L4): hardware data watchpoints over
//! seat targets, extending the fathom-dyn census lane
//! (skill `local-fathom-dyn-census`) with live ptrace
//! telemetry. Estate-original; no CE code or formats.
//!
//! Three composite tools, all attaching through the seat
//! spine (`fathom_core::seat`, design §5) — a seat-session
//! handle, never a bare PID:
//!
//! - `watch_set` arms a hardware watchpoint (kind `write`
//!   or `access`, size 1/2/4/8) on one address of a seat
//!   target and returns a watch id. The mechanism in force
//!   is named in the output; this lane arms hardware
//!   watchpoints only (x86-64 debug registers, four slots
//!   per target) and refuses by name when no slot is free
//!   — no software fallback is armed.
//! - `watch_hits` returns the hit census so far: per
//!   accessing instruction (address + disassembly) hit
//!   counts plus register/stack snapshots per hit, and
//!   persists the census as a deterministic-format
//!   artefact (design §3 conventions; the session-table
//!   adoption is lane L2's follow-on).
//! - `watch_clear` disarms the watch, detaches when the
//!   target has no watches left, and persists the final
//!   census.
//!
//! The ptrace engine lives in the `fathom-watch-agent`
//! helper binary: this workspace forbids `unsafe_code` in
//! library crates, and `libc::ptrace` is an unsafe API, so
//! the agent (a bin target, like the test fixtures) owns
//! every ptrace call and speaks a line-JSON protocol over
//! its stdio pipes. This module owns the seat validation,
//! the agent lifecycle, the census state, and the
//! disassembly (iced-x86, safe code).
//!
//! Attach discipline (design §5): the agent attaches only
//! to the seat-validated target, programs watchpoints on
//! every thread present at attach (threads spawned later
//! are not covered — named in `watch_set` output), and
//! writes nothing to the target: no memory writes, no
//! signal injection beyond resuming the target's own
//! stops. Under Yama `ptrace_scope=1` the agent must be
//! the target's ancestor, hold CAP_SYS_PTRACE, or be
//! granted via PR_SET_PTRACER; an attach refusal is
//! reported with that cause named, never retried around.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::Duration;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, sha256_hex, subject_for_file};
use fathom_core::limits::WATCH_HITS_STORED_MAX;
use fathom_core::policy::ToolClass;
use fathom_core::registry::{Registry, descriptor, require_str};
use fathom_core::seat::{SeatTarget, validate_seat_target};

/// Bytes of target code the agent supplies around a hit's
/// trap RIP (16 before, 16 from RIP): enough for the
/// longest x86-64 instruction on either side.
pub const WATCH_DECODE_WINDOW_BYTES: usize = 32;

/// How long `watch_set` / `watch_clear` wait for the
/// agent to confirm a command before failing the call.
pub const WATCH_AGENT_REPLY_TIMEOUT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// Watch parameters and DR7 encoding (shared with the agent)
// ---------------------------------------------------------------------------

/// Watchpoint kind: data writes only, or any data access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WatchKind {
    Write,
    Access,
}

impl WatchKind {
    /// Parse the wire name.
    pub fn parse(text: &str) -> Result<Self, FathomError> {
        match text {
            "write" => Ok(WatchKind::Write),
            "access" => Ok(WatchKind::Access),
            other => Err(FathomError::new(
                ErrorCode::InvalidRequest,
                format!("kind '{other}' is not supported; use 'write' or 'access'"),
            )),
        }
    }

    /// Canonical wire name.
    pub fn name(self) -> &'static str {
        match self {
            WatchKind::Write => "write",
            WatchKind::Access => "access",
        }
    }

    /// DR7 RW field bits for this kind (01 = write,
    /// 11 = read/write access; 00 = execute is never a
    /// data watchpoint).
    pub fn dr7_rw_bits(self) -> u64 {
        match self {
            WatchKind::Write => 0b01,
            WatchKind::Access => 0b11,
        }
    }
}

/// DR7 LEN field bits for a validated watch size.
pub fn dr7_len_bits(size: u64) -> Result<u64, FathomError> {
    match size {
        1 => Ok(0b00),
        2 => Ok(0b01),
        4 => Ok(0b11),
        8 => Ok(0b10),
        other => Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "size {other} is not supported; a hardware watchpoint spans 1, 2, 4, or 8 bytes"
            ),
        )),
    }
}

/// Validate a watch size argument.
pub fn validate_watch_size(size: u64) -> Result<(), FathomError> {
    dr7_len_bits(size).map(|_| ())
}

/// The four hardware watchpoint slots on x86-64.
pub const WATCH_SLOTS: u8 = 4;

/// Return DR7 with `slot` armed for (kind, size): the
/// slot's RW/LEN fields are replaced and its local
/// enable bit set. Other slots and the reserved bits
/// are preserved.
pub fn dr7_with_slot(dr7: u64, slot: u8, kind: WatchKind, size: u64) -> u64 {
    debug_assert!(slot < WATCH_SLOTS);
    let shift = 16 + 4 * slot;
    let fields = (dr7_len_bits(size).expect("validated size") << 2) | kind.dr7_rw_bits();
    let mut out = dr7 & !(0b1111u64 << shift);
    out |= fields << shift;
    out |= 1u64 << (2 * slot); // local enable
    out
}

/// Return DR7 with `slot` disarmed: local + global
/// enable bits and the RW/LEN fields cleared.
pub fn dr7_without_slot(dr7: u64, slot: u8) -> u64 {
    debug_assert!(slot < WATCH_SLOTS);
    let mut out = dr7 & !(0b1111u64 << (16 + 4 * slot));
    out &= !(1u64 << (2 * slot));
    out &= !(1u64 << (2 * slot + 1));
    out
}

// ---------------------------------------------------------------------------
// Disassembly: resolve the accessing instruction of a hit
// ---------------------------------------------------------------------------

/// One decoded instruction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecodedInstruction {
    /// Absolute address of the instruction.
    pub address: u64,
    /// Instruction length in bytes.
    pub length: usize,
    /// Intel-syntax disassembly text.
    pub text: String,
    /// Raw instruction bytes.
    pub bytes: Vec<u8>,
}

/// Decode exactly one instruction at the start of
/// `bytes` (whose first byte lives at `ip`).
pub fn decode_one(bytes: &[u8], ip: u64) -> Option<DecodedInstruction> {
    use iced_x86::Formatter as _;
    let mut decoder = iced_x86::Decoder::with_ip(64, bytes, ip, iced_x86::DecoderOptions::NONE);
    if !decoder.can_decode() {
        return None;
    }
    let mut instruction = iced_x86::Instruction::default();
    decoder.decode_out(&mut instruction);
    if instruction.is_invalid() || instruction.len() == 0 || instruction.len() > bytes.len() {
        return None;
    }
    let mut formatter = iced_x86::IntelFormatter::new();
    let mut output = String::new();
    formatter.format(&instruction, &mut output);
    Some(DecodedInstruction {
        address: ip,
        length: instruction.len(),
        text: output,
        bytes: bytes[..instruction.len()].to_vec(),
    })
}

/// Resolve the instruction a data-watchpoint hit belongs
/// to. The trap RIP points *past* the accessing
/// instruction (the access completed before the trap),
/// so the accessor is the instruction that ends exactly
/// at `trap_rip`: candidates are decoded from every
/// start in the 15 bytes before it and the longest one
/// landing exactly on `trap_rip` wins. When no candidate
/// lands there (a `rep`-prefixed string instruction
/// traps with RIP on itself), the instruction at
/// `trap_rip` is decoded and `at_rip` is set so the
/// record names the difference instead of guessing.
///
/// `window` covers `[window_base, window_base + len)`.
pub fn resolve_accessing(
    window: &[u8],
    window_base: u64,
    trap_rip: u64,
) -> Option<(DecodedInstruction, bool)> {
    let mut best: Option<DecodedInstruction> = None;
    let earliest = trap_rip.saturating_sub(15);
    let mut start = earliest;
    while start < trap_rip {
        if start >= window_base {
            let offset = (start - window_base) as usize;
            if offset < window.len()
                && let Some(candidate) = decode_one(&window[offset..], start)
                    && start + candidate.length as u64 == trap_rip {
                        let longer = match &best {
                            None => true,
                            Some(current) => candidate.length > current.length,
                        };
                        if longer {
                            best = Some(candidate);
                        }
                    }
        }
        start += 1;
    }
    if let Some(found) = best {
        return Some((found, false));
    }
    if trap_rip >= window_base {
        let offset = (trap_rip - window_base) as usize;
        if offset < window.len()
            && let Some(at) = decode_one(&window[offset..], trap_rip) {
                return Some((at, true));
            }
    }
    None
}

// ---------------------------------------------------------------------------
// Census artefact
// ---------------------------------------------------------------------------

/// On-disk format tag of a watchpoint census artefact.
pub const WATCH_CENSUS_FORMAT: &str = fathom_core::session_table::WATCH_CENSUS_FORMAT_TAG;

/// State subdirectory holding watchpoint censuses.
pub const WATCH_SESSIONS_DIR_NAME: &str = "watch-sessions";

/// One hit's register/stack snapshot. Register values are
/// those at the trap (RIP = the instruction after the
/// accessor; see [`resolve_accessing`]).
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct HitSnapshot {
    /// Thread that took the hit.
    pub tid: u32,
    /// Trap RIP (the instruction after the accessor).
    pub rip: u64,
    /// General-purpose registers at the trap, by name.
    pub registers: BTreeMap<String, u64>,
    /// Hex of the stack bytes read at RSP (may be short
    /// or empty when the stack page did not read).
    pub stack_hex: String,
}

/// All hits attributed to one accessing instruction.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct InstructionHits {
    /// Address of the accessing instruction.
    pub address: u64,
    /// Disassembly of the accessing instruction.
    pub disassembly: String,
    /// Hex of the instruction's bytes.
    pub bytes_hex: String,
    /// True when the instruction sits *at* the trap RIP
    /// (the rep-string case) rather than ending there.
    pub at_rip: bool,
    /// Exact hit count for this instruction.
    pub count: u64,
    /// Stored snapshots (bounded by
    /// `WATCH_HITS_STORED_MAX` across the whole census).
    pub snapshots: Vec<HitSnapshot>,
}

/// A watchpoint census: the persisted artefact form of
/// one watch (design §3 conventions — JSON envelope,
/// content hash, no timestamps; register contents make
/// the bytes run-specific, the *counts* are the
/// deterministic part the gates pin).
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct WatchCensus {
    pub format: String,
    pub watch_id: String,
    pub seat_session: String,
    pub target_pid: u32,
    pub target_exe_sha256: String,
    pub target_start_time_ticks: u64,
    pub address: u64,
    pub kind: String,
    pub size: u64,
    /// Mechanism in force: "hardware" in this lane.
    pub mechanism: String,
    /// Debug-register slot the watch occupies/occupied.
    pub slot: u8,
    /// Threads the watch was programmed on at arm time.
    pub threads_covered: u64,
    /// live | closed | target_exited | agent_lost
    pub state: String,
    /// Exact total hit count (never truncated).
    pub total_hits: u64,
    /// True when snapshot storage hit its cap; counts
    /// remain exact, snapshots do not.
    pub truncated: bool,
    /// Per-instruction census, sorted by address.
    pub instructions: Vec<InstructionHits>,
}

impl WatchCensus {
    /// Canonical bytes of the artefact as persisted.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let body = serde_json::to_string_pretty(self).expect("watch census serializes");
        format!("{body}\n").into_bytes()
    }

    /// SHA-256 of the canonical bytes.
    pub fn artefact_hash(&self) -> String {
        sha256_hex(&self.canonical_bytes())
    }

    /// The census as tool-output JSON (the artefact
    /// fields verbatim).
    pub fn to_json(&self) -> Value {
        serde_json::to_value(self).expect("watch census serializes to JSON")
    }

    /// Fold one hit into the census. `window` is the
    /// agent-supplied code window around the trap RIP.
    fn record_hit(
        &mut self,
        tid: u32,
        trap_rip: u64,
        window: &[u8],
        window_base: u64,
        registers: BTreeMap<String, u64>,
        stack: &[u8],
    ) {
        self.total_hits += 1;
        let stored: usize = self
            .instructions
            .iter()
            .map(|entry| entry.snapshots.len())
            .sum();
        if stored >= WATCH_HITS_STORED_MAX {
            self.truncated = true;
            // Counts stay exact even when snapshots stop:
            // still attribute the hit to its instruction.
            if let Some((decoded, _)) = resolve_accessing(window, window_base, trap_rip)
                && let Some(entry) = self
                    .instructions
                    .iter_mut()
                    .find(|entry| entry.address == decoded.address)
                {
                    entry.count += 1;
                }
            return;
        }
        let snapshot = HitSnapshot {
            tid,
            rip: trap_rip,
            registers,
            stack_hex: hex_encode(stack),
        };
        match resolve_accessing(window, window_base, trap_rip) {
            Some((decoded, at_rip)) => {
                if let Some(entry) = self
                    .instructions
                    .iter_mut()
                    .find(|entry| entry.address == decoded.address)
                {
                    entry.count += 1;
                    entry.snapshots.push(snapshot);
                } else {
                    let entry = InstructionHits {
                        address: decoded.address,
                        disassembly: decoded.text,
                        bytes_hex: hex_encode(&decoded.bytes),
                        at_rip,
                        count: 1,
                        snapshots: vec![snapshot],
                    };
                    let pos = self
                        .instructions
                        .binary_search_by_key(&entry.address, |e| e.address)
                        .unwrap_or_else(|pos| pos);
                    self.instructions.insert(pos, entry);
                }
            }
            None => {
                // The window did not decode: keep the hit
                // countable under the trap RIP itself with
                // the failure named, never dropped.
                if let Some(entry) = self
                    .instructions
                    .iter_mut()
                    .find(|entry| entry.address == trap_rip)
                {
                    entry.count += 1;
                    entry.snapshots.push(snapshot);
                } else {
                    let entry = InstructionHits {
                        address: trap_rip,
                        disassembly: "<undecodable window>".to_string(),
                        bytes_hex: String::new(),
                        at_rip: true,
                        count: 1,
                        snapshots: vec![snapshot],
                    };
                    let pos = self
                        .instructions
                        .binary_search_by_key(&entry.address, |e| e.address)
                        .unwrap_or_else(|pos| pos);
                    self.instructions.insert(pos, entry);
                }
            }
        }
    }
}

fn watch_sessions_dir(config: &Config) -> PathBuf {
    config.state_dir.join(WATCH_SESSIONS_DIR_NAME)
}

/// Persist a census artefact; returns its artefact hash.
fn persist_census(config: &Config, census: &WatchCensus) -> Result<String, FathomError> {
    let dir = watch_sessions_dir(config);
    fs::create_dir_all(&dir).map_err(|e| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("cannot create watch-session dir {} ({e})", dir.display()),
        )
    })?;
    let bytes = census.canonical_bytes();
    let hash = sha256_hex(&bytes);
    fs::write(dir.join(format!("{}.json", census.watch_id)), &bytes).map_err(|e| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("cannot write watch census {} ({e})", census.watch_id),
        )
    })?;
    Ok(hash)
}

/// Load a persisted census by watch id. The id shape is
/// validated before it names a file (no traversal).
fn load_census(config: &Config, watch_id: &str) -> Result<WatchCensus, FathomError> {
    if !is_watch_id(watch_id) {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!("'{watch_id}' is not a watch id (watch-<16 hex>)"),
        ));
    }
    let path = watch_sessions_dir(config).join(format!("{watch_id}.json"));
    let body = fs::read_to_string(&path).map_err(|_| {
        FathomError::new(
            ErrorCode::InvalidRequest,
            format!("watch '{watch_id}' has no census artefact under the state dir"),
        )
    })?;
    let census: WatchCensus = serde_json::from_str(&body).map_err(|e| {
        FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("watch census '{watch_id}' artefact is malformed ({e})"),
        )
    })?;
    if census.format != WATCH_CENSUS_FORMAT || census.watch_id != watch_id {
        return Err(FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("watch census '{watch_id}' artefact does not name itself; refused"),
        ));
    }
    Ok(census)
}

/// Whether `text` is a well-formed watch id.
pub fn is_watch_id(text: &str) -> bool {
    let Some(hex) = text.strip_prefix("watch-") else {
        return false;
    };
    hex.len() == 16
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Derive a watch id from its deterministic binding:
/// identical re-arming of the same watch on the same
/// target instance reproduces the id.
fn derive_watch_id(
    seat_session: &str,
    pid: u32,
    start_ticks: u64,
    address: u64,
    kind: WatchKind,
    size: u64,
) -> String {
    let canonical = format!(
        "{seat_session}\n{pid}\n{start_ticks}\n{address}\n{}\n{size}",
        kind.name()
    );
    let digest = sha256_hex(canonical.as_bytes());
    format!("watch-{}", &digest[..16])
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

// ---------------------------------------------------------------------------
// Agent connection and live watch state
// ---------------------------------------------------------------------------

/// One running `fathom-watch-agent` process and its
/// command channel. Commands are request/reply pairs
/// matched by sequence number; hit and lifecycle events
/// arrive unsolicited and are folded by the reader
/// thread into the owning watch entries.
struct AgentConn {
    pid: u32,
    child: Mutex<Child>,
    stdin: Mutex<ChildStdin>,
    pending: Mutex<HashMap<u64, mpsc::Sender<Value>>>,
    next_seq: AtomicU64,
    /// Set once the agent is gone (EOF or attach
    /// failure); carries the named cause.
    dead: Mutex<Option<String>>,
}

impl AgentConn {
    /// Send one command and await its reply.
    fn command(&self, body: Value) -> Result<Value, FathomError> {
        if let Some(cause) = self.dead.lock().unwrap().clone() {
            return Err(FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("watch agent for pid {} is gone: {cause}", self.pid),
            ));
        }
        let seq = self.next_seq.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel();
        self.pending.lock().unwrap().insert(seq, tx);
        let mut frame = body;
        frame["seq"] = json!(seq);
        let line = format!("{frame}\n");
        let write_result = {
            let mut stdin = self.stdin.lock().unwrap();
            stdin
                .write_all(line.as_bytes())
                .and_then(|()| stdin.flush())
        };
        if let Err(e) = write_result {
            self.pending.lock().unwrap().remove(&seq);
            return Err(FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("cannot write to watch agent for pid {} ({e})", self.pid),
            ));
        }
        match rx.recv_timeout(WATCH_AGENT_REPLY_TIMEOUT) {
            Ok(reply) => Ok(reply),
            Err(_) => {
                self.pending.lock().unwrap().remove(&seq);
                Err(FathomError::new(
                    ErrorCode::TargetUnavailable,
                    format!(
                        "watch agent for pid {} did not answer within {:?}",
                        self.pid, WATCH_AGENT_REPLY_TIMEOUT
                    ),
                ))
            }
        }
    }

    /// Mark the agent dead with a named cause and fail
    /// every pending command with that cause.
    fn mark_dead(&self, cause: String) {
        {
            let mut dead = self.dead.lock().unwrap();
            if dead.is_none() {
                *dead = Some(cause.clone());
            }
        }
        let pending: Vec<mpsc::Sender<Value>> = self
            .pending
            .lock()
            .unwrap()
            .drain()
            .map(|(_, tx)| tx)
            .collect();
        for tx in pending {
            let _ = tx.send(json!({"ok": false, "error": cause}));
        }
    }
}

/// One live (or finished) watch.
struct WatchEntry {
    census: Mutex<WatchCensus>,
    agent: Arc<AgentConn>,
}

/// Process-wide watch state: live entries plus the
/// per-target agents. Watches are server-process state;
/// the persisted census artefact is the durable form.
#[derive(Default)]
struct WatchState {
    watches: HashMap<String, Arc<WatchEntry>>,
    agents: HashMap<u32, Arc<AgentConn>>,
}

fn state() -> &'static Mutex<WatchState> {
    static STATE: OnceLock<Mutex<WatchState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(WatchState::default()))
}

/// Resolve the watch-agent binary: `$FATHOM_WATCH_AGENT`
/// when set, else the sibling of the running executable,
/// else the bare name (PATH lookup by the OS).
fn agent_program() -> PathBuf {
    if let Ok(path) = std::env::var("FATHOM_WATCH_AGENT")
        && !path.is_empty() {
            return PathBuf::from(path);
        }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent() {
            let sibling = dir.join("fathom_watch_agent");
            if sibling.exists() {
                return sibling;
            }
        }
    PathBuf::from("fathom_watch_agent")
}

/// Get the agent for `pid`, spawning it (and its reader
/// thread) when this is the target's first watch.
fn ensure_agent(pid: u32) -> Result<Arc<AgentConn>, FathomError> {
    {
        let guard = state().lock().unwrap();
        if let Some(agent) = guard.agents.get(&pid)
            && agent.dead.lock().unwrap().is_none() {
                return Ok(agent.clone());
            }
    }
    let program = agent_program();
    let mut child = Command::new(&program)
        .arg(pid.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            FathomError::new(
                ErrorCode::TargetUnavailable,
                format!(
                    "cannot spawn watch agent {} ({e}); the fathom-watch-agent binary must sit beside the server binary",
                    program.display()
                ),
            )
        })?;
    let stdin = child.stdin.take().expect("agent stdin piped");
    let stdout = child.stdout.take().expect("agent stdout piped");
    let agent = Arc::new(AgentConn {
        pid,
        child: Mutex::new(child),
        stdin: Mutex::new(stdin),
        pending: Mutex::new(HashMap::new()),
        next_seq: AtomicU64::new(1),
        dead: Mutex::new(None),
    });
    {
        let mut guard = state().lock().unwrap();
        guard.agents.insert(pid, agent.clone());
    }
    let reader_agent = agent.clone();
    std::thread::Builder::new()
        .name(format!("fathom-watch-agent-reader-{pid}"))
        .spawn(move || agent_reader(reader_agent, stdout))
        .map_err(|e| {
            FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("cannot spawn watch agent reader thread ({e})"),
            )
        })?;
    Ok(agent)
}

/// The agent reader thread: fold protocol lines into
/// watch state until the agent's stdout closes.
fn agent_reader(agent: Arc<AgentConn>, stdout: std::process::ChildStdout) {
    let reader = BufReader::new(stdout);
    let mut exited = false;
    for line in reader.lines() {
        let Ok(line) = line else { break };
        let Ok(message) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        if let Some(seq) = message.get("reply").and_then(Value::as_u64) {
            if let Some(tx) = agent.pending.lock().unwrap().remove(&seq) {
                let _ = tx.send(message);
            }
            continue;
        }
        match message.get("event").and_then(Value::as_str) {
            Some("hit") => fold_hit(&message),
            Some("exited") => {
                exited = true;
                set_agent_watches_state(agent.pid, "target_exited");
                agent.mark_dead(format!("target process {} exited", agent.pid));
            }
            Some("attach_failed") => {
                let cause = message
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("attach failed")
                    .to_string();
                set_agent_watches_state(agent.pid, "agent_lost");
                agent.mark_dead(cause);
            }
            _ => {}
        }
    }
    if !exited {
        set_agent_watches_state(agent.pid, "agent_lost");
        agent.mark_dead(format!(
            "watch agent for pid {} closed its output",
            agent.pid
        ));
    }
    // Reap the agent so it never lingers as a zombie.
    let _ = agent.child.lock().unwrap().wait();
    let mut guard = state().lock().unwrap();
    if let Some(current) = guard.agents.get(&agent.pid)
        && Arc::ptr_eq(current, &agent) {
            guard.agents.remove(&agent.pid);
        }
}

/// Fold one hit event into its watch's census.
fn fold_hit(message: &Value) {
    let Some(watch_id) = message.get("watch").and_then(Value::as_str) else {
        return;
    };
    let entry = {
        let guard = state().lock().unwrap();
        guard.watches.get(watch_id).cloned()
    };
    let Some(entry) = entry else { return };
    let tid = message.get("tid").and_then(Value::as_u64).unwrap_or(0) as u32;
    let rip = message.get("rip").and_then(Value::as_u64).unwrap_or(0);
    let window_base = message
        .get("window_base")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let window = message
        .get("window")
        .and_then(Value::as_str)
        .and_then(hex_decode)
        .unwrap_or_default();
    let stack = message
        .get("stack")
        .and_then(Value::as_str)
        .and_then(hex_decode)
        .unwrap_or_default();
    let mut registers = BTreeMap::new();
    if let Some(regs) = message.get("regs").and_then(Value::as_object) {
        for (name, value) in regs {
            if let Some(value) = value.as_u64() {
                registers.insert(name.clone(), value);
            }
        }
    }
    entry
        .census
        .lock()
        .unwrap()
        .record_hit(tid, rip, &window, window_base, registers, &stack);
}

/// Set the state field of every live watch on one
/// target (used when the target or agent goes away).
fn set_agent_watches_state(pid: u32, new_state: &str) {
    let entries: Vec<Arc<WatchEntry>> = {
        let guard = state().lock().unwrap();
        guard
            .watches
            .values()
            .filter(|entry| entry.agent.pid == pid)
            .cloned()
            .collect()
    };
    for entry in entries {
        let mut census = entry.census.lock().unwrap();
        if census.state == "live" {
            census.state = new_state.to_string();
        }
    }
}

// ---------------------------------------------------------------------------
// Tools
// ---------------------------------------------------------------------------

const SEAT_ARG: &str =
    "Seat-session handle issued for the target (seat-<16 hex>); a bare PID is never accepted";

fn invalid(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::InvalidRequest, message)
}

/// Parse an address argument: a JSON number, or a
/// `0x`-prefixed hex string for hand use.
fn parse_address(args: &Value) -> Result<u64, FathomError> {
    let raw = args
        .get("address")
        .ok_or_else(|| invalid("argument 'address' is required"))?;
    if let Some(number) = raw.as_u64() {
        return Ok(number);
    }
    if let Some(text) = raw.as_str() {
        if let Some(hex) = text.strip_prefix("0x") {
            return u64::from_str_radix(hex, 16)
                .map_err(|_| invalid(format!("address '{text}' is not a valid hex address")));
        }
        return text
            .parse::<u64>()
            .map_err(|_| invalid(format!("address '{text}' is not a valid address")));
    }
    Err(invalid(
        "argument 'address' must be a number or a 0x hex string",
    ))
}

fn evidence_for(tool: &str, target: &SeatTarget) -> Evidence {
    let mut evidence = Evidence::new(tool, "process");
    if let Ok(subject) = subject_for_file(&target.exe_path) {
        evidence.subject = Some(subject);
    }
    evidence
}

/// `watch_set`: arm a hardware watchpoint on a seat
/// target.
fn watch_set(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let seat_session = require_str(args, "target")?;
    let address = parse_address(args)?;
    let kind = WatchKind::parse(require_str(args, "kind")?)?;
    let size = args
        .get("size")
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid("argument 'size' is required and must be an integer"))?;
    validate_watch_size(size)?;
    if !address.is_multiple_of(size) {
        return Err(invalid(format!(
            "address {address:#x} is not aligned to the watch size {size}; a hardware watchpoint must be size-aligned"
        )));
    }
    // Seat validation first (fail closed): the watch is
    // armed only on the validated seat target.
    let target = validate_seat_target(config, seat_session)?;
    let pid = target.record.pid;
    let watch_id = derive_watch_id(
        seat_session,
        pid,
        target.record.start_time_ticks,
        address,
        kind,
        size,
    );
    // Idempotent re-arm: the same watch already live on
    // this server returns its existing entry.
    {
        let guard = state().lock().unwrap();
        if let Some(entry) = guard.watches.get(&watch_id) {
            let census = entry.census.lock().unwrap();
            if census.state == "live" {
                let mut evidence = evidence_for("watch_set", &target);
                evidence.add_finding(Finding::new(
                    "watch_session",
                    Confidence::Observed,
                    json!({
                        "watch_id": watch_id,
                        "already_armed": true,
                        "mechanism": census.mechanism,
                        "slot": census.slot,
                        "address": address,
                        "kind": kind.name(),
                        "size": size,
                        "seat_session": seat_session,
                    }),
                ));
                return Ok(evidence.to_value());
            }
        }
    }
    let agent = ensure_agent(pid)?;
    let reply = agent.command(json!({
        "cmd": "set",
        "watch": watch_id,
        "address": address,
        "kind": kind.name(),
        "size": size,
    }))?;
    if reply.get("ok").and_then(Value::as_bool) != Some(true) {
        let message = reply
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("watch agent refused the watch");
        return Err(FathomError::new(
            ErrorCode::TargetUnavailable,
            message.to_string(),
        ));
    }
    let slot = reply.get("slot").and_then(Value::as_u64).unwrap_or(0) as u8;
    let threads_covered = reply
        .get("threads_covered")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let census = WatchCensus {
        format: WATCH_CENSUS_FORMAT.to_string(),
        watch_id: watch_id.clone(),
        seat_session: seat_session.to_string(),
        target_pid: pid,
        target_exe_sha256: target.record.exe_sha256.clone(),
        target_start_time_ticks: target.record.start_time_ticks,
        address,
        kind: kind.name().to_string(),
        size,
        mechanism: "hardware".to_string(),
        slot,
        threads_covered,
        state: "live".to_string(),
        total_hits: 0,
        truncated: false,
        instructions: Vec::new(),
    };
    let artefact_hash = persist_census(config, &census)?;
    {
        let mut guard = state().lock().unwrap();
        guard.watches.insert(
            watch_id.clone(),
            Arc::new(WatchEntry {
                census: Mutex::new(census),
                agent: agent.clone(),
            }),
        );
    }
    let mut evidence = evidence_for("watch_set", &target);
    evidence.add_finding(Finding::new(
        "watch_session",
        Confidence::Observed,
        json!({
            "watch_id": watch_id,
            "artefact_sha256": artefact_hash,
            "mechanism": "hardware",
            "mechanism_detail": "ptrace hardware watchpoint (x86-64 debug registers) via fathom-watch-agent",
            "slot": slot,
            "threads_covered": threads_covered,
            "threads_note": "watchpoint programmed on every thread present at arm time; threads the target spawns later are not covered",
            "address": address,
            "kind": kind.name(),
            "size": size,
            "seat_session": seat_session,
        }),
    ));
    Ok(evidence.to_value())
}

/// Look up a live watch entry by id.
fn live_entry(watch_id: &str) -> Option<Arc<WatchEntry>> {
    state().lock().unwrap().watches.get(watch_id).cloned()
}

/// `watch_hits`: the hit census of one watch so far.
fn watch_hits(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let watch_id = require_str(args, "watch_id")?;
    if !is_watch_id(watch_id) {
        return Err(invalid(format!(
            "'{watch_id}' is not a watch id (watch-<16 hex>)"
        )));
    }
    let (census, target) = match live_entry(watch_id) {
        Some(entry) => {
            let census = entry.census.lock().unwrap().clone();
            // Re-validate the seat while the target is
            // live, so a census served for a swapped or
            // recycled target refuses instead of reporting.
            let target = if census.state == "live" {
                Some(validate_seat_target(config, &census.seat_session)?)
            } else {
                None
            };
            (census, target)
        }
        None => (load_census(config, watch_id)?, None),
    };
    let artefact_hash = persist_census(config, &census)?;
    let mut evidence = match &target {
        Some(target) => evidence_for("watch_hits", target),
        None => Evidence::new("watch_hits", "process"),
    };
    if census.truncated {
        evidence.status = fathom_core::evidence::Completeness::Partial;
        evidence.unknowns.push(fathom_core::evidence::Unknown {
            aspect: "hit snapshots".to_string(),
            reason: format!(
                "snapshot storage cap {WATCH_HITS_STORED_MAX} reached; hit counts remain exact, later snapshots are not stored"
            ),
        });
    }
    let mut facts = census.to_json();
    facts["artefact_sha256"] = json!(artefact_hash);
    evidence.add_finding(Finding::new("watch_census", Confidence::Observed, facts));
    Ok(evidence.to_value())
}

/// `watch_clear`: disarm one watch and persist its
/// final census.
fn watch_clear(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let watch_id = require_str(args, "watch_id")?;
    if !is_watch_id(watch_id) {
        return Err(invalid(format!(
            "'{watch_id}' is not a watch id (watch-<16 hex>)"
        )));
    }
    let entry = live_entry(watch_id);
    let Some(entry) = entry else {
        // Not live in this server: a persisted census is
        // already the final form; report it as closed.
        let census = load_census(config, watch_id)?;
        let mut evidence = Evidence::new("watch_clear", "process");
        evidence.add_finding(Finding::new(
            "watch_session_closed",
            Confidence::Observed,
            json!({
                "watch_id": watch_id,
                "already_closed": true,
                "state": census.state,
                "total_hits": census.total_hits,
            }),
        ));
        return Ok(evidence.to_value());
    };
    let was_live = entry.census.lock().unwrap().state == "live";
    if was_live {
        let reply = entry.agent.command(json!({
            "cmd": "clear",
            "watch": watch_id,
        }))?;
        if reply.get("ok").and_then(Value::as_bool) != Some(true) {
            let message = reply
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("watch agent refused the clear");
            return Err(FathomError::new(
                ErrorCode::TargetUnavailable,
                message.to_string(),
            ));
        }
    }
    let census = {
        let mut census = entry.census.lock().unwrap();
        if census.state == "live" {
            census.state = "closed".to_string();
        }
        census.clone()
    };
    let artefact_hash = persist_census(config, &census)?;
    // Retire the live entry and, when the target has no
    // watches left, shut its agent down (detach).
    let last_on_target = {
        let mut guard = state().lock().unwrap();
        guard.watches.remove(watch_id);
        !guard
            .watches
            .values()
            .any(|other| other.agent.pid == entry.agent.pid)
    };
    if last_on_target {
        let _ = entry.agent.command(json!({"cmd": "shutdown"}));
        let mut guard = state().lock().unwrap();
        if let Some(current) = guard.agents.get(&entry.agent.pid)
            && Arc::ptr_eq(current, &entry.agent) {
                guard.agents.remove(&entry.agent.pid);
            }
    }
    let mut evidence = Evidence::new("watch_clear", "process");
    evidence.add_finding(Finding::new(
        "watch_session_closed",
        Confidence::Observed,
        json!({
            "watch_id": watch_id,
            "artefact_sha256": artefact_hash,
            "state": census.state,
            "total_hits": census.total_hits,
            "instructions": census.instructions.len(),
        }),
    ));
    Ok(evidence.to_value())
}

// ---------------------------------------------------------------------------
// Registration
// ---------------------------------------------------------------------------

/// Register the watchpoint family (provider `process`,
/// observe pack). Also called directly by the family's
/// integration tests.
pub fn register_watchpoint(registry: &mut Registry) {
    registry.register(
        descriptor(
            "watch_set",
            ToolClass::Observe,
            "process",
            "Arm a hardware data watchpoint (kind write|access, size 1/2/4/8, size-aligned address) on a seat target via ptrace debug registers; returns the watch id, the slot, and the mechanism in force (hardware; no software fallback is armed — slot exhaustion refuses by name)",
            json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": SEAT_ARG},
                    "address": {"description": "Watched address: a JSON number or a 0x-prefixed hex string; must be aligned to size"},
                    "kind": {"type": "string", "enum": ["write", "access"]},
                    "size": {"type": "integer", "enum": [1, 2, 4, 8]},
                },
                "required": ["target", "address", "kind", "size"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(watch_set),
    );
    registry.register(
        descriptor(
            "watch_hits",
            ToolClass::Observe,
            "process",
            "Return one watchpoint's hit census: per accessing instruction (address + disassembly) exact hit counts with register/stack snapshots per hit; persists the census artefact and returns its hash",
            json!({
                "type": "object",
                "properties": {
                    "watch_id": {"type": "string", "description": "Watch id from watch_set (watch-<16 hex>)"},
                },
                "required": ["watch_id"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(watch_hits),
    );
    registry.register(
        descriptor(
            "watch_clear",
            ToolClass::Observe,
            "process",
            "Disarm one watchpoint, detach the target when its last watch clears, and persist the final census artefact",
            json!({
                "type": "object",
                "properties": {
                    "watch_id": {"type": "string", "description": "Watch id from watch_set (watch-<16 hex>)"},
                },
                "required": ["watch_id"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(watch_clear),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_dr7_encoding() {
        // Slot 0, write, 8 bytes: local enable bit 0,
        // RW=01 at bit 16, LEN=10 at bit 18.
        let dr7 = dr7_with_slot(0x400, 0, WatchKind::Write, 8);
        assert_eq!(dr7 & 0b1, 0b1);
        assert_eq!((dr7 >> 16) & 0b11, 0b01);
        assert_eq!((dr7 >> 18) & 0b11, 0b10);
        // Slot 3, access, 1 byte.
        let dr7 = dr7_with_slot(0x400, 3, WatchKind::Access, 1);
        assert_eq!((dr7 >> 6) & 0b1, 0b1);
        assert_eq!((dr7 >> 28) & 0b11, 0b11);
        assert_eq!((dr7 >> 30) & 0b11, 0b00);
        // Clearing restores the reserved-bit-only value.
        let dr7 = dr7_without_slot(dr7_with_slot(0x400, 2, WatchKind::Write, 4), 2);
        assert_eq!(dr7, 0x400);
    }

    #[test]
    fn adversarial_dr7_bad_size_refused() {
        assert!(validate_watch_size(3).is_err());
        assert!(validate_watch_size(0).is_err());
        assert!(validate_watch_size(16).is_err());
    }

    #[test]
    fn validation_decode_and_resolve() {
        // mov [rax], rcx = 48 89 08 ; then nop = 90.
        // Trap RIP sits on the nop: the accessor is the
        // mov ending exactly at RIP.
        let base = 0x1000u64;
        let window: Vec<u8> = vec![0x48, 0x89, 0x08, 0x90, 0x90];
        let (decoded, at_rip) = resolve_accessing(&window, base, base + 3).unwrap();
        assert!(!at_rip);
        assert_eq!(decoded.address, base);
        assert_eq!(decoded.length, 3);
        assert!(decoded.text.contains("mov"));
        // No candidate ends at base+1 (mid-instruction):
        // falls back to decoding at the trap RIP.
        let (at, at_rip) = resolve_accessing(&window, base, base + 1).unwrap();
        assert!(at_rip);
        assert_eq!(at.address, base + 1);
    }

    #[test]
    fn validation_watch_id_shape() {
        assert!(is_watch_id("watch-0123456789abcdef"));
        assert!(!is_watch_id("watch-0123"));
        assert!(!is_watch_id("seat-0123456789abcdef"));
        assert!(!is_watch_id("watch-0123456789abcdeg"));
    }
}
