//! The MCP Tasks extension surface (SEP-2663,
//! `io.modelcontextprotocol/tasks`): fathom's long-running
//! extraction-class tools as durable tasks.
//!
//! The shape, in plain words: a client that declares the
//! extension in its capabilities may call a task-capable tool
//! (see [`TASK_CAPABLE_TOOLS`]) and get back a `CreateTaskResult`
//! — a task handle — instead of blocking on the extraction. The
//! run itself is the ordinary registry dispatch
//! (`fathom_core::registry`), policy and all, executed on a
//! worker thread; the client polls `tasks/get` for status, and
//! the terminal state carries the run's real result — the same
//! `CallToolResult` the synchronous call would have returned,
//! `isError` envelope included. Clients that do not declare the
//! extension never see any of this: their calls keep the
//! synchronous behaviour, byte for byte.
//!
//! Which tools are task-capable follows the audit's per-tool
//! rule (short tools keep answering synchronously): a tool is
//! task-capable when one call's work is defined over a whole
//! container, tree, set, corpus, or title — extraction,
//! conversion, screening, recovery, set decryption/decompilation,
//! and tree censuses — rather than a query against one named
//! artefact. Single-artefact reads and analyses (the `inspect_*`
//! family, single-container censuses like `census_spine_json`,
//! single-media censuses like `census_animation_techniques`) stay
//! synchronous however large the artefact is.
//!
//! No approval hold: phlow's Tasks surface holds task-mode runs
//! at an operator-approval gate because phlowgard is phlow's
//! authorization layer. Fathom's authorization layer is the
//! policy engine (`fathom_core::policy`), whose doctrine is a
//! pure function of the operator's config — "no prompts, no
//! ambient authority, no fallback". A client-driven approval
//! hold would add exactly the ambient authority channel that
//! doctrine excludes, and would gate nothing the policy layer
//! does not already gate: observe/execute tools are default-deny
//! until the operator names them in `allow_tools`, and the
//! dispatch preflight (`Registry::preflight`) runs that decision
//! before any task exists, so a denied tool can never become a
//! task. `tasks/update` is therefore implemented but has nothing
//! to answer: it refuses with the task's actual state. The
//! operator's gate for fathom is, and remains, the config file.
//!
//! Refusal parity: the registry refusals the synchronous
//! dispatch produces (unknown tool, policy deny, scaffolded or
//! unavailable tool, malformed census view) are produced before
//! a task is created, synchronously, through the same
//! `Registry::preflight` the dispatch itself runs first — a task
//! is only created for a call that would execute.
//!
//! Bounds (Tiger Style): the store holds at most [`TASKS_MAX`]
//! records and refuses new tasks when full rather than evicting;
//! terminal records are swept once their TTL elapses;
//! cancellation is cooperative — a cancel that arrives before
//! dispatch lands as `cancelled`, and a cancel that arrives
//! while a handler is executing does not rewrite its outcome
//! (fathom handlers are single blocking calls with no mid-run
//! checkpoint; the landed outcome stands, as it does on phlow's
//! surface for a run already executing). A task may sit in
//! `working` for at most [`TASK_WORKING_DEADLINE_MS`]; past that
//! the run is presumed wedged and the record is failed with a
//! typed outcome-unknown error the next time the store touches
//! it, so a dead worker can neither hang a polling client
//! forever nor brick the bounded store.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rmcp::model::{DetailedTask, JsonObject, Task, TaskPayload, TaskStatus};
use serde_json::{Map, Value};

/// The task-capable tools: the extraction-class set (see the
/// module docs for the rule). Alphabetical; membership is by
/// exact tool name, decided here and nowhere else.
pub const TASK_CAPABLE_TOOLS: &[&str] = &[
    "census_asset_tree",
    "census_audio_tree",
    "census_game_tree",
    "census_unity_monobehaviours",
    "convert_mv_android",
    "convert_mv_desktop",
    "decode_fsb5",
    "decompile_rpyc",
    "decrypt_blob_set",
    "disassemble_shader_bytecode",
    "expand_unity_monobehaviours",
    "extract_asar",
    "extract_cri_acb",
    "extract_firmware_regions",
    "extract_fsb5_audio",
    "extract_gamemaker_audio",
    "extract_gamemaker_shaders",
    "extract_godot_pck",
    "extract_iostore_chunks",
    "extract_rar_archive",
    "extract_renpy_archive",
    "extract_rgss_archive",
    "extract_rpgmaker_dialogue",
    "extract_rpgmaker_mv_audio",
    "extract_rpgmaker_mv_data",
    "extract_rpgmaker_mv_images",
    "extract_rpgmaker_mz_data",
    "extract_unity_audio_clips",
    "extract_unity_bundle",
    "extract_unity_media_objects",
    "extract_unity_payloads",
    "extract_unity_shaders",
    "extract_unreal_cooked_values",
    "extract_unreal_pak",
    "extract_xp3_archive",
    "extract_zip_archive",
    "intake_preflight",
    "intake_screen",
    "normalize_asset_tree",
    "recover_cubism_models",
    "transcode_mv_audio",
    "verify_mv_desktop",
];

/// Whether a tool name is in the task-capable set.
pub fn is_task_capable(name: &str) -> bool {
    TASK_CAPABLE_TOOLS.binary_search(&name).is_ok()
}

/// Most task records one store holds. A full store refuses new
/// tasks; it never evicts a record a client may still poll.
/// (Mirrors the phlow task store's bound.)
pub const TASKS_MAX: usize = 1024;

/// Advertised task TTL: a terminal record is retained at least
/// this long after creation and may be discarded afterwards.
pub const TASK_TTL_MS: u64 = 3_600_000;

/// Suggested polling interval advertised on every task.
pub const TASK_POLL_INTERVAL_MS: u64 = 250;

/// Longest a task may remain in `working` before the store
/// presumes its run wedged and fails it (see
/// [`WORKING_DEADLINE_MESSAGE`]). Twelve times the terminal
/// TTL — the point is boundedness, not tightness: no task may
/// occupy the store, or a polling client, forever.
pub const TASK_WORKING_DEADLINE_MS: u64 = 14_400_000;

/// Typed failure carried by a task failed for exceeding its
/// working deadline: the run never landed an outcome, so the
/// honest terminal state is failure with the outcome unknown
/// (the fleet's async-tool discipline wording, shared with
/// phlow's Tasks surface).
pub const WORKING_DEADLINE_MESSAGE: &str = "task working deadline exceeded: \
    the run did not reach a terminal state within its working \
    deadline; its outcome is unknown";

/// JSON-RPC internal error, the code the working-deadline
/// failure object carries.
const INTERNAL_ERROR: i32 = -32603;

/// Source of fallback nonce material for task ids when the OS
/// randomness source is unavailable (see [`mint_task_id`]).
static FALLBACK_NONCE: AtomicU64 = AtomicU64::new(0);

/// Mint an unguessable task id: `task-` plus 128 bits of
/// randomness as hex. SEP-2663 (Final) requires task ids to
/// be unguessable — there is no `tasks/list` precisely because
/// ids cannot be enumerated — so an id must never be a
/// sequence a client could predict or walk. This store
/// originally minted `task-{serial}-{counter}` ids (the fleet
/// pattern of its build-out); those ids were enumerable, and
/// this helper is the cure (2026-12-12, MCP Tasks wiring
/// lane). The `task-` prefix is kept so broker and server logs
/// stay greppable; it carries no information.
fn mint_task_id() -> String {
    let mut bytes = [0u8; 16];
    let filled = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| {
            use std::io::Read;
            f.read_exact(&mut bytes)
        })
        .is_ok();
    if !filled {
        // Fallback: SplitMix64 over time, pid, and a nonce —
        // never sequential, never the counter itself.
        let mut state = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
            ^ (u64::from(std::process::id()) << 32)
            ^ FALLBACK_NONCE
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_mul(0x9E37_79B9_7F4A_7C15);
        for byte in &mut bytes {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            *byte = (z ^ (z >> 31)) as u8;
        }
    }
    let mut id = String::with_capacity(37);
    id.push_str("task-");
    for byte in bytes {
        id.push_str(&format!("{byte:02x}"));
    }
    id
}

/// A validated tool call released to a worker: everything the
/// worker needs to dispatch it unchanged.
#[derive(Debug, Clone, PartialEq)]
pub struct TaskCall {
    /// The tool's wire name.
    pub name: String,
    /// The call's arguments object.
    pub args: Value,
}

/// One task record. The wire state is rebuilt from the record on
/// every read ([`TaskStore::snapshot`]), so the record is the
/// single source of truth.
struct TaskRecord {
    /// Current status payload (its `status()` is the task status).
    payload: TaskPayload,
    /// ISO 8601 creation timestamp (wire).
    created_at: String,
    /// ISO 8601 last-transition timestamp (wire).
    last_updated_at: String,
    /// When the record reached a terminal state (TTL sweeping).
    terminal_at: Option<Instant>,
    /// A cooperative cancel arrived while the task was working.
    cancel_requested: bool,
    /// When the record entered `working`; `None` in every other
    /// state. The working deadline is measured from here.
    working_since: Option<Instant>,
}

impl TaskRecord {
    /// The wire `Task` metadata for the current state.
    fn wire_task(&self, id: &str) -> Task {
        Task::new(
            id.to_owned(),
            self.payload.status(),
            self.created_at.clone(),
            self.last_updated_at.clone(),
        )
        .with_ttl_ms(TASK_TTL_MS)
        .with_poll_interval_ms(TASK_POLL_INTERVAL_MS)
    }

    /// Note a state transition: refresh the wire timestamp and,
    /// on reaching a terminal state, start the TTL clock.
    fn transition(&mut self) {
        self.last_updated_at = iso8601_utc(SystemTime::now());
        if self.payload.status().is_terminal() && self.terminal_at.is_none() {
            self.terminal_at = Some(Instant::now());
        }
        // The working clock runs exactly while the record is in
        // `working`: entering the state (re)starts it, leaving
        // the state clears it. (The one mutation that stays in
        // `working` — recording a cancel request — does not call
        // `transition`, so the clock keeps its start.)
        self.working_since = if matches!(self.payload, TaskPayload::Working) {
            Some(Instant::now())
        } else {
            None
        };
    }

    /// Whether the record has sat in `working` past its
    /// deadline and its run must be presumed wedged.
    fn working_overdue(&self, now: Instant) -> bool {
        match self.working_since {
            Some(since) => {
                matches!(self.payload, TaskPayload::Working)
                    && now.duration_since(since) >= Duration::from_millis(TASK_WORKING_DEADLINE_MS)
            }
            None => false,
        }
    }

    /// Fail the record if it is past its working deadline;
    /// returns whether it transitioned. A worker that lands its
    /// outcome afterwards still records it through
    /// [`TaskStore::finish`] — the same posture as a
    /// mid-execution cancel, where the landed outcome stands.
    fn apply_working_deadline(&mut self, now: Instant) -> bool {
        if !self.working_overdue(now) {
            return false;
        }
        self.payload = TaskPayload::Failed {
            error: error_object(INTERNAL_ERROR, WORKING_DEADLINE_MESSAGE),
        };
        self.transition();
        true
    }

    /// Whether the record is a terminal record past its TTL and
    /// may be discarded.
    fn expired(&self, now: Instant) -> bool {
        match self.terminal_at {
            Some(terminal) => now.duration_since(terminal) >= Duration::from_millis(TASK_TTL_MS),
            None => false,
        }
    }
}

/// The task store: bounded, TTL-swept, behind one mutex. All
/// state transitions happen here; the handler owns only the
/// worker threads that execute released calls.
pub struct TaskStore {
    inner: Mutex<StoreInner>,
}

struct StoreInner {
    records: BTreeMap<String, TaskRecord>,
}

impl TaskStore {
    /// A new, empty store.
    pub fn new() -> TaskStore {
        TaskStore {
            inner: Mutex::new(StoreInner {
                records: BTreeMap::new(),
            }),
        }
    }

    /// Create a task record in `working` and return its wire
    /// seed state; the caller spawns its worker with its own
    /// copy of the call.
    ///
    /// Fails with [`TaskStoreFull`] when the store is at bound
    /// after sweeping expired records.
    pub fn create(&self) -> Result<Task, TaskStoreFull> {
        let mut inner = self.inner.lock().expect("task store lock");
        sweep_expired(&mut inner);
        fail_overdue_working(&mut inner);
        if inner.records.len() >= TASKS_MAX {
            return Err(TaskStoreFull);
        }
        // Unguessable id (see `mint_task_id`); re-mint on the
        // astronomically unlikely collision with a live record.
        let id = loop {
            let candidate = mint_task_id();
            if !inner.records.contains_key(&candidate) {
                break candidate;
            }
        };
        let now = iso8601_utc(SystemTime::now());
        let record = TaskRecord {
            payload: TaskPayload::Working,
            created_at: now.clone(),
            last_updated_at: now,
            terminal_at: None,
            cancel_requested: false,
            working_since: Some(Instant::now()),
        };
        let task = record.wire_task(&id);
        inner.records.insert(id, record);
        Ok(task)
    }

    /// The current wire state of one task, or `None` if the id
    /// is unknown (including swept past its TTL).
    pub fn snapshot(&self, id: &str) -> Option<DetailedTask> {
        let mut inner = self.inner.lock().expect("task store lock");
        fail_overdue_working(&mut inner);
        if let Some(record) = inner.records.get(id)
            && record.expired(Instant::now())
        {
            inner.records.remove(id);
            return None;
        }
        inner
            .records
            .get(id)
            .map(|record| DetailedTask::new(record.wire_task(id), record.payload.clone()))
    }

    /// `tasks/update` has nothing to answer on this server: no
    /// fathom task is ever created awaiting input (see the
    /// module docs — the operator's gate is the policy layer,
    /// evaluated before a task exists). The refusal names the
    /// task's actual state; an unknown id refuses as unknown.
    pub fn update(&self, id: &str) -> Result<(), String> {
        let mut inner = self.inner.lock().expect("task store lock");
        fail_overdue_working(&mut inner);
        let Some(record) = inner.records.get(id) else {
            return Err(format!("unknown task: {id}"));
        };
        Err(format!(
            "task {id} is not awaiting input (status: {})",
            status_name(record.payload.status())
        ))
    }

    /// Cooperative cancellation. A working task records the
    /// request (its worker observes it before dispatch — a run
    /// already executing keeps its outcome); a terminal task is
    /// a no-op acknowledgement.
    pub fn cancel(&self, id: &str) -> Result<(), String> {
        let mut inner = self.inner.lock().expect("task store lock");
        fail_overdue_working(&mut inner);
        let Some(record) = inner.records.get_mut(id) else {
            return Err(format!("unknown task: {id}"));
        };
        if matches!(record.payload, TaskPayload::Working) {
            record.cancel_requested = true;
        }
        Ok(())
    }

    /// A worker's pre-dispatch check: `false` means the task was
    /// cancelled while queued and must not execute (the record is
    /// already terminal `cancelled`).
    pub fn begin_execution(&self, id: &str) -> bool {
        let mut inner = self.inner.lock().expect("task store lock");
        let Some(record) = inner.records.get_mut(id) else {
            return false;
        };
        if record.apply_working_deadline(Instant::now()) {
            return false;
        }
        if record.cancel_requested && matches!(record.payload, TaskPayload::Working) {
            record.payload = TaskPayload::Cancelled;
            record.transition();
            return false;
        }
        true
    }

    /// Land a finished worker's outcome as the task's terminal
    /// state. A cancel that arrived mid-execution does not
    /// rewrite the outcome (cooperative cancellation).
    pub fn finish(&self, id: &str, payload: TaskPayload) {
        let mut inner = self.inner.lock().expect("task store lock");
        if let Some(record) = inner.records.get_mut(id) {
            record.payload = payload;
            record.transition();
        }
    }
}

impl Default for TaskStore {
    fn default() -> TaskStore {
        TaskStore::new()
    }
}

/// The store is at its record bound; the task was not created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskStoreFull;

/// Drop terminal records past their TTL.
fn sweep_expired(inner: &mut StoreInner) {
    let now = Instant::now();
    inner.records.retain(|_, record| !record.expired(now));
}

/// Fail every record past its working deadline (see
/// [`TaskRecord::apply_working_deadline`]). Applied lazily at
/// the store's entry points: the store has no timer thread, so
/// a wedged task transitions the next time any call touches
/// the store — and a polling client therefore always observes
/// the terminal truth rather than `working` forever.
fn fail_overdue_working(inner: &mut StoreInner) {
    let now = Instant::now();
    for record in inner.records.values_mut() {
        record.apply_working_deadline(now);
    }
}

/// The wire name of a task status (the extension's snake_case).
fn status_name(status: TaskStatus) -> &'static str {
    match status {
        TaskStatus::Working => "working",
        TaskStatus::InputRequired => "input_required",
        TaskStatus::Completed => "completed",
        TaskStatus::Failed => "failed",
        TaskStatus::Cancelled => "cancelled",
        _ => "unknown",
    }
}

/// A JSON-RPC error object (the `failed` payload's `error`).
pub fn error_object(code: i32, message: &str) -> JsonObject {
    let mut error = Map::new();
    error.insert("code".to_owned(), Value::from(code));
    error.insert("message".to_owned(), Value::String(message.to_owned()));
    error
}

/// Format a system time as an ISO 8601 UTC timestamp
/// (`YYYY-MM-DDTHH:MM:SSZ`). The civil conversion is Howard
/// Hinnant's `civil_from_days`; the crate carries no date
/// dependency for this one format.
pub fn iso8601_utc(time: SystemTime) -> String {
    let duration = time.duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO);
    let secs = duration.as_secs() as i64;
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year_base = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year_base + 1 } else { year_base };
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minted_task_ids_are_unguessable_and_well_shaped() {
        // SEP-2663: ids are unguessable — `task-` plus 128 bits
        // of randomness as hex, never a sequence.
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..256 {
            let id = mint_task_id();
            assert_eq!(id.len(), 37, "task- + 32 hex chars: {id}");
            assert!(id.starts_with("task-"), "{id}");
            assert!(
                id[5..]
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
                "lowercase hex body: {id}"
            );
            assert!(seen.insert(id), "ids must not repeat");
        }
        // Adversarial: no minted id is a neighbour of another —
        // the old serial-counter shape (task-1-1, task-1-2, …)
        // must be unreachable.
        assert!(!seen.contains("task-1-1"));
        // Two stores mint disjoint ids (no shared sequence).
        let a = TaskStore::new();
        let b = TaskStore::new();
        let first_a = a.create().expect("create").task_id;
        let first_b = b.create().expect("create").task_id;
        assert_ne!(first_a, first_b);
    }

    #[test]
    fn iso8601_known_epochs() {
        assert_eq!(iso8601_utc(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        assert_eq!(
            iso8601_utc(UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
            "2023-11-14T22:13:20Z"
        );
        assert_eq!(
            iso8601_utc(UNIX_EPOCH + Duration::from_secs(1_767_225_600)),
            "2026-01-01T00:00:00Z"
        );
        // Leap day: 2028-02-29T12:00:00Z.
        assert_eq!(
            iso8601_utc(UNIX_EPOCH + Duration::from_secs(1_835_438_400)),
            "2028-02-29T12:00:00Z"
        );
    }

    #[test]
    fn task_capable_set_is_the_extraction_class() {
        // Sorted and duplicate-free (binary-search membership
        // depends on the sort).
        assert!(
            TASK_CAPABLE_TOOLS.windows(2).all(|pair| pair[0] < pair[1]),
            "the set must be strictly sorted"
        );
        assert_eq!(TASK_CAPABLE_TOOLS.len(), 42); // 40 -> 41 at the P1 MZ landing 2026-12-20 (extract_rpgmaker_mz_data); 41 -> 42 at the GameMaker SHDR carve landing 2026-12-21 (extract_gamemaker_shaders)
        // Members across every family the rule names.
        for name in [
            "extract_zip_archive",
            "extract_unity_payloads",
            "intake_screen",
            "intake_preflight",
            "normalize_asset_tree",
            "recover_cubism_models",
            "decrypt_blob_set",
            "decode_fsb5",
            "decompile_rpyc",
            "convert_mv_desktop",
            "verify_mv_desktop",
            "census_game_tree",
            "census_unity_monobehaviours",
            "expand_unity_monobehaviours",
        ] {
            assert!(is_task_capable(name), "{name} must be task-capable");
        }
        // Non-members: single-artefact reads and analyses stay
        // synchronous, as do the session and dynamic-capture
        // tools.
        for name in [
            "session_info",
            "inspect_zip_archive",
            "census_spine_json",
            "census_animation_techniques",
            "capture_process",
            "jadart_decompile",
            "analyze_function",
        ] {
            assert!(!is_task_capable(name), "{name} must stay synchronous");
        }
    }

    #[test]
    fn working_task_lifecycle() {
        let store = TaskStore::new();
        let task = store.create().expect("create");
        assert_eq!(task.status, TaskStatus::Working);
        assert_eq!(task.ttl_ms, Some(TASK_TTL_MS));
        let snapshot = store.snapshot(&task.task_id).expect("snapshot");
        assert_eq!(snapshot.status(), TaskStatus::Working);
        assert!(store.begin_execution(&task.task_id));
        store.finish(
            &task.task_id,
            TaskPayload::Completed {
                result: error_object(0, "unused"),
            },
        );
        let snapshot = store.snapshot(&task.task_id).expect("snapshot");
        assert_eq!(snapshot.status(), TaskStatus::Completed);
    }

    /// Age a record's working clock past the deadline.
    fn age_working_past_deadline(store: &TaskStore, id: &str) {
        let mut inner = store.inner.lock().expect("task store lock");
        let record = inner.records.get_mut(id).expect("record");
        record.working_since = Some(
            Instant::now()
                .checked_sub(Duration::from_millis(TASK_WORKING_DEADLINE_MS + 1_000))
                .expect("system uptime exceeds the working deadline"),
        );
    }

    #[test]
    fn working_task_past_deadline_fails_with_outcome_unknown() {
        let store = TaskStore::new();
        let task = store.create().expect("create");
        age_working_past_deadline(&store, &task.task_id);
        let snapshot = store.snapshot(&task.task_id).expect("snapshot");
        assert_eq!(snapshot.status(), TaskStatus::Failed);
        match &snapshot.payload {
            TaskPayload::Failed { error } => {
                assert_eq!(
                    error.get("message").and_then(Value::as_str),
                    Some(WORKING_DEADLINE_MESSAGE)
                );
            }
            other => panic!("expected failed payload, got {other:?}"),
        }
        // The failed record is retained for its terminal TTL,
        // not swept on the spot: a later poll reads the same
        // terminal state.
        let snapshot = store.snapshot(&task.task_id).expect("snapshot");
        assert_eq!(snapshot.status(), TaskStatus::Failed);
    }

    #[test]
    fn working_task_within_deadline_is_untouched() {
        let store = TaskStore::new();
        let task = store.create().expect("create");
        {
            let mut inner = store.inner.lock().expect("task store lock");
            let record = inner.records.get_mut(&task.task_id).expect("record");
            record.working_since = Some(
                Instant::now()
                    .checked_sub(Duration::from_millis(TASK_WORKING_DEADLINE_MS - 1_000))
                    .expect("system uptime exceeds the working deadline"),
            );
        }
        let snapshot = store.snapshot(&task.task_id).expect("snapshot");
        assert_eq!(snapshot.status(), TaskStatus::Working);
    }

    #[test]
    fn create_applies_the_deadline_to_wedged_records() {
        let store = TaskStore::new();
        let wedged = store.create().expect("create");
        age_working_past_deadline(&store, &wedged.task_id);
        let _second = store.create().expect("create");
        let snapshot = store.snapshot(&wedged.task_id).expect("snapshot");
        assert_eq!(snapshot.status(), TaskStatus::Failed);
    }

    #[test]
    fn cancel_working_task_stops_its_worker_before_dispatch() {
        let store = TaskStore::new();
        let task = store.create().expect("create");
        store.cancel(&task.task_id).expect("cancel");
        assert!(!store.begin_execution(&task.task_id));
        let snapshot = store.snapshot(&task.task_id).expect("snapshot");
        assert_eq!(snapshot.status(), TaskStatus::Cancelled);
    }

    #[test]
    fn cancel_terminal_task_is_a_noop_ack() {
        let store = TaskStore::new();
        let task = store.create().expect("create");
        store.finish(&task.task_id, TaskPayload::Cancelled);
        store.cancel(&task.task_id).expect("cancel");
        let snapshot = store.snapshot(&task.task_id).expect("snapshot");
        assert_eq!(snapshot.status(), TaskStatus::Cancelled);
    }

    #[test]
    fn update_and_cancel_refuse_unknown_tasks() {
        let store = TaskStore::new();
        assert_eq!(
            store.update("task-nope-1").unwrap_err(),
            "unknown task: task-nope-1"
        );
        assert!(store.cancel("task-nope-1").is_err());
        // A working task is not awaiting input: fathom tasks
        // never are (the policy layer is the operator's gate).
        let task = store.create().expect("create");
        let refusal = store.update(&task.task_id).unwrap_err();
        assert!(
            refusal.contains("is not awaiting input (status: working)"),
            "refusal was: {refusal}"
        );
    }

    #[test]
    fn full_store_refuses_until_a_terminal_record_expires() {
        let store = TaskStore::new();
        let mut first = None;
        for _ in 0..TASKS_MAX {
            let task = store.create().expect("create under the bound");
            if first.is_none() {
                first = Some(task.task_id.clone());
            }
        }
        assert!(store.create().is_err(), "a full store refuses");
        // Finish one record and age it past its terminal TTL:
        // the next create sweeps it and succeeds.
        let first = first.expect("a first task");
        store.finish(&first, TaskPayload::Cancelled);
        {
            let mut inner = store.inner.lock().expect("task store lock");
            let record = inner.records.get_mut(&first).expect("record");
            record.terminal_at = Some(
                Instant::now()
                    .checked_sub(Duration::from_millis(TASK_TTL_MS + 1_000))
                    .expect("system uptime exceeds the task TTL"),
            );
        }
        assert!(store.create().is_ok(), "the sweep frees the bound");
        assert!(store.snapshot(&first).is_none(), "the record is gone");
    }
}
