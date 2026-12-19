//! Memory scan family (Cheat Engine programme design §2,
//! lane L1): session-based value scanning and AOB signature
//! scanning over seat targets, estate-original.
//!
//! Four composite tools, all attaching through the seat
//! spine (`fathom_core::seat`, design §5) — a seat-session
//! handle, never a bare PID:
//!
//! - `scan_new` opens a scan session (exact / between /
//!   bigger_than / smaller_than / unknown_initial) and
//!   persists it as a deterministic artefact under the state
//!   dir, so a scan is resumable and diff-able (design §3;
//!   the session-table format proper is lane L2's, this
//!   artefact follows fathom's JSON-envelope conventions so
//!   L2 can adopt it).
//! - `scan_next` applies a differential filter (increased /
//!   decreased, ±by, changed / unchanged, or a fresh value
//!   filter) against the values stored in the session.
//! - `scan_results` pages (address, current value) pairs,
//!   re-read live from the target.
//! - `scan_aob` finds a wildcard byte pattern, optionally
//!   confined to one module or region; `unique: true` errors
//!   unless exactly one hit exists.
//!
//! Reads go through `/proc/<pid>/maps` + `/proc/<pid>/mem`.
//! A region that vanishes or refuses mid-scan is skipped and
//! counted in coverage, never fatal and never guessed: the
//! scan reports partial coverage with the reason named.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::Arc;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, sha256_hex, subject_for_file};
use fathom_core::limits::{
    MEMSCAN_AOB_HITS_MAX, MEMSCAN_CHUNK_BYTES, MEMSCAN_HITS_MAX, MEMSCAN_PATTERN_BYTES_MAX,
    MEMSCAN_REGION_BYTES_MAX, MEMSCAN_RESULTS_PAGE_MAX,
};
use fathom_core::policy::ToolClass;
use fathom_core::registry::{Registry, descriptor, optional_str, require_str};
use fathom_core::seat::{SeatTarget, validate_seat_target};

// ---------------------------------------------------------------------------
// Value model
// ---------------------------------------------------------------------------

/// One scannable value type. The numeric census set (byte /
/// 2 / 4 / 8-byte integers, float, double); string, grouped
/// and custom types are later-lane extensions, refused here
/// by name rather than silently approximated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValueType {
    U8,
    I8,
    U16,
    I16,
    U32,
    I32,
    U64,
    I64,
    F32,
    F64,
}

impl ValueType {
    /// Parse the wire name; CE-style aliases (`dword`, …)
    /// resolve to the same types.
    pub fn parse(text: &str) -> Result<Self, FathomError> {
        Ok(match text {
            "u8" | "byte" => ValueType::U8,
            "i8" => ValueType::I8,
            "u16" | "word" | "2byte" => ValueType::U16,
            "i16" => ValueType::I16,
            "u32" | "dword" | "4byte" => ValueType::U32,
            "i32" => ValueType::I32,
            "u64" | "qword" | "8byte" => ValueType::U64,
            "i64" => ValueType::I64,
            "f32" | "float" => ValueType::F32,
            "f64" | "double" => ValueType::F64,
            other => {
                return Err(FathomError::new(
                    ErrorCode::InvalidRequest,
                    format!(
                        "value_type '{other}' is not supported; use one of u8, i8, u16, i16, u32, i32, u64, i64, f32, f64"
                    ),
                ));
            }
        })
    }

    /// Canonical wire name.
    pub fn name(self) -> &'static str {
        match self {
            ValueType::U8 => "u8",
            ValueType::I8 => "i8",
            ValueType::U16 => "u16",
            ValueType::I16 => "i16",
            ValueType::U32 => "u32",
            ValueType::I32 => "i32",
            ValueType::U64 => "u64",
            ValueType::I64 => "i64",
            ValueType::F32 => "f32",
            ValueType::F64 => "f64",
        }
    }

    /// Width in bytes.
    pub fn size(self) -> usize {
        match self {
            ValueType::U8 | ValueType::I8 => 1,
            ValueType::U16 | ValueType::I16 => 2,
            ValueType::U32 | ValueType::I32 | ValueType::F32 => 4,
            ValueType::U64 | ValueType::I64 | ValueType::F64 => 8,
        }
    }

    /// Whether the type is a float (comparisons are numeric,
    /// never bitwise, except `changed` which compares bytes).
    pub fn is_float(self) -> bool {
        matches!(self, ValueType::F32 | ValueType::F64)
    }
}

/// One decoded value. Integers ride in `i128` so every width
/// compares exactly; floats in `f64` (an `f32` decodes
/// losslessly into it).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ScanValue {
    Int(i128),
    Float(f64),
}

impl ScanValue {
    /// Decode little-endian bytes (the seat targets are
    /// x86-64 / AArch64 little-endian; the fixture gate
    /// covers both widths of target).
    pub fn decode(value_type: ValueType, bytes: &[u8]) -> ScanValue {
        debug_assert_eq!(bytes.len(), value_type.size());
        match value_type {
            ValueType::U8 => ScanValue::Int(bytes[0] as i128),
            ValueType::I8 => ScanValue::Int(bytes[0] as i8 as i128),
            ValueType::U16 => ScanValue::Int(u16::from_le_bytes(bytes.try_into().unwrap()) as i128),
            ValueType::I16 => ScanValue::Int(i16::from_le_bytes(bytes.try_into().unwrap()) as i128),
            ValueType::U32 => ScanValue::Int(u32::from_le_bytes(bytes.try_into().unwrap()) as i128),
            ValueType::I32 => ScanValue::Int(i32::from_le_bytes(bytes.try_into().unwrap()) as i128),
            ValueType::U64 => ScanValue::Int(u64::from_le_bytes(bytes.try_into().unwrap()) as i128),
            ValueType::I64 => ScanValue::Int(i64::from_le_bytes(bytes.try_into().unwrap()) as i128),
            ValueType::F32 => {
                ScanValue::Float(f32::from_le_bytes(bytes.try_into().unwrap()) as f64)
            }
            ValueType::F64 => ScanValue::Float(f64::from_le_bytes(bytes.try_into().unwrap())),
        }
    }

    /// Total order for scan comparisons: integers exactly,
    /// floats numerically with NaN ordered last (a stored
    /// NaN can only come from target memory, never from a
    /// caller's scan value — those are refused at parse).
    pub fn cmp_scan(&self, other: &ScanValue) -> std::cmp::Ordering {
        match (self, other) {
            (ScanValue::Int(a), ScanValue::Int(b)) => a.cmp(b),
            (ScanValue::Float(a), ScanValue::Float(b)) => a.total_cmp(b),
            _ => std::cmp::Ordering::Equal,
        }
    }

    /// The JSON form stored in artefacts and results.
    pub fn to_json(&self) -> Value {
        match self {
            ScanValue::Int(v) if *v >= 0 && *v <= u64::MAX as i128 => json!(*v as u64),
            ScanValue::Int(v) => json!(*v as i64),
            ScanValue::Float(v) => serde_json::Number::from_f64(*v)
                .map(Value::Number)
                .unwrap_or(Value::Null),
        }
    }
}

/// Parse a caller-supplied scan value for `value_type` from
/// the JSON argument form (number, or decimal string for
/// 64-bit magnitudes JSON callers cannot carry exactly).
fn parse_scan_value(value_type: ValueType, raw: &Value) -> Result<ScanValue, FathomError> {
    let bad = || {
        FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "scan value {raw} does not fit value_type {}",
                value_type.name()
            ),
        )
    };
    if value_type.is_float() {
        let v = raw.as_f64().ok_or_else(bad)?;
        if !v.is_finite() {
            return Err(FathomError::new(
                ErrorCode::InvalidRequest,
                "scan value must be finite (NaN and infinities cannot be scanned for)",
            ));
        }
        return Ok(ScanValue::Float(v));
    }
    let v: i128 = if let Some(u) = raw.as_u64() {
        u as i128
    } else if let Some(i) = raw.as_i64() {
        i as i128
    } else if let Some(text) = raw.as_str() {
        text.parse::<i128>().map_err(|_| bad())?
    } else {
        return Err(bad());
    };
    let (min, max) = match value_type {
        ValueType::U8 => (0, u8::MAX as i128),
        ValueType::I8 => (i8::MIN as i128, i8::MAX as i128),
        ValueType::U16 => (0, u16::MAX as i128),
        ValueType::I16 => (i16::MIN as i128, i16::MAX as i128),
        ValueType::U32 => (0, u32::MAX as i128),
        ValueType::I32 => (i32::MIN as i128, i32::MAX as i128),
        ValueType::U64 => (0, u64::MAX as i128),
        ValueType::I64 => (i64::MIN as i128, i64::MAX as i128),
        _ => unreachable!(),
    };
    if v < min || v > max {
        return Err(bad());
    }
    Ok(ScanValue::Int(v))
}

// ---------------------------------------------------------------------------
// Scan options
// ---------------------------------------------------------------------------

/// A `scan_new` option (the census `so*` first-scan set).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NewScanOption {
    Exact,
    Between,
    BiggerThan,
    SmallerThan,
    UnknownInitial,
}

/// A `scan_next` option (the differential set plus fresh
/// value filters applied to the surviving hits).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NextScanOption {
    Exact,
    Between,
    BiggerThan,
    SmallerThan,
    Increased,
    IncreasedBy,
    Decreased,
    DecreasedBy,
    Changed,
    Unchanged,
}

fn parse_new_option(text: &str) -> Result<NewScanOption, FathomError> {
    Ok(match text {
        "exact" => NewScanOption::Exact,
        "between" => NewScanOption::Between,
        "bigger_than" => NewScanOption::BiggerThan,
        "smaller_than" => NewScanOption::SmallerThan,
        "unknown_initial" => NewScanOption::UnknownInitial,
        other => {
            return Err(FathomError::new(
                ErrorCode::InvalidRequest,
                format!(
                    "scan_option '{other}' is not a first-scan option; use exact, between, bigger_than, smaller_than, or unknown_initial"
                ),
            ));
        }
    })
}

fn parse_next_option(text: &str) -> Result<NextScanOption, FathomError> {
    Ok(match text {
        "exact" => NextScanOption::Exact,
        "between" => NextScanOption::Between,
        "bigger_than" => NextScanOption::BiggerThan,
        "smaller_than" => NextScanOption::SmallerThan,
        "increased" => NextScanOption::Increased,
        "increased_by" => NextScanOption::IncreasedBy,
        "decreased" => NextScanOption::Decreased,
        "decreased_by" => NextScanOption::DecreasedBy,
        "changed" => NextScanOption::Changed,
        "unchanged" => NextScanOption::Unchanged,
        other => {
            return Err(FathomError::new(
                ErrorCode::InvalidRequest,
                format!(
                    "scan_option '{other}' is not a next-scan option; use exact, between, bigger_than, smaller_than, increased, increased_by, decreased, decreased_by, changed, or unchanged"
                ),
            ));
        }
    })
}

/// Whether a candidate value passes a value filter. `range`
/// is the inclusive (low, high) pair for `between`.
fn value_matches(
    option_is_between: bool,
    option: &str,
    candidate: ScanValue,
    value: Option<ScanValue>,
    range: Option<(ScanValue, ScanValue)>,
) -> bool {
    use std::cmp::Ordering::*;
    if option_is_between {
        let (lo, hi) = range.expect("between carries a range");
        return candidate.cmp_scan(&lo) != Less && candidate.cmp_scan(&hi) != Greater;
    }
    let target = value.expect("value filter carries a value");
    match option {
        "exact" => candidate.cmp_scan(&target) == Equal,
        "bigger_than" => candidate.cmp_scan(&target) == Greater,
        "smaller_than" => candidate.cmp_scan(&target) == Less,
        _ => unreachable!(),
    }
}

/// Whether a surviving hit passes a differential filter,
/// given its previously stored value and its current value.
/// `changed` compares raw bytes (a float that moves only in
/// NaN payload still changed); the rest compare values.
fn differential_matches(
    option: NextScanOption,
    previous: ScanValue,
    previous_bytes: &[u8],
    current: ScanValue,
    current_bytes: &[u8],
    value: Option<ScanValue>,
) -> bool {
    use std::cmp::Ordering::*;
    match option {
        NextScanOption::Increased => current.cmp_scan(&previous) == Greater,
        NextScanOption::Decreased => current.cmp_scan(&previous) == Less,
        NextScanOption::IncreasedBy | NextScanOption::DecreasedBy => {
            let delta = value.expect("±by carries a value");
            match (previous, current, delta) {
                (ScanValue::Int(p), ScanValue::Int(c), ScanValue::Int(d)) => {
                    if option == NextScanOption::IncreasedBy {
                        c - p == d
                    } else {
                        p - c == d
                    }
                }
                (ScanValue::Float(p), ScanValue::Float(c), ScanValue::Float(d)) => {
                    let diff = if option == NextScanOption::IncreasedBy {
                        c - p
                    } else {
                        p - c
                    };
                    diff == d
                }
                _ => false,
            }
        }
        NextScanOption::Changed => previous_bytes != current_bytes,
        NextScanOption::Unchanged => previous_bytes == current_bytes,
        _ => unreachable!(),
    }
}

// ---------------------------------------------------------------------------
// Target memory access
// ---------------------------------------------------------------------------

/// One mapped region of the target, from `/proc/<pid>/maps`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryRegion {
    pub start: u64,
    pub end: u64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
    pub private: bool,
    pub pathname: Option<String>,
}

impl MemoryRegion {
    pub fn len(&self) -> u64 {
        self.end - self.start
    }

    pub fn is_empty(&self) -> bool {
        self.end <= self.start
    }
}

/// Parse `/proc/<pid>/maps` text. Malformed lines are
/// refused (a maps file we cannot parse is a target we
/// cannot describe honestly), never skipped silently.
pub fn parse_maps(text: &str) -> Result<Vec<MemoryRegion>, FathomError> {
    let mut regions = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut parts = line.splitn(6, |c: char| c.is_whitespace());
        let range = parts.next().unwrap_or("");
        let perms = parts.next().unwrap_or("");
        let (start_s, end_s) = range.split_once('-').ok_or_else(|| {
            FathomError::new(
                ErrorCode::UnreadableOutput,
                format!("maps line has no address range: {line}"),
            )
        })?;
        let start = u64::from_str_radix(start_s, 16).map_err(|_| {
            FathomError::new(
                ErrorCode::UnreadableOutput,
                format!("maps line has a bad start: {line}"),
            )
        })?;
        let end = u64::from_str_radix(end_s, 16).map_err(|_| {
            FathomError::new(
                ErrorCode::UnreadableOutput,
                format!("maps line has a bad end: {line}"),
            )
        })?;
        let mut perm = perms.chars();
        let readable = perm.next() == Some('r');
        let writable = perm.next() == Some('w');
        let executable = perm.next() == Some('x');
        let private = perm.next() == Some('p');
        // Skip offset, dev, inode; the remainder is the path.
        let pathname = line
            .splitn(6, |c: char| c.is_whitespace())
            .nth(5)
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(str::to_string);
        regions.push(MemoryRegion {
            start,
            end,
            readable,
            writable,
            executable,
            private,
            pathname,
        });
    }
    Ok(regions)
}

/// Read the target's region list live.
pub fn read_maps(pid: u32) -> Result<Vec<MemoryRegion>, FathomError> {
    let text = fs::read_to_string(format!("/proc/{pid}/maps")).map_err(|e| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot read maps of seat target {pid} ({e})"),
        )
    })?;
    parse_maps(&text)
}

/// A readable handle over one target's memory. Reads that
/// fail (unmapped between maps and read, permission change)
/// return `Err` and the scan layer decides — first scans
/// skip and count the region, hit re-reads drop the hit.
pub struct ProcMemory {
    file: File,
}

impl ProcMemory {
    pub fn open(pid: u32) -> Result<Self, FathomError> {
        let file = File::open(format!("/proc/{pid}/mem")).map_err(|e| {
            FathomError::new(
                ErrorCode::AccessDenied,
                format!(
                    "cannot open memory of seat target {pid} ({e}); the seat must run with ptrace access to its targets"
                ),
            )
        })?;
        Ok(ProcMemory { file })
    }

    /// Read exactly `buf.len()` bytes at `address`.
    pub fn read_exact(&self, address: u64, buf: &mut [u8]) -> std::io::Result<()> {
        self.file.read_exact_at(buf, address)
    }
}

/// Region filter from the `protection_filter` argument:
/// `writable` (default), `executable`, `copy_on_write`
/// (private + writable), or `all_readable`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtectionFilter {
    Writable,
    Executable,
    CopyOnWrite,
    AllReadable,
}

impl ProtectionFilter {
    pub fn parse(text: Option<&str>) -> Result<Self, FathomError> {
        Ok(match text {
            None | Some("writable") => ProtectionFilter::Writable,
            Some("executable") => ProtectionFilter::Executable,
            Some("copy_on_write") => ProtectionFilter::CopyOnWrite,
            Some("all_readable") => ProtectionFilter::AllReadable,
            Some(other) => {
                return Err(FathomError::new(
                    ErrorCode::InvalidRequest,
                    format!(
                        "protection_filter '{other}' is not one of writable, executable, copy_on_write, all_readable"
                    ),
                ));
            }
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            ProtectionFilter::Writable => "writable",
            ProtectionFilter::Executable => "executable",
            ProtectionFilter::CopyOnWrite => "copy_on_write",
            ProtectionFilter::AllReadable => "all_readable",
        }
    }

    pub fn admits(self, region: &MemoryRegion) -> bool {
        if !region.readable {
            return false;
        }
        match self {
            ProtectionFilter::Writable => region.writable,
            ProtectionFilter::Executable => region.executable,
            ProtectionFilter::CopyOnWrite => region.private && region.writable,
            ProtectionFilter::AllReadable => true,
        }
    }
}

// ---------------------------------------------------------------------------
// Scan session artefact
// ---------------------------------------------------------------------------

/// On-disk format tag of a scan-session artefact.
pub const SCAN_SESSION_FORMAT: &str = "fathom-scan-session/1";

/// State subdirectory holding scan sessions.
pub const SCAN_SESSIONS_DIR_NAME: &str = "scan-sessions";

/// One hit: an address and the value bytes seen there at the
/// last scan step that kept it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ScanHit {
    pub address: u64,
    /// Lowercase hex of the raw value bytes.
    pub value_bytes: String,
}

/// One applied scan step, recorded in the artefact history.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ScanStep {
    pub option: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub range: Option<Value>,
    pub hit_count: u64,
}

/// A persisted scan session (design §3 artefact, JSON
/// envelope + content hash; no timestamps or host-specific
/// fields, so identical target state reproduces identical
/// bytes and therefore an identical artefact hash).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ScanSession {
    pub format: String,
    pub scan_id: String,
    pub seat_session: String,
    pub target_pid: u32,
    pub target_exe_sha256: String,
    pub target_start_time_ticks: u64,
    pub value_type: String,
    pub protection_filter: String,
    pub steps: Vec<ScanStep>,
    pub hits: Vec<ScanHit>,
}

impl ScanSession {
    /// Canonical bytes of the artefact as persisted (pretty
    /// JSON + trailing newline) — the bytes the artefact
    /// hash is taken over.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let body = serde_json::to_string_pretty(self).expect("scan session serializes");
        format!("{body}\n").into_bytes()
    }

    /// SHA-256 of the canonical bytes.
    pub fn artefact_hash(&self) -> String {
        sha256_hex(&self.canonical_bytes())
    }
}

fn scan_sessions_dir(config: &Config) -> PathBuf {
    config.state_dir.join(SCAN_SESSIONS_DIR_NAME)
}

/// Persist a session artefact; returns its artefact hash.
fn persist_session(config: &Config, session: &ScanSession) -> Result<String, FathomError> {
    let dir = scan_sessions_dir(config);
    fs::create_dir_all(&dir).map_err(|e| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("cannot create scan-session dir {} ({e})", dir.display()),
        )
    })?;
    let bytes = session.canonical_bytes();
    let hash = sha256_hex(&bytes);
    fs::write(dir.join(format!("{}.json", session.scan_id)), &bytes).map_err(|e| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("cannot write scan session {} ({e})", session.scan_id),
        )
    })?;
    Ok(hash)
}

/// Load a persisted scan session by id. The id shape is
/// validated before it names a file (no traversal).
pub fn load_session(config: &Config, scan_id: &str) -> Result<ScanSession, FathomError> {
    let hex = scan_id.strip_prefix("scan-").unwrap_or("");
    if hex.len() != 16
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!("'{scan_id}' is not a scan-session id (scan-<16 hex>)"),
        ));
    }
    let path = scan_sessions_dir(config).join(format!("{scan_id}.json"));
    let body = fs::read_to_string(&path).map_err(|_| {
        FathomError::new(
            ErrorCode::InvalidRequest,
            format!("scan session '{scan_id}' has no artefact under the state dir"),
        )
    })?;
    let session: ScanSession = serde_json::from_str(&body).map_err(|e| {
        FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("scan session '{scan_id}' artefact is malformed ({e})"),
        )
    })?;
    if session.format != SCAN_SESSION_FORMAT || session.scan_id != scan_id {
        return Err(FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("scan session '{scan_id}' artefact does not name itself; refused"),
        ));
    }
    Ok(session)
}

/// Derive a scan-session id from the session's deterministic
/// content minus the id itself: identical first scans of
/// identical target state reproduce the id.
fn derive_scan_id(session: &ScanSession) -> String {
    let mut seed = session.clone();
    seed.scan_id = String::new();
    let digest = sha256_hex(&seed.canonical_bytes());
    format!("scan-{}", &digest[..16])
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
// First scan engine
// ---------------------------------------------------------------------------

/// Outcome of one first scan: hits plus coverage facts.
pub struct FirstScan {
    pub hits: Vec<ScanHit>,
    pub regions_examined: u64,
    pub regions_skipped_unreadable: u64,
    pub bytes_examined: u64,
    pub truncated: bool,
}

/// Run a first scan over the filtered regions of `memory`.
/// Unreadable regions are skipped and counted; the hit cap
/// truncates with the flag set, never silently.
pub fn first_scan(
    memory: &ProcMemory,
    regions: &[MemoryRegion],
    filter: ProtectionFilter,
    value_type: ValueType,
    option: NewScanOption,
    value: Option<ScanValue>,
    range: Option<(ScanValue, ScanValue)>,
) -> FirstScan {
    let size = value_type.size();
    let mut hits: Vec<ScanHit> = Vec::new();
    let mut examined = 0u64;
    let mut skipped = 0u64;
    let mut bytes = 0u64;
    let mut truncated = false;
    let mut buffer = vec![0u8; MEMSCAN_CHUNK_BYTES];
    'regions: for region in regions.iter().filter(|r| filter.admits(r)) {
        if region.len() > MEMSCAN_REGION_BYTES_MAX {
            skipped += 1;
            continue;
        }
        examined += 1;
        let mut offset = 0u64;
        let mut carry: Vec<u8> = Vec::new();
        while offset < region.len() {
            let want = ((region.len() - offset) as usize).min(MEMSCAN_CHUNK_BYTES);
            let chunk = &mut buffer[..want];
            if memory.read_exact(region.start + offset, chunk).is_err() {
                skipped += 1;
                examined -= 1;
                // Drop any hits already taken from this region:
                // a region we could not read whole is not
                // coverage we can claim.
                hits.retain(|h| h.address < region.start || h.address >= region.end);
                break;
            }
            bytes += want as u64;
            // Stitch the previous chunk's tail so a value
            // straddling the boundary is examined exactly once.
            let mut window: Vec<u8> = Vec::with_capacity(carry.len() + want);
            window.extend_from_slice(&carry);
            window.extend_from_slice(chunk);
            let window_base = region.start + offset - carry.len() as u64;
            // First candidate index whose address is aligned:
            // the carry shifts the window base off alignment,
            // so stepping from 0 would miss every candidate
            // after the first chunk.
            let mut pos = ((size as u64 - window_base % size as u64) % size as u64) as usize;
            while pos + size <= window.len() {
                let address = window_base + pos as u64;
                // Only aligned addresses are candidates (the
                // fast-scan discipline: step = value width).
                if address.is_multiple_of(size as u64) {
                    let candidate_bytes = &window[pos..pos + size];
                    let keep = match option {
                        NewScanOption::UnknownInitial => true,
                        NewScanOption::Exact => value_matches(
                            false,
                            "exact",
                            ScanValue::decode(value_type, candidate_bytes),
                            value,
                            None,
                        ),
                        NewScanOption::Between => value_matches(
                            true,
                            "between",
                            ScanValue::decode(value_type, candidate_bytes),
                            None,
                            range,
                        ),
                        NewScanOption::BiggerThan => value_matches(
                            false,
                            "bigger_than",
                            ScanValue::decode(value_type, candidate_bytes),
                            value,
                            None,
                        ),
                        NewScanOption::SmallerThan => value_matches(
                            false,
                            "smaller_than",
                            ScanValue::decode(value_type, candidate_bytes),
                            value,
                            None,
                        ),
                    };
                    if keep {
                        if hits.len() >= MEMSCAN_HITS_MAX {
                            truncated = true;
                            break 'regions;
                        }
                        hits.push(ScanHit {
                            address,
                            value_bytes: hex_encode(candidate_bytes),
                        });
                    }
                }
                pos += size;
            }
            carry = window[window.len().saturating_sub(size - 1)..].to_vec();
            offset += want as u64;
        }
    }
    hits.sort_by_key(|h| h.address);
    hits.dedup_by_key(|h| h.address);
    FirstScan {
        hits,
        regions_examined: examined,
        regions_skipped_unreadable: skipped,
        bytes_examined: bytes,
        truncated,
    }
}

// ---------------------------------------------------------------------------
// AOB pattern
// ---------------------------------------------------------------------------

/// A parsed AOB pattern: bytes plus a per-byte mask
/// (`0xFF` = exact nibble pair; nibble wildcards supported,
/// `?` per nibble).
pub struct AobPattern {
    pub bytes: Vec<u8>,
    pub mask: Vec<u8>,
}

impl AobPattern {
    /// Parse the text form: whitespace-separated hex byte
    /// tokens with `?` wildcards per nibble (`"48 8B ?? 0?"`),
    /// or a contiguous hex string of even length.
    pub fn parse(text: &str) -> Result<Self, FathomError> {
        let bad = |why: &str| {
            FathomError::new(
                ErrorCode::InvalidRequest,
                format!("AOB pattern '{text}' is invalid: {why}"),
            )
        };
        let tokens: Vec<String> = if text.contains(char::is_whitespace) {
            text.split_whitespace().map(str::to_string).collect()
        } else {
            if !text.len().is_multiple_of(2) {
                return Err(bad("contiguous form needs an even number of nibbles"));
            }
            (0..text.len())
                .step_by(2)
                .map(|i| text[i..i + 2].to_string())
                .collect()
        };
        if tokens.is_empty() {
            return Err(bad("the pattern is empty"));
        }
        if tokens.len() > MEMSCAN_PATTERN_BYTES_MAX {
            return Err(bad("the pattern exceeds the byte cap"));
        }
        let mut bytes = Vec::with_capacity(tokens.len());
        let mut mask = Vec::with_capacity(tokens.len());
        for token in &tokens {
            if token.len() != 2 {
                return Err(bad("each token must be exactly two nibbles"));
            }
            let mut byte = 0u8;
            let mut m = 0u8;
            for (i, ch) in token.chars().enumerate() {
                let shift = if i == 0 { 4 } else { 0 };
                if ch == '?' {
                    continue;
                }
                let nibble = ch.to_digit(16).ok_or_else(|| bad("non-hex nibble"))? as u8;
                byte |= nibble << shift;
                m |= 0xF << shift;
            }
            bytes.push(byte);
            mask.push(m);
        }
        Ok(AobPattern { bytes, mask })
    }

    /// Whether `window` (same length) matches.
    pub fn matches(&self, window: &[u8]) -> bool {
        window.len() == self.bytes.len()
            && self
                .bytes
                .iter()
                .zip(self.mask.iter())
                .zip(window.iter())
                .all(|((p, m), w)| (w & m) == (p & m))
    }
}

/// Scan memory for `pattern` over `regions` (already
/// filtered by the caller). Returns hit addresses ascending
/// plus the count of regions that could not be read.
pub fn aob_scan(
    memory: &ProcMemory,
    regions: &[MemoryRegion],
    pattern: &AobPattern,
) -> (Vec<u64>, u64) {
    let plen = pattern.bytes.len();
    let mut hits = Vec::new();
    let mut skipped = 0u64;
    let mut buffer = vec![0u8; MEMSCAN_CHUNK_BYTES];
    'regions: for region in regions {
        if region.len() > MEMSCAN_REGION_BYTES_MAX || region.len() < plen as u64 {
            if region.len() > MEMSCAN_REGION_BYTES_MAX {
                skipped += 1;
            }
            continue;
        }
        let mut offset = 0u64;
        let mut carry: Vec<u8> = Vec::new();
        while offset < region.len() {
            let want = ((region.len() - offset) as usize).min(MEMSCAN_CHUNK_BYTES);
            let chunk = &mut buffer[..want];
            if memory.read_exact(region.start + offset, chunk).is_err() {
                skipped += 1;
                hits.retain(|a| *a < region.start || *a >= region.end);
                break;
            }
            let mut window: Vec<u8> = Vec::with_capacity(carry.len() + want);
            window.extend_from_slice(&carry);
            window.extend_from_slice(chunk);
            let window_base = region.start + offset - carry.len() as u64;
            if window.len() >= plen {
                for pos in 0..=(window.len() - plen) {
                    if pattern.matches(&window[pos..pos + plen]) {
                        if hits.len() >= MEMSCAN_AOB_HITS_MAX {
                            break 'regions;
                        }
                        hits.push(window_base + pos as u64);
                    }
                }
            }
            carry = window[window.len().saturating_sub(plen - 1)..].to_vec();
            offset += want as u64;
        }
    }
    hits.sort_unstable();
    hits.dedup();
    (hits, skipped)
}

// ---------------------------------------------------------------------------
// Tool handlers
// ---------------------------------------------------------------------------

fn require_value_arg<'a>(args: &'a Value, field: &str) -> Result<&'a Value, FathomError> {
    args.get(field).filter(|v| !v.is_null()).ok_or_else(|| {
        FathomError::new(
            ErrorCode::InvalidRequest,
            format!("argument '{field}' is required for this scan option"),
        )
    })
}

fn parse_range(value_type: ValueType, args: &Value) -> Result<(ScanValue, ScanValue), FathomError> {
    let range = args.get("range").ok_or_else(|| {
        FathomError::new(
            ErrorCode::InvalidRequest,
            "argument 'range' is required for the between scan option",
        )
    })?;
    let lo_raw = range
        .get("min")
        .or_else(|| range.get(0))
        .ok_or_else(|| FathomError::new(ErrorCode::InvalidRequest, "range needs a 'min'"))?;
    let hi_raw = range
        .get("max")
        .or_else(|| range.get(1))
        .ok_or_else(|| FathomError::new(ErrorCode::InvalidRequest, "range needs a 'max'"))?;
    let lo = parse_scan_value(value_type, lo_raw)?;
    let hi = parse_scan_value(value_type, hi_raw)?;
    if lo.cmp_scan(&hi) == std::cmp::Ordering::Greater {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            "range min must not exceed range max",
        ));
    }
    Ok((lo, hi))
}

/// Open the seat target for a tool call: seat validation
/// first (fail closed), then maps + memory handles.
fn open_target(
    config: &Config,
    seat_session: &str,
) -> Result<(SeatTarget, Vec<MemoryRegion>, ProcMemory), FathomError> {
    let target = validate_seat_target(config, seat_session)?;
    let regions = read_maps(target.record.pid)?;
    let memory = ProcMemory::open(target.record.pid)?;
    Ok((target, regions, memory))
}

fn evidence_for(tool: &str, target: &SeatTarget) -> Evidence {
    let mut evidence = Evidence::new(tool, "process");
    if let Ok(subject) = subject_for_file(&target.exe_path) {
        evidence.subject = Some(subject);
    }
    evidence
}

/// `scan_new`: open a scan session over a seat target.
fn scan_new(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let seat_session = require_str(args, "target")?;
    let value_type = ValueType::parse(require_str(args, "value_type")?)?;
    let option = parse_new_option(require_str(args, "scan_option")?)?;
    let filter = ProtectionFilter::parse(optional_str(args, "protection_filter"))?;
    let (value, range) = match option {
        NewScanOption::UnknownInitial => (None, None),
        NewScanOption::Between => (None, Some(parse_range(value_type, args)?)),
        _ => (
            Some(parse_scan_value(
                value_type,
                require_value_arg(args, "value")?,
            )?),
            None,
        ),
    };
    let (target, regions, memory) = open_target(config, seat_session)?;
    let scan = first_scan(&memory, &regions, filter, value_type, option, value, range);
    let option_name = match option {
        NewScanOption::Exact => "exact",
        NewScanOption::Between => "between",
        NewScanOption::BiggerThan => "bigger_than",
        NewScanOption::SmallerThan => "smaller_than",
        NewScanOption::UnknownInitial => "unknown_initial",
    };
    let mut session = ScanSession {
        format: SCAN_SESSION_FORMAT.to_string(),
        scan_id: String::new(),
        seat_session: seat_session.to_string(),
        target_pid: target.record.pid,
        target_exe_sha256: target.record.exe_sha256.clone(),
        target_start_time_ticks: target.record.start_time_ticks,
        value_type: value_type.name().to_string(),
        protection_filter: filter.name().to_string(),
        steps: vec![ScanStep {
            option: option_name.to_string(),
            value: value.map(|v| v.to_json()),
            range: range.map(|(lo, hi)| json!({"min": lo.to_json(), "max": hi.to_json()})),
            hit_count: scan.hits.len() as u64,
        }],
        hits: scan.hits,
    };
    session.scan_id = derive_scan_id(&session);
    let artefact_hash = persist_session(config, &session)?;
    let mut evidence = evidence_for("scan_new", &target);
    evidence.coverage.examined = scan.bytes_examined;
    evidence.coverage.total = scan.bytes_examined;
    evidence.coverage.exhaustive = scan.regions_skipped_unreadable == 0 && !scan.truncated;
    if scan.regions_skipped_unreadable > 0 {
        evidence.status = fathom_core::evidence::Completeness::Partial;
        evidence.unknowns.push(fathom_core::evidence::Unknown {
            aspect: "region coverage".to_string(),
            reason: format!(
                "{} region(s) could not be read whole (unmapped or changed mid-scan) and were excluded",
                scan.regions_skipped_unreadable
            ),
        });
    }
    if scan.truncated {
        evidence.status = fathom_core::evidence::Completeness::Partial;
        evidence.unknowns.push(fathom_core::evidence::Unknown {
            aspect: "hit list".to_string(),
            reason: format!("hit cap {MEMSCAN_HITS_MAX} reached; the hit list is truncated"),
        });
    }
    evidence.add_finding(Finding::new(
        "scan_session",
        Confidence::Observed,
        json!({
            "scan_id": session.scan_id,
            "artefact_sha256": artefact_hash,
            "hit_count": session.hits.len(),
            "value_type": session.value_type,
            "scan_option": option_name,
            "protection_filter": session.protection_filter,
            "regions_examined": scan.regions_examined,
            "seat_session": session.seat_session,
        }),
    ));
    Ok(evidence.to_value())
}

/// `scan_next`: apply a differential (or fresh value) filter
/// to a session's surviving hits, re-reading each live.
fn scan_next(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let scan_id = require_str(args, "session")?;
    let mut session = load_session(config, scan_id)?;
    let option = parse_next_option(require_str(args, "scan_option")?)?;
    let value_type = ValueType::parse(&session.value_type)?;
    let size = value_type.size();
    // Validate the seat and the target identity before any
    // read: a session whose target died or changed refuses.
    let target = validate_seat_target(config, &session.seat_session)?;
    if target.record.pid != session.target_pid
        || target.record.start_time_ticks != session.target_start_time_ticks
        || target.record.exe_sha256 != session.target_exe_sha256
    {
        return Err(FathomError::new(
            ErrorCode::AccessDenied,
            "the scan session's seat target is not the target it was opened against; refused",
        ));
    }
    let memory = ProcMemory::open(target.record.pid)?;
    let (value, range) = match option {
        NextScanOption::Exact | NextScanOption::BiggerThan | NextScanOption::SmallerThan => (
            Some(parse_scan_value(
                value_type,
                require_value_arg(args, "value")?,
            )?),
            None,
        ),
        NextScanOption::Between => (None, Some(parse_range(value_type, args)?)),
        NextScanOption::IncreasedBy | NextScanOption::DecreasedBy => (
            Some(parse_scan_value(
                value_type,
                require_value_arg(args, "value")?,
            )?),
            None,
        ),
        _ => (None, None),
    };
    let examined_before = session.hits.len() as u64;
    let mut kept: Vec<ScanHit> = Vec::with_capacity(session.hits.len());
    let mut vanished = 0u64;
    let mut buf = vec![0u8; size];
    for hit in &session.hits {
        if memory.read_exact(hit.address, &mut buf).is_err() {
            vanished += 1;
            continue;
        }
        let previous_bytes = hex_decode(&hit.value_bytes).unwrap_or_default();
        if previous_bytes.len() != size {
            vanished += 1;
            continue;
        }
        let previous = ScanValue::decode(value_type, &previous_bytes);
        let current = ScanValue::decode(value_type, &buf);
        let keep = match option {
            NextScanOption::Exact => value_matches(false, "exact", current, value, None),
            NextScanOption::BiggerThan => value_matches(false, "bigger_than", current, value, None),
            NextScanOption::SmallerThan => {
                value_matches(false, "smaller_than", current, value, None)
            }
            NextScanOption::Between => value_matches(true, "between", current, None, range),
            NextScanOption::Increased
            | NextScanOption::Decreased
            | NextScanOption::IncreasedBy
            | NextScanOption::DecreasedBy
            | NextScanOption::Changed
            | NextScanOption::Unchanged => {
                differential_matches(option, previous, &previous_bytes, current, &buf, value)
            }
        };
        if keep {
            kept.push(ScanHit {
                address: hit.address,
                value_bytes: hex_encode(&buf),
            });
        }
    }
    let option_name = require_str(args, "scan_option")?;
    session.steps.push(ScanStep {
        option: option_name.to_string(),
        value: value.map(|v| v.to_json()),
        range: range.map(|(lo, hi)| json!({"min": lo.to_json(), "max": hi.to_json()})),
        hit_count: kept.len() as u64,
    });
    session.hits = kept;
    let artefact_hash = persist_session(config, &session)?;
    let mut evidence = evidence_for("scan_next", &target);
    evidence.coverage.examined = examined_before;
    evidence.coverage.total = examined_before;
    evidence.coverage.exhaustive = vanished == 0;
    if vanished > 0 {
        evidence.status = fathom_core::evidence::Completeness::Partial;
        evidence.unknowns.push(fathom_core::evidence::Unknown {
            aspect: "hit survival".to_string(),
            reason: format!(
                "{vanished} hit(s) could not be re-read (unmapped since the previous scan) and were dropped"
            ),
        });
    }
    evidence.add_finding(Finding::new(
        "scan_session",
        Confidence::Observed,
        json!({
            "scan_id": session.scan_id,
            "artefact_sha256": artefact_hash,
            "hit_count": session.hits.len(),
            "scan_option": option_name,
            "step": session.steps.len(),
            "hits_vanished": vanished,
        }),
    ));
    Ok(evidence.to_value())
}

/// `scan_results`: page (address, current value) pairs from
/// a session, re-read live.
fn scan_results(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let scan_id = require_str(args, "session")?;
    let session = load_session(config, scan_id)?;
    let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
    let count = args
        .get("count")
        .and_then(Value::as_u64)
        .unwrap_or(MEMSCAN_RESULTS_PAGE_MAX as u64) as usize;
    if count == 0 || count > MEMSCAN_RESULTS_PAGE_MAX {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!("count must be between 1 and {MEMSCAN_RESULTS_PAGE_MAX}"),
        ));
    }
    let target = validate_seat_target(config, &session.seat_session)?;
    let memory = ProcMemory::open(target.record.pid)?;
    let value_type = ValueType::parse(&session.value_type)?;
    let size = value_type.size();
    let total = session.hits.len();
    let mut pairs = Vec::new();
    let mut buf = vec![0u8; size];
    for hit in session.hits.iter().skip(offset).take(count) {
        let current = if memory.read_exact(hit.address, &mut buf).is_ok() {
            ScanValue::decode(value_type, &buf).to_json()
        } else {
            Value::Null
        };
        pairs.push(json!({
            "address": hit.address,
            "address_hex": format!("{:#x}", hit.address),
            "value": current,
        }));
    }
    let mut evidence = evidence_for("scan_results", &target);
    evidence.coverage.examined = pairs.len() as u64;
    evidence.coverage.total = total as u64;
    evidence.coverage.exhaustive = offset + pairs.len() >= total;
    evidence.add_finding(Finding::new(
        "scan_results_page",
        Confidence::Observed,
        json!({
            "scan_id": session.scan_id,
            "offset": offset,
            "count": pairs.len(),
            "total_hits": total,
            "results": pairs,
        }),
    ));
    Ok(evidence.to_value())
}

/// Parse a `region` argument of the form `0xSTART-0xEND`.
fn parse_region_arg(text: &str) -> Result<(u64, u64), FathomError> {
    let bad = || {
        FathomError::new(
            ErrorCode::InvalidRequest,
            format!("region '{text}' must be of the form 0xSTART-0xEND"),
        )
    };
    let (a, b) = text.split_once('-').ok_or_else(bad)?;
    let parse = |s: &str| {
        u64::from_str_radix(
            s.trim().trim_start_matches("0x").trim_start_matches("0X"),
            16,
        )
        .map_err(|_| bad())
    };
    let (start, end) = (parse(a)?, parse(b)?);
    if end <= start {
        return Err(bad());
    }
    Ok((start, end))
}

/// `scan_aob`: wildcard byte-pattern scan over a seat target.
fn scan_aob(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let seat_session = require_str(args, "target")?;
    let pattern = AobPattern::parse(require_str(args, "pattern")?)?;
    let unique = args.get("unique").and_then(Value::as_bool).unwrap_or(false);
    let (target, regions, memory) = open_target(config, seat_session)?;
    let module = optional_str(args, "module");
    let region_arg = match optional_str(args, "region") {
        Some(text) => Some(parse_region_arg(text)?),
        None => None,
    };
    let filtered: Vec<MemoryRegion> = regions
        .into_iter()
        .filter(|r| r.readable)
        .filter(|r| match module {
            Some(name) => r
                .pathname
                .as_deref()
                .map(|p| {
                    PathBuf::from(p)
                        .file_name()
                        .map(|f| f.to_string_lossy() == name)
                        .unwrap_or(false)
                })
                .unwrap_or(false),
            None => true,
        })
        .filter_map(|r| match region_arg {
            // Clamp to the intersection so hits can never
            // land outside the named region.
            Some((start, end)) => {
                let s = r.start.max(start);
                let e = r.end.min(end);
                if s < e {
                    Some(MemoryRegion {
                        start: s,
                        end: e,
                        ..r
                    })
                } else {
                    None
                }
            }
            None => Some(r),
        })
        .collect();
    let (hits, skipped) = aob_scan(&memory, &filtered, &pattern);
    if unique && hits.len() != 1 {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "unique AOB scan found {} hit(s), not exactly one; refusing to pick",
                hits.len()
            ),
        ));
    }
    let mut evidence = evidence_for("scan_aob", &target);
    evidence.coverage.examined = hits.len() as u64;
    evidence.coverage.total = hits.len() as u64;
    evidence.coverage.exhaustive = skipped == 0;
    if skipped > 0 {
        evidence.status = fathom_core::evidence::Completeness::Partial;
        evidence.unknowns.push(fathom_core::evidence::Unknown {
            aspect: "region coverage".to_string(),
            reason: format!("{skipped} region(s) could not be read and were excluded"),
        });
    }
    evidence.add_finding(Finding::new(
        "aob_hits",
        Confidence::Observed,
        json!({
            "pattern": require_str(args, "pattern")?,
            "hit_count": hits.len(),
            "addresses": hits,
            "addresses_hex": hits.iter().map(|a| format!("{a:#x}")).collect::<Vec<_>>(),
            "module": module,
            "unique": unique,
        }),
    ));
    Ok(evidence.to_value())
}

// ---------------------------------------------------------------------------
// Registration
// ---------------------------------------------------------------------------

const SEAT_ARG: &str =
    "Seat-session handle issued for the target (seat-<16 hex>); a bare PID is never accepted";

/// Register the scan family (provider `process`, observe
/// pack). Also called directly by the family's integration
/// tests.
pub fn register_memscan(registry: &mut Registry) {
    registry.register(
        descriptor(
            "scan_new",
            ToolClass::Observe,
            "process",
            "Open a memory scan session over a seat target: first scan (exact, between, bigger_than, smaller_than, unknown_initial) over the target's mapped regions, persisted as a deterministic session artefact; returns the session id and hit count",
            json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": SEAT_ARG},
                    "value_type": {"type": "string", "enum": ["u8", "i8", "u16", "i16", "u32", "i32", "u64", "i64", "f32", "f64"], "description": "Value width/type to scan for (aliases byte, word, dword, qword, float, double accepted)"},
                    "scan_option": {"type": "string", "enum": ["exact", "between", "bigger_than", "smaller_than", "unknown_initial"]},
                    "value": {"description": "The value to match (exact / bigger_than / smaller_than); a number, or a decimal string for 64-bit magnitudes"},
                    "range": {"type": "object", "properties": {"min": {}, "max": {}}, "required": ["min", "max"], "description": "Inclusive bounds for the between option"},
                    "protection_filter": {"type": "string", "enum": ["writable", "executable", "copy_on_write", "all_readable"], "description": "Region filter by protection; default writable"},
                },
                "required": ["target", "value_type", "scan_option"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(scan_new),
    );
    registry.register(
        descriptor(
            "scan_next",
            ToolClass::Observe,
            "process",
            "Filter a scan session's hits by re-reading them live: differential options (increased, decreased, increased_by, decreased_by, changed, unchanged) or a fresh value filter (exact, between, bigger_than, smaller_than); returns the surviving hit count",
            json!({
                "type": "object",
                "properties": {
                    "session": {"type": "string", "description": "Scan-session id from scan_new (scan-<16 hex>)"},
                    "scan_option": {"type": "string", "enum": ["exact", "between", "bigger_than", "smaller_than", "increased", "increased_by", "decreased", "decreased_by", "changed", "unchanged"]},
                    "value": {"description": "Match value (exact / bigger_than / smaller_than) or the delta (increased_by / decreased_by)"},
                    "range": {"type": "object", "properties": {"min": {}, "max": {}}, "required": ["min", "max"], "description": "Inclusive bounds for the between option"},
                },
                "required": ["session", "scan_option"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(scan_next),
    );
    registry.register(
        descriptor(
            "scan_results",
            ToolClass::Observe,
            "process",
            "Page (address, current value) pairs from a scan session; values are re-read live from the seat target (null when an address no longer reads)",
            json!({
                "type": "object",
                "properties": {
                    "session": {"type": "string", "description": "Scan-session id from scan_new (scan-<16 hex>)"},
                    "offset": {"type": "integer", "minimum": 0, "description": "First hit index to return; default 0"},
                    "count": {"type": "integer", "minimum": 1, "description": "Page size; capped by the results-page bound"},
                },
                "required": ["session"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(scan_results),
    );
    registry.register(
        descriptor(
            "scan_aob",
            ToolClass::Observe,
            "process",
            "Scan a seat target for a wildcard byte pattern (hex tokens, ? per nibble), optionally confined to one module or one address region; with unique=true the call errors unless exactly one hit exists",
            json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": SEAT_ARG},
                    "pattern": {"type": "string", "description": "Hex byte tokens separated by spaces, ? as a nibble wildcard (e.g. '48 8B ?? ?? 05'), or one contiguous even-length hex string"},
                    "module": {"type": "string", "description": "Only scan regions backed by this module file name"},
                    "region": {"type": "string", "description": "Only scan regions intersecting this range, as 0xSTART-0xEND"},
                    "unique": {"type": "boolean", "description": "Error unless exactly one hit exists; default false"},
                },
                "required": ["target", "pattern"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(scan_aob),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_pattern_parse_exact_and_wildcards() {
        let p = AobPattern::parse("48 8B ?? 0?").unwrap();
        assert_eq!(p.bytes, vec![0x48, 0x8B, 0x00, 0x00]);
        assert_eq!(p.mask, vec![0xFF, 0xFF, 0x00, 0xF0]);
        assert!(p.matches(&[0x48, 0x8B, 0x77, 0x05]));
        assert!(!p.matches(&[0x48, 0x8B, 0x77, 0x15]));
        let q = AobPattern::parse("DEADBEEF").unwrap();
        assert!(q.matches(&[0xDE, 0xAD, 0xBE, 0xEF]));
    }

    #[test]
    fn adversarial_pattern_parse_refuses_bad_input() {
        assert!(AobPattern::parse("").is_err());
        assert!(AobPattern::parse("4").is_err());
        assert!(AobPattern::parse("ZZ").is_err());
        assert!(AobPattern::parse("48 8").is_err());
    }

    #[test]
    fn validation_value_parse_bounds() {
        assert_eq!(
            parse_scan_value(ValueType::U32, &json!(4294967295u64)).unwrap(),
            ScanValue::Int(4294967295)
        );
        assert!(parse_scan_value(ValueType::U32, &json!(-1)).is_err());
        assert_eq!(
            parse_scan_value(ValueType::U64, &json!("18446744073709551615")).unwrap(),
            ScanValue::Int(u64::MAX as i128)
        );
        // serde_json cannot carry NaN (it becomes null), and
        // a null is not a number: refused either way.
        assert!(parse_scan_value(ValueType::F64, &Value::Null).is_err());
    }

    #[test]
    fn validation_maps_parse() {
        let text = "55f0-5600 rw-p 00000000 00:00 0 \n5600-5700 r-xp 00001000 08:01 123 /bin/x\n";
        let regions = parse_maps(text).unwrap();
        assert_eq!(regions.len(), 2);
        assert!(regions[0].writable && !regions[0].executable);
        assert_eq!(regions[1].pathname.as_deref(), Some("/bin/x"));
    }

    #[test]
    fn validation_differential_filters() {
        let prev = ScanValue::Int(10);
        let cur = ScanValue::Int(14);
        assert!(differential_matches(
            NextScanOption::Increased,
            prev,
            &10i32.to_le_bytes(),
            cur,
            &14i32.to_le_bytes(),
            None
        ));
        assert!(differential_matches(
            NextScanOption::IncreasedBy,
            prev,
            &10i32.to_le_bytes(),
            cur,
            &14i32.to_le_bytes(),
            Some(ScanValue::Int(4))
        ));
        assert!(!differential_matches(
            NextScanOption::Unchanged,
            prev,
            &10i32.to_le_bytes(),
            cur,
            &14i32.to_le_bytes(),
            None
        ));
        assert!(differential_matches(
            NextScanOption::Changed,
            prev,
            &10i32.to_le_bytes(),
            cur,
            &14i32.to_le_bytes(),
            None
        ));
    }
}
