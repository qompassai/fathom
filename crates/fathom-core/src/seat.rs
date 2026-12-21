//! Seat-session spine (Cheat Engine programme design §5,
//! lane L1): the handle every fathom runtime tool attaches
//! through, never a bare PID.
//!
//! A seat session is an operator-issued record, stored under
//! the server's state dir, binding one process instance — PID
//! plus its kernel start-time ticks, so a recycled PID never
//! matches — to the exact binary bytes it was launched from
//! (path under the seat root, SHA-256 of the file). Issuance
//! and every later validation re-derive those facts from
//! `/proc` and the filesystem and refuse (fail closed) on any
//! mismatch: a target outside the seat, a swapped binary, a
//! dead or recycled process, or a forged record all refuse.
//!
//! Corpus binaries run only in the isolated seat, only for
//! named gaps (design §5); the record carries the operator's
//! named purpose so the authorisation travels with the handle.
//! Later lanes (pointer, dissect, watchpoint, mono, patch)
//! validate through [`validate_seat_target`] unchanged.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::Config;
use crate::error::{ErrorCode, FathomError};
use crate::evidence::sha256_hex;

/// On-disk format tag of a seat-session record.
pub const SEAT_SESSION_FORMAT: &str = "fathom-seat-session/1";

/// State subdirectory holding seat-session records.
pub const SEAT_SESSIONS_DIR_NAME: &str = "seat-sessions";

/// Prefix of every seat-session handle.
pub const SEAT_SESSION_ID_PREFIX: &str = "seat-";

/// One issued seat session, as stored on disk. The record is
/// the handle's backing artefact: deterministic fields only
/// (no timestamps), so re-issuing for the same process
/// instance and purpose reproduces the same record bytes.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SeatSessionRecord {
    /// Format tag ([`SEAT_SESSION_FORMAT`]).
    pub format: String,
    /// The handle callers present (`seat-<16 hex>`).
    pub session_id: String,
    /// Process id of the seat-launched target.
    pub pid: u32,
    /// Kernel start-time ticks of that process instance
    /// (`/proc/<pid>/stat` field 22): the PID-reuse guard.
    pub start_time_ticks: u64,
    /// Canonical path of the target binary.
    pub exe_path: String,
    /// SHA-256 of the target binary's bytes at issuance.
    pub exe_sha256: String,
    /// Canonical seat root the binary must live under.
    pub seat_root: String,
    /// The named gap / purpose this session was issued for.
    pub purpose: String,
}

/// A seat target after live validation: the record plus the
/// facts re-derived from the running system in this call.
#[derive(Clone, Debug)]
pub struct SeatTarget {
    /// The validated record.
    pub record: SeatSessionRecord,
    /// Canonical executable path (re-derived from `/proc`).
    pub exe_path: PathBuf,
}

/// Directory holding seat-session records for `config`.
pub fn seat_sessions_dir(config: &Config) -> PathBuf {
    config.state_dir.join(SEAT_SESSIONS_DIR_NAME)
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

/// Whether `text` is a well-formed seat-session handle:
/// the prefix plus exactly 16 lowercase hex digits. Handles
/// are validated before they ever name a file, so a handle
/// can never traverse out of the sessions directory.
pub fn is_seat_session_id(text: &str) -> bool {
    let Some(hex) = text.strip_prefix(SEAT_SESSION_ID_PREFIX) else {
        return false;
    };
    hex.len() == 16
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Kernel start-time ticks of one process instance, from
/// `/proc/<pid>/stat` field 22. The comm field may contain
/// spaces and parentheses, so parsing resumes after the
/// final `)`.
pub fn proc_start_time_ticks(pid: u32) -> Result<u64, FathomError> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).map_err(|e| {
        unavailable(format!(
            "process {pid} is not readable ({e}); the seat target is gone"
        ))
    })?;
    let after_comm = stat.rsplit(')').next().ok_or_else(|| {
        unavailable(format!(
            "process {pid} stat is malformed; the seat target is gone"
        ))
    })?;
    // Fields after comm start at field 3 (state); starttime
    // is field 22, index 19 of the remainder.
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    fields
        .get(19)
        .and_then(|field| field.parse::<u64>().ok())
        .ok_or_else(|| unavailable(format!("process {pid} stat has no start-time field")))
}

/// Canonical executable path of a live process, from
/// `/proc/<pid>/exe`.
pub fn proc_exe_path(pid: u32) -> Result<PathBuf, FathomError> {
    let link = fs::read_link(format!("/proc/{pid}/exe")).map_err(|e| {
        unavailable(format!(
            "process {pid} exe is not readable ({e}); the seat target is gone"
        ))
    })?;
    // A deleted-but-running binary reads back with a
    // " (deleted)" suffix: its bytes no longer exist to be
    // hashed, so it can never validate. Fail closed.
    if link.to_string_lossy().ends_with(" (deleted)") {
        return Err(unavailable(format!(
            "process {pid} runs a deleted binary; the seat target is gone"
        )));
    }
    link.canonicalize()
        .map_err(|e| unavailable(format!("process {pid} exe does not canonicalize ({e})")))
}

/// SHA-256 of a file's bytes, streamed.
fn hash_file_bytes(path: &Path) -> Result<String, FathomError> {
    let bytes = fs::read(path).map_err(|e| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("cannot read {} ({e})", path.display()),
        )
    })?;
    Ok(sha256_hex(&bytes))
}

/// Derive the handle for one issuance: a digest of the
/// canonical binding (binary hash, PID, start ticks,
/// purpose), so identical issuance reproduces the handle.
fn derive_session_id(exe_sha256: &str, pid: u32, start_time_ticks: u64, purpose: &str) -> String {
    let canonical = format!("{exe_sha256}\n{pid}\n{start_time_ticks}\n{purpose}");
    let digest = sha256_hex(canonical.as_bytes());
    format!("{SEAT_SESSION_ID_PREFIX}{}", &digest[..16])
}

/// Issue a seat session for a live process: the operator's
/// act that brings a target under the seat. Refuses unless
/// the process is alive, its binary canonicalizes under
/// `seat_root`, and its bytes can be hashed. The record is
/// written under the state dir; re-issuing the same binding
/// returns the same record.
pub fn issue_seat_session(
    config: &Config,
    pid: u32,
    seat_root: &Path,
    purpose: &str,
) -> Result<SeatSessionRecord, FathomError> {
    if purpose.trim().is_empty() {
        return Err(invalid(
            "a seat session requires a named purpose (the gap it serves)",
        ));
    }
    let seat_root = seat_root.canonicalize().map_err(|e| {
        invalid(format!(
            "seat root {} does not canonicalize ({e})",
            seat_root.display()
        ))
    })?;
    let exe_path = proc_exe_path(pid)?;
    if !exe_path.starts_with(&seat_root) {
        return Err(denied(format!(
            "process {pid} binary {} is outside seat root {}; refused",
            exe_path.display(),
            seat_root.display()
        )));
    }
    let start_time_ticks = proc_start_time_ticks(pid)?;
    let exe_sha256 = hash_file_bytes(&exe_path)?;
    let session_id = derive_session_id(&exe_sha256, pid, start_time_ticks, purpose);
    let record = SeatSessionRecord {
        format: SEAT_SESSION_FORMAT.to_string(),
        session_id: session_id.clone(),
        pid,
        start_time_ticks,
        exe_path: exe_path.display().to_string(),
        exe_sha256,
        seat_root: seat_root.display().to_string(),
        purpose: purpose.to_string(),
    };
    let dir = seat_sessions_dir(config);
    fs::create_dir_all(&dir).map_err(|e| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("cannot create seat-session dir {} ({e})", dir.display()),
        )
    })?;
    let path = dir.join(format!("{session_id}.json"));
    let body = serde_json::to_string_pretty(&record).map_err(|e| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("cannot serialize seat session ({e})"),
        )
    })?;
    fs::write(&path, format!("{body}\n")).map_err(|e| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("cannot write seat session {} ({e})", path.display()),
        )
    })?;
    Ok(record)
}

/// Remove a seat-session record by handle. Removing a
/// record that does not exist is not an error (the close
/// paths are idempotent); a malformed handle is refused.
pub fn remove_seat_session(config: &Config, session_id: &str) -> Result<(), FathomError> {
    if !is_seat_session_id(session_id) {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!("'{session_id}' is not a seat-session handle (seat-<16 hex>)"),
        ));
    }
    let path = seat_sessions_dir(config).join(format!("{session_id}.json"));
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("cannot remove seat session {} ({e})", path.display()),
        )),
    }
}

/// Load a seat-session record by handle, without live
/// validation. Refuses malformed handles, missing records,
/// wrong format tags, and records whose stored handle does
/// not match the file they were loaded from.
pub fn load_seat_session(
    config: &Config,
    session_id: &str,
) -> Result<SeatSessionRecord, FathomError> {
    if !is_seat_session_id(session_id) {
        return Err(invalid(format!(
            "'{session_id}' is not a seat-session handle (seat-<16 hex>); runtime tools take a seat-session handle, never a bare PID"
        )));
    }
    let path = seat_sessions_dir(config).join(format!("{session_id}.json"));
    let body = fs::read_to_string(&path).map_err(|_| {
        denied(format!(
            "seat session '{session_id}' has no record under the seat; refused"
        ))
    })?;
    let record: SeatSessionRecord = serde_json::from_str(&body).map_err(|e| {
        FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("seat session '{session_id}' record is malformed ({e}); refused"),
        )
    })?;
    if record.format != SEAT_SESSION_FORMAT {
        return Err(FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!(
                "seat session '{session_id}' has format '{}', expected {SEAT_SESSION_FORMAT}; refused",
                record.format
            ),
        ));
    }
    if record.session_id != session_id {
        return Err(FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!(
                "seat session record at {session_id}.json names '{}'; refused",
                record.session_id
            ),
        ));
    }
    Ok(record)
}

/// Validate a seat-session handle against the live system:
/// the full spine every runtime tool runs before touching a
/// target. Any divergence refuses, fail closed.
pub fn validate_seat_target(config: &Config, session_id: &str) -> Result<SeatTarget, FathomError> {
    // Harness-issued handles carry a TTL the seat spine
    // itself does not know: an expired (or already
    // closed) harness handle is refused here, for every
    // tool, before any live check. Operator-issued
    // sessions have no harness record and pass untouched.
    crate::harness::enforce_harness_expiry(config, session_id)?;
    let record = load_seat_session(config, session_id)?;
    let live_exe = proc_exe_path(record.pid)?;
    if live_exe.display().to_string() != record.exe_path {
        return Err(denied(format!(
            "seat session '{session_id}' names binary {} but process {} runs {}; refused",
            record.exe_path,
            record.pid,
            live_exe.display()
        )));
    }
    let seat_root = Path::new(&record.seat_root);
    if !live_exe.starts_with(seat_root) {
        return Err(denied(format!(
            "process {} binary {} is outside seat root {}; refused",
            record.pid,
            live_exe.display(),
            record.seat_root
        )));
    }
    let live_start = proc_start_time_ticks(record.pid)?;
    if live_start != record.start_time_ticks {
        return Err(denied(format!(
            "seat session '{session_id}' names process instance {} (start {live_start}) but the record binds start {}; the PID was recycled — refused",
            record.pid, record.start_time_ticks
        )));
    }
    let live_hash = hash_file_bytes(&live_exe)?;
    if live_hash != record.exe_sha256 {
        return Err(FathomError::new(
            ErrorCode::ArtifactChanged,
            format!(
                "seat target binary {} changed since issuance (record {}, live {}); refused",
                record.exe_path, record.exe_sha256, live_hash
            ),
        ));
    }
    Ok(SeatTarget {
        record,
        exe_path: live_exe,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ConfigFile;
    use std::io::Write;

    fn config(state_dir: PathBuf) -> Config {
        Config::from_file_form(ConfigFile {
            state_dir: Some(state_dir),
            ..ConfigFile::default()
        })
        .unwrap()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("fathom-seat-test-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Copy the test binary itself into a fake seat root so
    /// the current process is a genuine seat target.
    fn seat_self(tag: &str) -> (Config, PathBuf, SeatSessionRecord) {
        let root = temp_dir(tag);
        let exe_src = std::env::current_exe().unwrap();
        let cfg = config(root.join("state"));
        let record = issue_seat_session(
            &cfg,
            std::process::id(),
            exe_src.parent().unwrap(),
            "unit-test gap",
        )
        .unwrap();
        (cfg, root, record)
    }

    #[test]
    fn validation_handle_shape() {
        assert!(is_seat_session_id("seat-0123456789abcdef"));
        assert!(!is_seat_session_id("seat-0123456789abcdeg"));
        assert!(!is_seat_session_id("seat-0123"));
        assert!(!is_seat_session_id("12345"));
        assert!(!is_seat_session_id("seat-../etc/passwd0"));
        assert!(!is_seat_session_id("seat-0123456789ABCDEF"));
    }

    #[test]
    fn validation_issue_and_validate_self() {
        let (cfg, root, record) = seat_self("self");
        assert_eq!(record.pid, std::process::id());
        let target = validate_seat_target(&cfg, &record.session_id).unwrap();
        assert_eq!(target.record.exe_sha256, record.exe_sha256);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn validation_issuance_is_deterministic() {
        let (cfg, root, record) = seat_self("det");
        let again = issue_seat_session(
            &cfg,
            std::process::id(),
            Path::new(&record.exe_path).parent().unwrap(),
            "unit-test gap",
        )
        .unwrap();
        assert_eq!(again, record);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn adversarial_bare_pid_is_not_a_handle() {
        let cfg = config(temp_dir("bare"));
        let pid = std::process::id().to_string();
        let err = validate_seat_target(&cfg, &pid).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest);
    }

    #[test]
    fn adversarial_unknown_handle_refused() {
        let cfg = config(temp_dir("unknown"));
        let err = validate_seat_target(&cfg, "seat-0000000000000000").unwrap_err();
        assert_eq!(err.code, ErrorCode::AccessDenied);
    }

    #[test]
    fn adversarial_target_outside_seat_root_refused() {
        let root = temp_dir("outside");
        let cfg = config(root.join("state"));
        let elsewhere = root.join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        // Our own exe does not live under `elsewhere`.
        let err = issue_seat_session(&cfg, std::process::id(), &elsewhere, "gap").unwrap_err();
        assert_eq!(err.code, ErrorCode::AccessDenied);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn adversarial_forged_record_wrong_hash_refused() {
        let (cfg, root, record) = seat_self("forge");
        let mut forged = record.clone();
        forged.exe_sha256 = "0".repeat(64);
        let path = seat_sessions_dir(&cfg).join(format!("{}.json", forged.session_id));
        let mut file = fs::File::create(&path).unwrap();
        writeln!(file, "{}", serde_json::to_string_pretty(&forged).unwrap()).unwrap();
        let err = validate_seat_target(&cfg, &record.session_id).unwrap_err();
        assert_eq!(err.code, ErrorCode::ArtifactChanged);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn adversarial_forged_record_recycled_pid_refused() {
        let (cfg, root, record) = seat_self("recycle");
        let mut forged = record.clone();
        forged.start_time_ticks += 1;
        let path = seat_sessions_dir(&cfg).join(format!("{}.json", forged.session_id));
        fs::write(
            &path,
            format!("{}\n", serde_json::to_string_pretty(&forged).unwrap()),
        )
        .unwrap();
        let err = validate_seat_target(&cfg, &record.session_id).unwrap_err();
        assert_eq!(err.code, ErrorCode::AccessDenied);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn adversarial_dead_pid_refused() {
        // PID 1 always exists but is never our seat target;
        // use a pid far above any live process instead.
        let root = temp_dir("dead");
        let cfg = config(root.join("state"));
        let err = issue_seat_session(&cfg, 999_999_999, &root, "gap").unwrap_err();
        assert_eq!(err.code, ErrorCode::TargetUnavailable);
        let _ = fs::remove_dir_all(&root);
    }
}
