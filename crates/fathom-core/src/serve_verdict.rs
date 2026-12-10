//! Serve-verdict census: the read-only verification half of the
//! serve-preflight surface (PREVENTION P-5/P-7/P-11, pulled
//! forward by the Owner's MCP×A2A integration ruling,
//! 2026-12-09).
//!
//! A serve run writes a terminal verdict artefact
//! (`serve-gate/1`) on every exit path. This module is the one
//! place that reads such an artefact back and classifies it.
//! The classification rule is P-5's: **no verdict artefact means
//! the run is INVALID — never "armed", "pending", or unknown.**
//! Absence, staleness, malformation, and a declared INVALID all
//! classify INVALID, each with its own reason class; the census
//! itself never fails, because a census that errors on a missing
//! file would let a dead run hide behind the error.
//!
//! Both faces call this module and nothing else: the MCP tool
//! `scan_serve_verdict` (fathom-cli) and the A2A verdict
//! exchange (fathom-a2a). No verdict logic lives in either face.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::Value;

use crate::evidence::sha256_hex;

/// The verdict artefact schema this census reads.
pub const SERVE_VERDICT_SCHEMA: &str = "serve-gate/1";

/// Largest verdict artefact read into memory (bytes). A verdict
/// is a claim record, not a results bundle; anything larger is
/// malformed by shape.
pub const VERDICT_BYTES_MAX: usize = 64 * 1024;

/// Clock-skew allowance (seconds) before a `finished_at_unix`
/// in the future counts as malformed.
pub const FUTURE_SKEW_S: i64 = 300;

/// The census of one verdict artefact. Serializes as the wire
/// record both faces return: the artefact by reference (path)
/// plus its content hash, so a receiving agent can verify the
/// exact bytes the classification stands on.
#[derive(Clone, Debug, Serialize)]
pub struct VerdictCensus {
    /// The artefact path as requested.
    pub path: String,
    /// A file was present at the path.
    pub present: bool,
    /// sha256 of the artefact bytes, when present and read.
    pub artefact_sha256: Option<String>,
    /// `"VALID"` or `"INVALID"` — the terminal classification.
    pub classification: String,
    /// Why: `ok`, `absent`, `path-refused`, `unreadable`,
    /// `malformed`, `schema`, `missing-fields`,
    /// `declared-invalid`, `no-terminal-verdict`, `stale`.
    pub reason_class: String,
    /// Human-readable reason, naming the measured facts.
    pub reason: String,
    /// The artefact's run id, when it carries one.
    pub run_id: Option<String>,
    /// The artefact's arm (baseline / candidate / engine name).
    pub arm: Option<String>,
    /// The baseline binary's sha256 as declared by the artefact.
    pub binary_sha256: Option<String>,
    /// The device name the artefact claims residency on.
    pub device_name: Option<String>,
    /// The results artefact hash the verdict stands for.
    pub results_sha256: Option<String>,
    /// The artefact's terminal timestamp (unix seconds).
    pub finished_at_unix: Option<i64>,
    /// Age at census time (seconds), when a timestamp exists.
    pub age_s: Option<i64>,
}

impl VerdictCensus {
    fn invalid(path: &Path, reason_class: &str, reason: String) -> Self {
        VerdictCensus {
            path: path.display().to_string(),
            present: false,
            artefact_sha256: None,
            classification: "INVALID".to_string(),
            reason_class: reason_class.to_string(),
            reason,
            run_id: None,
            arm: None,
            binary_sha256: None,
            device_name: None,
            results_sha256: None,
            finished_at_unix: None,
            age_s: None,
        }
    }
}

/// A census for a path the caller may not read at all (outside
/// every configured target root, or unresolvable). Still
/// INVALID, never an error.
pub fn refused_census(path: &Path, reason: String) -> VerdictCensus {
    VerdictCensus::invalid(path, "path-refused", reason)
}

/// Census one verdict artefact at `now_unix`. `max_age_s`, when
/// given, bounds freshness: a verdict older than it is INVALID
/// (stale) even if the artefact declares VALID.
pub fn census_serve_verdict(path: &Path, max_age_s: Option<i64>, now_unix: i64) -> VerdictCensus {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return VerdictCensus::invalid(
                path,
                "absent",
                "no verdict artefact at the path: under P-5 the run is INVALID, never armed or pending"
                    .to_string(),
            );
        }
        Err(error) => {
            return VerdictCensus::invalid(
                path,
                "unreadable",
                format!("verdict artefact cannot be read: {error}"),
            );
        }
    };
    let mut census = VerdictCensus::invalid(path, "malformed", String::new());
    census.present = true;
    census.artefact_sha256 = Some(sha256_hex(&bytes));
    if bytes.len() > VERDICT_BYTES_MAX {
        census.reason = format!(
            "verdict artefact is {} bytes, over the {VERDICT_BYTES_MAX}-byte bound for a claim record",
            bytes.len()
        );
        return census;
    }
    let value: Value = match serde_json::from_slice(&bytes) {
        Ok(value) => value,
        Err(error) => {
            census.reason = format!("verdict artefact is not JSON: {error}");
            return census;
        }
    };
    census.run_id = string_field(&value, "run_id");
    census.arm = string_field(&value, "arm");
    census.binary_sha256 = value
        .get("binary")
        .and_then(|binary| string_field(binary, "sha256"));
    census.device_name = value
        .get("device")
        .and_then(|device| string_field(device, "name"));
    census.results_sha256 = string_field(&value, "results_sha256");
    census.finished_at_unix = value.get("finished_at_unix").and_then(Value::as_i64);
    if let Some(finished) = census.finished_at_unix {
        census.age_s = Some(now_unix - finished);
    }
    if string_field(&value, "schema").as_deref() != Some(SERVE_VERDICT_SCHEMA) {
        census.reason_class = "schema".to_string();
        census.reason = format!(
            "artefact schema is {:?}, not {SERVE_VERDICT_SCHEMA}",
            string_field(&value, "schema")
        );
        return census;
    }
    match string_field(&value, "verdict").as_deref() {
        Some("INVALID") => {
            census.reason_class = "declared-invalid".to_string();
            census.reason = format!(
                "the artefact declares INVALID: {}",
                string_field(&value, "reason").unwrap_or_else(|| "no reason recorded".to_string())
            );
            return census;
        }
        Some("VALID") => {}
        Some(other) => {
            census.reason_class = "no-terminal-verdict".to_string();
            census.reason = format!(
                "artefact verdict is {other:?}, not a terminal VALID: a run without a terminal verdict is INVALID"
            );
            return census;
        }
        None => {
            census.reason_class = "no-terminal-verdict".to_string();
            census.reason =
                "artefact carries no verdict field: a run without a terminal verdict is INVALID"
                    .to_string();
            return census;
        }
    }
    let mut missing: Vec<&str> = Vec::new();
    if census.run_id.as_deref().unwrap_or("").is_empty() {
        missing.push("run_id");
    }
    if !is_sha256(census.binary_sha256.as_deref()) {
        missing.push("binary.sha256");
    }
    if census.device_name.as_deref().unwrap_or("").is_empty() {
        missing.push("device.name");
    }
    if !is_sha256(census.results_sha256.as_deref()) {
        missing.push("results_sha256");
    }
    let finished = match census.finished_at_unix {
        Some(finished) if finished > 0 => finished,
        _ => {
            missing.push("finished_at_unix");
            0
        }
    };
    if !missing.is_empty() {
        census.reason_class = "missing-fields".to_string();
        census.reason = format!(
            "VALID verdict is missing required fields: {}",
            missing.join(", ")
        );
        return census;
    }
    if finished > now_unix + FUTURE_SKEW_S {
        census.reason_class = "malformed".to_string();
        census.reason = format!(
            "finished_at_unix {finished} is more than {FUTURE_SKEW_S}s ahead of the census clock {now_unix}"
        );
        return census;
    }
    if let Some(max_age) = max_age_s {
        let age = now_unix - finished;
        if age > max_age {
            census.reason_class = "stale".to_string();
            census.reason = format!(
                "verdict is {age}s old, over the {max_age}s freshness bound: a stale verdict is INVALID"
            );
            return census;
        }
    }
    census.classification = "VALID".to_string();
    census.reason_class = "ok".to_string();
    census.reason =
        "terminal VALID verdict, all required fields present, within freshness bound".to_string();
    census
}

/// Census with the wall clock as `now`.
pub fn census_serve_verdict_now(path: &Path, max_age_s: Option<i64>) -> VerdictCensus {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    census_serve_verdict(path, max_age_s, now)
}

/// Resolve a caller-supplied verdict path under the configured
/// target roots, then census it. Containment mirrors
/// [`crate::paths::validate_target`] for an existing file; for
/// an absent file the parent directory must resolve under a
/// root, so absence classifies INVALID/absent instead of
/// leaking whether an outside path exists.
pub fn census_serve_verdict_contained(
    roots: &[PathBuf],
    target: &Path,
    max_age_s: Option<i64>,
    now_unix: i64,
) -> VerdictCensus {
    if roots.is_empty() {
        return refused_census(
            target,
            "no target roots are configured; the operator must declare target_roots before any target is analyzable"
                .to_string(),
        );
    }
    let probe = if target.exists() {
        target.to_path_buf()
    } else {
        target.parent().map(Path::to_path_buf).unwrap_or_default()
    };
    let canonical = match probe.canonicalize() {
        Ok(canonical) => canonical,
        Err(error) => {
            return refused_census(
                target,
                format!("target {} cannot be resolved: {error}", target.display()),
            );
        }
    };
    if !roots.iter().any(|root| canonical.starts_with(root)) {
        return refused_census(
            target,
            "target is outside every configured target root".to_string(),
        );
    }
    census_serve_verdict(target, max_age_s, now_unix)
}

fn string_field(value: &Value, field: &str) -> Option<String> {
    value.get(field).and_then(Value::as_str).map(str::to_string)
}

fn is_sha256(candidate: Option<&str>) -> bool {
    match candidate {
        Some(text) => {
            text.len() == 64
                && text
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicU32, Ordering};

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    const NOW: i64 = 1_800_000_000;
    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn temp_path(tag: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!(
            "fathom-serve-verdict-{}-{tag}-{n}.json",
            std::process::id()
        ))
    }

    fn valid_artefact(finished: i64) -> Value {
        json!({
            "schema": SERVE_VERDICT_SCHEMA,
            "run_id": "smoke-2026-12-09-01",
            "verdict": "VALID",
            "reason": "preflight passed",
            "arm": "llama",
            "binary": {"path": "/opt/rose/llama-server", "sha256": SHA},
            "device": {"name": "RTX A6000", "uuid": "GPU-test"},
            "residency_mib": 15616,
            "probe_tok_s": 42.5,
            "results_sha256": SHA,
            "finished_at_unix": finished,
        })
    }

    fn write(tag: &str, value: &Value) -> PathBuf {
        let path = temp_path(tag);
        std::fs::write(&path, serde_json::to_vec(value).unwrap()).unwrap();
        path
    }

    #[test]
    fn validation_valid_verdict_classifies_valid() {
        let path = write("valid", &valid_artefact(NOW - 60));
        let census = census_serve_verdict(&path, Some(3600), NOW);
        assert_eq!(census.classification, "VALID");
        assert_eq!(census.reason_class, "ok");
        assert_eq!(census.run_id.as_deref(), Some("smoke-2026-12-09-01"));
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(
            census.artefact_sha256.as_deref(),
            Some(sha256_hex(&bytes).as_str())
        );
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn adversarial_absent_artefact_is_invalid_never_pending() {
        let path = temp_path("absent");
        let census = census_serve_verdict(&path, Some(3600), NOW);
        assert_eq!(census.classification, "INVALID");
        assert_eq!(census.reason_class, "absent");
        assert!(!census.present);
    }

    #[test]
    fn adversarial_stale_valid_verdict_is_invalid() {
        let path = write("stale", &valid_artefact(NOW - 7200));
        let census = census_serve_verdict(&path, Some(3600), NOW);
        assert_eq!(census.classification, "INVALID");
        assert_eq!(census.reason_class, "stale");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn adversarial_declared_invalid_stays_invalid() {
        let mut artefact = valid_artefact(NOW - 60);
        artefact["verdict"] = json!("INVALID");
        artefact["reason"] = json!("residency 4023 MiB under floor");
        let path = write("declared", &artefact);
        let census = census_serve_verdict(&path, Some(3600), NOW);
        assert_eq!(census.classification, "INVALID");
        assert_eq!(census.reason_class, "declared-invalid");
        assert!(census.reason.contains("4023"));
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn adversarial_running_without_terminal_verdict_is_invalid() {
        let mut artefact = valid_artefact(NOW - 60);
        artefact["verdict"] = json!("RUNNING");
        let path = write("running", &artefact);
        let census = census_serve_verdict(&path, Some(3600), NOW);
        assert_eq!(census.classification, "INVALID");
        assert_eq!(census.reason_class, "no-terminal-verdict");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn adversarial_malformed_and_wrong_schema_are_invalid() {
        let path = temp_path("malformed");
        std::fs::write(&path, b"{not json").unwrap();
        let census = census_serve_verdict(&path, None, NOW);
        assert_eq!(census.classification, "INVALID");
        assert_eq!(census.reason_class, "malformed");
        std::fs::remove_file(&path).ok();

        let mut artefact = valid_artefact(NOW - 60);
        artefact["schema"] = json!("serve-gate/0");
        let path = write("schema", &artefact);
        let census = census_serve_verdict(&path, None, NOW);
        assert_eq!(census.classification, "INVALID");
        assert_eq!(census.reason_class, "schema");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn adversarial_valid_missing_fields_is_invalid() {
        let mut artefact = valid_artefact(NOW - 60);
        artefact["binary"] = json!({"path": "/opt/rose/llama-server"});
        let path = write("fields", &artefact);
        let census = census_serve_verdict(&path, None, NOW);
        assert_eq!(census.classification, "INVALID");
        assert_eq!(census.reason_class, "missing-fields");
        assert!(census.reason.contains("binary.sha256"));
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn adversarial_outside_roots_is_refused_invalid() {
        let path = write("roots", &valid_artefact(NOW - 60));
        let census =
            census_serve_verdict_contained(&[PathBuf::from("/nonexistent-root")], &path, None, NOW);
        assert_eq!(census.classification, "INVALID");
        assert_eq!(census.reason_class, "path-refused");
        std::fs::remove_file(&path).ok();
    }
}
