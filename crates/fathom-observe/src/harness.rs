//! Seat-harness tools (2026-12-21): the operator route
//! that brings a target under the seat. Until this
//! module, seat sessions could only be issued by the CLI
//! against a process somebody else launched, so the
//! process families' live success paths were unreachable
//! from the tool surface (rollout batch 03, class
//! `seat-harness-unavailable`).
//!
//! - `seat_launch` spawns a target confined to a seat
//!   (binary under the seat root, per-launch run
//!   directory, built-from-empty environment, own
//!   process group, optional mono-collector preload) and
//!   returns the opaque seat-session handle the runtime
//!   families already take.
//! - `seat_status` re-derives a harness handle's state
//!   from the ledger, `/proc`, and the filesystem.
//! - `seat_dispose` closes a harness handle, killing
//!   only the exact instance the harness launched, after
//!   identity re-verification. Operator-issued sessions
//!   are not the harness's to close and are refused.
//!
//! Every launch, expiry, and dispose is journalled by
//! the core lifecycle (handle, target hash, outcome);
//! the mono family journals its attaches against harness
//! handles through [`journal_attach`].

use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, Unknown};
use fathom_core::harness::{
    HarnessRecord, LaunchSpec, append_journal, dispose_target, enforce_harness_expiry,
    launch_target, list_harness_records, load_harness_record, status_target,
};
use fathom_core::limits::{
    SEAT_LAUNCH_ARGS_MAX, SEAT_LAUNCH_ENV_PAIRS_MAX, SEAT_SESSIONS_LIST_MAX, SEAT_TTL_SECS_DEFAULT,
    SEAT_TTL_SECS_MAX, SEAT_TTL_SECS_MIN,
};
use fathom_core::policy::ToolClass;
use fathom_core::registry::{Registry, descriptor, optional_str, require_str};

fn invalid(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::InvalidRequest, message)
}

fn record_json(record: &HarnessRecord) -> Value {
    json!({
        "session_id": record.session_id,
        "state": record.state,
        "pid": record.pid,
        "exe_path": record.exe_path,
        "exe_sha256": record.exe_sha256,
        "seat_root": record.seat_root,
        "purpose": record.purpose,
        "collector": record.collector,
        "collector_socket": record.collector_socket,
        "ttl_secs": record.ttl_secs,
        "run_dir": record.run_dir,
        "cwd": record.cwd,
        "close_outcome": record.close_outcome,
    })
}

fn optional_bool(args: &Value, name: &str) -> Result<Option<bool>, FathomError> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(invalid(format!("'{name}' must be a boolean"))),
    }
}

fn optional_u64(args: &Value, name: &str) -> Result<Option<u64>, FathomError> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| invalid(format!("'{name}' must be a non-negative integer"))),
        Some(_) => Err(invalid(format!("'{name}' must be a non-negative integer"))),
    }
}

fn string_list(args: &Value, name: &str, max: usize) -> Result<Vec<String>, FathomError> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            if items.len() > max {
                return Err(invalid(format!(
                    "'{name}' carries {} entries; the ceiling is {max}",
                    items.len()
                )));
            }
            items
                .iter()
                .map(|item| {
                    item.as_str()
                        .map(str::to_string)
                        .ok_or_else(|| invalid(format!("'{name}' entries must be strings")))
                })
                .collect()
        }
        Some(_) => Err(invalid(format!("'{name}' must be an array of strings"))),
    }
}

fn env_pairs(args: &Value) -> Result<Vec<(String, String)>, FathomError> {
    match args.get("env") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Object(map)) => {
            if map.len() > SEAT_LAUNCH_ENV_PAIRS_MAX {
                return Err(invalid(format!(
                    "'env' carries {} pairs; the ceiling is {SEAT_LAUNCH_ENV_PAIRS_MAX}",
                    map.len()
                )));
            }
            map.iter()
                .map(|(k, v)| {
                    v.as_str()
                        .map(|v| (k.clone(), v.to_string()))
                        .ok_or_else(|| invalid(format!("'env.{k}' must be a string")))
                })
                .collect()
        }
        Some(_) => Err(invalid("'env' must be an object of string pairs")),
    }
}

fn seat_launch(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let program = require_str(args, "program")?;
    let seat_root = require_str(args, "seat_root")?;
    let purpose = require_str(args, "purpose")?;
    let spec = LaunchSpec {
        program: PathBuf::from(program),
        args: string_list(args, "args", SEAT_LAUNCH_ARGS_MAX)?,
        seat_root: PathBuf::from(seat_root),
        purpose: purpose.to_string(),
        collector: optional_bool(args, "collector")?.unwrap_or(false),
        ttl_secs: optional_u64(args, "ttl_secs")?.unwrap_or(SEAT_TTL_SECS_DEFAULT),
        env: env_pairs(args)?,
        cwd: optional_str(args, "cwd").map(PathBuf::from),
    };
    let outcome = launch_target(config, &spec)?;
    let mut evidence = Evidence::new("seat_launch", "process");
    evidence.coverage.examined = 1;
    evidence.coverage.total = 1;
    evidence.coverage.exhaustive = true;
    let mut facts = record_json(&outcome.record);
    facts["stdout_log"] = json!(format!("{}/stdout.log", outcome.record.run_dir));
    facts["stderr_log"] = json!(format!("{}/stderr.log", outcome.record.run_dir));
    evidence.add_finding(Finding::new("seat_launch", Confidence::Observed, facts));
    Ok(evidence.to_value())
}

fn seat_status(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let mut evidence = Evidence::new("seat_status", "process");
    match optional_str(args, "target") {
        Some(target) => {
            let status = status_target(config, target)?;
            evidence.coverage.examined = 1;
            evidence.coverage.total = 1;
            evidence.coverage.exhaustive = true;
            let mut facts = record_json(&status.record);
            facts["process_alive"] = json!(status.process_alive);
            facts["identity_matches"] = json!(status.identity_matches);
            facts["seconds_remaining"] = json!(status.seconds_remaining);
            evidence.add_finding(Finding::new("seat_status", Confidence::Observed, facts));
        }
        None => {
            let records = list_harness_records(config)?;
            evidence.coverage.examined = records.len() as u64;
            evidence.coverage.total = records.len() as u64;
            evidence.coverage.exhaustive = records.len() <= SEAT_SESSIONS_LIST_MAX;
            for record in records.iter().take(SEAT_SESSIONS_LIST_MAX) {
                evidence.add_finding(Finding::new(
                    "seat_status",
                    Confidence::Observed,
                    record_json(record),
                ));
            }
            if records.len() > SEAT_SESSIONS_LIST_MAX {
                evidence.unknowns.push(Unknown {
                    aspect: "seat_status listing".to_string(),
                    reason: format!(
                        "harness ledger carries {} records; {} listed",
                        records.len(),
                        SEAT_SESSIONS_LIST_MAX
                    ),
                });
            }
        }
    }
    Ok(evidence.to_value())
}

fn seat_dispose(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let target = require_str(args, "target")?;
    let outcome = dispose_target(config, target)?;
    let mut evidence = Evidence::new("seat_dispose", "process");
    evidence.coverage.examined = 1;
    evidence.coverage.total = 1;
    evidence.coverage.exhaustive = true;
    let mut facts = record_json(&outcome.record);
    facts["outcome"] = json!(outcome.outcome);
    evidence.add_finding(Finding::new("seat_dispose", Confidence::Observed, facts));
    Ok(evidence.to_value())
}

/// Journal an attach attempt against a harness handle
/// (called by the mono family, which owns the attach
/// outcome). Operator-issued handles are not journalled —
/// the journal is the harness's own audit. A failed
/// append on this observation path is reported by the
/// caller as an evidence unknown, never raised over a
/// completed attach.
pub fn journal_attach(config: &Config, session_id: &str, outcome: &str) -> Result<(), FathomError> {
    enforce_harness_expiry(config, session_id)?;
    if let Some(record) = load_harness_record(config, session_id)? {
        append_journal(
            config,
            "attach",
            Some(session_id),
            Some(&record.exe_sha256),
            Some(record.pid),
            outcome,
        )?;
    }
    Ok(())
}

pub fn register_harness(registry: &mut Registry) {
    registry.register(
        descriptor(
            "seat_launch",
            ToolClass::Execute,
            "process",
            "Launch a target process confined to a seat and receive its seat-session handle. The binary must canonicalize under the seat root (corpus binaries run only in the seat); the target starts in a per-launch run directory under the root, with an environment built from empty, in its own process group. With collector=true the mono collector is preloaded and its socket wired under the run directory, so mono_attach can handshake the target. The handle expires after ttl_secs and is closed by seat_dispose. Every launch is journalled with the handle and the target's SHA-256.",
            json!({
                "type": "object",
                "properties": {
                    "program": {"type": "string", "description": "Path of the target binary; must live under seat_root."},
                    "args": {"type": "array", "items": {"type": "string"}, "description": "Arguments for the target (at most 64)."},
                    "seat_root": {"type": "string", "description": "Seat root the launch is confined to."},
                    "purpose": {"type": "string", "description": "The named gap this launch serves; recorded in the seat session and the harness ledger."},
                    "collector": {"type": "boolean", "description": "Preload the mono collector (LD_PRELOAD + collector socket) so the mono family can attach."},
                    "ttl_secs": {"type": "integer", "minimum": SEAT_TTL_SECS_MIN, "maximum": SEAT_TTL_SECS_MAX, "description": "Handle time-to-live in seconds (default 3600)."},
                    "env": {"type": "object", "additionalProperties": {"type": "string"}, "description": "Extra environment pairs (at most 32). Loader variables (LD_*) and the collector wiring may not be supplied."},
                    "cwd": {"type": "string", "description": "Working directory; must live under seat_root. Defaults to the per-launch run directory."}
                },
                "required": ["program", "seat_root", "purpose"],
                "additionalProperties": false
            }),
        ),
        Arc::new(seat_launch),
    );
    registry.register(
        descriptor(
            "seat_status",
            ToolClass::Observe,
            "process",
            "Report seat-harness state. With a target handle: the ledger record, whether the launched process is still alive, whether its identity (start ticks, exe path, binary hash) still matches, and the TTL seconds remaining. Without a target: every harness ledger record.",
            json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Seat-session handle (seat-<16 hex>) issued by seat_launch."}
                },
                "required": [],
                "additionalProperties": false
            }),
        ),
        Arc::new(seat_status),
    );
    registry.register(
        descriptor(
            "seat_dispose",
            ToolClass::Execute,
            "process",
            "Close a seat-harness handle and terminate the target it launched. Identity is re-verified from /proc and the filesystem before any signal; only the verified instance — its launch process group when it still leads one — is signalled (TERM, grace, KILL), and a mismatch refuses with nothing signalled. Handles the harness did not issue (operator-issued seat sessions) are refused: the harness disposes only what it launched.",
            json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Seat-session handle (seat-<16 hex>) issued by seat_launch."}
                },
                "required": ["target"],
                "additionalProperties": false
            }),
        ),
        Arc::new(seat_dispose),
    );
}
