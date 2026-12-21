//! Mono/IL2CPP runtime family (Cheat Engine programme
//! design §2, lane L5): runtime census over the seat
//! spine (`fathom_core::seat`, design §5) — a
//! seat-session handle, never a bare PID — speaking to
//! the seat-only collector (design §4) inside the target.
//!
//! - `mono_attach` finds the collector the seat harness
//!   launched the target with (its socket path is read
//!   from the target's own environment and must live
//!   under the seat root) and returns the runtime
//!   identity: mono or il2cpp, the embedding surface,
//!   and the loaded-assembly count.
//! - `mono_enum` returns the runtime metadata census —
//!   assemblies, classes, fields, or methods — with an
//!   optional substring filter and a content-derived
//!   census id: an identical runtime state reproduces
//!   the identical id.
//! - `mono_instances` returns the live instances of one
//!   class, with the search mechanism and its bound
//!   named in the answer (the IL2CPP liveness
//!   calculation from statics, or the Mono static-root
//!   walk — see the collector's backend notes).
//! - `mono_resolve` resolves one member the way CE's
//!   `FINDMONOMETHOD` step does: a method to its native
//!   code address, an instance field to its byte offset,
//!   a static field to its value through the runtime's
//!   own accessor.
//!
//! The tools hold no state between calls: every call
//! re-validates the seat handle and re-handshakes with
//! the collector, so a census can never be served by a
//! stale connection to a recycled process.

use serde_json::{Value, json};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, sha256_hex};
use fathom_core::limits::{MONO_ATTACH_ATTEMPTS, MONO_CLASS_NAME_MAX, MONO_RESPONSE_BYTES_MAX};
use fathom_core::policy::ToolClass;
use fathom_core::registry::{Registry, descriptor, optional_str, require_str};
use fathom_core::seat::{SeatTarget, validate_seat_target};

use super::pointers::evidence_for;

/// The environment variable the seat harness launches
/// the target with; the collector binds its socket
/// there and nowhere else.
const COLLECTOR_SOCKET_ENV: &str = "FATHOM_MONO_COLLECTOR_SOCKET";

/// The collector protocol tag the tools speak.
const COLLECTOR_PROTOCOL: &str = "fathom-mono-collector/1";

const SEAT_ARG: &str = "Seat-session handle (seat-<16 hex>) issued for the target; runtime tools take the handle, never a bare PID";
const CLASS_ARG: &str = "Full class name as the runtime census reports it (Namespace.Name)";

fn invalid(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::InvalidRequest, message)
}

fn unavailable(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::TargetUnavailable, message)
}

fn target_facts(target: &SeatTarget) -> Value {
    json!({
        "seat_session": target.record.session_id,
        "pid": target.record.pid,
        "exe_sha256": target.record.exe_sha256,
        "purpose": target.record.purpose,
    })
}

// ---------------------------------------------------------------------------
// Collector discovery + protocol client
// ---------------------------------------------------------------------------

/// The collector socket path named in an environ block
/// (NUL-separated `KEY=value` entries, as `/proc/<pid>/
/// environ` carries them). Pure; unit-tested.
fn socket_from_environ(environ: &[u8]) -> Option<String> {
    let prefix = format!("{COLLECTOR_SOCKET_ENV}=");
    for entry in environ.split(|b| *b == 0) {
        let Ok(entry) = std::str::from_utf8(entry) else {
            continue;
        };
        if let Some(value) = entry.strip_prefix(&prefix) {
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

/// Find the collector socket for a validated seat
/// target: read the path from the target's environment
/// and require it to live under the seat root — a socket
/// anywhere else is not the seat's collector, whatever
/// the environment claims.
fn collector_socket(target: &SeatTarget) -> Result<PathBuf, FathomError> {
    let pid = target.record.pid;
    let environ = std::fs::read(format!("/proc/{pid}/environ")).map_err(|e| {
        unavailable(format!(
            "cannot read the environment of seat target {pid} ({e}); the collector cannot be located"
        ))
    })?;
    let named = socket_from_environ(&environ).ok_or_else(|| {
        unavailable(format!(
            "seat target {pid} was not launched with the seat collector: {COLLECTOR_SOCKET_ENV} is absent from its environment (the seat harness launches the target with the collector preloaded and this variable naming its socket)"
        ))
    })?;
    let path = PathBuf::from(&named);
    if !path.is_absolute() {
        return Err(unavailable(format!(
            "collector socket '{named}' is not an absolute path; refused"
        )));
    }
    let parent = path.parent().ok_or_else(|| {
        unavailable(format!(
            "collector socket '{named}' has no parent directory"
        ))
    })?;
    let canonical_parent = parent.canonicalize().map_err(|e| {
        unavailable(format!(
            "collector socket directory {} does not resolve ({e})",
            parent.display()
        ))
    })?;
    let seat_root = Path::new(&target.record.seat_root);
    if !canonical_parent.starts_with(seat_root) {
        return Err(FathomError::new(
            ErrorCode::AccessDenied,
            format!(
                "collector socket '{named}' resolves outside seat root {}; refused",
                target.record.seat_root
            ),
        ));
    }
    let file_name = path
        .file_name()
        .ok_or_else(|| unavailable(format!("collector socket '{named}' has no file name")))?;
    Ok(canonical_parent.join(file_name))
}

/// One framed request/response exchange with the
/// collector. A fresh connection per call: the tools are
/// stateless and the collector serves sequential
/// connections for the target's whole life.
fn collector_call(socket: &Path, request: &Value) -> Result<Value, FathomError> {
    let mut stream = UnixStream::connect(socket).map_err(|e| {
        unavailable(format!(
            "the seat collector at {} is not answering ({e}); the target must be launched with the collector preloaded",
            socket.display()
        ))
    })?;
    stream
        .set_read_timeout(Some(Duration::from_secs(120)))
        .map_err(|e| unavailable(format!("cannot bound the collector read ({e})")))?;
    let body = serde_json::to_vec(request).expect("requests serialize");
    let len = u32::try_from(body.len())
        .map_err(|_| invalid("the request exceeds the collector frame cap"))?;
    stream
        .write_all(&len.to_le_bytes())
        .and_then(|()| stream.write_all(&body))
        .and_then(|()| stream.flush())
        .map_err(|e| unavailable(format!("cannot write to the seat collector ({e})")))?;
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| unavailable(format!("cannot read the collector's reply ({e})")))?;
    let reply_len = u32::from_le_bytes(len_buf) as usize;
    if reply_len == 0 || reply_len > MONO_RESPONSE_BYTES_MAX {
        return Err(FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!(
                "the collector framed a reply of {reply_len} bytes, outside the protocol bounds; refused"
            ),
        ));
    }
    let mut reply = vec![0u8; reply_len];
    stream
        .read_exact(&mut reply)
        .map_err(|e| unavailable(format!("cannot read the collector's reply ({e})")))?;
    let value: Value = serde_json::from_slice(&reply).map_err(|e| {
        FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("the collector's reply is not protocol JSON ({e}); refused"),
        )
    })?;
    if value.get("ok").and_then(Value::as_bool) != Some(true) {
        let message = value
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("the collector refused without a message")
            .to_string();
        return Err(unavailable(format!(
            "the seat collector refused: {message}"
        )));
    }
    Ok(value)
}

/// Handshake with the collector, retrying briefly: a
/// fresh target's runtime needs a moment to come up
/// after the preload (an IL2CPP player's GameAssembly
/// loads after the collector does).
fn handshake(socket: &Path) -> Result<Value, FathomError> {
    let mut last_error = None;
    for _ in 0..MONO_ATTACH_ATTEMPTS {
        match collector_call(socket, &json!({"op": "handshake"})) {
            Ok(reply) => {
                let protocol = reply.get("protocol").and_then(Value::as_str).unwrap_or("");
                if protocol != COLLECTOR_PROTOCOL {
                    return Err(FathomError::new(
                        ErrorCode::ArtifactIntegrityMismatch,
                        format!(
                            "the collector speaks '{protocol}', expected {COLLECTOR_PROTOCOL}; refused"
                        ),
                    ));
                }
                return Ok(reply);
            }
            Err(e) => {
                last_error = Some(e);
                std::thread::sleep(Duration::from_millis(250));
            }
        }
    }
    Err(last_error.expect("at least one attempt ran"))
}

/// Validate the seat handle and locate the collector:
/// the two steps every mono tool runs before any
/// runtime call.
fn attach(config: &Config, args: &Value) -> Result<(SeatTarget, PathBuf), FathomError> {
    let seat_session = require_str(args, "target")?;
    let target = validate_seat_target(config, seat_session)?;
    let socket = collector_socket(&target)?;
    Ok((target, socket))
}

fn parse_class(args: &Value) -> Result<String, FathomError> {
    let class = require_str(args, "class")?;
    if class.is_empty() || class.chars().count() > MONO_CLASS_NAME_MAX {
        return Err(invalid(format!(
            "class name must be 1..={MONO_CLASS_NAME_MAX} characters"
        )));
    }
    Ok(class.to_string())
}

// ---------------------------------------------------------------------------
// Tool handlers
// ---------------------------------------------------------------------------

fn mono_attach(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let seat_session = require_str(args, "target")?.to_string();
    let mut evidence = match attach_and_handshake(config, args) {
        Ok(evidence) => evidence,
        Err(e) => {
            // A refused attach against a harness handle is
            // part of the harness audit (the core lifecycle
            // journals it); the refusal itself is the
            // result either way.
            let _ = crate::harness::journal_attach(
                config,
                &seat_session,
                &format!("refused: {}", e.message),
            );
            return Err(e);
        }
    };
    // Journal the attach against a harness-issued handle
    // (operator-issued handles are not the harness's to
    // journal). A journal failure on this observation
    // path rides as an unknown on the completed attach,
    // never over it.
    if let Err(e) = crate::harness::journal_attach(config, &seat_session, "attached") {
        evidence.unknowns.push(fathom_core::evidence::Unknown {
            aspect: "attach journal".to_string(),
            reason: format!("attach_journal_failed: {}", e.message),
        });
    }
    Ok(evidence.to_value())
}

fn attach_and_handshake(config: &Config, args: &Value) -> Result<Evidence, FathomError> {
    let (target, socket) = attach(config, args)?;
    let reply = handshake(&socket)?;
    let mut evidence = evidence_for("mono_attach", &target);
    evidence.add_finding(Finding::new(
        "mono_attach",
        Confidence::Observed,
        json!({
            "target": target_facts(&target),
            "collector_socket": socket.display().to_string(),
            "protocol": reply.get("protocol"),
            "runtime": reply.get("runtime"),
            "detail": reply.get("detail"),
            "assemblies": reply.get("assemblies"),
        }),
    ));
    Ok(evidence)
}

fn mono_enum(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let what = require_str(args, "what")?;
    if !matches!(what, "assemblies" | "classes" | "fields" | "methods") {
        return Err(invalid(format!(
            "what '{what}' is not one of assemblies, classes, fields, methods"
        )));
    }
    let filter = optional_str(args, "filter");
    let (target, socket) = attach(config, args)?;
    let mut request = json!({"op": "enum", "what": what});
    if let Some(filter) = filter {
        request["filter"] = json!(filter);
    }
    let reply = collector_call(&socket, &request)?;
    let entries = reply.get("entries").cloned().unwrap_or(Value::Null);
    let total = reply.get("total").and_then(Value::as_u64).unwrap_or(0);
    let returned = reply.get("returned").and_then(Value::as_u64).unwrap_or(0);
    let skipped = reply
        .get("skipped")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    // The census id covers exactly what was returned, so
    // a filtered census and the full census never share
    // an id by accident, and identical runtime state
    // reproduces the identical id.
    let census_id = {
        let canonical = json!({"what": what, "filter": filter, "entries": entries});
        let bytes = serde_json::to_vec(&canonical).expect("census serializes");
        format!("mono-{}", &sha256_hex(&bytes)[..16])
    };
    let mut evidence = evidence_for("mono_enum", &target);
    evidence.coverage.examined = returned;
    evidence.coverage.total = total;
    evidence.coverage.exhaustive = returned == total && skipped.is_empty();
    evidence.add_finding(Finding::new(
        "mono_enum",
        Confidence::Observed,
        json!({
            "target": target_facts(&target),
            "what": what,
            "filter": filter,
            "census_id": census_id,
            "total": total,
            "returned": returned,
            "truncated": reply.get("truncated"),
            "skipped": skipped,
            "entries": entries,
        }),
    ));
    Ok(evidence.to_value())
}

fn mono_instances(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let class = parse_class(args)?;
    let (target, socket) = attach(config, args)?;
    let reply = collector_call(&socket, &json!({"op": "instances", "class": class}))?;
    let count = reply.get("count").and_then(Value::as_u64).unwrap_or(0);
    let mut evidence = evidence_for("mono_instances", &target);
    evidence.coverage.examined = count;
    evidence.coverage.total = count;
    evidence.coverage.exhaustive = reply.get("truncated").and_then(Value::as_bool) != Some(true);
    evidence.add_finding(Finding::new(
        "mono_instances",
        Confidence::Observed,
        json!({
            "target": target_facts(&target),
            "class": class,
            "mechanism": reply.get("mechanism"),
            "bound": reply.get("bound"),
            "instances": reply.get("instances"),
            "count": count,
            "truncated": reply.get("truncated"),
            "visited": reply.get("visited"),
        }),
    ));
    Ok(evidence.to_value())
}

fn mono_resolve(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let class = parse_class(args)?;
    let field = optional_str(args, "field");
    let method = optional_str(args, "method");
    let mut request = json!({"op": "resolve", "class": class});
    match (field, method) {
        (Some(field), None) => request["field"] = json!(field),
        (None, Some(method)) => request["method"] = json!(method),
        _ => {
            return Err(invalid(
                "mono_resolve takes exactly one of 'field' or 'method'",
            ));
        }
    }
    let (target, socket) = attach(config, args)?;
    let reply = collector_call(&socket, &request)?;
    let mut evidence = evidence_for("mono_resolve", &target);
    evidence.add_finding(Finding::new(
        "mono_resolve",
        Confidence::Observed,
        json!({
            "target": target_facts(&target),
            "resolution": reply,
        }),
    ));
    Ok(evidence.to_value())
}

// ---------------------------------------------------------------------------
// Registration
// ---------------------------------------------------------------------------

pub fn register_mono_runtime(registry: &mut Registry) {
    registry.register(
        descriptor(
            "mono_attach",
            ToolClass::Observe,
            "process",
            "Attach to the managed runtime (Mono or IL2CPP) inside a seat target through the seat-only collector the target was launched with: returns the runtime kind, its embedding surface, and the loaded-assembly count; refuses targets the seat did not launch with the collector",
            json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": SEAT_ARG},
                },
                "required": ["target"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(mono_attach),
    );
    registry.register(
        descriptor(
            "mono_enum",
            ToolClass::Observe,
            "process",
            "Runtime metadata census of a seat target's managed runtime: assemblies, classes, fields, or methods as the runtime itself reports them, with an optional substring filter and a content-derived census id (identical runtime state reproduces the identical id)",
            json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": SEAT_ARG},
                    "what": {"type": "string", "enum": ["assemblies", "classes", "fields", "methods"], "description": "The census subject"},
                    "filter": {"type": "string", "description": "Substring filter over the entry's name (classes match full name and assembly; fields and methods match Class.Name)"},
                },
                "required": ["target", "what"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(mono_enum),
    );
    registry.register(
        descriptor(
            "mono_instances",
            ToolClass::Observe,
            "process",
            "Find the live instances of one class on a seat target's managed heap; the answer names its search mechanism and bound (IL2CPP liveness calculation driven from the live static roots of every image, or the Mono static-root walk rooted in the class's own image)",
            json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": SEAT_ARG},
                    "class": {"type": "string", "description": CLASS_ARG},
                },
                "required": ["target", "class"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(mono_instances),
    );
    registry.register(
        descriptor(
            "mono_resolve",
            ToolClass::Observe,
            "process",
            "Resolve one member of one class in a seat target's managed runtime: a method to its native code address (the FINDMONOMETHOD step), an instance field to its byte offset from the object base, or a static field to its value read through the runtime's own accessor",
            json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": SEAT_ARG},
                    "class": {"type": "string", "description": CLASS_ARG},
                    "field": {"type": "string", "description": "Field name; exactly one of field or method"},
                    "method": {"type": "string", "description": "Method name; exactly one of field or method"},
                },
                "required": ["target", "class"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(mono_resolve),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_socket_from_environ() {
        let environ =
            b"PATH=/usr/bin\0FATHOM_MONO_COLLECTOR_SOCKET=/seat/run/collector.sock\0HOME=/root\0";
        assert_eq!(
            socket_from_environ(environ).as_deref(),
            Some("/seat/run/collector.sock")
        );
        assert_eq!(socket_from_environ(b"PATH=/usr/bin\0"), None);
        assert_eq!(
            socket_from_environ(b"FATHOM_MONO_COLLECTOR_SOCKET=\0"),
            None
        );
        // A near-miss variable name does not match.
        assert_eq!(
            socket_from_environ(b"FATHOM_MONO_COLLECTOR_SOCKET2=/elsewhere\0"),
            None
        );
    }

    #[test]
    fn validation_class_name_bounds() {
        let ok = json!({"class": "Fathom.Fixture.PlayerEntity"});
        assert_eq!(parse_class(&ok).unwrap(), "Fathom.Fixture.PlayerEntity");
        let long = json!({"class": "x".repeat(MONO_CLASS_NAME_MAX + 1)});
        assert!(parse_class(&long).is_err());
        let empty = json!({"class": ""});
        assert!(parse_class(&empty).is_err());
    }
}
