//! Patch-script family (Cheat Engine programme design
//! §1 #9 / §2, lane L6): the estate's clean-room
//! equivalent of CE's AA scripts, reduced to inspectable
//! data — a patch script (`fathom_core::patchscript`)
//! names byte patches with asserted originals; there is
//! no code execution, allocation, or symbol machinery.
//!
//! Two composite tools, both attaching through the seat
//! spine (`fathom_core::seat`, design §5) — a seat-session
//! handle, never a bare PID:
//!
//! - `patch_check` (observe) parses the script, resolves
//!   every site against the live target (L1 AOB, L2
//!   pointer chains, live module maps), and verifies the
//!   original-byte asserts. It writes nothing: no target
//!   write, no artefact. Failures are reported per patch
//!   with named reasons — a check is a report, so an
//!   operator sees every problem in one pass.
//! - `patch_apply` (execute) is the **only** tool in the
//!   programme that writes target memory (design §5).
//!   Enable is all-or-nothing: resolve + assert every
//!   site before any write, write all, re-read verify
//!   all, roll back from the captured originals if a
//!   verify fails. Every apply appends a patch record
//!   (`fathom-patch-record/1`) to the named session
//!   table, carrying the seat session's named-gap
//!   authorisation (design §5: patch_apply's writes
//!   require a named-gap authorisation recorded in the
//!   session table). Disable never trusts the script for
//!   its revert bytes: it restores the enable record's
//!   captured originals, after verifying the live bytes
//!   still equal the recorded written bytes — a target
//!   that changed underneath is a named conflict and
//!   nothing is written.
//!
//! Memory writes go through `/proc/<pid>/mem` opened
//! read+write (the seat's parent/ptrace access, the same
//! trust shape as the scan family's reads).

use serde_json::{Value, json};
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::Arc;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file};
use fathom_core::patchscript::{
    PatchEntry, PatchRecord, PatchScript, PatchSite, PatchSiteRecord, bytes_to_hex,
    find_open_enable, parse_hex_bytes, patch_records_of,
};
use fathom_core::policy::ToolClass;
use fathom_core::registry::{Registry, descriptor, require_str};
use fathom_core::seat::{SeatTarget, validate_seat_target};
use fathom_core::session_table::{
    SessionTable, TableTarget, elf_build_id, elf_pointer_size, load_table,
    resolve_table_write_path, save_table,
};

use crate::memscan::{AobPattern, MemoryRegion, ProcMemory, aob_scan, read_maps};
use crate::pointers::{module_spans, resolve_chain_live};

fn invalid(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::InvalidRequest, message)
}

fn conflict(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::RevisionConflict, message)
}

// ---------------------------------------------------------------------------
// Script argument + target opening
// ---------------------------------------------------------------------------

/// Parse the `script` argument: JSON text, or the script
/// as a JSON object. Both forms canonicalise to the same
/// parsed script (and therefore the same script id).
fn parse_script_arg(args: &Value) -> Result<PatchScript, FathomError> {
    match args.get("script") {
        Some(Value::String(text)) => PatchScript::parse(text),
        Some(value @ Value::Object(_)) => PatchScript::parse_value(value),
        Some(_) => Err(invalid(
            "argument 'script' must be a patch script as JSON text or a JSON object",
        )),
        None => Err(invalid("argument 'script' is required")),
    }
}

/// A writable handle over one target's memory.
struct ProcMemoryWrite {
    file: File,
}

impl ProcMemoryWrite {
    fn open(pid: u32) -> Result<Self, FathomError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(format!("/proc/{pid}/mem"))
            .map_err(|e| {
                FathomError::new(
                    ErrorCode::AccessDenied,
                    format!(
                        "cannot open memory of seat target {pid} for writing ({e}); the seat must run with ptrace access to its targets"
                    ),
                )
            })?;
        Ok(ProcMemoryWrite { file })
    }

    fn write_exact(&self, address: u64, bytes: &[u8]) -> std::io::Result<()> {
        self.file.write_all_at(bytes, address)
    }

    fn read_exact(&self, address: u64, buf: &mut [u8]) -> std::io::Result<()> {
        self.file.read_exact_at(buf, address)
    }
}

/// The live facts one tool call works against: the
/// validated seat target, its maps, a read handle, and
/// its pointer width.
struct OpenTarget {
    target: SeatTarget,
    regions: Vec<MemoryRegion>,
    memory: ProcMemory,
    pointer_size: u8,
    table_target: TableTarget,
}

fn open_target(config: &Config, seat_session: &str) -> Result<OpenTarget, FathomError> {
    let target = validate_seat_target(config, seat_session)?;
    let regions = read_maps(target.record.pid)?;
    let memory = ProcMemory::open(target.record.pid)?;
    let exe_bytes = fs::read(&target.exe_path).map_err(|e| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!(
                "cannot read target binary {} ({e})",
                target.exe_path.display()
            ),
        )
    })?;
    let pointer_size = elf_pointer_size(&exe_bytes).ok_or_else(|| {
        invalid(format!(
            "target binary {} is not an ELF this build reads; pointer width cannot be established",
            target.exe_path.display()
        ))
    })?;
    let table_target = TableTarget {
        exe_sha256: target.record.exe_sha256.clone(),
        build_id: elf_build_id(&exe_bytes),
        pointer_size,
    };
    Ok(OpenTarget {
        target,
        regions,
        memory,
        pointer_size,
        table_target,
    })
}

fn evidence_for(tool: &str, open: &OpenTarget) -> Evidence {
    let mut evidence = Evidence::new(tool, "process");
    if let Ok(subject) = subject_for_file(&open.target.exe_path) {
        evidence.subject = Some(subject);
    }
    evidence
}

// ---------------------------------------------------------------------------
// Site resolution
// ---------------------------------------------------------------------------

/// Resolve one patch's site to a live address. The
/// `Err` is a named reason (kept as text so patch_check
/// can report it per patch; patch_apply promotes the
/// first one to a refusal).
fn resolve_site(open: &OpenTarget, patch: &PatchEntry) -> Result<u64, String> {
    match &patch.site {
        PatchSite::Aob {
            pattern,
            module,
            offset,
        } => {
            let pattern = AobPattern::parse(pattern)
                .map_err(|e| format!("AOB pattern does not parse: {e}"))?;
            let filtered: Vec<MemoryRegion> = open
                .regions
                .iter()
                .filter(|r| r.readable)
                .filter(|r| match module {
                    Some(name) => r
                        .pathname
                        .as_deref()
                        .map(|p| {
                            PathBuf::from(p)
                                .file_name()
                                .map(|f| f.to_string_lossy() == *name)
                                .unwrap_or(false)
                        })
                        .unwrap_or(false),
                    None => true,
                })
                .cloned()
                .collect();
            let (hits, _skipped) = aob_scan(&open.memory, &filtered, &pattern);
            match hits.len() {
                0 => Err(format!(
                    "AOB pattern found no hit{}; refusing to guess a site",
                    match module {
                        Some(name) => format!(" in module '{name}'"),
                        None => String::new(),
                    }
                )),
                1 => {
                    let base = hits[0] as i128 + *offset as i128;
                    if base < 0 || base > u64::MAX as i128 {
                        return Err(format!(
                            "AOB hit {:#x} with offset {offset} leaves the address space",
                            hits[0]
                        ));
                    }
                    Ok(base as u64)
                }
                n => Err(format!(
                    "AOB pattern found {n} hits, not exactly one; refusing to pick"
                )),
            }
        }
        PatchSite::ModuleOffset { module, offset } => {
            let modules = module_spans(&open.regions);
            let span = modules
                .iter()
                .find(|m| m.name == *module)
                .ok_or_else(|| format!("module '{module}' is not mapped in the live target"))?;
            let address = span
                .base
                .checked_add(*offset)
                .ok_or_else(|| "module base + offset overflows".to_string())?;
            if !span.contains(address) {
                return Err(format!(
                    "module '{module}' base {:#x} + offset {offset:#x} = {address:#x} is outside the module's mappings",
                    span.base
                ));
            }
            Ok(address)
        }
        PatchSite::PointerChain { chain } => {
            resolve_chain_live(&open.memory, &open.regions, open.pointer_size, chain)
        }
    }
}

/// Read the live bytes at one resolved site.
fn read_site(memory: &ProcMemory, address: u64, len: usize) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; len];
    memory
        .read_exact(address, &mut buf)
        .map_err(|e| format!("read at {address:#x} failed ({e})"))?;
    Ok(buf)
}

/// Resolve + assert one patch against the live target.
struct SiteCheck {
    patch: String,
    address: Option<u64>,
    live: Option<Vec<u8>>,
    failure: Option<String>,
}

fn check_patch(open: &OpenTarget, patch: &PatchEntry) -> SiteCheck {
    let resolved = resolve_site(open, patch).and_then(|address| {
        read_site(&open.memory, address, patch.expect.len()).map(|live| (address, live))
    });
    match resolved {
        Ok((address, live)) => {
            let failure = if live == patch.expect {
                None
            } else {
                Some(format!(
                    "original-byte assert failed at {address:#x}: expected {}, found {}",
                    bytes_to_hex(&patch.expect),
                    bytes_to_hex(&live)
                ))
            };
            SiteCheck {
                patch: patch.name.clone(),
                address: Some(address),
                live: Some(live),
                failure,
            }
        }
        Err(reason) => SiteCheck {
            patch: patch.name.clone(),
            address: None,
            live: None,
            failure: Some(reason),
        },
    }
}

// ---------------------------------------------------------------------------
// Session-table patch-record keeping
// ---------------------------------------------------------------------------

/// The table state a patch_apply works against: either
/// the loaded table at the named path or a fresh one
/// bound to this target.
struct TableState {
    resolved_path: PathBuf,
    exists: bool,
    table: SessionTable,
}

fn load_or_create_table(
    config: &Config,
    path_arg: &str,
    open: &OpenTarget,
) -> Result<TableState, FathomError> {
    let resolved_path = resolve_table_write_path(config, path_arg)?;
    if resolved_path.exists() {
        let table = load_table(&resolved_path)?;
        if table.target != open.table_target {
            return Err(conflict(format!(
                "session table {} is bound to a different target (exe_sha256 {}), not this seat target ({}); refused",
                resolved_path.display(),
                table.target.exe_sha256,
                open.table_target.exe_sha256
            )));
        }
        Ok(TableState {
            resolved_path,
            exists: true,
            table,
        })
    } else {
        let table = SessionTable::assemble(
            open.table_target.clone(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )?;
        Ok(TableState {
            resolved_path,
            exists: false,
            table,
        })
    }
}

/// Append one record to the table state and persist it;
/// returns the new table.
fn append_record(
    config: &Config,
    path_arg: &str,
    state: TableState,
    record: PatchRecord,
) -> Result<SessionTable, FathomError> {
    let old = state.table;
    let mut patch_records = old.patch_records.clone();
    patch_records.push(record.to_value());
    let table = SessionTable::assemble(
        old.target.clone(),
        old.scan_sessions.clone(),
        old.pointer_chains.clone(),
        old.structures.clone(),
        old.watchpoints.clone(),
        patch_records,
    )?;
    save_table(config, path_arg, &table)?;
    Ok(table)
}

/// Best-effort restore of captured originals after a
/// failed apply; the caller reports the original error.
fn rollback(writer: &ProcMemoryWrite, written: &[(u64, Vec<u8>)]) {
    for (address, original) in written {
        let _ = writer.write_exact(*address, original);
    }
}

// ---------------------------------------------------------------------------
// Tools
// ---------------------------------------------------------------------------

/// `patch_check`: parse + resolve + assert dry-run.
/// Writes nothing.
fn patch_check(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let seat_session = require_str(args, "target")?;
    let script = parse_script_arg(args)?;
    let open = open_target(config, seat_session)?;
    let checks: Vec<SiteCheck> = script
        .patches
        .iter()
        .map(|p| check_patch(&open, p))
        .collect();
    let ok = checks.iter().all(|c| c.failure.is_none());
    let patch_facts: Vec<Value> = checks
        .iter()
        .map(|c| {
            json!({
                "patch": c.patch,
                "address": c.address,
                "address_hex": c.address.map(|a| format!("{a:#x}")),
                "expect_match": c.failure.is_none() && c.address.is_some(),
                "failure": c.failure,
            })
        })
        .collect();
    let mut evidence = evidence_for("patch_check", &open);
    evidence.coverage.examined = checks.len() as u64;
    evidence.coverage.total = checks.len() as u64;
    evidence.coverage.exhaustive = true;
    if !ok {
        evidence.status = fathom_core::evidence::Completeness::Partial;
        for check in &checks {
            if let Some(failure) = &check.failure {
                evidence.unknowns.push(fathom_core::evidence::Unknown {
                    aspect: format!("patch '{}'", check.patch),
                    reason: failure.clone(),
                });
            }
        }
    }
    evidence.add_finding(Finding::new(
        "patch_check",
        Confidence::Observed,
        json!({
            "script_id": script.script_id(),
            "script_name": script.name,
            "ok": ok,
            "patches": patch_facts,
            "seat_session": seat_session,
        }),
    ));
    Ok(evidence.to_value())
}

/// `patch_apply`: execute one symmetric half of a
/// script, recording the transition in the session
/// table. The only target-writing tool in the programme.
fn patch_apply(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let seat_session = require_str(args, "target")?;
    let script = parse_script_arg(args)?;
    let mode = require_str(args, "mode")?;
    if mode != "enable" && mode != "disable" {
        return Err(invalid(format!(
            "argument 'mode' is '{mode}', not one of enable, disable"
        )));
    }
    let path_arg = require_str(args, "path")?;
    let open = open_target(config, seat_session)?;
    let state = load_or_create_table(config, path_arg, &open)?;
    let records = patch_records_of(&state.table);
    let seq = state.table.patch_records.len() as u64 + 1;
    if mode == "enable" {
        apply_enable(
            config,
            &open,
            state,
            &records,
            seq,
            &script,
            seat_session,
            path_arg,
        )
    } else {
        apply_disable(
            config,
            &open,
            state,
            &records,
            seq,
            &script,
            seat_session,
            path_arg,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_enable(
    config: &Config,
    open: &OpenTarget,
    state: TableState,
    records: &[PatchRecord],
    seq: u64,
    script: &PatchScript,
    seat_session: &str,
    path_arg: &str,
) -> Result<Value, FathomError> {
    let script_id = script.script_id();
    if let Some(existing) = find_open_enable(records, &script_id) {
        return Err(conflict(format!(
            "script '{script_id}' is already applied under record seq {} in this table; disable it before enabling again",
            existing.seq
        )));
    }
    // Resolve + assert everything before any write: an
    // enable that cannot complete writes nothing.
    let mut sites: Vec<(String, u64, Vec<u8>)> = Vec::with_capacity(script.patches.len());
    for patch in &script.patches {
        let check = check_patch(open, patch);
        if let Some(failure) = check.failure {
            return Err(invalid(format!(
                "patch '{}' cannot be applied: {failure}; nothing was written",
                patch.name
            )));
        }
        sites.push((
            patch.name.clone(),
            check.address.expect("checked site resolved"),
            check.live.expect("checked site read"),
        ));
    }
    let writer = ProcMemoryWrite::open(open.target.record.pid)?;
    let mut written: Vec<(u64, Vec<u8>)> = Vec::with_capacity(sites.len());
    for (patch, (name, address, original)) in script.patches.iter().zip(sites.iter()) {
        if let Err(e) = writer.write_exact(*address, &patch.write) {
            rollback(&writer, &written);
            return Err(FathomError::new(
                ErrorCode::ExecutionFailure,
                format!(
                    "write for patch '{name}' at {address:#x} failed ({e}); already-written sites were rolled back"
                ),
            ));
        }
        written.push((*address, original.clone()));
    }
    // Verify every write landed; a site that does not
    // read back rolls the whole enable back.
    for (patch, (_, address, _)) in script.patches.iter().zip(sites.iter()) {
        let mut buf = vec![0u8; patch.write.len()];
        let landed = writer.read_exact(*address, &mut buf).is_ok() && buf == patch.write;
        if !landed {
            rollback(&writer, &written);
            return Err(FathomError::new(
                ErrorCode::ExecutionFailure,
                format!(
                    "patch '{}' at {address:#x} did not read back as written; the enable was rolled back",
                    patch.name
                ),
            ));
        }
    }
    let record = PatchRecord {
        format: fathom_core::patchscript::PATCH_RECORD_FORMAT.to_string(),
        seq,
        script_id: script_id.clone(),
        script_name: script.name.clone(),
        seat_session: seat_session.to_string(),
        authorisation: open.target.record.purpose.clone(),
        target_exe_sha256: open.target.record.exe_sha256.clone(),
        action: "enable".to_string(),
        reverts_seq: None,
        sites: sites
            .iter()
            .zip(script.patches.iter())
            .map(|((name, address, original), patch)| PatchSiteRecord {
                patch: name.clone(),
                address: *address,
                original_bytes: bytes_to_hex(original),
                written_bytes: bytes_to_hex(&patch.write),
            })
            .collect(),
    };
    let table = match append_record(config, path_arg, state, record) {
        Ok(table) => table,
        Err(e) => {
            rollback(&writer, &written);
            return Err(FathomError::new(
                ErrorCode::ArtifactOperationFailed,
                format!(
                    "the patch record could not be persisted ({e}); the enable was rolled back"
                ),
            ));
        }
    };
    let mut evidence = evidence_for("patch_apply", open);
    evidence.coverage.examined = sites.len() as u64;
    evidence.coverage.total = sites.len() as u64;
    evidence.coverage.exhaustive = true;
    evidence.add_finding(Finding::new(
        "patch_apply",
        Confidence::Observed,
        json!({
            "script_id": script_id,
            "script_name": script.name,
            "mode": "enable",
            "record_seq": seq,
            "table_id": table.table_id,
            "table_content_sha256": table.content_hash(),
            "sites": sites.iter().zip(script.patches.iter()).map(|((name, address, original), patch)| json!({
                "patch": name,
                "address": address,
                "address_hex": format!("{address:#x}"),
                "original_bytes": bytes_to_hex(original),
                "written_bytes": bytes_to_hex(&patch.write),
            })).collect::<Vec<_>>(),
            "seat_session": seat_session,
        }),
    ));
    Ok(evidence.to_value())
}

#[allow(clippy::too_many_arguments)]
fn apply_disable(
    config: &Config,
    open: &OpenTarget,
    state: TableState,
    records: &[PatchRecord],
    seq: u64,
    script: &PatchScript,
    seat_session: &str,
    path_arg: &str,
) -> Result<Value, FathomError> {
    let script_id = script.script_id();
    let enable = find_open_enable(records, &script_id).ok_or_else(|| {
        conflict(format!(
            "script '{script_id}' has no open enable record in table {}; nothing to revert",
            state.resolved_path.display()
        ))
    })?;
    if enable.target_exe_sha256 != open.target.record.exe_sha256 {
        return Err(conflict(format!(
            "the open enable record (seq {}) names target {}, not this seat target ({}); refused",
            enable.seq, enable.target_exe_sha256, open.target.record.exe_sha256
        )));
    }
    // The presented script must name exactly the patches
    // the record applied: the record governs the revert,
    // and a script that disagrees is the wrong script.
    let mut script_names: Vec<&str> = script.patches.iter().map(|p| p.name.as_str()).collect();
    let mut record_names: Vec<&str> = enable.sites.iter().map(|s| s.patch.as_str()).collect();
    script_names.sort_unstable();
    record_names.sort_unstable();
    if script_names != record_names {
        return Err(invalid(format!(
            "the presented script's patches {script_names:?} do not match the applied record's {record_names:?}; refused"
        )));
    }
    // Verify the live bytes still equal what the enable
    // wrote, at every site, before restoring anything:
    // a target that changed underneath is a conflict,
    // and the recorded originals are not blindly forced
    // over someone else's change.
    for site in &enable.sites {
        let written = parse_hex_bytes(&site.written_bytes)?;
        let live = read_site(&open.memory, site.address, written.len()).map_err(|reason| {
            conflict(format!(
                "patch '{}' at {:#x} cannot be verified for revert: {reason}; nothing was written",
                site.patch, site.address
            ))
        })?;
        if live != written {
            return Err(conflict(format!(
                "patch '{}' at {:#x} now holds {}, not the recorded written bytes {}; the target changed underneath — refused, nothing was written",
                site.patch,
                site.address,
                bytes_to_hex(&live),
                site.written_bytes
            )));
        }
    }
    let writer = ProcMemoryWrite::open(open.target.record.pid)?;
    for site in &enable.sites {
        let original = parse_hex_bytes(&site.original_bytes)?;
        writer.write_exact(site.address, &original).map_err(|e| {
            FathomError::new(
                ErrorCode::ExecutionFailure,
                format!(
                    "restore of patch '{}' at {:#x} failed ({e}); sites already restored stay restored and the disable record was not appended — re-run disable to retry",
                    site.patch, site.address
                ),
            )
        })?;
        let mut buf = vec![0u8; original.len()];
        let landed = writer.read_exact(site.address, &mut buf).is_ok() && buf == original;
        if !landed {
            return Err(FathomError::new(
                ErrorCode::ExecutionFailure,
                format!(
                    "restore of patch '{}' at {:#x} did not read back as the recorded originals; the disable record was not appended — re-run disable to retry",
                    site.patch, site.address
                ),
            ));
        }
    }
    let record = PatchRecord {
        format: fathom_core::patchscript::PATCH_RECORD_FORMAT.to_string(),
        seq,
        script_id: script_id.clone(),
        script_name: script.name.clone(),
        seat_session: seat_session.to_string(),
        authorisation: open.target.record.purpose.clone(),
        target_exe_sha256: open.target.record.exe_sha256.clone(),
        action: "disable".to_string(),
        reverts_seq: Some(enable.seq),
        sites: enable
            .sites
            .iter()
            .map(|site| PatchSiteRecord {
                patch: site.patch.clone(),
                address: site.address,
                original_bytes: site.written_bytes.clone(),
                written_bytes: site.original_bytes.clone(),
            })
            .collect(),
    };
    let table = append_record(config, path_arg, state, record)?;
    let mut evidence = evidence_for("patch_apply", open);
    evidence.coverage.examined = enable.sites.len() as u64;
    evidence.coverage.total = enable.sites.len() as u64;
    evidence.coverage.exhaustive = true;
    evidence.add_finding(Finding::new(
        "patch_apply",
        Confidence::Observed,
        json!({
            "script_id": script_id,
            "script_name": script.name,
            "mode": "disable",
            "record_seq": seq,
            "reverts_seq": enable.seq,
            "table_id": table.table_id,
            "table_content_sha256": table.content_hash(),
            "sites": enable.sites.iter().map(|site| json!({
                "patch": site.patch,
                "address": site.address,
                "address_hex": format!("{:#x}", site.address),
                "restored_bytes": site.original_bytes,
            })).collect::<Vec<_>>(),
            "seat_session": seat_session,
        }),
    ));
    Ok(evidence.to_value())
}

// ---------------------------------------------------------------------------
// Registration
// ---------------------------------------------------------------------------

const SEAT_ARG: &str =
    "Seat-session handle issued for the target (seat-<16 hex>); a bare PID is never accepted";

const SCRIPT_ARG: &str = "A patch script (fathom-patch-script/1) as JSON text or a JSON object: {format, name, patches: [{name, site, expect, write}]} — data, never code";

/// Register the patch-script family (provider `process`,
/// observe pack). Also called directly by the family's
/// integration tests.
pub fn register_patchscript(registry: &mut Registry) {
    registry.register(
        descriptor(
            "patch_check",
            ToolClass::Observe,
            "process",
            "Dry-run a patch script against a seat target: parse it, resolve every site (AOB / module_offset / pointer_chain), and verify the original-byte asserts; writes nothing — failures are reported per patch with named reasons",
            json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": SEAT_ARG},
                    "script": {"description": SCRIPT_ARG},
                },
                "required": ["target", "script"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(patch_check),
    );
    registry.register(
        descriptor(
            "patch_apply",
            ToolClass::Execute,
            "process",
            "Apply one symmetric half of a patch script to a seat target (mode=enable writes the script's bytes after asserting the originals, all-or-nothing; mode=disable restores the enable record's captured originals byte-exactly); every apply appends a patch record carrying the seat session's named-gap authorisation to the session table at 'path'",
            json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": SEAT_ARG},
                    "script": {"description": SCRIPT_ARG},
                    "mode": {"type": "string", "enum": ["enable", "disable"], "description": "Which symmetric half to execute"},
                    "path": {"type": "string", "description": "Session-table path the patch records land in (a bare name lands under the state dir's session-tables/); created bound to the target when absent"},
                },
                "required": ["target", "script", "mode", "path"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(patch_apply),
    );
}
