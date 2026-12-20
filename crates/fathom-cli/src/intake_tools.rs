//! Intake tools: the corpus-screening pipeline (the
//! fathom-intake module) registered on the core spine beside
//! the other intake gates (the 2026-12-09 fold landing; the
//! pipeline's own record is the fathom-intake crate).
//!
//! The module's law carries across the fold unchanged: nothing
//! corpus-born executes unsandboxed, verdicts are `SCREEN_*`
//! evidence envelopes, and a run exists only inside an
//! operator-authored declaration. `intake_declare` and
//! `intake_verify_declaration` are read-class — their writes
//! are the module's own records, on the
//! `build_reconstruction_obligation_ledger` precedent.
//! `intake_preflight` and `intake_screen` are execute-class
//! operator verbs — preflight provisions the locked tool
//! closure, screen extracts into quarantine — and stay
//! default-deny until the operator names them in `allow_tools`.

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::paths;
use fathom_core::policy::ToolClass;
use fathom_core::registry::{Registry, descriptor, empty_schema, optional_str, require_str};

use fathom_intake::config::Config as IntakeConfig;
use fathom_intake::cue::{CueSelector, emit_cue, load_gated_line};
use fathom_intake::decl::{Declaration, build_declaration};
use fathom_intake::json::Json as IntakeJson;
use fathom_intake::pipeline::screen_run;
use fathom_intake::sandbox::Sandbox;
use fathom_intake::verify_declaration;

/// Register the intake tools.
pub fn register(registry: &mut Registry) {
    registry.register(
        descriptor(
            "intake_declare",
            ToolClass::Read,
            "core",
            "Build a corpus declaration (corpus-declaration/1: path + sha256 \
             per item, provenance, named consumer) over a directory under a \
             target root; the declaration is the scope every intake run \
             answers to, and is written to `out` or to the server state's \
             content-addressed declaration store",
            json!({
                "type": "object",
                "properties": {
                    "consumer": {"type": "string",
                        "description": "The named consumer the declaration is authored for"},
                    "declared_by": {"type": "string"},
                    "origin_class": {"type": "string"},
                    "origin_name": {"type": "string"},
                    "out": {"type": "string",
                        "description": "Declaration file to write, under a configured target root; absent writes the content-addressed store under the server state dir"},
                    "target": {"type": "string", "description": "Directory under a configured target root"},
                },
                "required": ["target"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(intake_declare),
    );
    registry.register(
        descriptor(
            "intake_preflight",
            ToolClass::Execute,
            "core",
            "Provision and verify the intake sandbox: host primitives, user \
             namespaces, and the locked tool closure realised offline with \
             sandbox-fallback pinned false; any failure is a named refusal \
             and nothing runs",
            empty_schema(),
        ),
        Arc::new(intake_preflight),
    );
    registry.register(
        descriptor(
            "intake_screen",
            ToolClass::Execute,
            "core",
            "Run the screening pipeline over a declaration: hash-verified \
             intake, the model gates of record, and sandboxed listing plus \
             budgeted extraction into quarantine; per-item SCREEN_* \
             verdicts, fail-closed, with the run record retained under \
             the server state dir. Sealed (password-encrypted) archives \
             are held unexamined unless `archive_password_entries` names \
             pass entries whose values may open them",
            json!({
                "type": "object",
                "properties": {
                    "declaration": {"type": "string", "description": "Declaration file under a configured target root"},
                    "detail": {"type": "string", "enum": ["complete", "summary"],
                        "description": "Summary is the default; complete adds the full run record"},
                    "archive_password_entries": {"type": "array", "items": {"type": "string"},
                        "description": "Ordered pass entry NAMES whose values may open sealed archives in this run. Values are resolved on the host from the password store and never enter the call, any command line, or the run record (which names the entries tried). Attempts are bounded to the supplied set, in order. Absent: sealed archives are held unexamined, as before"},
                },
                "required": ["declaration"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(intake_screen),
    );
    registry.register(
        descriptor(
            "intake_cue_translation",
            ToolClass::Execute,
            "core",
            "Emit the fathom -> ardor translation cue \
             (fathom-translation-cue/1) for a completed extraction: \
             re-reads the extraction manifest, gates the named line \
             (status OK + extract_rc 0, the \u{00a7}3 sentence CLEARED of \
             record, the placed tree present), fingerprints the \
             placed tree, and writes the cue into the ardor cue \
             spool; idempotent, and a differing cue at the same \
             spool name is a CUE_CONFLICT refusal, never an \
             overwrite",
            json!({
                "type": "object",
                "properties": {
                    "manifest": {"type": "string",
                        "description": "Manifest file override, under a configured target root; absent uses the intake config's cue_manifest_path"},
                    "manifest_line": {"type": "integer", "minimum": 1,
                        "description": "1-based manifest line number"},
                    "slug": {"type": "string",
                        "description": "The extracted game's slug; with manifest_line, both must agree"},
                    "spool_dir": {"type": "string",
                        "description": "Cue spool directory override, under a configured target root; absent uses the intake config's cue_spool_dir"},
                },
                "additionalProperties": false,
            }),
        ),
        Arc::new(intake_cue_translation),
    );
    registry.register(
        descriptor(
            "intake_verify_declaration",
            ToolClass::Read,
            "core",
            "Verify a declaration against the filesystem without screening: \
             per item present / hash-ok / mismatch / missing",
            json!({
                "type": "object",
                "properties": {
                    "declaration": {"type": "string", "description": "Declaration file under a configured target root"},
                },
                "required": ["declaration"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(intake_verify_declaration),
    );
}

/// The module's configuration, bridged from the server's: the
/// gates of record and the closure come from the server config,
/// state lives under the server state dir's `intake/` subtree,
/// and the module's own `FATHOM_INTAKE_*` environment overrides
/// apply first, as on its by-hand surface.
fn intake_config(config: &Config) -> Result<IntakeConfig, FathomError> {
    let mut intake = IntakeConfig::default_with_xdg();
    intake.apply_env().map_err(|e| {
        FathomError::new(
            ErrorCode::ConfigurationInvalid,
            format!("intake configuration: {e}"),
        )
    })?;
    if let Some(radar) = &config.gguf_radar {
        intake.gguf_radar_path = radar.clone();
    }
    if let Some(gate) = &config.model_gate {
        intake.model_gate_path = gate.clone();
    }
    intake.closure_flake_dir = config.intake_closure_dir.clone();
    intake.state_dir = config.state_dir.join("intake");
    Ok(intake)
}

/// The module's JSON is its own type; conversion goes through
/// its canonical rendering, never a field-by-field copy.
fn to_value(json: &IntakeJson) -> Value {
    serde_json::from_str(&json.render()).unwrap_or(Value::Null)
}

fn now_text() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{secs}")
}

/// Load a declaration named by the `declaration` argument: the
/// file must live under a configured target root, and item
/// paths resolve against its directory, as on the by-hand
/// surface.
fn load_declaration(
    config: &Config,
    args: &Value,
) -> Result<(Declaration, PathBuf, PathBuf), FathomError> {
    let path = paths::validate_target(config, Path::new(require_str(args, "declaration")?))?;
    let bytes = std::fs::read(&path).map_err(|e| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("declaration {} cannot be read: {e}", path.display()),
        )
        .with_target(path.display().to_string())
    })?;
    let declaration = Declaration::parse(&bytes).map_err(|e| {
        FathomError::new(
            ErrorCode::InvalidRequest,
            format!("declaration {} does not parse: {}", path.display(), e.0),
        )
        .with_target(path.display().to_string())
    })?;
    let base_dir = path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    Ok((declaration, base_dir, path))
}

fn intake_declare(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let declaration = build_declaration(
        &target,
        optional_str(args, "declared_by").unwrap_or("fathom-intake"),
        &now_text(),
        optional_str(args, "consumer").unwrap_or("unspecified"),
        optional_str(args, "origin_class").unwrap_or("corpus"),
        optional_str(args, "origin_name").unwrap_or(""),
    )
    .map_err(|e| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("declaration over {} refused: {}", target.display(), e.0),
        )
        .with_target(target.display().to_string())
    })?;
    let rendered = declaration.render();
    let sha256 = fathom_intake::sha256::sha256_hex(rendered.as_bytes());
    let out = match optional_str(args, "out") {
        Some(out) => {
            let out_path = Path::new(out);
            let parent = out_path.parent().filter(|p| !p.as_os_str().is_empty());
            let dir = match parent {
                Some(parent) => paths::validate_output_dir(config, parent)?,
                None => target.clone(),
            };
            let file_name = out_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| format!("{sha256}.txt"));
            dir.join(file_name)
        }
        None => config
            .state_dir
            .join("intake")
            .join("declarations")
            .join(format!("{sha256}.txt")),
    };
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            FathomError::new(
                ErrorCode::ArtifactOperationFailed,
                format!(
                    "cannot create declaration directory {}: {e}",
                    parent.display()
                ),
            )
        })?;
    }
    std::fs::write(&out, &rendered).map_err(|e| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("cannot write declaration {}: {e}", out.display()),
        )
    })?;
    Ok(json!({
        "declaration": out.display().to_string(),
        "items": declaration.items.len(),
        "sha256": sha256,
        "target": target.display().to_string(),
        "tool": "intake_declare",
    }))
}

fn intake_verify_declaration(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let (declaration, base_dir, path) = load_declaration(config, args)?;
    let record = verify_declaration(&declaration, &base_dir);
    Ok(json!({
        "declaration": path.display().to_string(),
        "record": to_value(&record),
        "tool": "intake_verify_declaration",
    }))
}

fn intake_preflight(_: &Registry, config: &Config, _: &Value) -> Result<Value, FathomError> {
    let intake = intake_config(config)?;
    match Sandbox::preflight(&intake) {
        Ok(sandbox) => Ok(json!({
            "closure_path": sandbox.closure_path().display().to_string(),
            "preflight": "ok",
            "tool": "intake_preflight",
        })),
        Err(envelope) => Ok(json!({
            "preflight": "refused",
            "refusal": to_value(&envelope.to_json()),
            "tool": "intake_preflight",
        })),
    }
}

/// How much of a run record one call projects: the summary is
/// the default; `complete` adds the full record (the SPEC §4.1.8
/// projection terms, as on the core spine).
#[derive(Clone, Copy, Eq, PartialEq)]
enum Detail {
    Complete,
    Summary,
}

fn parse_detail(args: &Value) -> Result<Detail, FathomError> {
    match args.get("detail") {
        None => Ok(Detail::Summary),
        Some(Value::String(value)) if value == "summary" => Ok(Detail::Summary),
        Some(Value::String(value)) if value == "complete" => Ok(Detail::Complete),
        Some(_) => Err(FathomError::new(
            ErrorCode::InvalidRequest,
            "detail must be 'summary' or 'complete'",
        )),
    }
}

fn intake_screen(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let detail = parse_detail(args)?;
    let (declaration, base_dir, path) = load_declaration(config, args)?;
    let intake = intake_config(config)?;
    let password_entries = match args.get("archive_password_entries") {
        None => Vec::new(),
        Some(value) => {
            let items = value.as_array().ok_or_else(|| {
                FathomError::new(
                    ErrorCode::InvalidRequest,
                    "archive_password_entries must be an array of pass entry names",
                )
            })?;
            let mut entries = Vec::with_capacity(items.len());
            for item in items {
                entries.push(
                    item.as_str()
                        .ok_or_else(|| {
                            FathomError::new(
                                ErrorCode::InvalidRequest,
                                "archive_password_entries must be an array of pass entry names",
                            )
                        })?
                        .to_string(),
                );
            }
            entries
        }
    };
    match screen_run(&intake, &declaration, &base_dir, &password_entries) {
        Ok(outcome) => {
            let mut result = json!({
                "declaration": path.display().to_string(),
                "exit_code": outcome.exit_code,
                "run_dir": outcome.run_dir.display().to_string(),
                "tool": "intake_screen",
            });
            match detail {
                Detail::Complete => {
                    result["record"] = to_value(&outcome.record);
                }
                Detail::Summary => {
                    if let Some(stat) = outcome.record.get("stat_card") {
                        result["stat_card"] = to_value(stat);
                    }
                    let mut items = Vec::new();
                    if let Some(IntakeJson::Array(records)) = outcome.record.get("items") {
                        for item in records {
                            let mut entry = json!({
                                "outcome": item.get("outcome").and_then(IntakeJson::as_str),
                                "path": item.get("path").and_then(IntakeJson::as_str),
                            });
                            if let Some(verdict) = item.get("verdict") {
                                entry["verdict"] =
                                    to_value(verdict.get("code").unwrap_or(&IntakeJson::Null));
                            }
                            if let Some(refusal) = item.get("refusal") {
                                entry["refusal"] = to_value(refusal);
                            }
                            items.push(entry);
                        }
                    }
                    result["items"] = Value::Array(items);
                }
            }
            Ok(result)
        }
        Err(envelope) => Ok(json!({
            "declaration": path.display().to_string(),
            "outcome": "run_refused",
            "refusal": to_value(&envelope.to_json()),
            "tool": "intake_screen",
        })),
    }
}

/// The translation cue verb: compose fathom-native's engine
/// fingerprint over the placed tree with fathom-intake's cue
/// gate + emission (the two crates this module already
/// composes). Gate refusals return as CUE_* evidence
/// envelopes under `refusal`, on the sibling tools' idiom —
/// a refused cue is an outcome, not a transport error.
fn intake_cue_translation(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let slug = optional_str(args, "slug").map(|s| s.to_string());
    let manifest_line = match args.get("manifest_line") {
        None => None,
        Some(value) => Some(value.as_u64().ok_or_else(|| {
            FathomError::new(
                ErrorCode::InvalidRequest,
                "manifest_line must be a positive integer",
            )
        })?),
    };
    if slug.is_none() && manifest_line.is_none() {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            "one of slug / manifest_line is required",
        ));
    }
    let mut intake = intake_config(config)?;
    if let Some(manifest) = optional_str(args, "manifest") {
        intake.cue_manifest_path = paths::validate_target(config, Path::new(manifest))?;
    }
    if let Some(spool_dir) = optional_str(args, "spool_dir") {
        intake.cue_spool_dir = paths::validate_output_dir(config, Path::new(spool_dir))?;
    }
    let selector = CueSelector {
        line: manifest_line,
        slug,
    };
    let gated = match load_gated_line(&intake, &selector) {
        Ok(gated) => gated,
        Err(envelope) => {
            return Ok(json!({
                "outcome": "refused",
                "refusal": to_value(&envelope.to_json()),
                "tool": "intake_cue_translation",
            }));
        }
    };
    let fingerprint = fathom_native::game::engine_fingerprint(&gated.game_dir);
    let engine = fathom_intake::cue::parse_json(&fingerprint.to_string()).map_err(|e| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("fingerprint projection failed: {e}"),
        )
    })?;
    let emitted_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    match emit_cue(&intake, &selector, &engine, emitted_unix) {
        Ok(receipt) => Ok(json!({
            "already_emitted": receipt.already_emitted,
            "cue": to_value(&receipt.payload),
            "cue_id": receipt.cue_id,
            "outcome": if receipt.already_emitted { "already_emitted" } else { "emitted" },
            "path": receipt.path.display().to_string(),
            "tool": "intake_cue_translation",
        })),
        Err(envelope) => Ok(json!({
            "outcome": "refused",
            "refusal": to_value(&envelope.to_json()),
            "tool": "intake_cue_translation",
        })),
    }
}
