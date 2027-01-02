//! Source MDL decompile wrap (Crowbar programme Phase 1,
//! Lane B, reconciled onto the clean-room census at the
//! 2026-12-04 canonical landing): the `decompile_mdl_model`
//! tool wraps the pinned Crowbar X decompiler behind the
//! server, as the validation/oracle path for the clean-room
//! native build (`source` / `source_decompile`).
//!
//! The engine path is operator configuration
//! (`source_engine`), never a per-call argument; an
//! unconfigured engine is an unavailable backend, never a
//! faked result. Invocations are bounded by
//! `fathom_core::process` (own process group, capped output,
//! timeout kill), and the engine's outputs are censused here
//! and cross-checked against the clean-room MDL census
//! (`parse_mdl`) before anything is deposited.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{
    Confidence, Evidence, Finding, sha256_hex, subject_for_file_with_bound,
};
use fathom_core::limits::{
    MDL_BYTES_MAX, PROCESS_OUTPUT_BYTES_MAX, SOURCE_DECOMPILE_TIMEOUT_SECS,
    SOURCE_OUTPUT_FILES_MAX, TARGET_BYTES_MAX,
};
use fathom_core::paths;
use fathom_core::process::{ProcessSpec, run as run_process};
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};

use crate::source::{mdl_version_in_scope, parse_mdl};

type Result<T> = std::result::Result<T, FathomError>;

fn mismatch(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

fn operation(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactOperationFailed, message)
}

/// Write `bytes` to `destination` atomically (temp + rename).
fn write_atomic(destination: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| mismatch(format!("cannot create output directory: {error}")))?;
    }
    let temp = destination.with_extension("partial");
    {
        let mut file = File::create(&temp)
            .map_err(|error| mismatch(format!("cannot create output file: {error}")))?;
        file.write_all(bytes)
            .map_err(|error| mismatch(format!("cannot write output file: {error}")))?;
    }
    std::fs::rename(&temp, destination)
        .map_err(|error| mismatch(format!("cannot finalise output file: {error}")))?;
    Ok(())
}

/// Whether a required companion sits beside the MDL target:
/// `vvd` names `{stem}.vvd`, `dx90_vtx` names
/// `{stem}.dx90.vtx` (the same set Lane B's census reported
/// as companions, checked here on the filesystem because the
/// clean-room census parses the MDL alone).
fn companion_present(mdl_path: &Path, label: &str) -> bool {
    let stem = mdl_path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(".mdl"))
        .unwrap_or("");
    let suffix = match label {
        "vvd" => ".vvd",
        "dx90_vtx" => ".dx90.vtx",
        _ => return false,
    };
    mdl_path.with_file_name(format!("{stem}{suffix}")).exists()
}
// ------------------------------------------------------------------
// Decompile: the Crowbar X wrap. The engine is a pinned
// external binary (operator-configured path, hashed into the
// evidence on every run); its outputs are censused by this
// module's own code and cross-checked against the MDL census
// before anything is deposited.

struct OutputFile {
    bytes: u64,
    kind: String,
    rel: PathBuf,
    sha256: String,
}

fn census_output_tree(root: &Path) -> Result<Vec<OutputFile>> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .map_err(|error| operation(format!("cannot list engine output: {error}")))?;
        for entry in entries {
            let entry =
                entry.map_err(|error| operation(format!("cannot read engine output: {error}")))?;
            let path = entry.path();
            let kind = entry
                .file_type()
                .map_err(|error| operation(format!("cannot stat engine output: {error}")))?;
            if kind.is_dir() {
                stack.push(path);
            } else if kind.is_file() {
                let bytes = std::fs::read(&path).map_err(|error| {
                    operation(format!("cannot read engine output file: {error}"))
                })?;
                let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
                let extension = path
                    .extension()
                    .map(|e| e.to_string_lossy().to_ascii_lowercase())
                    .unwrap_or_default();
                files.push(OutputFile {
                    bytes: bytes.len() as u64,
                    kind: extension,
                    rel,
                    sha256: sha256_hex(&bytes),
                });
                if files.len() > SOURCE_OUTPUT_FILES_MAX {
                    return Err(operation(format!(
                        "engine produced more than {SOURCE_OUTPUT_FILES_MAX} files; refusing the set"
                    )));
                }
            }
        }
    }
    files.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(files)
}

struct QcInfo {
    body_count: usize,
    modelname: Option<String>,
    sequence_count: usize,
}

fn parse_qc(text: &str) -> QcInfo {
    let mut info = QcInfo {
        body_count: 0,
        modelname: None,
        sequence_count: 0,
    };
    for line in text.lines() {
        let line = line.trim();
        let token = line.split_whitespace().next().unwrap_or("");
        match token {
            "$modelname" => {
                if let (Some(start), Some(end)) = (line.find('"'), line.rfind('"'))
                    && end > start
                {
                    info.modelname = Some(line[start + 1..end].to_string());
                }
            }
            "$sequence" => info.sequence_count += 1,
            "$body" | "$bodygroup" => info.body_count += 1,
            _ => {}
        }
    }
    info
}

/// Bone count from an SMD `nodes` section, if present.
fn smd_node_count(text: &str) -> Option<usize> {
    let mut in_nodes = false;
    let mut count = 0_usize;
    for line in text.lines() {
        let line = line.trim();
        if !in_nodes {
            if line == "nodes" {
                in_nodes = true;
            }
            continue;
        }
        if line == "end" {
            return Some(count);
        }
        if !line.is_empty() {
            count += 1;
        }
    }
    None
}

pub fn decompile_mdl_model(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_arg = require_str(args, "output_dir")?;
    let output_dir = paths::validate_output_dir(config, Path::new(output_arg))?;
    let extension = path
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if extension != "mdl" {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            format!("mdl decompile supports .mdl targets; got .{extension}"),
        ));
    }
    let subject = subject_for_file_with_bound(&path, MDL_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let mut evidence = Evidence::new("decompile_mdl_model", "source");
    evidence.subject = Some(subject);
    let data =
        std::fs::read(&path).map_err(|error| mismatch(format!("cannot read mdl file: {error}")))?;
    let mdl = parse_mdl(&data)?;
    if !mdl_version_in_scope(mdl.version) {
        return Err(mismatch(format!(
            "mdl version {} is outside the supported census slice; decompile requires a full census first",
            mdl.version
        )));
    }
    let missing_required: Vec<&str> = ["vvd", "dx90_vtx"]
        .iter()
        .filter(|label| !companion_present(&path, label))
        .copied()
        .collect();
    if !missing_required.is_empty() {
        return Err(mismatch(format!(
            "incomplete model set: missing companion(s) {}; the engine is not run on an incomplete set",
            missing_required.join(", ")
        )));
    }
    let engine = config.source_engine.clone().ok_or_else(|| {
        FathomError::new(
            ErrorCode::ConfigurationInvalid,
            "source_engine is not configured; the Crowbar X decompile backend is unavailable",
        )
    })?;
    let engine_subject = subject_for_file_with_bound(&engine, TARGET_BYTES_MAX)?;
    let engine_sha256 = engine_subject.sha256.clone();
    std::fs::create_dir_all(&output_dir)
        .map_err(|error| operation(format!("cannot create output directory: {error}")))?;
    let staging = output_dir.join(format!(".crowbar-staging-{}", std::process::id()));
    if staging.exists() {
        std::fs::remove_dir_all(&staging)
            .map_err(|error| operation(format!("cannot clear staging directory: {error}")))?;
    }
    std::fs::create_dir_all(&staging)
        .map_err(|error| operation(format!("cannot create staging directory: {error}")))?;
    let mut staging_arg = staging.display().to_string();
    staging_arg.push('/');
    let spec = ProcessSpec {
        args: vec![path.display().to_string(), staging_arg],
        cwd: Some(staging.clone()),
        env: vec![("DOTNET_ROLL_FORWARD".to_string(), "LatestMajor".to_string())],
        output_cap: PROCESS_OUTPUT_BYTES_MAX,
        program: engine.display().to_string(),
        timeout: Duration::from_secs(SOURCE_DECOMPILE_TIMEOUT_SECS),
    };
    let outcome = run_process(&spec);
    let outputs = census_output_tree(&staging)?;
    // Cross-checks: the server censuses what the engine made
    // and compares it against its own MDL census.
    let mut qc_info: Option<QcInfo> = None;
    let mut smd_bone_counts: Vec<usize> = Vec::new();
    let mut smd_files = 0_usize;
    for file in &outputs {
        let full = staging.join(&file.rel);
        if file.kind == "qc"
            && qc_info.is_none()
            && let Ok(text) = std::fs::read_to_string(&full)
        {
            qc_info = Some(parse_qc(&text));
        }
        if file.kind == "smd" {
            smd_files += 1;
            if let Ok(text) = std::fs::read_to_string(&full)
                && let Some(count) = smd_node_count(&text)
            {
                smd_bone_counts.push(count);
            }
        }
    }
    let (status, exit_code, timed_out, duration_ms, stderr_tail) = match &outcome {
        Ok(out) => {
            let tail = {
                let text = String::from_utf8_lossy(&out.stderr);
                let chars: Vec<char> = text.chars().collect();
                let start = chars.len().saturating_sub(512);
                chars[start..].iter().collect::<String>()
            };
            let status = if out.timed_out {
                "engine_timeout"
            } else if out.exit_code == Some(0) && !outputs.is_empty() {
                "decompiled"
            } else {
                "engine_failed"
            };
            (status, out.exit_code, out.timed_out, out.duration_ms, tail)
        }
        Err(error) => ("engine_unavailable", None, false, 0, error.message.clone()),
    };
    let bones_agree =
        (!smd_bone_counts.is_empty()).then(|| smd_bone_counts.contains(&mdl.bones.len()));
    let sequences_agree = qc_info
        .as_ref()
        .map(|qc| qc.sequence_count == mdl.seq_descs.len());
    let modelname_agree = qc_info
        .as_ref()
        .and_then(|qc| qc.modelname.as_ref().map(|m| m == &mdl.name));
    // Deposit: verified outputs land in the output directory;
    // a failed or timed-out run's outputs are kept apart under
    // an engine-failure directory, never mixed into the set.
    let deposit_root = if status == "decompiled" {
        output_dir.clone()
    } else {
        output_dir.join(format!("engine-failure-{}", std::process::id()))
    };
    let mut rows: Vec<Value> = Vec::new();
    for file in &outputs {
        let from = staging.join(&file.rel);
        let to = deposit_root.join(&file.rel);
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| operation(format!("cannot create output directory: {error}")))?;
        }
        std::fs::rename(&from, &to)
            .or_else(|_| {
                std::fs::copy(&from, &to)
                    .map(|_| std::fs::remove_file(&from))
                    .map(|_| ())
            })
            .map_err(|error| operation(format!("cannot deposit engine output: {error}")))?;
        rows.push(json!({
            "bytes": file.bytes,
            "kind": file.kind,
            "name": file.rel.display().to_string(),
            "sha256": file.sha256,
            "status": if status == "decompiled" { "decompiled" } else { "engine_output" },
        }));
    }
    let _ = std::fs::remove_dir_all(&staging);
    let manifest = json!({
        "agreement": {
            "bones": bones_agree,
            "modelname": modelname_agree,
            "sequences": sequences_agree,
        },
        "engine_sha256": engine_sha256,
        "format": "fathom-source-decompile/1",
        "model": {
            "name": mdl.name,
            "sha256": sha256,
            "version": mdl.version,
        },
        "outputs": rows,
        "qc": qc_info.as_ref().map(|qc| json!({
            "body_declarations": qc.body_count,
            "modelname": qc.modelname,
            "sequence_declarations": qc.sequence_count,
        })),
        "smd_bone_counts": smd_bone_counts,
        "smd_files": smd_files,
        "status": status,
    });
    write_atomic(
        &output_dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest)
            .unwrap_or_default()
            .as_bytes(),
    )?;
    evidence.add_finding(Finding::new(
        "mdl_decompile",
        Confidence::Observed,
        json!({
            "agreement": manifest["agreement"].clone(),
            "duration_ms": duration_ms,
            "engine": engine.display().to_string(),
            "engine_sha256": engine_sha256,
            "exit_code": exit_code,
            "format": "Valve MDL (studio)",
            "model_name": mdl.name,
            "outputs": rows.len(),
            "smd_files": smd_files,
            "status": status,
            "stderr_tail": stderr_tail,
            "timed_out": timed_out,
        }),
    ));
    evidence.add_finding(Finding::new(
        "outputs",
        Confidence::Observed,
        json!({"outputs": rows, "returned": rows.len(), "total": rows.len()}),
    ));
    if status != "decompiled" {
        evidence.add_unknown(
            "engine outcome",
            format!(
                "the engine run ended as {status}; its outputs are deposited under {} for inspection, not admitted as a decompile",
                deposit_root.display()
            ),
        );
    }
    if bones_agree == Some(false) || sequences_agree == Some(false) {
        evidence.add_unknown(
            "census disagreement",
            "the engine's output census disagrees with the server's MDL census (see agreement fields); both accountings stand for comparison".to_string(),
        );
    }
    Ok(evidence.to_value())
}
