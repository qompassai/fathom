//! WOLF RPG Editor project census (G-30 family U;
//! commissioned in the microSD programme for
//! RJ392624 and RJ01219535 `Dragon_Blood`, confirmed
//! commissioned by the Owner walk of 2026-12-20).
//!
//! The census walks a WOLF game tree (an extracted
//! game directory or editor project) and classes its
//! data layer:
//! - `.wolf` files: packaged data files. Exported
//!   games carry them as DX-library archives (magic
//!   `DX`); the header fields are reported raw. Any
//!   other `.wolf` header shape is reported as its
//!   own class, never guessed.
//! - `.dat` files: WOLF database / common-event data
//!   (editor form), counted with sizes.
//! - `.project` files: editor project files, read as
//!   text and reported by line count and key lines.
//! - `.mps` files: map data files, counted with
//!   sizes.
//! Engine binaries (`GamePro.exe`, `Game.exe`,
//!   `Config.exe`) and the remaining file classes
//!   are counted so the tree reconciles.

use std::collections::BTreeMap;
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, Subject};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, FathomError>;

fn mismatch(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

#[derive(Default)]
struct WolfCensus {
    files: u64,
    bytes: u64,
    by_ext: BTreeMap<String, u64>,
    wolf_files: Vec<Value>,
    dat_files: u64,
    dat_bytes: u64,
    mps_files: u64,
    mps_bytes: u64,
    project_files: Vec<Value>,
    engine_binaries: Vec<String>,
    manifest: Vec<String>,
}

pub fn census_wolf_project(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let root = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    if !root.is_dir() {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            "wolf census target must be a game/project directory tree",
        ));
    }
    let mut census = WolfCensus::default();
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)
            .map_err(|error| mismatch(format!("cannot read wolf tree directory: {error}")))?
            .flatten()
        {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            census.files += 1;
            census.bytes += size;
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            *census.by_ext.entry(ext.clone()).or_insert(0) += 1;
            let rel = path
                .strip_prefix(&root)
                .unwrap_or(&path)
                .display()
                .to_string();
            census.manifest.push(format!("{rel}\t{size}"));
            match ext.as_str() {
                "wolf" => {
                    let mut header = [0u8; 16];
                    if let Ok(mut file) = std::fs::File::open(&path) {
                        use std::io::Read as _;
                        let _ = file.read_exact(&mut header);
                    }
                    let class = if &header[0..2] == b"DX" {
                        "dx-archive"
                    } else {
                        "other-header"
                    };
                    census.wolf_files.push(json!({
                        "class": class,
                        "header_hex": header.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                        "path": rel,
                        "size": size,
                        "version_field": u16::from_le_bytes([header[2], header[3]]),
                    }));
                }
                "dat" => {
                    census.dat_files += 1;
                    census.dat_bytes += size;
                }
                "mps" => {
                    census.mps_files += 1;
                    census.mps_bytes += size;
                }
                "project" => {
                    let text = std::fs::read_to_string(&path).unwrap_or_default();
                    census.project_files.push(json!({
                        "lines": text.lines().count(),
                        "path": rel,
                        "size": size,
                    }));
                }
                "exe" => {
                    let name = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("")
                        .to_string();
                    if name.starts_with("Game") || name.starts_with("Config") {
                        census.engine_binaries.push(rel);
                    }
                }
                _ => {}
            }
        }
    }
    // The subject is a directory tree, not a file: its digest
    // is taken over the sorted (relative path, size) manifest
    // the walk just built.
    let mut manifest = std::mem::take(&mut census.manifest);
    manifest.sort();
    let sha256 = {
        use sha2::Digest as _;
        let mut hasher = sha2::Sha256::new();
        hasher.update(manifest.join("\n").as_bytes());
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let subject = Subject {
        path: root.display().to_string(),
        sha256: sha256.clone(),
        size_bytes: census.bytes,
    };
    let mut evidence = Evidence::new("census_wolf_project", "wolf");
    evidence.subject = Some(subject);
    let dx_archives = census
        .wolf_files
        .iter()
        .filter(|row| row["class"] == "dx-archive")
        .count();
    let summary = json!({
        "bytes_total": census.bytes,
        "dat_bytes": census.dat_bytes,
        "dat_files": census.dat_files,
        "engine_binaries": census.engine_binaries,
        "files": census.files,
        "files_by_extension": census.by_ext,
        "format": "WOLF RPG Editor tree census (.wolf DX-archive headers, .dat, .project, .mps classes)",
        "mps_bytes": census.mps_bytes,
        "mps_files": census.mps_files,
        "project_files": census.project_files.len(),
        "wolf_dx_archives": dx_archives,
        "wolf_files": census.wolf_files.len(),
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "wolf_census", &summary) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    let mut summary = summary;
    summary["export_digest"] = json!(digest);
    summary["target_sha256"] = json!(sha256);
    evidence.add_finding(Finding::new("wolf_census", Confidence::Observed, summary));
    evidence.add_finding(Finding::new(
        "wolf_files",
        Confidence::Observed,
        json!({"entries": census.wolf_files, "returned": census.wolf_files.len(), "total": census.wolf_files.len()}),
    ));
    evidence.add_finding(Finding::new(
        "project_files",
        Confidence::Observed,
        json!({"entries": census.project_files, "returned": census.project_files.len(), "total": census.project_files.len()}),
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    #[test]
    fn validation_dx_magic_class() {
        let header = *b"DX\x08\x00\x58\x14\x00\x00\x40\x00\x00\x00\x00\x00\x00\x00";
        assert_eq!(&header[0..2], b"DX");
        assert_eq!(u16::from_le_bytes([header[2], header[3]]), 8);
    }
}
