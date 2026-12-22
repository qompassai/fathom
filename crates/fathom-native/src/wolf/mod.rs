//! WOLF RPG Editor rung (GAP-1, Lanhua leg, 2026-12-22):
//! the estate capability gap of record since 2026-12-07
//! ("fathom has no 7z/WOLF rung") closes here.
//!
//! Three proven seat implementations are adopted in-tree:
//! - `uw` — unwolf 0.2.0 (MIT; Rust port of UberWolfLib),
//!   vendored with attribution (`NOTICE-unwolf.md`): DXA
//!   v5/v6/v8 archive reading, the built-in crypt-mode table,
//!   Pro archive-key derivation from the game's key file
//!   (`Data/Game.wolf`), and Pro v3.5/v1 `.dat` unprotection.
//! - `parse` — wolfparse (Lanhua GAP-2/GAP-3, estate-built):
//!   the structural `.dat` / `.project` / `.mps` / `Game.wolf`
//!   parsers, verified byte-exact against the Lanhua corpus
//!   (409/409 files at 100% input consumption).
//! - `save` — wolfsave (Lanhua GAP-4, estate-built): the WOLF
//!   Pro system-save de-obfuscation and section map, proven by
//!   byte-identical round-trip on the title's `SystemData.sav`.
//!
//! Tools (provider `wolf`, games pack):
//! - `census_wolf_project` (read) — tree census; the G-30
//!   family U rung, landed here from its branch of record.
//! - `inspect_wolf_archive` (read) — DXA census: format,
//!   crypt mode, per-entry names/sizes/offsets. The mode is
//!   proven, not assumed: an archive is only believed under a
//!   mode whose parse succeeds *and* whose smallest entry
//!   decodes (the upstream mode-detection discipline).
//! - `extract_wolf_archive` (observe) — extraction with a
//!   per-entry manifest; every written file is verified
//!   against its declared size and hashed (SHA-256) in the
//!   manifest; entry paths are confined to the output dir.
//! - `unprotect_wolf_data` (observe) — Pro protection removal
//!   over a *copy* of a BasicData tree in the output dir;
//!   the target tree is never written.
//! - `parse_wolf_data` (read) — one wolfparse structural
//!   parse (`.dat`, `.project`, `.mps`, `Game.wolf`) with
//!   headline counts; the full parse JSON is written when
//!   `output_dir` is named.
//! - `parse_wolf_save` (read) — wolfsave decode + section
//!   map with the round-trip byte-identity check carried in
//!   the result.
//!
//! Honesty contract: key material is never emitted — a
//! derived Pro key is reported by its SHA-256 and length
//! only, following the `decrypt_xor_unityfs_set` precedent.

pub mod parse;
pub mod save;
pub mod uw;

mod census;
pub use census::census_wolf_project;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::{GAME_EXTRACT_BYTES_MAX, ZIP_TARGET_BYTES_MAX};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};

use uw::dxa::{Archive, DxaFormat, OpenParams};
use uw::modes::{CryptMode, default_modes};

type Result<T> = std::result::Result<T, FathomError>;

/// Census rows are carried in full up to this many entries
/// (the Lanhua corpus maximum is 1,293 per archive).
const ENTRY_ROWS_MAX: usize = 50_000;
/// An entry larger than this is not decoded as a mode proof
/// during census; the parse alone then carries the mode.
const MODE_PROOF_BYTES_MAX: u64 = 33_554_432;

fn mismatch(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message.into())
}

fn unsupported(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::UnsupportedTarget, message.into())
}

fn unavailable(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::TargetUnavailable, message.into())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The DXA header's crypt version (`Flags >> 16` for v8;
/// read exactly as the upstream session driver reads it).
fn crypt_version(path: &Path) -> u16 {
    use std::io::Read as _;
    let mut h = [0_u8; 48];
    let Ok(mut file) = std::fs::File::open(path) else {
        return 0;
    };
    if file.read_exact(&mut h).is_err() {
        return 0;
    }
    if u16::from_le_bytes([h[0], h[1]]) != uw::dxa::DXA_MAGIC {
        return 0;
    }
    u16::from_le_bytes([h[46], h[47]])
}

/// Candidate key files for a game whose archive sits at
/// `archive`: the archive's own directory (archives inside
/// `Data/`), its `Data/` subdirectory (archives at the game
/// root), and the parent's `Data/` (archives one level deep).
fn key_file_candidates(archive: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(parent) = archive.parent() {
        dirs.push(parent.to_path_buf());
        dirs.push(parent.join("Data"));
        if let Some(grand) = parent.parent() {
            dirs.push(grand.join("Data"));
        }
    }
    let mut found: Vec<PathBuf> = Vec::new();
    for dir in dirs {
        if let Some(file) = uw::pro::find_key_file(&dir)
            && !found.contains(&file) {
                found.push(file);
            }
    }
    found
}

/// Build the mode candidate list for an archive: the Pro
/// mode derived from the key file (when one is found) and
/// the built-in mode table, ordered the way the upstream
/// session driver orders them — a header crypt version of
/// 1000+ (or 0xC8) admits only the derived Pro mode; a
/// nonzero version admits the matching table modes first;
/// version 0 tries the whole table, then the Pro mode.
fn candidate_modes(
    archive: &Path,
    explicit_key_file: Option<&Path>,
) -> Result<(Vec<CryptMode>, Option<Value>)> {
    let cv = crypt_version(archive);
    let key_files: Vec<PathBuf> = match explicit_key_file {
        Some(file) => vec![file.to_path_buf()],
        None => key_file_candidates(archive),
    };
    let mut pro_mode: Option<CryptMode> = None;
    let mut pro_report: Option<Value> = None;
    for key_file in &key_files {
        let bytes = std::fs::read(key_file)
            .map_err(|error| unavailable(format!("cannot read key file: {error}")))?;
        if let Ok(key) = uw::pro::dx_arc_key(&bytes) {
            pro_report = Some(json!({
                "crypt_version": key.crypt_version,
                "key_file": key_file.display().to_string(),
                "key_len": key.key.len(),
                "key_sha256": sha256_hex(&key.key),
            }));
            pro_mode = Some(CryptMode {
                name: "UNKNOWN_PRO (derived)".to_string(),
                crypt_version: key.crypt_version,
                format: DxaFormat::V8,
                key: key.key,
            });
            break;
        }
    }
    let table = default_modes();
    let mut modes: Vec<CryptMode> = Vec::new();
    if cv >= 1000 || cv == 0xC8 {
        if let Some(mode) = pro_mode {
            modes.push(mode);
        }
        return Ok((modes, pro_report));
    }
    if cv != 0 {
        modes.extend(table.iter().filter(|m| m.crypt_version == cv).cloned());
        modes.extend(table.iter().filter(|m| m.crypt_version != cv).cloned());
    } else {
        modes.extend(table.iter().cloned());
    }
    if let Some(mode) = pro_mode {
        modes.push(mode);
    }
    Ok((modes, pro_report))
}

/// Open an archive under the first mode that proves itself:
/// the parse must succeed and, when a small enough entry
/// exists, that entry must decode. This mirrors the
/// upstream driver's "first mode that decodes the whole
/// archive wins", bounded to a census-appropriate proof.
fn open_proven(path: &Path, modes: &[CryptMode]) -> Result<(Archive, CryptMode)> {
    let mut last_error: Option<String> = None;
    for mode in modes {
        match Archive::open(
            path,
            &OpenParams {
                format: mode.format,
                key: &mode.key,
            },
        ) {
            Ok(archive) => {
                let proof_entry = archive
                    .entries
                    .iter()
                    .filter_map(|e| e.data.as_ref().map(|d| (e, d)))
                    .filter(|(_, d)| d.size > 0 && d.size <= MODE_PROOF_BYTES_MAX)
                    .min_by_key(|(_, d)| d.size);
                match proof_entry {
                    Some((_, data)) => match archive.read_file(data) {
                        Ok(_) => return Ok((archive, mode.clone())),
                        Err(error) => last_error = Some(error.to_string()),
                    },
                    None => return Ok((archive, mode.clone())),
                }
            }
            Err(error) => last_error = Some(error.to_string()),
        }
    }
    Err(unsupported(format!(
        "no WOLF decryption mode matches this archive{}",
        last_error
            .map(|e| format!(" (last rejection: {e})"))
            .unwrap_or_default()
    )))
}

fn format_name(format: DxaFormat) -> &'static str {
    match format {
        DxaFormat::V5 => "dxa_v5",
        DxaFormat::V6 => "dxa_v6",
        DxaFormat::V8 => "dxa_v8",
    }
}

fn resolve_archive(
    config: &Config,
    args: &Value,
) -> Result<(PathBuf, Vec<CryptMode>, Option<Value>)> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let explicit = match args.get("key_file").and_then(Value::as_str) {
        Some(file) => Some(paths::validate_target(config, Path::new(file))?),
        None => None,
    };
    let (modes, pro_report) = candidate_modes(&path, explicit.as_deref())?;
    if modes.is_empty() {
        return Err(unsupported(
            "this archive declares a Pro crypt version but no Pro key file was found beside it; name the key file with the key_file argument",
        ));
    }
    Ok((path, modes, pro_report))
}

/// DXA archive census: format, crypt mode, and the entry
/// table (names, declared sizes, data offsets, per-file
/// keys present) — the container's declared facts after a
/// proven-mode parse. Declared sizes are verified at
/// extraction, and the census record says so.
pub fn inspect_wolf_archive(_: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let (path, modes, pro_report) = resolve_archive(config, args)?;
    let subject = subject_for_file_with_bound(&path, ZIP_TARGET_BYTES_MAX)?;
    let subject_sha256 = subject.sha256.clone();
    let (archive, mode) = open_proven(&path, &modes)?;
    let file_count = archive.entries.iter().filter(|e| e.data.is_some()).count();
    let total_declared: u64 = archive
        .entries
        .iter()
        .filter_map(|e| e.data.as_ref().map(|d| d.size))
        .sum();
    let rows: Vec<Value> = archive
        .entries
        .iter()
        .take(ENTRY_ROWS_MAX)
        .map(|entry| {
            json!({
                "directory": entry.data.is_none(),
                "name": entry.path.display().to_string(),
                "offset": entry.data.as_ref().map(|d| d.offset),
                "per_file_key": entry.data.as_ref().is_some_and(|d| d.key.is_some()),
                "press_bytes": entry.data.as_ref().and_then(|d| d.press_size),
                "uncompressed_bytes": entry.data.as_ref().map(|d| d.size),
            })
        })
        .collect();
    let record = json!({
        "content_anchor": "per-entry declared sizes and offsets from the proven-mode parse; content is verified at extraction (extract_wolf_archive)",
        "crypt_mode": mode.name,
        "crypt_version": archive.crypt_version,
        "directories": archive.entries.len() - file_count,
        "entries": archive.entries.len(),
        "files": file_count,
        "format": format_name(archive.format),
        "pro_key": pro_report,
        "total_uncompressed_bytes": total_declared,
    });
    let document = json!({
        "wolf_archive": record.clone(),
        "wolf_entries": rows,
        "wolf_entries_total": archive.entries.len(),
        "wolf_entries_truncated": archive.entries.len() > ENTRY_ROWS_MAX,
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &subject_sha256, "wolf_archive_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    let mut facts = record;
    facts["export_digest"] = json!(digest);
    facts["target_sha256"] = json!(subject_sha256);
    let mut evidence = Evidence::new("inspect_wolf_archive", "wolf");
    evidence.subject = Some(subject);
    evidence.add_finding(Finding::new("wolf_archive", Confidence::Observed, facts));
    evidence.add_finding(Finding::new(
        "wolf_entries",
        Confidence::Observed,
        json!({
            "entries": document["wolf_entries"],
            "returned": document["wolf_entries"].as_array().map_or(0, Vec::len),
            "total": archive.entries.len(),
        }),
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!("census retention failed ({note}); the census facts stand, but no proof can bind this run"),
        );
    }
    Ok(evidence.to_value())
}

/// Extract one DXA archive's files into an output directory
/// with a manifest. Decoding goes through the proven mode
/// (see `inspect_wolf_archive`); every written file is
/// verified against its declared size before landing and
/// hashed (SHA-256) in the manifest. Entry paths are
/// confined to the output directory; the anti-extraction
/// prefix the upstream tool strips is NOT stripped here —
/// fathom extraction is byte-faithful, and the manifest
/// names any entry that carries the prefix.
pub fn extract_wolf_archive(_: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let (path, modes, pro_report) = resolve_archive(config, args)?;
    let output_dir =
        paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let subject = subject_for_file_with_bound(&path, ZIP_TARGET_BYTES_MAX)?;
    let subject_sha256 = subject.sha256.clone();
    let (archive, mode) = open_proven(&path, &modes)?;
    let mut rows: Vec<Value> = Vec::new();
    let mut bytes_written: u64 = 0;
    let mut budget: u64 = 0;
    for entry in &archive.entries {
        let name = entry.path.display().to_string();
        let Some(data) = &entry.data else {
            rows.push(json!({"name": name, "status": "directory"}));
            continue;
        };
        // Confinement: the archive parser validates entry
        // paths, and the join is re-checked here so a path
        // can never escape the output directory.
        let target = output_dir.join(&entry.path);
        if !target.starts_with(&output_dir) {
            rows.push(json!({"name": name, "status": "refused_path_escape"}));
            continue;
        }
        budget = budget.saturating_add(data.size);
        if budget > GAME_EXTRACT_BYTES_MAX {
            rows.push(json!({"name": name, "status": "skipped_budget"}));
            continue;
        }
        match archive.read_file(data) {
            Ok(bytes) => {
                if bytes.len() as u64 != data.size {
                    rows.push(json!({
                        "name": name,
                        "status": "refused_size_mismatch",
                        "declared_bytes": data.size,
                        "decoded_bytes": bytes.len(),
                    }));
                    continue;
                }
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent).map_err(|error| {
                        unavailable(format!("cannot create output directory: {error}"))
                    })?;
                }
                std::fs::write(&target, &bytes).map_err(|error| {
                    unavailable(format!("cannot write extracted file: {error}"))
                })?;
                bytes_written += bytes.len() as u64;
                rows.push(json!({
                    "bytes": bytes.len(),
                    "name": name,
                    "sha256": sha256_hex(&bytes),
                    "status": "extracted",
                }));
            }
            Err(error) => {
                rows.push(json!({
                    "name": name,
                    "status": "refused_decode",
                    "reason": error.to_string(),
                }));
            }
        }
    }
    let count_status = |status: &str| rows.iter().filter(|r| r["status"] == status).count();
    let manifest = json!({
        "container": path.file_name().map(|name| name.to_string_lossy().into_owned()),
        "crypt_mode": mode.name,
        "crypt_version": archive.crypt_version,
        "entries": rows,
        "format": "fathom-wolf-manifest/1",
        "notes": [
            "every written file is verified against its declared size before landing and hashed in the manifest",
            "extraction is byte-faithful: the anti-extraction prefix some titles prepend to data files is preserved, never stripped",
        ],
        "pro_key": pro_report,
        "target": path.display().to_string(),
        "target_sha256": subject_sha256,
        "tool": "extract_wolf_archive",
        "totals": {
            "bytes_written": bytes_written,
            "directories": count_status("directory"),
            "extracted": count_status("extracted"),
            "refused": rows.iter().filter(|r| r["status"].as_str().is_some_and(|s| s.starts_with("refused"))).count(),
            "skipped_budget": count_status("skipped_budget"),
        },
    });
    let mut evidence = Evidence::new("extract_wolf_archive", "wolf");
    evidence.subject = Some(subject);
    evidence.add_finding(Finding::new(
        "wolf_extract_manifest",
        Confidence::Observed,
        manifest,
    ));
    Ok(evidence.to_value())
}

/// Remove the WOLF RPG Pro protection from a BasicData
/// tree: the tree named by `target` is copied into
/// `output_dir` first and the upstream unprotection
/// (v3.5 in-place scheme over the copy, originals of the
/// copy kept under its `backup/`; v1 copies under
/// `unprotected/`) runs there. The target tree is never
/// written. The protection generation is read from the
/// tree's Game.dat exactly as upstream detects it.
pub fn unprotect_wolf_data(_: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_dir =
        paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    if !target.is_dir() {
        return Err(unsupported(
            "unprotect target must be a BasicData directory tree",
        ));
    }
    let game_dat_path = uw::fsutil::find_ci(&target, "Game.dat")
        .ok_or_else(|| unsupported("no Game.dat in the target tree; not a BasicData tree"))?;
    let game_dat = std::fs::read(&game_dat_path)
        .map_err(|error| unavailable(format!("cannot read Game.dat: {error}")))?;
    if uw::protkey::is_unprotected(&game_dat) {
        return Err(unsupported(
            "the target tree is not Pro-protected (Game.dat reads as unprotected)",
        ));
    }
    let version = uw::protkey::detect_version(&game_dat);
    // Copy the whole tree into the output dir; unprotection
    // mutates only the copy.
    copy_tree(&target, &output_dir)?;
    let reports = match version {
        uw::protkey::ProVersion::V35 => uw::unprotect::unprotect_v35(&output_dir),
        uw::protkey::ProVersion::V1 => {
            let out = output_dir.join("unprotected");
            uw::unprotect::unprotect_v1(&output_dir, &out)
        }
        other => {
            return Err(unsupported(format!(
                "Pro protection generation {other:?} is not supported by the upstream unprotection (v3.5 and v1 are)"
            )));
        }
    }
    .map_err(|error| mismatch(format!("unprotection failed: {error}")))?;
    let rows: Vec<Value> = reports
        .iter()
        .map(|report| {
            json!({
                "name": report.name,
                "status": match &report.status {
                    uw::unprotect::FileStatus::Done => "unprotected",
                    uw::unprotect::FileStatus::NotProtected => "not_protected",
                    uw::unprotect::FileStatus::Failed(error) => {
                        return json!({
                            "name": report.name,
                            "status": "failed",
                            "reason": error.to_string(),
                        });
                    }
                },
            })
        })
        .collect();
    let mut evidence = Evidence::new("unprotect_wolf_data", "wolf");
    evidence.add_finding(Finding::new(
        "wolf_unprotect",
        Confidence::Observed,
        json!({
            "files": rows,
            "output_dir": output_dir.display().to_string(),
            "protection": format!("{version:?}"),
            "target": target.display().to_string(),
            "target_written": false,
        }),
    ));
    Ok(evidence.to_value())
}

fn copy_tree(source: &Path, dest: &Path) -> Result<()> {
    std::fs::create_dir_all(dest)
        .map_err(|error| unavailable(format!("cannot create output directory: {error}")))?;
    let entries = std::fs::read_dir(source)
        .map_err(|error| unavailable(format!("cannot read target tree: {error}")))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let out = dest.join(&name);
        let kind = entry
            .file_type()
            .map_err(|error| unavailable(format!("cannot stat target tree entry: {error}")))?;
        if kind.is_dir() {
            copy_tree(&path, &out)?;
        } else if kind.is_file() {
            std::fs::copy(&path, &out)
                .map_err(|error| unavailable(format!("cannot copy target file: {error}")))?;
        }
    }
    Ok(())
}

/// Structural parse of one WOLF data file (wolfparse):
/// `.project` schemas, `.dat` databases / CommonEvent /
/// Game.dat / MapTree / TileSetData, `.mps` maps, and the
/// `Game.wolf` Pro key file. A `.dat` database is decoded
/// against every sibling `.project` in its directory. The
/// result carries the format tag, the embedded-string
/// statistics, and headline structure counts; naming
/// `output_dir` also writes the full parse JSON there.
pub fn parse_wolf_data(_: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, ZIP_TARGET_BYTES_MAX)?;
    let subject_sha256 = subject.sha256.clone();
    let bytes = std::fs::read(&path)
        .map_err(|error| unavailable(format!("cannot read target: {error}")))?;
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    // Sibling projects for database decoding.
    let mut projects: Vec<(String, parse::project::Project)> = Vec::new();
    if name.ends_with(".dat")
        && let Some(dir) = path.parent()
            && let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let entry_path = entry.path();
                    let entry_name = entry.file_name().to_string_lossy().into_owned();
                    if entry_name.ends_with(".project") {
                        let enc = if entry_name.starts_with("SysDataBaseBasic") {
                            parse::TextEncoding::ShiftJis
                        } else {
                            parse::TextEncoding::Utf8
                        };
                        if let Ok(project_bytes) = std::fs::read(&entry_path)
                            && let Ok((project, _)) =
                                parse::project::parse_project(&project_bytes, enc)
                            {
                                projects.push((entry_name, project));
                            }
                    }
                }
            }
    let (format, value, stats) = parse_named(&name, &bytes, &projects)
        .map_err(|error| mismatch(format!("wolfparse refused {name}: {error}")))?;
    let mut document = value;
    if let Some(dir) = args.get("output_dir").and_then(Value::as_str) {
        let output_dir = paths::validate_output_dir(config, Path::new(dir))?;
        std::fs::create_dir_all(&output_dir)
            .map_err(|error| unavailable(format!("cannot create output directory: {error}")))?;
        let out_path = output_dir.join(format!("{name}.json"));
        let text = serde_json::to_string(&document)
            .map_err(|error| mismatch(format!("cannot serialise parse: {error}")))?;
        std::fs::write(&out_path, text)
            .map_err(|error| unavailable(format!("cannot write parse JSON: {error}")))?;
        document["written_to"] = json!(out_path.display().to_string());
    }
    let mut evidence = Evidence::new("parse_wolf_data", "wolf");
    evidence.subject = Some(subject);
    let _ = subject_sha256;
    evidence.add_finding(Finding::new(
        "wolf_data_parse",
        Confidence::Observed,
        json!({
            "format": format,
            "headline": headline(&format, &document["data"]),
            "source_len": bytes.len(),
            "stats": {
                "cjk_chars": stats.cjk_chars,
                "string_chars": stats.string_chars,
                "strings": stats.strings,
            },
        }),
    ));
    if args.get("output_dir").and_then(Value::as_str).is_some() {
        evidence.add_finding(Finding::new(
            "wolf_data_document",
            Confidence::Observed,
            document,
        ));
    }
    Ok(evidence.to_value())
}

/// The per-format headline counts a parse summary carries
/// (the full structure is the written JSON document).
fn headline(format: &str, data: &Value) -> Value {
    let count =
        |value: &Value, key: &str| value.get(key).and_then(Value::as_array).map_or(0, Vec::len);
    match format {
        "database" => {
            let types = data
                .get("types")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let records: usize = types.iter().map(|t| count(t, "records")).sum();
            json!({"records": records, "types": types.len()})
        }
        "project" => json!({"types": count(data, "types")}),
        "common_events" => {
            let events = data
                .get("events")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let commands: usize = events.iter().map(|e| count(e, "commands")).sum();
            json!({"commands": commands, "events": events.len()})
        }
        "map" => {
            let events = data
                .get("events")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let pages: usize = events.iter().map(|e| count(e, "pages")).sum();
            json!({
                "events": events.len(),
                "height": data.get("height"),
                "pages": pages,
                "tileset_id": data.get("tileset_id"),
                "width": data.get("width"),
            })
        }
        "map_tree" => json!({"nodes": count(data, "nodes")}),
        "tileset_data" => {
            let tilesets = data
                .get("tilesets")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let tiles: usize = tilesets.iter().map(|t| count(t, "tile_settings")).sum();
            json!({"tiles": tiles, "tilesets": tilesets.len()})
        }
        "game_dat" => json!({
            "pro_tail_bytes": data.get("pro_tail").and_then(|t| t.get("len")),
            "title": data.get("title"),
        }),
        "game_wolf" => json!({
            "crypt_version": data.get("crypt_version"),
            "key_len": data.get("derived_key_len"),
            "key_sha256": data.get("derived_key_sha256"),
            "route": data.get("route"),
            "stride": data.get("stride"),
        }),
        _ => json!({}),
    }
}

/// Parse one file by name, following the wolfparse CLI's
/// dispatch (the GAP-2 record's schema). Returns the
/// format tag, the envelope JSON, and the string stats.
fn parse_named(
    name: &str,
    bytes: &[u8],
    projects: &[(String, parse::project::Project)],
) -> std::result::Result<(String, Value, parse::StringStats), parse::ParseError> {
    use parse::TextEncoding;
    let enc = if name.starts_with("SysDataBaseBasic") {
        TextEncoding::ShiftJis
    } else {
        TextEncoding::Utf8
    };
    macro_rules! wrap {
        ($tag:literal, $res:expr) => {{
            let (data, stats) = $res?;
            let value = json!({
                "data": serde_json::to_value(&data).unwrap_or(Value::Null),
                "format": $tag,
                "source_file": name,
                "source_len": bytes.len(),
                "stats": serde_json::to_value(&stats).unwrap_or(Value::Null),
            });
            return Ok(($tag.to_string(), value, stats));
        }};
    }
    if name.ends_with(".project") {
        wrap!("project", parse::project::parse_project(bytes, enc));
    } else if name.ends_with(".mps") {
        wrap!("map", parse::map::parse_map(bytes));
    } else if name == "CommonEvent.dat" {
        wrap!(
            "common_events",
            parse::common_event::parse_common_events(bytes)
        );
    } else if name == "Game.dat" {
        wrap!("game_dat", parse::game_dat::parse_game_dat(bytes));
    } else if name == "Game.wolf" {
        let game_wolf = parse::game_wolf::parse_game_wolf(bytes)?;
        let stats = parse::StringStats::default();
        // Key material is never emitted by a fathom tool: the
        // derived archive key and the pool AES key/IV are
        // carried by SHA-256 only (the seat parser's JSON
        // carries them in the clear; this surface does not).
        let mut data = serde_json::to_value(&game_wolf).unwrap_or(Value::Null);
        for field in ["derived_key_hex", "aes_key_hex", "aes_iv_hex"] {
            if let Some(hex) = data.get(field).and_then(Value::as_str).map(str::to_string) {
                let raw: Vec<u8> = (0..hex.len())
                    .step_by(2)
                    .filter_map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
                    .collect();
                let digest = sha256_hex(&raw);
                data[format!("{}_sha256", field.trim_end_matches("_hex"))] = json!(digest);
                if let Some(object) = data.as_object_mut() {
                    object.remove(field);
                }
            }
        }
        let value = json!({
            "data": data,
            "format": "game_wolf",
            "source_file": name,
            "source_len": bytes.len(),
            "stats": serde_json::to_value(stats).unwrap_or(Value::Null),
        });
        return Ok(("game_wolf".to_string(), value, stats));
    } else if name == "MapTree.dat" {
        wrap!("map_tree", parse::map_tree::parse_map_tree(bytes));
    } else if name == "MapTreeOpenStatus.dat" {
        wrap!(
            "map_tree_open_status",
            parse::map_tree::parse_map_tree_open_status(bytes)
        );
    } else if name == "TileSetData.dat" {
        wrap!("tileset_data", parse::tileset::parse_tileset_data(bytes));
    } else if name.ends_with(".dat") {
        let want = name.replace(".dat", ".project");
        let empty = parse::project::Project {
            layout: parse::project::ProjectLayout::Pro,
            types: Vec::new(),
        };
        let project = projects
            .iter()
            .find(|(n, _)| *n == want)
            .map(|(_, p)| p)
            .unwrap_or(&empty);
        wrap!("database", parse::database::parse_database(bytes, project));
    }
    Err(parse::ParseError::BadMagic {
        at: 0,
        what: "unrecognized file name",
    })
}

/// Decode one WOLF Pro save file (wolfsave): the repeating
/// 128-byte XOR keystream is removed, the plaintext is
/// partitioned into the section map (zero runs, small-i32
/// arrays, characterised opaque spans), and the round-trip
/// check — decode, reassemble, re-encode, byte-compare —
/// is carried in the result. The keystream itself is
/// never emitted.
pub fn parse_wolf_save(_: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, ZIP_TARGET_BYTES_MAX)?;
    let bytes = std::fs::read(&path)
        .map_err(|error| unavailable(format!("cannot read target: {error}")))?;
    let parsed = save::parse_save(&bytes)
        .map_err(|error| mismatch(format!("wolfsave refused the target: {error}")))?;
    let plain = save::apply_keystream(&bytes);
    let round_trip = save::reassemble(&parsed.sections, &plain)
        .map(|back| save::apply_keystream(&back) == bytes)
        .unwrap_or(false);
    let kind_counts = parsed.sections.iter().fold(BTreeMap::new(), |mut acc, s| {
        *acc.entry(format!("{:?}", s.kind)).or_insert(0usize) += 1;
        acc
    });
    let opaque_bytes: usize = parsed
        .sections
        .iter()
        .filter(|s| s.kind == save::SectionKind::Opaque)
        .map(|s| s.len)
        .sum();
    let mut evidence = Evidence::new("parse_wolf_save", "wolf");
    evidence.subject = Some(subject);
    evidence.add_finding(Finding::new(
        "wolf_save",
        Confidence::Observed,
        json!({
            "format": "wolf_pro_save",
            "keystream": {"len": save::KEY_LEN, "sha256": sha256_hex(&save::KEY)},
            "opaque_bytes": opaque_bytes,
            "round_trip_byte_identical": round_trip,
            "sections": parsed.sections.len(),
            "sections_by_kind": kind_counts,
            "small_i32_words": parsed.small_i32_words,
            "source_len": parsed.source_len,
            "total_i32_words": parsed.total_i32_words,
            "zero_bytes": parsed.zero_bytes,
        }),
    ));
    evidence.add_finding(Finding::new(
        "wolf_save_sections",
        Confidence::Observed,
        json!({
            "returned": parsed.sections.len(),
            "sections": serde_json::to_value(&parsed.sections).unwrap_or(Value::Null),
            "total": parsed.sections.len(),
        }),
    ));
    Ok(evidence.to_value())
}
