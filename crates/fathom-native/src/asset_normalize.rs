//! Asset-tree bundle normalization pre-pass (UnityFS packing
//! classes).
//!
//! The write-side companion to the WS1 pre-flight census
//! (`asset_tree.rs`): where the census classes every file in a
//! title tree, this verb builds a NORMALIZED copy of the tree's
//! bundle set that a standard AssetRipper/rung load can actually
//! attempt — prefixed UnityFS bundles stripped to offset 0,
//! plain bundles passed through byte-identical, and everything
//! else named in a manifest instead of silently skipped.
//!
//! BLOCH: origin_lane=ntranch (proving-ground harvest),
//! content_label=sfw for the mechanism — a public-format
//! container normalization; the mechanism and its manifest carry
//! paths, classes, sizes, offsets and hashes only, never asset
//! payloads or game content beyond the copied bundle bytes
//! themselves, which stay under the caller's configured roots.
//!
//! Input shape follows the house extract pattern
//! (`extract_unity_bundle` and peers): `{target, output_dir}`,
//! the target validated by `paths::validate_target`, the output
//! directory by `paths::validate_output_dir` (created under a
//! configured target root). ToolClass is Observe, as every
//! house extract verb that writes a derived tree is Observe
//! (`extract_unity_bundle`, `extract_renpy_archive`, ...): the
//! class names the observation posture of the provider surface,
//! and the writes are confined to the validated output tree.
//!
//! Behaviour, per file, driven by the WS1 classifier
//! (`asset_tree::classify_bytes`, reused, not reimplemented):
//! - `prefixed_unityfs`: the stripped bytes (recorded offset to
//!   EOF) are written to the mirrored relative path ONLY IF the
//!   declared-size arithmetic re-verifies on the bytes actually
//!   read for writing: declared == filesize − offset AND the
//!   stripped length == declared exactly. Any failure is
//!   `refused` by name and excluded from the output tree —
//!   never stripped on shape alone, never silently passed.
//! - `plain_unityfs`: passed through byte-identical (a copy;
//!   the normalized tree is self-contained, no links).
//! - `encrypted_looking`: NOT copied (`not_carried`, class and
//!   reason named). Decryption is a separate verb's work.
//! - `unknown`: NOT copied. A file that presents a UnityFS
//!   header but fails verification (magic found, declared size
//!   mismatched or unparseable) is `refused` by name with the
//!   classifier's reason; any other unknown file is
//!   `not_carried` with its reason.
//!
//! Originals are never modified. The output tree root carries
//! a manifest, [`MANIFEST_FILE_NAME`], with one entry per
//! source file ({source_path, class, size, action, plus offset
//! and declared_size when stripped, declared_size when parsed,
//! reason when not carried or refused, output_path and
//! output_sha256 when written}) and summary counts per action.
//! The same manifest is the verb's Evidence finding.
//!
//! Deterministic: files are processed in sorted relative-path
//! order and the manifest carries no timestamps and no absolute
//! paths, so the same source tree yields a byte-identical
//! output tree and manifest across runs.

use serde_json::{Value, json};
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, sha256_hex};
use fathom_core::limits::{GAME_WALK_DEPTH_MAX, GAME_WALK_FILES_MAX};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

use crate::asset_tree::{ENTROPY_SAMPLE_BYTES_MAX, classify_bytes};

/// Manifest file written at the normalized tree's root.
pub const MANIFEST_FILE_NAME: &str = "normalization-manifest.json";

/// The four manifest actions, in summary order.
pub const ACTIONS: [&str; 4] = ["stripped", "passed_through", "not_carried", "refused"];

/// One walked file: path facts gathered before classification
/// (the `asset_tree` walk shape: no directory-symlink following,
/// name order per directory, house bounds).
struct WalkedFile {
    path: PathBuf,
    rel: String,
}

struct Walk {
    capped: bool,
    errors: Vec<Value>,
    files: Vec<WalkedFile>,
}

fn walk_tree(root: &Path) -> Walk {
    let mut walk = Walk {
        capped: false,
        errors: Vec::new(),
        files: Vec::new(),
    };
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 0)];
    while let Some((dir, prefix, depth)) = stack.pop() {
        if walk.files.len() >= GAME_WALK_FILES_MAX || depth > GAME_WALK_DEPTH_MAX {
            walk.capped = true;
            continue;
        }
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) => {
                walk.errors.push(json!({
                    "error": format!("cannot read directory: {error}"),
                    "path": if prefix.is_empty() { ".".to_string() } else { prefix.clone() },
                }));
                continue;
            }
        };
        let mut rows: Vec<(String, PathBuf, std::fs::FileType)> = Vec::new();
        for entry in entries {
            match entry {
                Ok(entry) => match entry.file_type() {
                    Ok(kind) => rows.push((
                        entry.file_name().to_string_lossy().into_owned(),
                        entry.path(),
                        kind,
                    )),
                    Err(error) => walk.errors.push(json!({
                        "error": format!("cannot stat entry: {error}"),
                        "path": entry.path().to_string_lossy(),
                    })),
                },
                Err(error) => walk.errors.push(json!({
                    "error": format!("cannot read entry: {error}"),
                    "path": prefix.clone(),
                })),
            }
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, path, kind) in rows {
            if walk.files.len() >= GAME_WALK_FILES_MAX {
                walk.capped = true;
                break;
            }
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if kind.is_dir() {
                stack.push((path, rel, depth + 1));
            } else if kind.is_file() {
                walk.files.push(WalkedFile { path, rel });
            }
        }
    }
    walk.files.sort_by(|a, b| a.rel.cmp(&b.rel));
    walk
}

/// Write `bytes` to `out_dir/rel` (temp file + rename in the
/// same directory, the house `write_extracted` shape) and
/// return the SHA-256 of the bytes written.
fn write_output(out_dir: &Path, rel: &str, bytes: &[u8]) -> Result<String, FathomError> {
    let destination = out_dir.join(rel);
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent).map_err(|error| {
            FathomError::new(
                ErrorCode::ExecutionFailure,
                format!(
                    "cannot create output directory {}: {error}",
                    parent.display()
                ),
            )
        })?;
    }
    let file_name = destination
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let temp = destination.with_file_name(format!(".tmp-{file_name}"));
    std::fs::write(&temp, bytes).map_err(|error| {
        FathomError::new(
            ErrorCode::ExecutionFailure,
            format!("cannot write output {}: {error}", temp.display()),
        )
    })?;
    std::fs::rename(&temp, &destination).map_err(|error| {
        FathomError::new(
            ErrorCode::ExecutionFailure,
            format!("cannot rename output {}: {error}", destination.display()),
        )
    })?;
    Ok(sha256_hex(bytes))
}

/// Bundle normalization pre-pass over one title asset tree.
pub fn normalize_asset_tree(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let out_dir = paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let metadata = std::fs::metadata(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!(
                "cannot stat asset-tree target {}: {error}",
                target.display()
            ),
        )
    })?;
    // The output tree must not overlap the source tree: writing
    // into the source would modify originals and recurse.
    let target_canonical = target.canonicalize().map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot resolve target {}: {error}", target.display()),
        )
    })?;
    let out_canonical = out_dir.canonicalize().map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!(
                "cannot resolve output directory {}: {error}",
                out_dir.display()
            ),
        )
    })?;
    if out_canonical == target_canonical
        || out_canonical.starts_with(&target_canonical)
        || target_canonical.starts_with(&out_canonical)
    {
        return Err(FathomError::new(
            ErrorCode::AccessDenied,
            format!(
                "output directory {} overlaps the source tree {}; normalization writes a separate derived tree and never modifies originals",
                out_dir.display(),
                target.display()
            ),
        ));
    }
    let target_name = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();

    let walk = if metadata.is_dir() {
        walk_tree(&target)
    } else {
        Walk {
            capped: false,
            errors: Vec::new(),
            files: vec![WalkedFile {
                path: target.clone(),
                rel: target_name.clone(),
            }],
        }
    };

    let mut entries: Vec<Value> = Vec::new();
    let mut counts: std::collections::BTreeMap<&'static str, u64> =
        ACTIONS.iter().map(|action| (*action, 0)).collect();
    let mut output_bytes: u64 = 0;
    for file in &walk.files {
        let mut entry = json!({"source_path": file.rel});
        let action: &'static str = match std::fs::read(&file.path) {
            Ok(bytes) => {
                let size = bytes.len() as u64;
                entry["size"] = json!(size);
                let head = &bytes[..bytes.len().min(ENTROPY_SAMPLE_BYTES_MAX)];
                let class = classify_bytes(head, size);
                entry["class"] = json!(class.class);
                if let Some(declared) = class.declared_size {
                    entry["declared_size"] = json!(declared);
                }
                if file.rel == MANIFEST_FILE_NAME {
                    entry["reason"] = json!(
                        "manifest_name_collision: the source file would be overwritten by the normalization manifest"
                    );
                    "refused"
                } else {
                    match class.class {
                        "plain_unityfs" => {
                            // Re-verify on the bytes read for
                            // writing: declared == filesize.
                            if class.declared_size == Some(size as i64) {
                                match write_output(&out_dir, &file.rel, &bytes) {
                                    Ok(digest) => {
                                        entry["output_path"] = json!(file.rel);
                                        entry["output_sha256"] = json!(digest);
                                        output_bytes += size;
                                        "passed_through"
                                    }
                                    Err(error) => {
                                        entry["reason"] = json!(format!("write_failed: {error}"));
                                        "refused"
                                    }
                                }
                            } else {
                                entry["reason"] = json!(format!(
                                    "declared_size_mismatch: header declares {:?} bytes, file holds {size} bytes",
                                    class.declared_size
                                ));
                                "refused"
                            }
                        }
                        "prefixed_unityfs" => {
                            let offset = class.magic_offset.unwrap_or(0);
                            let declared = class.declared_size.unwrap_or(-1);
                            // Re-verify at write time on the
                            // bytes actually read: declared ==
                            // filesize - offset, and the stripped
                            // length == declared exactly.
                            let stripped_len = size.saturating_sub(offset);
                            if declared >= 0
                                && declared as u64 == stripped_len
                                && (offset as usize) <= bytes.len()
                            {
                                let stripped = &bytes[offset as usize..];
                                debug_assert_eq!(stripped.len() as i64, declared);
                                match write_output(&out_dir, &file.rel, stripped) {
                                    Ok(digest) => {
                                        entry["offset"] = json!(offset);
                                        entry["output_path"] = json!(file.rel);
                                        entry["output_sha256"] = json!(digest);
                                        output_bytes += stripped.len() as u64;
                                        "stripped"
                                    }
                                    Err(error) => {
                                        entry["reason"] = json!(format!("write_failed: {error}"));
                                        "refused"
                                    }
                                }
                            } else {
                                entry["reason"] = json!(format!(
                                    "declared_size_mismatch: header at offset {offset} declares {declared} bytes, file holds {stripped_len} bytes from that offset"
                                ));
                                "refused"
                            }
                        }
                        "encrypted_looking" => {
                            entry["reason"] = json!(
                                "encrypted_looking: no UnityFS magic and high sample entropy; decryption is a separate verb's work, not carried"
                            );
                            "not_carried"
                        }
                        _ => {
                            // unknown: a UnityFS-shaped header
                            // that failed verification is refused
                            // by name; anything else is not a
                            // bundle and is not carried.
                            entry["reason"] = json!(class.reason.clone().unwrap_or_else(|| {
                                "unknown: not a recognized bundle".to_string()
                            }));
                            if class.magic_offset.is_some() || class.declared_size.is_some() {
                                "refused"
                            } else {
                                "not_carried"
                            }
                        }
                    }
                }
            }
            Err(error) => {
                entry["class"] = json!("unknown");
                entry["reason"] = json!(format!("cannot read file: {error}"));
                "refused"
            }
        };
        entry["action"] = json!(action);
        *counts.get_mut(action).expect("known action") += 1;
        entries.push(entry);
    }

    let summary = json!({
        "not_carried": counts["not_carried"],
        "output_bytes": output_bytes,
        "passed_through": counts["passed_through"],
        "refused": counts["refused"],
        "stripped": counts["stripped"],
        "total_files": entries.len(),
    });
    let manifest = json!({
        "errors": walk.errors,
        "files": entries,
        "root": target_name,
        "summary": summary,
        "tool": "normalize_asset_tree",
        "walk_capped": walk.capped,
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|error| {
        FathomError::new(
            ErrorCode::ExecutionFailure,
            format!("normalization manifest does not serialise: {error}"),
        )
    })?;
    write_output(&out_dir, MANIFEST_FILE_NAME, &manifest_bytes)?;

    let mut evidence_record = Evidence::new("normalize_asset_tree", "game");
    if walk.capped {
        evidence_record.add_unknown(
            "walk coverage",
            format!(
                "the tree walk stopped at a bound (GAME_WALK_FILES_MAX {GAME_WALK_FILES_MAX} files / depth {GAME_WALK_DEPTH_MAX}); counts are a floor, not a total"
            ),
        );
    }
    if manifest["errors"]
        .as_array()
        .is_some_and(|rows| !rows.is_empty())
    {
        evidence_record.add_unknown(
            "walk errors",
            "one or more files or directories could not be read; they are named in the manifest's errors and refused/not-carried entries".to_string(),
        );
    }
    evidence_record.coverage.examined = entries_len(&manifest) as u64;
    evidence_record.coverage.total = entries_len(&manifest) as u64;
    evidence_record.coverage.exhaustive = !walk.capped;
    evidence_record.add_finding(Finding::new(
        "asset_tree_normalization",
        Confidence::Observed,
        json!({
            "manifest": manifest,
            "manifest_path": out_dir.join(MANIFEST_FILE_NAME).display().to_string(),
            "output_dir": out_dir.display().to_string(),
        }),
    ));
    Ok(evidence_record.to_value())
}

/// Entry count of a built manifest (kept out of the handler's
/// flow so the coverage lines stay readable).
fn entries_len(manifest: &Value) -> usize {
    manifest["files"].as_array().map_or(0, |rows| rows.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fathom_core::config::Config;
    use fathom_core::registry::Registry;
    use std::fs;

    /// The WS1 fixture builder: a minimal UnityFS bundle whose
    /// declared size reconciles (header plus zero payload).
    fn make_bundle(payload_len: usize) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(b"UnityFS\0");
        out.extend_from_slice(&7u32.to_be_bytes());
        out.extend_from_slice(b"5.x.x\0");
        out.extend_from_slice(b"2021.3.1f1\0");
        let header_len = out.len() + 8 + 12;
        let total = (header_len + payload_len) as i64;
        out.extend_from_slice(&total.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.resize(header_len + payload_len, 0);
        out
    }

    /// Deterministic high-entropy bytes (xorshift64*).
    fn prng_bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let value = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
            out.extend_from_slice(&value.to_be_bytes());
        }
        out.truncate(len);
        out
    }

    fn prefixed(bundle: &[u8], pad: u8) -> Vec<u8> {
        let mut out = vec![pad; 128];
        out.extend_from_slice(bundle);
        out
    }

    /// Patch the declared size of a bundle starting at
    /// `bundle_start` inside `bytes` (declared field offset
    /// within the bundle header: 8 magic + 4 version + 6 + 11
    /// for the two version strings of the fixture builder).
    fn corrupt_declared(bytes: &mut [u8], bundle_start: usize, delta: i64) {
        let at = bundle_start + 8 + 4 + 6 + 11;
        let current = i64::from_be_bytes(bytes[at..at + 8].try_into().unwrap());
        bytes[at..at + 8].copy_from_slice(&(current + delta).to_be_bytes());
    }

    struct Fixture {
        manifest: Value,
        out_dir: PathBuf,
        root: PathBuf,
        source: PathBuf,
    }

    fn run_normalize(test_name: &str, files: &[(&str, Vec<u8>)]) -> Fixture {
        let root = std::env::temp_dir().join(format!(
            "fathom-asset-normalize-test-{}-{test_name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let source = root.join("tree");
        fs::create_dir_all(&source).unwrap();
        for (name, bytes) in files {
            let path = source.join(name);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, bytes).unwrap();
        }
        let out_dir = root.join("normalized");
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let args = json!({
            "output_dir": out_dir.to_string_lossy(),
            "target": source.to_string_lossy(),
        });
        let value = normalize_asset_tree(&Registry::new(), &config, &args).unwrap();
        let manifest_text = fs::read_to_string(out_dir.join(MANIFEST_FILE_NAME)).unwrap();
        let manifest: Value = serde_json::from_str(&manifest_text).unwrap();
        // The Evidence finding carries the same manifest.
        let text = value.to_string();
        assert!(text.contains("\"asset_tree_normalization\""), "{text}");
        Fixture {
            manifest,
            out_dir,
            root,
            source,
        }
    }

    fn entry<'a>(manifest: &'a Value, source_path: &str) -> &'a Value {
        manifest["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["source_path"].as_str() == Some(source_path))
            .unwrap_or_else(|| panic!("no manifest entry for {source_path}"))
    }

    fn fixture_files() -> Vec<(String, Vec<u8>)> {
        let bundle = make_bundle(64);
        let mut corrupt = prefixed(&bundle, 0x0f);
        corrupt_declared(&mut corrupt, 128, 1);
        vec![
            ("plain.bundle".to_string(), bundle.clone()),
            ("sub/prefixed.bundle".to_string(), prefixed(&bundle, 0x0f)),
            ("sub/corrupt.bundle".to_string(), corrupt),
            ("blob.bin".to_string(), prng_bytes(4096, 0x5eed)),
            (
                "notes.txt".to_string(),
                "the quick brown fox jumps over the lazy dog\n"
                    .repeat(64)
                    .into_bytes(),
            ),
        ]
    }

    #[test]
    fn handler_normalizes_fixture_tree() {
        let files = fixture_files();
        let refs: Vec<(&str, Vec<u8>)> =
            files.iter().map(|(n, b)| (n.as_str(), b.clone())).collect();
        let fixture = run_normalize("fixture", &refs);
        let manifest = &fixture.manifest;

        // Summary counts per action, mechanical.
        assert_eq!(manifest["summary"]["total_files"], json!(5));
        assert_eq!(manifest["summary"]["stripped"], json!(1));
        assert_eq!(manifest["summary"]["passed_through"], json!(1));
        assert_eq!(manifest["summary"]["refused"], json!(1));
        assert_eq!(manifest["summary"]["not_carried"], json!(2));

        // Plain: passed through byte-identical, hash recomputed
        // from the written file.
        let plain = entry(manifest, "plain.bundle");
        assert_eq!(plain["class"], json!("plain_unityfs"));
        assert_eq!(plain["action"], json!("passed_through"));
        let written = fs::read(fixture.out_dir.join("plain.bundle")).unwrap();
        assert_eq!(written, files[0].1);
        assert_eq!(plain["output_sha256"], json!(sha256_hex(&written)));

        // Prefixed: stripped at offset 128, output is exactly
        // the bundle bytes and re-parses as plain UnityFS.
        let pref = entry(manifest, "sub/prefixed.bundle");
        assert_eq!(pref["class"], json!("prefixed_unityfs"));
        assert_eq!(pref["action"], json!("stripped"));
        assert_eq!(pref["offset"], json!(128));
        assert_eq!(pref["declared_size"], json!(files[0].1.len() as i64));
        let stripped = fs::read(fixture.out_dir.join("sub/prefixed.bundle")).unwrap();
        assert_eq!(stripped, files[0].1);
        assert_eq!(pref["output_sha256"], json!(sha256_hex(&stripped)));
        let reclass = classify_bytes(
            &stripped[..stripped.len().min(ENTROPY_SAMPLE_BYTES_MAX)],
            stripped.len() as u64,
        );
        assert_eq!(reclass.class, "plain_unityfs");

        // Positive control: the corrupt-size bundle is refused
        // BY NAME and absent from the output tree.
        let corrupt = entry(manifest, "sub/corrupt.bundle");
        assert_eq!(corrupt["action"], json!("refused"));
        assert!(
            corrupt["reason"]
                .as_str()
                .unwrap_or("")
                .contains("declared_size_mismatch"),
            "{corrupt}"
        );
        assert!(!fixture.out_dir.join("sub/corrupt.bundle").exists());

        // Encrypted-looking and text: not carried, by name.
        let blob = entry(manifest, "blob.bin");
        assert_eq!(blob["class"], json!("encrypted_looking"));
        assert_eq!(blob["action"], json!("not_carried"));
        assert!(!fixture.out_dir.join("blob.bin").exists());
        let notes = entry(manifest, "notes.txt");
        assert_eq!(notes["class"], json!("unknown"));
        assert_eq!(notes["action"], json!("not_carried"));
        assert!(!fixture.out_dir.join("notes.txt").exists());

        // Originals are never modified.
        for (name, bytes) in &files {
            assert_eq!(fs::read(fixture.source.join(name)).unwrap(), *bytes);
        }
        let _ = fs::remove_dir_all(&fixture.root);
    }

    #[test]
    fn handler_deterministic_across_runs() {
        let files = fixture_files();
        let refs: Vec<(&str, Vec<u8>)> =
            files.iter().map(|(n, b)| (n.as_str(), b.clone())).collect();
        let a = run_normalize("determinism", &refs);
        let manifest_a = fs::read(a.out_dir.join(MANIFEST_FILE_NAME)).unwrap();
        let plain_a = fs::read(a.out_dir.join("plain.bundle")).unwrap();
        let stripped_a = fs::read(a.out_dir.join("sub/prefixed.bundle")).unwrap();
        let _ = fs::remove_dir_all(&a.root);
        let b = run_normalize("determinism", &refs);
        assert_eq!(
            manifest_a,
            fs::read(b.out_dir.join(MANIFEST_FILE_NAME)).unwrap()
        );
        assert_eq!(plain_a, fs::read(b.out_dir.join("plain.bundle")).unwrap());
        assert_eq!(
            stripped_a,
            fs::read(b.out_dir.join("sub/prefixed.bundle")).unwrap()
        );
        let _ = fs::remove_dir_all(&b.root);
    }

    #[test]
    fn handler_refuses_output_dir_outside_roots() {
        let root = std::env::temp_dir().join(format!(
            "fathom-asset-normalize-test-{}-outside",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let source = root.join("tree");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("plain.bundle"), make_bundle(16)).unwrap();
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let outside = std::env::temp_dir().join("fathom-asset-normalize-outside-roots");
        let args = json!({
            "output_dir": outside.to_string_lossy(),
            "target": source.to_string_lossy(),
        });
        assert!(normalize_asset_tree(&Registry::new(), &config, &args).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn handler_refuses_output_inside_source() {
        let root = std::env::temp_dir().join(format!(
            "fathom-asset-normalize-test-{}-overlap",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let source = root.join("tree");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("plain.bundle"), make_bundle(16)).unwrap();
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let args = json!({
            "output_dir": source.join("normalized").to_string_lossy(),
            "target": source.to_string_lossy(),
        });
        assert!(normalize_asset_tree(&Registry::new(), &config, &args).is_err());
        let _ = fs::remove_dir_all(&root);
    }
}
