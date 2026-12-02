//! Blob-set decryption under a confirmed crypto
//! construction spec.
//!
//! BLOCH: origin_lane=ntranch (proving-ground harvest),
//! content_label=sfw for the mechanism — a generic
//! Rijndael-CBC blob decryptor for public-format Unity
//! containers, driven entirely by an operator-supplied (or
//! census-emitted) construction spec in the
//! `fathom-crypto-construction/1` schema
//! (`crypto_construction.rs`); the mechanism and its
//! manifest carry paths, sizes and hashes only, never key
//! material or asset payloads beyond the decrypted bundle
//! bytes themselves, which stay under the caller's
//! configured roots. No title's name, paths, key material
//! or constants appear in this module; the spec is the
//! only carrier of a construction.
//!
//! Input shape follows the house extract pattern
//! (`extract_unity_bundle`, WS2's `normalize_asset_tree`):
//! `{target, output_dir, spec}`, the target validated by
//! `paths::validate_target`, the output directory by
//! `paths::validate_output_dir`. ToolClass is Observe, as
//! every house extract verb that writes a derived tree is
//! Observe (WS2's determination, from the same pattern):
//! the writes are confined to the validated output tree.
//!
//! FAIL-CLOSED, in order:
//! - The spec is parsed and fully validated BEFORE any
//!   file is touched (`crypto_construction::parse_spec`):
//!   an incomplete or malformed spec is a whole-call
//!   refusal naming the failing element — no output tree
//!   is created, no file is read for decryption.
//! - Per file: decryption must succeed (ciphertext a
//!   positive multiple of the block length, PKCS7 padding
//!   verifies) AND the plaintext must verify mechanically
//!   as a UnityFS bundle — magic at offset 0 AND the
//!   header's declared bundle size equal to the decrypted
//!   length exactly (the WS1 classifier,
//!   `asset_tree::classify_bytes`, reused: the plaintext
//!   must class `plain_unityfs`). A file failing either
//!   check is `refused` BY NAME, written nowhere, and
//!   named in the manifest with the failed check.
//!
//! Output naming (determination, recorded): each output
//! is written to the mirrored relative path with a
//! `.bundle` suffix appended — decrypted blobs are
//! extensionless ciphertext in the source trees this verb
//! serves, and the suffix is what makes the derived tree
//! loadable by standard bundle tooling (the W12 lane's
//! decrypted set of record uses the same naming).
//!
//! The output tree root carries a manifest,
//! [`MANIFEST_FILE_NAME`], with one entry per source file
//! ({source_path, size, action, plus output_path,
//! output_size, declared_size and output_sha256 when
//! decrypted, reason when refused}) and summary counts.
//! The same manifest is the verb's Evidence finding.
//! Deterministic: sorted processing order, no timestamps,
//! no absolute paths inside the manifest file, and the
//! spec itself is never copied into the manifest or the
//! output tree (it carries key material).

use serde_json::{Value, json};
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, sha256_hex};
use fathom_core::limits::{GAME_WALK_DEPTH_MAX, GAME_WALK_FILES_MAX};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

use crate::asset_tree::{ENTROPY_SAMPLE_BYTES_MAX, classify_bytes};
use crate::crypto_construction::parse_spec;
use crate::rijndael::cbc_decrypt_pkcs7;

/// Manifest file written at the decrypted tree's root.
pub const MANIFEST_FILE_NAME: &str = "decryption-manifest.json";

/// The two manifest actions, in summary order.
pub const ACTIONS: [&str; 2] = ["decrypted", "refused"];

/// Output suffix appended to every mirrored relative path
/// (see the module header for the determination).
pub const OUTPUT_SUFFIX: &str = ".bundle";

struct WalkedFile {
    path: PathBuf,
    rel: String,
}

struct Walk {
    capped: bool,
    errors: Vec<Value>,
    files: Vec<WalkedFile>,
}

/// The `asset_tree` walk shape (no directory-symlink
/// following, name order per directory, house bounds),
/// carried as WS2 carried it.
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

/// Write `bytes` to `out_dir/rel` (temp file + rename in
/// the same directory, the house `write_extracted` shape)
/// and return the SHA-256 of the bytes written.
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

/// Decrypt a whole blob set under a confirmed
/// construction spec.
pub fn decrypt_blob_set(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    // The spec is validated FIRST, before any path is
    // resolved or any file is touched: an incomplete or
    // malformed spec refuses the whole call by name.
    let spec = args.get("spec").ok_or_else(|| {
        FathomError::new(
            ErrorCode::InvalidRequest,
            "decrypt_blob_set requires a `spec` argument (a fathom-crypto-construction/1 object)"
                .to_string(),
        )
    })?;
    let construction = parse_spec(spec).map_err(|message| {
        FathomError::new(
            ErrorCode::InvalidRequest,
            format!("construction spec refused: {message}"),
        )
    })?;

    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let out_dir = paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let metadata = std::fs::metadata(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot stat blob-set target {}: {error}", target.display()),
        )
    })?;
    // The output tree must not overlap the source tree.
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
                "output directory {} overlaps the source tree {}; decryption writes a separate derived tree and never modifies originals",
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
                match cbc_decrypt_pkcs7(
                    &construction.key,
                    construction.block_size_bits,
                    &construction.iv,
                    &bytes,
                ) {
                    Ok(plain) => {
                        // Mechanical verification: the
                        // plaintext must class plain_unityfs
                        // (UnityFS magic at offset 0 AND
                        // declared size == decrypted length).
                        let head = &plain[..plain.len().min(ENTROPY_SAMPLE_BYTES_MAX)];
                        let class = classify_bytes(head, plain.len() as u64);
                        if class.class == "plain_unityfs" {
                            let out_rel = format!("{}{}", file.rel, OUTPUT_SUFFIX);
                            match write_output(&out_dir, &out_rel, &plain) {
                                Ok(digest) => {
                                    entry["declared_size"] = json!(class.declared_size);
                                    entry["output_path"] = json!(out_rel);
                                    entry["output_sha256"] = json!(digest);
                                    entry["output_size"] = json!(plain.len());
                                    output_bytes += plain.len() as u64;
                                    "decrypted"
                                }
                                Err(error) => {
                                    entry["reason"] = json!(format!("write_failed: {error}"));
                                    "refused"
                                }
                            }
                        } else {
                            entry["reason"] = json!(format!(
                                "plaintext_verification_failed: decrypted bytes class {} ({}); UnityFS magic at offset 0 and declared size == decrypted length are required",
                                class.class,
                                class
                                    .reason
                                    .unwrap_or_else(|| "no further detail".to_string())
                            ));
                            "refused"
                        }
                    }
                    Err(error) => {
                        entry["reason"] = json!(format!("decryption_failed: {error}"));
                        "refused"
                    }
                }
            }
            Err(error) => {
                entry["reason"] = json!(format!("cannot read file: {error}"));
                "refused"
            }
        };
        entry["action"] = json!(action);
        *counts.get_mut(action).expect("known action") += 1;
        entries.push(entry);
    }

    let summary = json!({
        "decrypted": counts["decrypted"],
        "output_bytes": output_bytes,
        "refused": counts["refused"],
        "total_files": entries.len(),
    });
    let manifest = json!({
        "cipher": {
            "algorithm": "Rijndael",
            "block_size_bits": construction.block_size_bits,
            "key_size_bits": construction.key_size_bits,
            "mode": "CBC",
            "padding": "PKCS7",
        },
        "errors": walk.errors,
        "files": entries,
        "root": target_name,
        "spec_schema": crate::crypto_construction::SPEC_SCHEMA,
        "summary": summary,
        "tool": "decrypt_blob_set",
        "walk_capped": walk.capped,
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|error| {
        FathomError::new(
            ErrorCode::ExecutionFailure,
            format!("decryption manifest does not serialise: {error}"),
        )
    })?;
    write_output(&out_dir, MANIFEST_FILE_NAME, &manifest_bytes)?;

    let total = manifest["files"].as_array().map_or(0, |rows| rows.len());
    let mut evidence_record = Evidence::new("decrypt_blob_set", "game");
    if walk.capped {
        evidence_record.add_unknown(
            "walk coverage",
            format!(
                "the tree walk stopped at a bound (GAME_WALK_FILES_MAX {GAME_WALK_FILES_MAX} files / depth {GAME_WALK_DEPTH_MAX}); counts are a floor, not a total"
            ),
        );
    }
    if counts["refused"] > 0 {
        evidence_record.add_unknown(
            "refused files",
            format!(
                "{} file(s) were refused by name in the manifest (decryption or plaintext verification failed); they are written nowhere",
                counts["refused"]
            ),
        );
    }
    evidence_record.coverage.examined = total as u64;
    evidence_record.coverage.total = total as u64;
    evidence_record.coverage.exhaustive = !walk.capped;
    evidence_record.add_finding(Finding::new(
        "blob_set_decryption",
        Confidence::Observed,
        json!({
            "manifest": manifest,
            "manifest_path": out_dir.join(MANIFEST_FILE_NAME).display().to_string(),
            "output_dir": out_dir.display().to_string(),
        }),
    ));
    Ok(evidence_record.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rijndael::cbc_encrypt_pkcs7;
    use fathom_core::config::Config;
    use fathom_core::registry::Registry;
    use serde_json::json;
    use std::fs;

    /// A minimal UnityFS bundle whose declared size
    /// reconciles (the WS1/WS2 fixture builder shape).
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

    const KEY_PART_A: &str = "synthetic-key-part-"; // 19 chars
    const KEY_PART_B: &str = "synthetic-13c"; // 13 chars -> 32 total
    const IV_PART_A: &str = "synthetic-iv-x"; // 14 chars
    const IV_PART_B: &str = "synthetic-iv-part-"; // 18 chars -> 32 total

    fn spec_json() -> Value {
        json!({
            "schema": crate::crypto_construction::SPEC_SCHEMA,
            "complete": true,
            "cipher": {
                "algorithm": "Rijndael",
                "key_size_bits": 256,
                "block_size_bits": 256,
                "mode": "CBC",
                "padding": "PKCS7"
            },
            "key": {"encoding": "utf8", "parts": [
                {"kind": "literal", "value": KEY_PART_A},
                {"kind": "literal", "value": KEY_PART_B}
            ]},
            "iv": {"encoding": "utf8", "parts": [
                {"kind": "literal", "value": IV_PART_A},
                {"kind": "literal", "value": IV_PART_B}
            ]}
        })
    }

    fn key_bytes() -> Vec<u8> {
        format!("{KEY_PART_A}{KEY_PART_B}").into_bytes()
    }

    fn iv_bytes() -> Vec<u8> {
        format!("{IV_PART_A}{IV_PART_B}").into_bytes()
    }

    struct Fixture {
        manifest: Value,
        out_dir: PathBuf,
        root: PathBuf,
    }

    fn run_decrypt(test_name: &str, files: &[(&str, Vec<u8>)], spec: &Value) -> Fixture {
        let root = std::env::temp_dir().join(format!(
            "fathom-blob-decrypt-test-{}-{test_name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let source = root.join("blobs");
        fs::create_dir_all(&source).unwrap();
        for (name, bytes) in files {
            let path = source.join(name);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, bytes).unwrap();
        }
        let out_dir = root.join("decrypted");
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let args = json!({
            "output_dir": out_dir.to_string_lossy(),
            "spec": spec,
            "target": source.to_string_lossy(),
        });
        let value = decrypt_blob_set(&Registry::new(), &config, &args).unwrap();
        let manifest_text = fs::read_to_string(out_dir.join(MANIFEST_FILE_NAME)).unwrap();
        let manifest: Value = serde_json::from_str(&manifest_text).unwrap();
        let text = value.to_string();
        assert!(text.contains("\"blob_set_decryption\""), "{text}");
        Fixture {
            manifest,
            out_dir,
            root,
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

    #[test]
    fn handler_decrypts_fixture_tree_and_refuses_garbage() {
        assert_eq!(key_bytes().len(), 32);
        assert_eq!(iv_bytes().len(), 32);
        let bundle = make_bundle(100);
        let encrypted = cbc_encrypt_pkcs7(&key_bytes(), 256, &iv_bytes(), &bundle).unwrap();
        let garbage = vec![0x42_u8; 64];
        let fixture = run_decrypt(
            "fixture",
            &[("a/blob1", encrypted.clone()), ("blob2", garbage)],
            &spec_json(),
        );
        let manifest = &fixture.manifest;
        assert_eq!(manifest["summary"]["total_files"], json!(2));
        assert_eq!(manifest["summary"]["decrypted"], json!(1));
        assert_eq!(manifest["summary"]["refused"], json!(1));

        let ok = entry(manifest, "a/blob1");
        assert_eq!(ok["action"], json!("decrypted"));
        assert_eq!(ok["output_path"], json!("a/blob1.bundle"));
        assert_eq!(ok["output_size"], json!(bundle.len()));
        assert_eq!(ok["declared_size"], json!(bundle.len() as i64));
        let written = fs::read(fixture.out_dir.join("a/blob1.bundle")).unwrap();
        assert_eq!(written, bundle);
        assert_eq!(ok["output_sha256"], json!(sha256_hex(&written)));

        // The garbage file is refused by name and written
        // nowhere.
        let bad = entry(manifest, "blob2");
        assert_eq!(bad["action"], json!("refused"));
        assert!(
            bad["reason"].as_str().unwrap_or("").contains("failed"),
            "{bad}"
        );
        assert!(!fixture.out_dir.join("blob2.bundle").exists());
        // The spec (key material) is never copied out.
        assert!(!fixture.out_dir.join("spec.json").exists());
        let _ = fs::remove_dir_all(&fixture.root);
    }

    #[test]
    fn handler_wrong_key_refuses_every_file_by_name() {
        // The wrong-key positive control at handler level:
        // one key character altered, verification must
        // refuse the output and write nothing.
        let bundle = make_bundle(64);
        let encrypted = cbc_encrypt_pkcs7(&key_bytes(), 256, &iv_bytes(), &bundle).unwrap();
        let mut spec = spec_json();
        spec["key"]["parts"][0]["value"] = json!("Xynthetic-key-part-");
        let fixture = run_decrypt("wrong-key", &[("blob1", encrypted)], &spec);
        assert_eq!(fixture.manifest["summary"]["decrypted"], json!(0));
        assert_eq!(fixture.manifest["summary"]["refused"], json!(1));
        let row = entry(&fixture.manifest, "blob1");
        assert_eq!(row["action"], json!("refused"));
        assert!(!fixture.out_dir.join("blob1.bundle").exists());
        let _ = fs::remove_dir_all(&fixture.root);
    }

    #[test]
    fn handler_incomplete_spec_refuses_whole_call_before_touching_files() {
        let bundle = make_bundle(64);
        let encrypted = cbc_encrypt_pkcs7(&key_bytes(), 256, &iv_bytes(), &bundle).unwrap();
        let mut spec = spec_json();
        spec["complete"] = json!(false);
        spec["missing"] = json!(["cipher.mode", "cipher.padding"]);
        // Build the fixture tree by hand so the refusal can
        // be checked against an untouched output dir.
        let root = std::env::temp_dir().join(format!(
            "fathom-blob-decrypt-test-{}-incomplete",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let source = root.join("blobs");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("blob1"), &encrypted).unwrap();
        let out_dir = root.join("decrypted");
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let args = json!({
            "output_dir": out_dir.to_string_lossy(),
            "spec": spec,
            "target": source.to_string_lossy(),
        });
        let err = decrypt_blob_set(&Registry::new(), &config, &args).unwrap_err();
        assert!(err.message.contains("spec_incomplete"), "{}", err.message);
        assert!(err.message.contains("cipher.mode"), "{}", err.message);
        assert!(!out_dir.join("blob1.bundle").exists());
        assert!(!out_dir.join(MANIFEST_FILE_NAME).exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn handler_deterministic_across_runs() {
        let bundle = make_bundle(48);
        let encrypted = cbc_encrypt_pkcs7(&key_bytes(), 256, &iv_bytes(), &bundle).unwrap();
        let a = run_decrypt("determinism", &[("blob1", encrypted.clone())], &spec_json());
        let manifest_a = fs::read(a.out_dir.join(MANIFEST_FILE_NAME)).unwrap();
        let out_a = fs::read(a.out_dir.join("blob1.bundle")).unwrap();
        let _ = fs::remove_dir_all(&a.root);
        let b = run_decrypt("determinism", &[("blob1", encrypted)], &spec_json());
        assert_eq!(
            manifest_a,
            fs::read(b.out_dir.join(MANIFEST_FILE_NAME)).unwrap()
        );
        assert_eq!(out_a, fs::read(b.out_dir.join("blob1.bundle")).unwrap());
        let _ = fs::remove_dir_all(&b.root);
    }
}
