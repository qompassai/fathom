//! Repeating-XOR UnityFS bundle-set decryption with
//! known-plaintext key recovery.
//!
//! BLOCH: origin_lane=ntranch (Hypnosis Master extraction
//! stage, 2026-12-19), content_label=sfw for the mechanism
//! — a generic repeating-XOR UnityFS decryptor whose key
//! is recovered from the bundle header's own known
//! plaintext, driven by no title-specific constant: the
//! manifest carries paths, sizes, hashes, the recovered
//! period and the recovered key's SHA-256 only, never key
//! material or asset payloads beyond the decrypted bundle
//! bytes themselves, which stay under the caller's
//! configured roots. No title's name, paths, key material
//! or constants appear in this module.
//!
//! The construction this rung serves: a title family
//! ships its UnityFS bundles XOR-obfuscated under a short
//! repeating key (the `.je` carrier class). The UnityFS
//! header is known plaintext at fixed offsets — the
//! `UnityFS\0` signature (offsets 0..8), the format word's
//! three zero high bytes (offsets 8..11; the low byte is
//! the format version, 6..=8), and the player-version
//! string `5.x.x\0` (offsets 12..18) — so for any period
//! up to 18 every key slot is covered by an anchor byte,
//! and the surviving candidates are verified mechanically
//! against the whole header: the revision string must be
//! printable and NUL-terminated, the flags word must fit
//! the documented ArchiveFlags space (high 16 bits zero),
//! and the decrypted bytes must class `plain_unityfs`
//! under the WS1 classifier (`asset_tree::classify_bytes`:
//! magic at offset 0 AND the header's declared bundle
//! size equal to the decrypted length exactly). An
//! operator may instead supply the key directly
//! (`key_hex`); recovery is then skipped and the same
//! mechanical verification applies.
//!
//! TITLE-FAMILY RULE, encoded: the AssetBundle container
//! map is NEVER consulted for this family — on the
//! proving title, reading the container map spins
//! indefinitely (extraction RECORD Phase 2, diag5), and
//! the family's asset paths are censused from the title's
//! own FileLogs/DependLogs listings instead. This verb
//! therefore reads bundle bytes only; it has no container
//! code path at all.
//!
//! Input shape follows the house extract pattern
//! (`decrypt_blob_set`): `{target, output_dir, key_hex?,
//! max_period?}`, the target validated by
//! `paths::validate_target`, the output directory by
//! `paths::validate_output_dir`. ToolClass is Observe, as
//! every house extract verb that writes a derived tree
//! is: the writes are confined to the validated output
//! tree, originals are never modified, and the output
//! tree must not overlap the source tree.
//!
//! Per file, fail-closed: a file already classing
//! `plain_unityfs` is carried through byte-identical
//! (action `already_plain`); a file whose key cannot be
//! recovered (or whose decryption fails verification) is
//! `refused` BY NAME, written nowhere, and named in the
//! manifest with the failed check. Output naming follows
//! `decrypt_blob_set`: the mirrored relative path with a
//! `.bundle` suffix appended. The output tree root
//! carries [`MANIFEST_FILE_NAME`], one entry per source
//! file plus summary counts; the same manifest is the
//! verb's Evidence finding. Deterministic: sorted
//! processing order, no timestamps, no absolute paths
//! inside the manifest file.

use serde_json::{Value, json};
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, sha256_hex};
use fathom_core::limits::{GAME_WALK_DEPTH_MAX, GAME_WALK_FILES_MAX};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

use crate::asset_tree::{ENTROPY_SAMPLE_BYTES_MAX, classify_bytes};

/// Manifest file written at the decrypted tree's root.
pub const MANIFEST_FILE_NAME: &str = "xor-decryption-manifest.json";

/// The three manifest actions, in summary order.
pub const ACTIONS: [&str; 3] = ["decrypted", "already_plain", "refused"];

/// Output suffix appended to every mirrored relative path
/// (the `decrypt_blob_set` determination).
pub const OUTPUT_SUFFIX: &str = ".bundle";

/// Default upper bound for the recovered key period. The
/// anchor span (offsets 0..18) covers every key slot only
/// for periods up to 18; longer periods need an explicit
/// `key_hex`.
pub const DEFAULT_MAX_PERIOD: usize = 18;

/// The known-plaintext anchor: (offset, byte) pairs whose
/// plaintext is fixed by the UnityFS format-8-class
/// header layout, plus the format-version low byte at
/// offset 11, which is tried over 6..=8.
const ANCHOR_FIXED: [(usize, u8); 17] = [
    (0, b'U'),
    (1, b'n'),
    (2, b'i'),
    (3, b't'),
    (4, b'y'),
    (5, b'F'),
    (6, b'S'),
    (7, 0),
    (8, 0),
    (9, 0),
    (10, 0),
    (12, b'5'),
    (13, b'.'),
    (14, b'x'),
    (15, b'.'),
    (16, b'x'),
    (17, 0),
];

/// XOR `bytes` with `key` repeated.
pub fn xor_repeating(bytes: &[u8], key: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ key[i % key.len()])
        .collect()
}

/// Verify a candidate decryption's header beyond the
/// classifier: the revision string (third header field)
/// must be printable ASCII and NUL-terminated within a
/// bounded span, and the flags word that follows the
/// declared size must fit the documented ArchiveFlags
/// space (high 16 bits zero).
fn header_fields_verify(plain: &[u8]) -> bool {
    // Skip signature (8) + format (4) + player version cstr.
    let mut pos = 12usize;
    let skip_cstr = |bytes: &[u8], mut p: usize| -> Option<usize> {
        let limit = (p + 1024).min(bytes.len());
        while p < limit {
            if bytes[p] == 0 {
                return Some(p + 1);
            }
            if !(0x20..=0x7e).contains(&bytes[p]) {
                return None;
            }
            p += 1;
        }
        None
    };
    match skip_cstr(plain, pos) {
        Some(next) => pos = next,
        None => return false,
    }
    // Revision string: printable + NUL-terminated.
    match skip_cstr(plain, pos) {
        Some(next) => pos = next,
        None => return false,
    }
    // Declared size (i64 BE) + two u32 sizes + flags u32.
    if plain.len() < pos + 8 + 4 + 4 + 4 {
        return false;
    }
    let flags = u32::from_be_bytes([
        plain[pos + 16],
        plain[pos + 17],
        plain[pos + 18],
        plain[pos + 19],
    ]);
    flags & 0xFFFF_0000 == 0
}

/// The full mechanical verification of a candidate
/// plaintext: the WS1 classifier classes it `plain_unityfs`
/// AND the header fields verify.
fn plaintext_verifies(plain: &[u8]) -> bool {
    let head = &plain[..plain.len().min(ENTROPY_SAMPLE_BYTES_MAX)];
    let class = classify_bytes(head, plain.len() as u64);
    class.class == "plain_unityfs" && header_fields_verify(plain)
}

/// Recover a repeating-XOR key for one ciphertext by
/// known-plaintext anchors. Tries periods 1..=max_period
/// (ascending, so the shortest consistent period wins)
/// and, per period, format versions 6..=8 at offset 11.
/// Returns the key of the first candidate whose full
/// decryption verifies mechanically.
pub fn recover_key(cipher: &[u8], max_period: usize) -> Option<Vec<u8>> {
    if cipher.len() < 64 {
        return None;
    }
    let cap = max_period.min(ANCHOR_FIXED.len() + 1);
    for period in 1..=cap {
        for format in [6u8, 7, 8] {
            let mut key: Vec<Option<u8>> = vec![None; period];
            let mut consistent = true;
            let mut anchors: Vec<(usize, u8)> = ANCHOR_FIXED.to_vec();
            anchors.push((11, format));
            for (offset, plain_byte) in anchors {
                let slot = offset % period;
                let key_byte = cipher[offset] ^ plain_byte;
                match key[slot] {
                    Some(existing) if existing != key_byte => {
                        consistent = false;
                        break;
                    }
                    _ => key[slot] = Some(key_byte),
                }
            }
            if !consistent || key.iter().any(|slot| slot.is_none()) {
                continue;
            }
            let key: Vec<u8> = key.into_iter().map(|slot| slot.unwrap()).collect();
            let plain = xor_repeating(cipher, &key);
            if plaintext_verifies(&plain) {
                return Some(key);
            }
        }
    }
    None
}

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
/// following, name order per directory, house bounds).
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

fn parse_key_hex(text: &str) -> Result<Vec<u8>, FathomError> {
    let cleaned: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() || !cleaned.len().is_multiple_of(2) {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            "key_hex must be a non-empty even-length hex string".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    let bytes = cleaned.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16);
        let lo = (pair[1] as char).to_digit(16);
        match (hi, lo) {
            (Some(hi), Some(lo)) => out.push((hi * 16 + lo) as u8),
            _ => {
                return Err(FathomError::new(
                    ErrorCode::InvalidRequest,
                    "key_hex contains a non-hex character".to_string(),
                ));
            }
        }
    }
    Ok(out)
}

/// Decrypt a whole repeating-XOR UnityFS bundle set,
/// recovering the key from the bundles' own known
/// plaintext when no `key_hex` is supplied.
pub fn decrypt_xor_unityfs_set(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let explicit_key = match args.get("key_hex") {
        Some(Value::String(text)) => Some(parse_key_hex(text)?),
        Some(_) => {
            return Err(FathomError::new(
                ErrorCode::InvalidRequest,
                "key_hex must be a hex string".to_string(),
            ));
        }
        None => None,
    };
    let max_period = match args.get("max_period") {
        Some(value) => value.as_u64().ok_or_else(|| {
            FathomError::new(
                ErrorCode::InvalidRequest,
                "max_period must be a positive integer".to_string(),
            )
        })? as usize,
        None => DEFAULT_MAX_PERIOD,
    };
    if max_period == 0 || max_period > 256 {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            "max_period must be within 1..=256".to_string(),
        ));
    }

    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let out_dir = paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let metadata = std::fs::metadata(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot stat bundle-set target {}: {error}", target.display()),
        )
    })?;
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
    // One recovered key per distinct period, reused across
    // the set: the family construction is one key for the
    // whole set, and re-recovery per file would only
    // re-derive it. A file that fails verification under
    // the cached key falls back to its own recovery.
    let mut cached_key: Option<Vec<u8>> = explicit_key.clone();
    let mut recovered_period: Option<usize> = explicit_key.as_ref().map(|key| key.len());
    let mut recovered_key_sha256: Option<String> =
        explicit_key.as_ref().map(|key| sha256_hex(key));

    for file in &walk.files {
        let mut entry = json!({"source_path": file.rel});
        let action: &'static str = match std::fs::read(&file.path) {
            Ok(bytes) => {
                let size = bytes.len() as u64;
                entry["size"] = json!(size);
                let head = &bytes[..bytes.len().min(ENTROPY_SAMPLE_BYTES_MAX)];
                if classify_bytes(head, size).class == "plain_unityfs" {
                    let out_rel = format!("{}{}", file.rel, OUTPUT_SUFFIX);
                    match write_output(&out_dir, &out_rel, &bytes) {
                        Ok(digest) => {
                            entry["output_path"] = json!(out_rel);
                            entry["output_sha256"] = json!(digest);
                            entry["output_size"] = json!(size);
                            output_bytes += size;
                            "already_plain"
                        }
                        Err(error) => {
                            entry["reason"] = json!(format!("write_failed: {error}"));
                            "refused"
                        }
                    }
                } else {
                    let attempt = |key: &[u8]| -> Option<Vec<u8>> {
                        let plain = xor_repeating(&bytes, key);
                        if plaintext_verifies(&plain) {
                            Some(plain)
                        } else {
                            None
                        }
                    };
                    let mut plain: Option<Vec<u8>> = None;
                    if let Some(key) = &cached_key {
                        plain = attempt(key);
                    }
                    if plain.is_none() && explicit_key.is_none() {
                        if let Some(key) = recover_key(&bytes, max_period) {
                            plain = attempt(&key);
                            if plain.is_some() {
                                recovered_period = Some(key.len());
                                recovered_key_sha256 = Some(sha256_hex(&key));
                                cached_key = Some(key);
                            }
                        }
                    }
                    match plain {
                        Some(plain) => {
                            let out_rel = format!("{}{}", file.rel, OUTPUT_SUFFIX);
                            match write_output(&out_dir, &out_rel, &plain) {
                                Ok(digest) => {
                                    let phead =
                                        &plain[..plain.len().min(ENTROPY_SAMPLE_BYTES_MAX)];
                                    entry["declared_size"] =
                                        json!(classify_bytes(phead, plain.len() as u64).declared_size);
                                    entry["key_period"] = json!(recovered_period);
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
                        }
                        None => {
                            entry["reason"] = json!(
                                "key_recovery_failed: no period within the bound yields a mechanically verified UnityFS plaintext (signature/format/player-version anchors, revision printable, flags in the documented space, declared size == file length)"
                            );
                            "refused"
                        }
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
        "already_plain": counts["already_plain"],
        "decrypted": counts["decrypted"],
        "output_bytes": output_bytes,
        "refused": counts["refused"],
        "total_files": entries.len(),
    });
    let manifest = json!({
        "cipher": {
            "algorithm": "XOR",
            "key_period": recovered_period,
            "key_sha256": recovered_key_sha256,
            "mode": "repeating-key",
            "recovery": if explicit_key.is_some() {
                "operator-supplied key_hex; no recovery attempted"
            } else {
                "known-plaintext anchors over the UnityFS header (signature, format high bytes, player-version string), verified against the revision string, the ArchiveFlags space and the declared-size reconciliation"
            },
        },
        "container_map": "not_consulted: this title family spins indefinitely on the AssetBundle container map (extraction RECORD Phase 2, diag5); asset paths for the family are censused from the title's FileLogs/DependLogs listings instead",
        "errors": walk.errors,
        "files": entries,
        "root": target_name,
        "summary": summary,
        "tool": "decrypt_xor_unityfs_set",
        "walk_capped": walk.capped,
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|error| {
        FathomError::new(
            ErrorCode::ExecutionFailure,
            format!("xor decryption manifest does not serialise: {error}"),
        )
    })?;
    write_output(&out_dir, MANIFEST_FILE_NAME, &manifest_bytes)?;

    let total = manifest["files"].as_array().map_or(0, |rows| rows.len());
    let mut evidence_record = Evidence::new("decrypt_xor_unityfs_set", "game");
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
                "{} file(s) were refused by name in the manifest (key recovery or plaintext verification failed); they are written nowhere",
                counts["refused"]
            ),
        );
    }
    evidence_record.coverage.examined = total as u64;
    evidence_record.coverage.total = total as u64;
    evidence_record.coverage.exhaustive = !walk.capped;
    evidence_record.add_finding(Finding::new(
        "xor_unityfs_decryption",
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
    use fathom_core::config::Config;
    use fathom_core::registry::Registry;
    use std::fs;

    /// A minimal UnityFS bundle whose declared size
    /// reconciles (the WS1/WS2 fixture builder shape).
    fn make_bundle(payload_len: usize) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(b"UnityFS\0");
        out.extend_from_slice(&8u32.to_be_bytes());
        out.extend_from_slice(b"5.x.x\0");
        out.extend_from_slice(b"2022.3.9f1\0");
        let header_len = out.len() + 8 + 12;
        let total = (header_len + payload_len) as i64;
        out.extend_from_slice(&total.to_be_bytes());
        out.extend_from_slice(&74u32.to_be_bytes());
        out.extend_from_slice(&101u32.to_be_bytes());
        out.extend_from_slice(&0x243u32.to_be_bytes());
        out.resize(header_len + payload_len, 0);
        out
    }

    struct Fixture {
        manifest: Value,
        out_dir: PathBuf,
        root: PathBuf,
    }

    fn run_tool(test_name: &str, files: &[(&str, Vec<u8>)], extra: Value) -> Fixture {
        let root = std::env::temp_dir().join(format!(
            "fathom-xor-bundle-test-{}-{test_name}",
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
        let mut args = json!({
            "output_dir": out_dir.to_string_lossy(),
            "target": source.to_string_lossy(),
        });
        if let (Some(obj), Some(extra_obj)) = (args.as_object_mut(), extra.as_object()) {
            for (k, v) in extra_obj {
                obj.insert(k.clone(), v.clone());
            }
        }
        let value = decrypt_xor_unityfs_set(&Registry::new(), &config, &args).unwrap();
        let manifest_text = fs::read_to_string(out_dir.join(MANIFEST_FILE_NAME)).unwrap();
        let manifest: Value = serde_json::from_str(&manifest_text).unwrap();
        let text = value.to_string();
        assert!(text.contains("\"xor_unityfs_decryption\""), "{text}");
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
            .find(|row| row["source_path"] == source_path)
            .unwrap()
    }

    #[test]
    fn recovers_a_17_byte_period_key_and_decrypts() {
        let plain = make_bundle(512);
        let key: &[u8] = b"synthetic-key-17b";
        assert_eq!(key.len(), 17);
        let cipher = xor_repeating(&plain, key);
        let fixture = run_tool(
            "recover17",
            &[("a.je", cipher), ("sub/b.je", xor_repeating(&plain, key))],
            json!({}),
        );
        assert_eq!(fixture.manifest["summary"]["decrypted"], 2);
        assert_eq!(fixture.manifest["summary"]["refused"], 0);
        assert_eq!(fixture.manifest["cipher"]["key_period"], 17);
        assert_eq!(entry(&fixture.manifest, "a.je")["action"], "decrypted");
        let out = fs::read(fixture.out_dir.join("a.je.bundle")).unwrap();
        assert_eq!(out, plain);
        let _ = fs::remove_dir_all(&fixture.root);
    }

    #[test]
    fn explicit_key_hex_decrypts_without_recovery() {
        let plain = make_bundle(128);
        let key: &[u8] = b"abcde";
        let cipher = xor_repeating(&plain, key);
        let fixture = run_tool(
            "explicit",
            &[("a.je", cipher)],
            json!({"key_hex": "6162636465"}),
        );
        assert_eq!(fixture.manifest["summary"]["decrypted"], 1);
        assert_eq!(fixture.manifest["cipher"]["key_period"], 5);
        let _ = fs::remove_dir_all(&fixture.root);
    }

    #[test]
    fn plain_bundle_is_carried_through() {
        let plain = make_bundle(64);
        let fixture = run_tool("plain", &[("a.bundle", plain.clone())], json!({}));
        assert_eq!(fixture.manifest["summary"]["already_plain"], 1);
        let out = fs::read(fixture.out_dir.join("a.bundle.bundle")).unwrap();
        assert_eq!(out, plain);
        let _ = fs::remove_dir_all(&fixture.root);
    }

    #[test]
    fn unrecoverable_file_is_refused_by_name() {
        let garbage: Vec<u8> = (0..256u32).map(|i| (i * 37 % 251) as u8).collect();
        let fixture = run_tool("refused", &[("junk.je", garbage)], json!({}));
        assert_eq!(fixture.manifest["summary"]["refused"], 1);
        assert_eq!(entry(&fixture.manifest, "junk.je")["action"], "refused");
        assert!(!fixture.out_dir.join("junk.je.bundle").exists());
        let _ = fs::remove_dir_all(&fixture.root);
    }
}
