//! Asset-tree pre-flight census (UnityFS container classes).
//!
//! Clean-room mechanical classifier for the packing classes a
//! shipped Unity title's asset tree can present, built from the
//! publicly documented UnityFS header layout (the same layout
//! `unity.rs` parses: `"UnityFS\0"` magic, big-endian u32 format
//! version, two null-terminated version strings, big-endian i64
//! declared bundle size) plus the packing evidence of record from
//! the proving-ground pilots (W6 SiNiSistar-2, W9 HypnosisApp2 /
//! Nisekaiju, 2026-12-01).
//!
//! BLOCH: origin_lane=ntranch (proving-ground harvest), content_
//! label=sfw for the mechanism — a public-format container census;
//! the mechanism and its reports carry counts, sizes, offsets and
//! entropy values only, never asset payloads or game content.
//!
//! Why this verb exists: a standard AssetRipper/rung load attempts
//! only plain UnityFS at offset 0 and reports "failed files: 0"
//! for everything else — in W6, 3,146 encrypted `game_bin` blobs
//! (2.04 GB) were never attempted and the load still reported
//! success. This census walks EVERY file under the target tree
//! and classes each one mechanically, and its `not_attempted`
//! section names, with counts and bytes, exactly what such a load
//! would silently skip.
//!
//! Classification (exactly one class per readable file):
//! - `plain_unityfs`: UnityFS magic at offset 0 AND the header's
//!   declared bundle size equals the file size exactly.
//! - `prefixed_unityfs`: UnityFS magic first found at offset > 0
//!   within the scan window AND the declared size equals
//!   `filesize - offset` exactly. The offset is recorded.
//! - `encrypted_looking`: no UnityFS magic anywhere in the scan
//!   window AND the Shannon entropy of the sample (the first
//!   [`ENTROPY_SAMPLE_BYTES_MAX`] bytes, or the whole file when
//!   smaller; at least [`ENTROPY_SAMPLE_MIN_BYTES`] bytes) is at
//!   or above [`ENTROPY_THRESHOLD_BITS_PER_BYTE`] bits/byte.
//!   Supporting signals are recorded per file as evidence only
//!   (size is a multiple of 32; the first 16 bytes are shared
//!   with another file in the same directory) — they are not
//!   classification requirements.
//! - `unknown`: everything else, with the reason named —
//!   including a UnityFS-shaped header whose declared size does
//!   NOT reconcile (never silently classed plain or prefixed).
//!
//! Scan window: [`SCAN_WINDOW_BYTES`] (4 KiB) from the start of
//! the file. The one prefix of record is 128 bytes (W9); a 4 KiB
//! window is 32x that, still a single small bounded read per
//! file, and any "prefix" larger than that is indistinguishable
//! from a container this census does not model — it falls to the
//! entropy / unknown path and is named, never guessed.
//!
//! Entropy threshold: 7.5 bits/byte over a >= 256-byte sample.
//! AES ciphertext measures ~7.99 bits/byte (W6's blobs: distinct
//! high-entropy headers throughout); structured plaintext,
//! headers and text measure far below 7.5; the threshold sits
//! between the two populations with margin on both sides. The
//! class is named `encrypted_looking`, not `encrypted`: high
//! entropy is the observable, encryption is the inference a
//! reader draws from it plus the supporting signals.
//!
//! Fail-closed throughout: unreadable files and directories are
//! reported in `errors` by name, never skipped silently; a walk
//! that hits the house bounds says so (`walk_capped`) and its
//! counts are a floor, named as such in an evidence unknown.

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::{ARCHIVE_TARGET_BYTES_MAX, GAME_WALK_DEPTH_MAX, GAME_WALK_FILES_MAX};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

/// The UnityFS signature, NUL included (8 bytes).
pub const UNITYFS_MAGIC: &[u8] = b"UnityFS\0";
/// Bytes searched from the start of a file for the UnityFS magic.
pub const SCAN_WINDOW_BYTES: usize = 4096;
/// Most bytes sampled per file for the entropy measurement.
pub const ENTROPY_SAMPLE_BYTES_MAX: usize = 65_536;
/// Fewest sample bytes an entropy classification may rest on.
pub const ENTROPY_SAMPLE_MIN_BYTES: usize = 256;
/// Shannon-entropy floor for `encrypted_looking`, bits per byte.
pub const ENTROPY_THRESHOLD_BITS_PER_BYTE: f64 = 7.5;

/// The four classes, in census order.
pub const CLASSES: [&str; 4] = [
    "plain_unityfs",
    "prefixed_unityfs",
    "encrypted_looking",
    "unknown",
];

/// The classes a standard AssetRipper/rung load never attempts.
pub const NOT_ATTEMPTED_CLASSES: [&str; 3] = ["prefixed_unityfs", "encrypted_looking", "unknown"];

/// One file's classification.
#[derive(Debug, Clone, PartialEq)]
pub struct FileClass {
    /// One of [`CLASSES`].
    pub class: &'static str,
    /// Declared bundle size, when a UnityFS header parsed.
    pub declared_size: Option<i64>,
    /// Sample Shannon entropy, when computed (no-magic path).
    pub entropy: Option<f64>,
    /// Offset of the UnityFS magic, when found above offset 0.
    pub magic_offset: Option<u64>,
    /// Why the file is `unknown`, when it is.
    pub reason: Option<String>,
}

/// Parse the declared bundle size from a UnityFS header whose
/// magic starts at `offset` in `bytes`: u32 BE format version,
/// two NUL-terminated strings, then the i64 BE declared size.
/// Returns `None` when the header does not fit or a string is
/// unterminated within a bounded span — the caller fails closed.
fn parse_declared_size(bytes: &[u8], offset: usize) -> Option<i64> {
    let mut pos = offset.checked_add(UNITYFS_MAGIC.len())?;
    // u32 format version.
    if bytes.len() < pos + 4 {
        return None;
    }
    pos += 4;
    // Two NUL-terminated version strings, each bounded at 1 KiB.
    for _ in 0..2 {
        let limit = (pos + 1024).min(bytes.len());
        let end = bytes[pos..limit].iter().position(|&b| b == 0)? + pos;
        pos = end + 1;
    }
    if bytes.len() < pos + 8 {
        return None;
    }
    Some(i64::from_be_bytes(bytes[pos..pos + 8].try_into().ok()?))
}

/// First offset of the UnityFS magic within the scan window.
fn find_magic(head: &[u8]) -> Option<usize> {
    let window = head.len().min(SCAN_WINDOW_BYTES);
    if window < UNITYFS_MAGIC.len() {
        return None;
    }
    head[..window]
        .windows(UNITYFS_MAGIC.len())
        .position(|w| w == UNITYFS_MAGIC)
}

/// Shannon entropy of `sample`, in bits per byte.
pub fn shannon_entropy(sample: &[u8]) -> f64 {
    if sample.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in sample {
        counts[b as usize] += 1;
    }
    let len = sample.len() as f64;
    let mut entropy = 0.0f64;
    for &count in counts.iter() {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Classify one file from its head sample (the first
/// [`ENTROPY_SAMPLE_BYTES_MAX`] bytes, or the whole file when
/// smaller) and its exact size. Pure: the same bytes and size
/// always produce the same class.
pub fn classify_bytes(head: &[u8], file_size: u64) -> FileClass {
    if let Some(offset) = find_magic(head) {
        let declared = parse_declared_size(head, offset);
        let expected = file_size.saturating_sub(offset as u64);
        return match declared {
            Some(size) if size >= 0 && size as u64 == expected => FileClass {
                class: if offset == 0 {
                    "plain_unityfs"
                } else {
                    "prefixed_unityfs"
                },
                declared_size: Some(size),
                entropy: None,
                magic_offset: (offset > 0).then_some(offset as u64),
                reason: None,
            },
            Some(size) => FileClass {
                class: "unknown",
                declared_size: Some(size),
                entropy: None,
                magic_offset: (offset > 0).then_some(offset as u64),
                reason: Some(format!(
                    "declared_size_mismatch: header at offset {offset} declares {size} bytes, file holds {expected} bytes from that offset"
                )),
            },
            None => FileClass {
                class: "unknown",
                declared_size: None,
                entropy: None,
                magic_offset: (offset > 0).then_some(offset as u64),
                reason: Some(format!(
                    "unityfs_header_unparseable: magic at offset {offset} but the declared size does not fit the sampled header"
                )),
            },
        };
    }
    if file_size == 0 {
        return FileClass {
            class: "unknown",
            declared_size: None,
            entropy: None,
            magic_offset: None,
            reason: Some("empty_file".to_string()),
        };
    }
    let entropy = shannon_entropy(head);
    if head.len() >= ENTROPY_SAMPLE_MIN_BYTES && entropy >= ENTROPY_THRESHOLD_BITS_PER_BYTE {
        FileClass {
            class: "encrypted_looking",
            declared_size: None,
            entropy: Some(entropy),
            magic_offset: None,
            reason: None,
        }
    } else if head.len() < ENTROPY_SAMPLE_MIN_BYTES {
        FileClass {
            class: "unknown",
            declared_size: None,
            entropy: Some(entropy),
            magic_offset: None,
            reason: Some(format!(
                "sample_too_small: {} bytes sampled, below the {ENTROPY_SAMPLE_MIN_BYTES}-byte entropy floor, and no UnityFS magic in the scan window",
                head.len()
            )),
        }
    } else {
        FileClass {
            class: "unknown",
            declared_size: None,
            entropy: Some(entropy),
            magic_offset: None,
            reason: Some(format!(
                "no_unityfs_magic_low_entropy: entropy {entropy:.3} bits/byte is below the {ENTROPY_THRESHOLD_BITS_PER_BYTE} threshold and no UnityFS magic appears in the {SCAN_WINDOW_BYTES}-byte scan window"
            )),
        }
    }
}

/// Read up to [`ENTROPY_SAMPLE_BYTES_MAX`] bytes from the start
/// of a file.
fn read_head(path: &Path) -> Result<Vec<u8>, std::io::Error> {
    let mut file = std::fs::File::open(path)?;
    let mut buffer = vec![0u8; ENTROPY_SAMPLE_BYTES_MAX];
    let mut filled = 0usize;
    while filled < buffer.len() {
        let read = file.read(&mut buffer[filled..])?;
        if read == 0 {
            break;
        }
        filled += read;
    }
    buffer.truncate(filled);
    Ok(buffer)
}

/// One walked file: path facts gathered before classification.
struct WalkedFile {
    bytes: u64,
    path: PathBuf,
    rel: String,
}

/// The bounded walk result (the `census_game_tree` walk shape:
/// no directory-symlink following, name order per directory).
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
                let bytes = std::fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
                walk.files.push(WalkedFile { bytes, path, rel });
            }
        }
    }
    walk.files.sort_by(|a, b| a.rel.cmp(&b.rel));
    walk
}

/// Directory portion of a relative path ("" at the tree root).
fn parent_of(rel: &str) -> &str {
    match rel.rfind('/') {
        Some(index) => &rel[..index],
        None => "",
    }
}

/// Pre-flight asset census over one title asset tree.
pub fn census_asset_tree(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    let metadata = std::fs::metadata(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!(
                "cannot stat asset-tree target {}: {error}",
                target.display()
            ),
        )
    })?;
    let target_name = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();

    let mut walk = if metadata.is_dir() {
        walk_tree(&target)
    } else {
        Walk {
            capped: false,
            errors: Vec::new(),
            files: vec![WalkedFile {
                bytes: metadata.len(),
                path: target.clone(),
                rel: target_name.clone(),
            }],
        }
    };

    // Classify every walked file; unreadable files are errors
    // by name, never skipped.
    struct Classified {
        class: FileClass,
        first_block: Vec<u8>,
        rel: String,
        size: u64,
    }
    let mut classified: Vec<Classified> = Vec::new();
    for file in &walk.files {
        match read_head(&file.path) {
            Ok(head) => {
                let first_block = head.iter().take(16).copied().collect::<Vec<u8>>();
                classified.push(Classified {
                    class: classify_bytes(&head, file.bytes),
                    first_block,
                    rel: file.rel.clone(),
                    size: file.bytes,
                });
            }
            Err(error) => walk.errors.push(json!({
                "error": format!("cannot read file: {error}"),
                "path": file.rel.clone(),
            })),
        }
    }

    // Supporting signal: an encrypted-looking file's first
    // 16 bytes shared with another file in the same directory.
    let mut block_counts: BTreeMap<(String, Vec<u8>), usize> = BTreeMap::new();
    for file in &classified {
        if file.class.class == "encrypted_looking" {
            *block_counts
                .entry((parent_of(&file.rel).to_string(), file.first_block.clone()))
                .or_default() += 1;
        }
    }

    let mut per_class: BTreeMap<&'static str, (u64, u64)> =
        CLASSES.iter().map(|class| (*class, (0, 0))).collect();
    let mut file_rows: Vec<Value> = Vec::new();
    let mut total_bytes: u64 = 0;
    for file in &classified {
        let entry = per_class.get_mut(file.class.class).expect("known class");
        entry.0 += 1;
        entry.1 += file.size;
        total_bytes += file.size;
        let mut row = json!({
            "class": file.class.class,
            "path": file.rel,
            "size": file.size,
        });
        if file.class.class == "prefixed_unityfs" {
            row["offset"] = json!(file.class.magic_offset.unwrap_or(0));
        }
        if let Some(declared) = file.class.declared_size {
            row["declared_size"] = json!(declared);
        }
        if let Some(entropy) = file.class.entropy {
            row["entropy"] = json!(entropy);
        }
        if let Some(reason) = &file.class.reason {
            row["reason"] = json!(reason);
        }
        if file.class.class == "encrypted_looking" {
            let shared = block_counts
                .get(&(parent_of(&file.rel).to_string(), file.first_block.clone()))
                .copied()
                .unwrap_or(0)
                > 1;
            row["signals"] = json!({
                "first_block_shared_in_dir": shared,
                "size_multiple_of_32": file.size % 32 == 0,
            });
        }
        file_rows.push(row);
    }

    let class_rows: Vec<Value> = CLASSES
        .iter()
        .map(|class| {
            let (count, bytes) = per_class[class];
            json!({"bytes": bytes, "class": class, "count": count})
        })
        .collect();
    let (na_count, na_bytes) =
        NOT_ATTEMPTED_CLASSES
            .iter()
            .fold((0u64, 0u64), |(count, bytes), class| {
                let (c, b) = per_class[class];
                (count + c, bytes + b)
            });
    let not_attempted = json!({
        "basis": "a standard AssetRipper/rung load attempts only plain_unityfs at offset 0; every other class is silently skipped and the load reports failed files: 0 (W6/W9 pilots, 2026-12-01)",
        "bytes": na_bytes,
        "classes": NOT_ATTEMPTED_CLASSES,
        "count": na_count,
        "per_class": NOT_ATTEMPTED_CLASSES.iter().map(|class| {
            let (count, bytes) = per_class[class];
            json!({"bytes": bytes, "class": class, "count": count})
        }).collect::<Vec<_>>(),
    });

    let census = json!({
        "classes": class_rows,
        "entropy_sample_bytes_max": ENTROPY_SAMPLE_BYTES_MAX,
        "entropy_sample_min_bytes": ENTROPY_SAMPLE_MIN_BYTES,
        "entropy_threshold_bits_per_byte": ENTROPY_THRESHOLD_BITS_PER_BYTE,
        "errors": walk.errors,
        "files": file_rows,
        "not_attempted": not_attempted,
        "root": target_name,
        "scan_window_bytes": SCAN_WINDOW_BYTES,
        "total_bytes": total_bytes,
        "total_files": classified.len(),
        "walk_capped": walk.capped,
    });

    let mut evidence_record = Evidence::new("census_asset_tree", "game");
    if metadata.is_file()
        && let Ok(subject) = subject_for_file_with_bound(&target, ARCHIVE_TARGET_BYTES_MAX)
    {
        evidence_record.subject = Some(subject);
    }
    if walk.capped {
        evidence_record.add_unknown(
            "walk coverage",
            format!(
                "the tree walk stopped at a bound (GAME_WALK_FILES_MAX {GAME_WALK_FILES_MAX} files / depth {GAME_WALK_DEPTH_MAX}); counts are a floor, not a total"
            ),
        );
    }
    evidence_record.add_finding(Finding::new(
        "asset_tree_census",
        Confidence::Observed,
        census,
    ));
    Ok(evidence_record.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fathom_core::config::Config;
    use fathom_core::registry::Registry;
    use std::fs;

    /// A minimal UnityFS bundle whose declared size reconciles:
    /// header (magic, format 7, "5.x.x", "2021.3.1f1", declared
    /// size, three zero u32s) plus a zero payload.
    fn make_bundle(payload_len: usize) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(UNITYFS_MAGIC);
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

    /// Deterministic high-entropy bytes (xorshift64*), asserted
    /// magic-free by the tests that use them.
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

    // ---- validation ----

    #[test]
    fn plain_bundle_classes_plain() {
        let bundle = make_bundle(64);
        let class = classify_bytes(&bundle, bundle.len() as u64);
        assert_eq!(class.class, "plain_unityfs");
        assert_eq!(class.declared_size, Some(bundle.len() as i64));
        assert_eq!(class.magic_offset, None);
    }

    #[test]
    fn prefixed_bundle_classes_prefixed_at_128() {
        let bundle = make_bundle(64);
        let mut prefixed = vec![0x0fu8; 128];
        prefixed.extend_from_slice(&bundle);
        let class = classify_bytes(&prefixed, prefixed.len() as u64);
        assert_eq!(class.class, "prefixed_unityfs");
        assert_eq!(class.magic_offset, Some(128));
        assert_eq!(class.declared_size, Some(bundle.len() as i64));
    }

    #[test]
    fn high_entropy_blob_classes_encrypted_looking() {
        let blob = prng_bytes(8192, 0x5eed);
        assert!(find_magic(&blob).is_none());
        let class = classify_bytes(&blob, blob.len() as u64);
        assert_eq!(class.class, "encrypted_looking");
        let entropy = class.entropy.expect("entropy recorded");
        assert!(entropy >= ENTROPY_THRESHOLD_BITS_PER_BYTE, "{entropy}");
    }

    // ---- adversarial ----

    #[test]
    fn size_mismatched_header_is_unknown_not_plain() {
        let mut bundle = make_bundle(64);
        let len = bundle.len();
        // Corrupt the declared size: header claims one byte more.
        let declared_at = UNITYFS_MAGIC.len() + 4 + 6 + 11;
        bundle[declared_at..declared_at + 8].copy_from_slice(&((len as i64 + 1).to_be_bytes()));
        let class = classify_bytes(&bundle, len as u64);
        assert_eq!(class.class, "unknown");
        assert!(
            class
                .reason
                .as_deref()
                .unwrap_or("")
                .contains("declared_size_mismatch"),
            "{class:?}"
        );
    }

    #[test]
    fn empty_file_is_unknown() {
        let class = classify_bytes(&[], 0);
        assert_eq!(class.class, "unknown");
        assert_eq!(class.reason.as_deref(), Some("empty_file"));
    }

    #[test]
    fn text_file_is_unknown_low_entropy() {
        let text = "the quick brown fox jumps over the lazy dog\n".repeat(64);
        let class = classify_bytes(text.as_bytes(), text.len() as u64);
        assert_eq!(class.class, "unknown");
        assert!(
            class
                .reason
                .as_deref()
                .unwrap_or("")
                .contains("no_unityfs_magic_low_entropy"),
            "{class:?}"
        );
    }

    #[test]
    fn plain_fixture_is_neither_prefixed_nor_encrypted() {
        // Positive control against class bleed: the plain
        // fixture must land in exactly one class.
        let bundle = make_bundle(4096);
        let class = classify_bytes(&bundle, bundle.len() as u64);
        assert_eq!(class.class, "plain_unityfs");
        assert_ne!(class.class, "prefixed_unityfs");
        assert_ne!(class.class, "encrypted_looking");
        assert!(class.entropy.is_none());
    }

    // ---- handler (the verb surface) ----

    fn run_census(test_name: &str, files: &[(&str, Vec<u8>)]) -> Value {
        let root = std::env::temp_dir().join(format!(
            "fathom-asset-tree-test-{}-{test_name}",
            std::process::id()
        ));
        let tree = root.join("tree");
        fs::create_dir_all(&tree).unwrap();
        for (name, bytes) in files {
            let path = tree.join(name);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, bytes).unwrap();
        }
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let args = json!({"target": tree.to_string_lossy()});
        census_asset_tree(&Registry::new(), &config, &args).unwrap()
    }

    #[test]
    fn handler_censuses_mixed_tree() {
        let bundle = make_bundle(64);
        let mut prefixed = vec![0x0fu8; 128];
        prefixed.extend_from_slice(&bundle);
        let blob_a = prng_bytes(4096, 0xa);
        let mut blob_b = blob_a[..16].to_vec();
        blob_b.extend_from_slice(&prng_bytes(4080, 0xb));
        let value = run_census(
            "mixed",
            &[
                ("plain.bundle", bundle),
                ("sub/prefixed.bundle", prefixed),
                ("sub/blob_a.bin", blob_a),
                ("sub/blob_b.bin", blob_b),
                ("notes.txt", b"hello asset tree\n".repeat(32)),
            ],
        );
        let text = value.to_string();
        assert!(text.contains("\"plain_unityfs\""), "{text}");
        assert!(text.contains("\"prefixed_unityfs\""), "{text}");
        assert!(text.contains("\"encrypted_looking\""), "{text}");
        assert!(text.contains("\"not_attempted\""), "{text}");
        // Both blobs share their first block in the same dir.
        assert!(
            text.contains("\"first_block_shared_in_dir\":true"),
            "{text}"
        );
    }

    #[test]
    fn handler_triple_run_byte_identical() {
        let files: Vec<(&str, Vec<u8>)> = vec![
            ("a.bundle", make_bundle(32)),
            ("b.bin", prng_bytes(2048, 0xc)),
        ];
        let a = run_census("triple", &files).to_string();
        let b = run_census("triple", &files).to_string();
        let c = run_census("triple", &files).to_string();
        assert_eq!(a, b);
        assert_eq!(b, c);
    }
}
