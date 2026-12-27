//! RPG Maker MV/MZ encrypted image decryption
//! (D-1651): the `.rpgmvp` counterpart to the MV audio
//! lane in `audio_re`.
//!
//! The format is the one the audio lane already proves
//! against the corpus: every encrypted file carries a
//! 16-byte fake header (the literal `RPGMV` signature
//! plus the format's fixed version bytes); decryption
//! drops the header, XORs the first 16 body bytes with
//! the 16-byte key, and copies the rest verbatim. MV
//! carries the tree under a `www` directory, MZ at the
//! game root directly; both keep `data/System.json`
//! with the `encryptionKey` and the `hasEncryptedImages`
//! flag, and both generations use the identical byte
//! format (proven on real MV titles; the MZ layout is
//! covered by fixture — see the module tests).
//!
//! The never-record discipline is the lane's reason to
//! exist: the key is read from the title's own
//! System.json at runtime, held in memory only, and
//! never written to a manifest, a log, an error message,
//! or any other artifact. Error paths name the failure,
//! never the key material. The census in `game` is
//! untouched: it still records only that a key is
//! present, never the key.
//!
//! Fail-closed writes: a decrypted payload is written
//! only when it parses as a supported image container
//! (PNG, WebP, or JPEG) with non-zero dimensions — the
//! checked headers all sit inside the 16 keyed bytes
//! or immediately after them, so the check is
//! decisive. Some titles ship WebP or JPEG payloads
//! under .rpgmvp names; the engine serves them by
//! blob URL, so the container, not the extension, is
//! the verification surface, and the output file
//! carries the detected container's extension. A payload that fails
//! (wrong key, corrupt source) is recorded in the
//! manifest as `unverified` and never written: image
//! plaintext that cannot be verified is garbage, not
//! study material. The audio lane holds the same line
//! under its own status name — it records
//! `decrypted_unverified` and never writes.
//!
//! Multi-key clustering (the #290 shape, TOOLING-GAP-
//! 290-1): a title's media set can be partitioned across
//! more than one key (base game + a re-encrypted subset),
//! so the located key (System.json, or the engine
//! literal when System.json is stripped of it) is
//! only the *primary* candidate. Every encrypted image also derives a
//! candidate key from its own first block — a PNG's
//! first 16 plaintext bytes are known constants — and a
//! file that fails under the primary key is tried
//! against every other candidate. Files cluster by the
//! candidate that verifies them; the manifest reports
//! the partition as cluster indices and counts, never
//! key material. A file no candidate verifies stays
//! `unverified`: fail-closed per file, never an abort
//! of the whole title.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding};
use fathom_core::limits::{
    GAME_EXTRACT_BYTES_MAX, MV_FILE_BYTES_MAX, MV_FILES_MAX, MV_SYSTEM_JSON_BYTES_MAX,
};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};

use crate::audio_re::{mv_decrypt, mv_key_from_hex, mv_png_candidate_key, write_atomic};

type Result<T> = std::result::Result<T, FathomError>;

fn mismatch(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

fn resource(message: String) -> FathomError {
    FathomError::new(ErrorCode::ResourceConstraint, message)
}

fn unsupported(message: String) -> FathomError {
    FathomError::new(ErrorCode::UnsupportedTarget, message)
}

/// MZ's native encrypted-image naming: the real image
/// extension plus a trailing underscore (`title.png_`,
/// `face.jpg_`). The byte format is identical to
/// `.rpgmvp` (same fake header, same XOR) — only the
/// discovery name differs. MV titles use `.rpgmvp`;
/// MZ titles shipped from the editor use this form.
const MZ_IMAGE_EXTENSIONS: [&str; 4] = ["png_", "jpg_", "jpeg_", "webp_"];

/// Cap on candidate keys per title (the System.json
/// primary plus keys derived from the title's own
/// images). Past the cap, further candidates are not
/// derived and their files stay `unverified` — bounded
/// work, fail closed.
const CANDIDATE_KEYS_MAX: usize = 64;

/// Bytes of an encrypted file read to derive its
/// candidate key: the 16-byte fake header plus the 16
/// keyed body bytes.
const CANDIDATE_HEAD_BYTES: usize = 32;

/// The PNG signature every decrypted image must carry.
const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// Bytes of an encrypted file decrypted per candidate
/// during cluster selection: the fake header plus
/// enough body to classify the payload (the PNG
/// checked span is 33 plaintext bytes; WebP and JPEG
/// are recognised from their head structure). The
/// winning candidate is always re-verified over the
/// whole file before any write.
const VERIFY_HEAD_BYTES: usize = 64;

/// Locate the game root: the target itself or its `www`
/// child must carry `data/System.json` (the same search
/// the audio lane performs — MV nests under `www`, MZ
/// sits at the root).
fn locate_game_root(target: &Path) -> Result<PathBuf> {
    [target.to_path_buf(), target.join("www")]
        .into_iter()
        .find(|candidate| candidate.join("data/System.json").is_file())
        .ok_or_else(|| {
            unsupported("no data/System.json under the target or its www directory".into())
        })
}

/// Read System.json (bounded) and return the in-memory
/// key plus the `hasEncryptedImages` flag. The key text
/// is consumed here and never leaves this function
/// except as decoded bytes; no error message carries
/// any part of it.
fn read_system_key(game_root: &Path) -> Result<([u8; 16], bool, &'static str)> {
    let system_path = game_root.join("data/System.json");
    let metadata = std::fs::metadata(&system_path)
        .map_err(|error| mismatch(format!("cannot stat System.json: {error}")))?;
    if metadata.len() > MV_SYSTEM_JSON_BYTES_MAX {
        return Err(resource(format!(
            "System.json over {MV_SYSTEM_JSON_BYTES_MAX} bytes"
        )));
    }
    let system_bytes = std::fs::read(&system_path)
        .map_err(|error| mismatch(format!("cannot read System.json: {error}")))?;
    let system: Value = serde_json::from_slice(&system_bytes)
        .map_err(|error| mismatch(format!("System.json is not valid JSON: {error}")))?;
    let (key, key_source) = match system.get("encryptionKey").and_then(Value::as_str) {
        Some(key_text) => (
            mv_key_from_hex(key_text).ok_or_else(|| {
                unsupported("System.json encryptionKey is not 32 hex characters".into())
            })?,
            "system_json",
        ),
        None => match crate::audio_re::mv_engine_key(game_root) {
            Some(key) => (key, "engine_literal"),
            None => {
                return Err(unsupported(
                    "System.json carries no encryptionKey and no engine key literal was found in js/rpg_core.js"
                        .into(),
                ));
            }
        },
    };
    let has_encrypted_images = system
        .get("hasEncryptedImages")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Ok((key, has_encrypted_images, key_source))
}

/// Verify decrypted bytes as a PNG and return its
/// dimensions: the 8-byte signature, then the first
/// chunk must be a 13-byte IHDR with non-zero width and
/// height. The whole checked span is inside or beside
/// the keyed region, so a wrong key cannot pass.
fn png_dimensions(plain: &[u8]) -> Option<(u32, u32)> {
    if plain.len() < 33 || !plain.starts_with(PNG_SIGNATURE) {
        return None;
    }
    let ihdr_len = u32::from_be_bytes(plain[8..12].try_into().ok()?);
    if ihdr_len != 13 || &plain[12..16] != b"IHDR" {
        return None;
    }
    let width = u32::from_be_bytes(plain[16..20].try_into().ok()?);
    let height = u32::from_be_bytes(plain[20..24].try_into().ok()?);
    if width == 0 || height == 0 {
        return None;
    }
    Some((width, height))
}

/// Why one encrypted image was refused. The lane turns
/// each refusal into a manifest status; no plaintext is
/// produced on either arm.
#[derive(Debug, PartialEq, Eq)]
enum DecryptRefusal {
    /// The payload lacks the RPGMV fake header.
    BadHeader,
    /// Decryption ran but the payload does not parse
    /// as a supported image container (PNG, WebP, or
    /// JPEG): wrong key or corrupt source.
    Unverified,
}

/// What a verified decrypted image payload is: the
/// container kind, the extension its output file
/// carries, and its dimensions as stated by the
/// container header.
#[derive(Debug, PartialEq, Eq)]
struct ImagePayload {
    kind: &'static str,
    extension: &'static str,
    dimensions: Option<(u32, u32)>,
}

/// Verify decrypted bytes as a WebP and return its
/// dimensions: the RIFF header with the WEBP form
/// type, a RIFF size field that accounts for every
/// byte, and a VP8 / VP8L / VP8X first chunk stating
/// non-zero dimensions.
fn webp_dimensions(plain: &[u8]) -> Option<(u32, u32)> {
    webp_dimensions_sized(plain, plain.len())
}

/// The WebP check against a stated full plaintext
/// length: `plain` may be only the head of the
/// payload (every field the check reads sits inside
/// the first 30 bytes), while the RIFF size field
/// must account for the complete payload, whose
/// length the caller knows from the encrypted file.
fn webp_dimensions_sized(plain: &[u8], full_len: usize) -> Option<(u32, u32)> {
    if plain.len() < 20 || !plain.starts_with(b"RIFF") || &plain[8..12] != b"WEBP" {
        return None;
    }
    let riff_size = u32::from_le_bytes(plain[4..8].try_into().ok()?);
    if u64::from(riff_size) + 8 != full_len as u64 {
        return None;
    }
    match &plain[12..16] {
        b"VP8X" => {
            if plain.len() < 30 {
                return None;
            }
            let width = u32::from_le_bytes([plain[24], plain[25], plain[26], 0]) + 1;
            let height = u32::from_le_bytes([plain[27], plain[28], plain[29], 0]) + 1;
            Some((width, height))
        }
        b"VP8L" => {
            if plain.len() < 25 || plain[20] != 0x2f {
                return None;
            }
            let byte = |index: usize| u32::from(plain[index]);
            let width = (((byte(22) & 0x3f) << 8) | byte(21)) + 1;
            let height = (((byte(24) & 0x0f) << 10) | (byte(23) << 2) | (byte(22) >> 6)) + 1;
            Some((width, height))
        }
        b"VP8 " => {
            if plain.len() < 30 || plain[23..26] != [0x9d, 0x01, 0x2a] {
                return None;
            }
            let width = u32::from(u16::from_le_bytes(plain[26..28].try_into().ok()?)) & 0x3fff;
            let height = u32::from(u16::from_le_bytes(plain[28..30].try_into().ok()?)) & 0x3fff;
            if width == 0 || height == 0 {
                return None;
            }
            Some((width, height))
        }
        _ => None,
    }
}

/// Verify decrypted bytes as a JPEG and return its
/// dimensions from the first SOF0/SOF2 segment: SOI
/// magic at the head, the EOI marker at the tail,
/// and a bounded marker walk in between.
fn jpeg_dimensions(plain: &[u8]) -> Option<(u32, u32)> {
    if plain.len() < 4 || !plain.starts_with(&[0xff, 0xd8, 0xff]) || !plain.ends_with(&[0xff, 0xd9])
    {
        return None;
    }
    let mut cursor = 2usize;
    while cursor + 4 <= plain.len() {
        if plain[cursor] != 0xff {
            return None;
        }
        let marker = plain[cursor + 1];
        if marker == 0xd9 {
            return None;
        }
        // Standalone markers carry no length field.
        if marker == 0xd8 || (0xd0..=0xd7).contains(&marker) || marker == 0x01 {
            cursor += 2;
            continue;
        }
        let segment_len = usize::from(u16::from_be_bytes(
            plain[cursor + 2..cursor + 4].try_into().ok()?,
        ));
        if segment_len < 2 || cursor + 2 + segment_len > plain.len() {
            return None;
        }
        if (marker == 0xc0 || marker == 0xc2) && segment_len >= 7 {
            let height = u32::from(u16::from_be_bytes(
                plain[cursor + 5..cursor + 7].try_into().ok()?,
            ));
            let width = u32::from(u16::from_be_bytes(
                plain[cursor + 7..cursor + 9].try_into().ok()?,
            ));
            if width == 0 || height == 0 {
                return None;
            }
            return Some((width, height));
        }
        cursor += 2 + segment_len;
    }
    None
}

/// Classify a decrypted payload as a supported image
/// container, or refuse it.
fn classify_image(plain: &[u8]) -> Option<ImagePayload> {
    if let Some(dimensions) = png_dimensions(plain) {
        return Some(ImagePayload {
            kind: "png",
            extension: "png",
            dimensions: Some(dimensions),
        });
    }
    if let Some(dimensions) = webp_dimensions(plain) {
        return Some(ImagePayload {
            kind: "webp",
            extension: "webp",
            dimensions: Some(dimensions),
        });
    }
    if let Some(dimensions) = jpeg_dimensions(plain) {
        return Some(ImagePayload {
            kind: "jpeg",
            extension: "jpg",
            dimensions: Some(dimensions),
        });
    }
    None
}

/// Decrypt one encrypted image and verify it as a
/// supported image container, returning the plaintext
/// and its classification. Fail-closed: a bad fake
/// header and a payload that does not verify (wrong
/// key or corrupt source) both refuse, and no
/// plaintext leaves this function on failure.
fn decrypt_image(
    bytes: &[u8],
    key: &[u8; 16],
) -> std::result::Result<(Vec<u8>, ImagePayload), DecryptRefusal> {
    let plain = mv_decrypt(bytes, key).ok_or(DecryptRefusal::BadHeader)?;
    let payload = classify_image(&plain).ok_or(DecryptRefusal::Unverified)?;
    Ok((plain, payload))
}

/// Collect the candidate keys for one title: the
/// System.json primary first (cluster 0), then the key
/// derived from each encrypted image's own first block,
/// in sorted file order, deduplicated, capped at
/// CANDIDATE_KEYS_MAX. Deterministic by construction —
/// the same tree always yields the same candidate list,
/// so cluster indices are stable across runs. Only file
/// heads are read here (CANDIDATE_HEAD_BYTES each);
/// unreadable or headerless files derive nothing.
fn collect_candidate_keys(files: &[PathBuf], primary: &[u8; 16]) -> Vec<[u8; 16]> {
    let mut keys: Vec<[u8; 16]> = vec![*primary];
    for file_path in files {
        if keys.len() >= CANDIDATE_KEYS_MAX {
            break;
        }
        let Ok(file) = std::fs::File::open(file_path) else {
            continue;
        };
        let mut head: Vec<u8> = Vec::new();
        if file
            .take(CANDIDATE_HEAD_BYTES as u64)
            .read_to_end(&mut head)
            .is_err()
        {
            continue;
        }
        if let Some(candidate) = mv_png_candidate_key(&head)
            && !keys.contains(&candidate)
        {
            keys.push(candidate);
        }
    }
    keys
}

/// Bounded sorted walk of the image tree collecting
/// encrypted image files: `.rpgmvp` (MV naming) and
/// the MZ underscore forms in `MZ_IMAGE_EXTENSIONS`
/// (the audio lane's walk shape).
fn collect_images(img_root: &Path) -> Result<Vec<PathBuf>> {
    let mut files: Vec<PathBuf> = Vec::new();
    if !img_root.is_dir() {
        return Ok(files);
    }
    let mut stack: Vec<PathBuf> = vec![img_root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(&dir)
            .map_err(|error| mismatch(format!("cannot walk image tree: {error}")))?
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .collect();
        entries.sort();
        for entry in entries {
            if entry.is_dir() {
                stack.push(entry);
            } else if entry.is_file()
                && entry
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| {
                        ext.eq_ignore_ascii_case("rpgmvp")
                            || MZ_IMAGE_EXTENSIONS
                                .iter()
                                .any(|mz| ext.eq_ignore_ascii_case(mz))
                    })
            {
                files.push(entry);
            }
        }
    }
    files.sort();
    if files.len() > MV_FILES_MAX {
        return Err(resource(format!(
            "encrypted image file count {} exceeds the bound ({MV_FILES_MAX})",
            files.len()
        )));
    }
    Ok(files)
}

/// Decrypt and extract a RPG Maker MV/MZ game's
/// encrypted images (.rpgmvp) from its game tree into
/// an output directory under a target root, using the
/// encryptionKey in data/System.json (the key itself is
/// never recorded), with a manifest whose rows verify
/// the decrypted payload as a PNG, WebP, or JPEG
/// container; each file is tried against every
/// candidate key and a verified row carries the
/// verifying candidate's cluster index; payloads that
/// fail verification under every candidate are
/// recorded, never written.
pub fn extract_rpgmaker_mv_images(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_arg = require_str(args, "output_dir")?;
    let output_dir = paths::validate_output_dir(config, Path::new(output_arg))?;
    let mut evidence = Evidence::new("extract_rpgmaker_mv_images", "rpgmaker");
    let game_root = locate_game_root(&path)?;
    let (key, has_encrypted_images, key_source) = read_system_key(&game_root)?;
    let files = collect_images(&game_root.join("img"))?;
    let keys = collect_candidate_keys(&files, &key);
    let mut rows: Vec<Value> = Vec::new();
    let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
    let mut spent: u64 = 0;
    for file_path in &files {
        let status = process_image(
            file_path,
            &game_root,
            &output_dir,
            &keys,
            &mut spent,
            &mut rows,
        );
        *counts.entry(status).or_insert(0) += 1;
    }
    // The multi-key partition: verified files grouped by
    // the index of the candidate key that verified them.
    // Indices and counts only — never key material.
    let mut key_clusters: BTreeMap<String, u64> = BTreeMap::new();
    for row in &rows {
        if row["status"] == json!("verified")
            && let Some(cluster) = row["key_cluster"].as_u64()
        {
            *key_clusters.entry(cluster.to_string()).or_insert(0) += 1;
        }
    }
    evidence.add_unknown(
        "retention",
        "directory targets carry no single subject hash; the manifest is written to the output directory but not proof-retained",
    );
    let manifest = json!({
        "candidate_keys": keys.len(),
        "entries": rows,
        "format": "RPG Maker MV/MZ encrypted images (.rpgmvp / MZ .png_/.jpg_/.jpeg_/.webp_)",
        "has_encrypted_images": has_encrypted_images,
        "key_source": key_source,
        "notes": [
            "decryption drops the 16-byte fake header and XORs the first 16 body bytes with the encryption key (located in System.json, or in the engine's js/rpg_core.js when System.json is stripped of it); no key is ever recorded",
            "candidate keys are the located key (cluster 0) plus the key derived from each encrypted image's own first block; a file is tried against every candidate and clusters under the one that verifies it (the #290 multi-key shape); the manifest reports the partition as cluster indices and counts, never key material",
            "status verified means the decrypted payload parses as a supported image container (PNG signature + IHDR, WebP RIFF + VP8 chunk, or JPEG SOI/SOF/EOI, each with non-zero dimensions) and the output extension follows the detected container; payloads that fail verification under every candidate are recorded, never written",
        ],
        "source": game_root.display().to_string(),
        "totals": {
            "bad_header": counts.get("bad_header").copied().unwrap_or(0),
            "entries": files.len(),
            "failed": counts.get("failed").copied().unwrap_or(0),
            "key_clusters": key_clusters,
            "skipped_budget": counts.get("skipped_budget").copied().unwrap_or(0),
            "unverified": counts.get("unverified").copied().unwrap_or(0),
            "verified": counts.get("verified").copied().unwrap_or(0),
        },
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| mismatch(format!("cannot serialise manifest: {error}")))?;
    std::fs::create_dir_all(&output_dir)
        .map_err(|error| mismatch(format!("cannot create output directory: {error}")))?;
    std::fs::write(output_dir.join("manifest.json"), &manifest_bytes)
        .map_err(|error| mismatch(format!("cannot write manifest: {error}")))?;
    evidence.coverage.examined = rows.len() as u64;
    evidence.coverage.total = rows.len() as u64;
    evidence.coverage.exhaustive = evidence.unknowns.is_empty();
    evidence.add_finding(Finding::new(
        "rpgmaker_mv_image_extract",
        Confidence::Observed,
        json!({
            "bytes_written": spent,
            "candidate_keys": keys.len(),
            "entries": files.len(),
            "format": "RPG Maker MV/MZ encrypted images",
            "game_root": game_root.display().to_string(),
            "has_encrypted_images": has_encrypted_images,
            "key_source": key_source,
            "key_clusters": manifest["totals"]["key_clusters"],
            "output_dir": output_dir.display().to_string(),
        }),
    ));
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({"entries": manifest["entries"], "returned": rows.len(), "total": rows.len()}),
    ));
    Ok(evidence.to_value())
}

/// Classify a decrypted head prefix as a supported
/// image container, given the length the complete
/// file decrypts to. PNG is decided outright — its
/// checked span is 33 bytes, inside the head. WebP is
/// decided by its RIFF/VP8 header, with the RIFF size
/// field checked against the full length. JPEG is
/// recognised by its SOI magic only: a provisional
/// hit that the full-file verification in
/// `decrypt_image` must still confirm. Head
/// classification only selects candidates; nothing is
/// written on it alone.
fn classify_image_head(plain_head: &[u8], full_plain_len: usize) -> Option<ImagePayload> {
    if let Some(dimensions) = png_dimensions(plain_head) {
        return Some(ImagePayload {
            kind: "png",
            extension: "png",
            dimensions: Some(dimensions),
        });
    }
    if let Some(dimensions) = webp_dimensions_sized(plain_head, full_plain_len) {
        return Some(ImagePayload {
            kind: "webp",
            extension: "webp",
            dimensions: Some(dimensions),
        });
    }
    if plain_head.starts_with(&[0xff, 0xd8, 0xff]) {
        return Some(ImagePayload {
            kind: "jpeg",
            extension: "jpg",
            dimensions: None,
        });
    }
    None
}

/// Select the candidate key that verifies one
/// encrypted image, and decrypt the image under it:
/// decrypt only the head (VERIFY_HEAD_BYTES) per
/// candidate and classify it; a candidate whose head
/// classifies is confirmed by the full-file
/// verification in `decrypt_image`, and a head hit
/// the full file refuses moves the search on to the
/// next candidate. Returns the candidate's index
/// with the verified plaintext and its
/// classification, or the refusal the primary key
/// alone would have produced when no candidate
/// verifies.
fn select_cluster(
    bytes: &[u8],
    keys: &[[u8; 16]],
) -> std::result::Result<(usize, Vec<u8>, ImagePayload), DecryptRefusal> {
    assert!(
        !keys.is_empty(),
        "candidate list always carries the primary"
    );
    let head = &bytes[..bytes.len().min(VERIFY_HEAD_BYTES)];
    // mv_decrypt drops the 16-byte fake header, so
    // the full plaintext length is the input's minus
    // the header.
    let full_plain_len = bytes.len().saturating_sub(16);
    for (index, key) in keys.iter().enumerate() {
        let Some(plain_head) = mv_decrypt(head, key) else {
            continue;
        };
        if classify_image_head(&plain_head, full_plain_len).is_none() {
            continue;
        }
        if let Ok((plain, payload)) = decrypt_image(bytes, key) {
            return Ok((index, plain, payload));
        }
    }
    match mv_decrypt(bytes, &keys[0]) {
        None => Err(DecryptRefusal::BadHeader),
        Some(_) => Err(DecryptRefusal::Unverified),
    }
}

/// Process one encrypted image: budget-check, read,
/// select the candidate key that verifies it (the
/// whole file is re-verified under that key before
/// any write), and write only on verification.
/// Pushes the manifest row (with its `key_cluster`
/// index on success) and returns the row's status.
fn process_image(
    file_path: &Path,
    game_root: &Path,
    output_dir: &Path,
    keys: &[[u8; 16]],
    spent: &mut u64,
    rows: &mut Vec<Value>,
) -> &'static str {
    let relative = file_path
        .strip_prefix(game_root)
        .unwrap_or(file_path)
        .to_path_buf();
    let size = file_path.metadata().map(|meta| meta.len()).unwrap_or(0);
    let mut row = json!({
        "bytes": size,
        "path": relative.display().to_string(),
    });
    if size > MV_FILE_BYTES_MAX || spent.saturating_add(size) > GAME_EXTRACT_BYTES_MAX {
        row["status"] = json!("skipped_budget");
        rows.push(row);
        return "skipped_budget";
    }
    let status = match std::fs::read(file_path) {
        Err(_) => "failed",
        Ok(bytes) => match select_cluster(&bytes, keys) {
            Err(DecryptRefusal::BadHeader) => "bad_header",
            Err(DecryptRefusal::Unverified) => "unverified",
            Ok((cluster, plain, payload)) => {
                let out_relative = relative.with_extension(payload.extension);
                let destination = output_dir.join(&out_relative);
                if let Some(parent) = destination.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                match write_atomic(&destination, &plain) {
                    Ok(digest) => {
                        *spent += plain.len() as u64;
                        let mut artifact = json!({
                            "bytes": plain.len(),
                            "kind": payload.kind,
                            "path": out_relative.display().to_string(),
                            "sha256": digest,
                        });
                        if let Some((width, height)) = payload.dimensions {
                            artifact["height"] = json!(height);
                            artifact["width"] = json!(width);
                        }
                        row["artifact"] = artifact;
                        row["key_cluster"] = json!(cluster);
                        "verified"
                    }
                    Err(_) => "failed",
                }
            }
        },
    };
    row["status"] = json!(status);
    rows.push(row);
    status
}

#[cfg(test)]
mod tests {
    use super::*;
    use fathom_core::registry::Registry;
    use serde_json::json;
    use std::fs;

    /// A synthetic key generated inside the test suite —
    /// never a real title's key.
    fn synthetic_key() -> [u8; 16] {
        let mut key = [0u8; 16];
        for (index, slot) in key.iter_mut().enumerate() {
            *slot = (index as u8).wrapping_mul(37).wrapping_add(11);
        }
        key
    }

    fn key_hex(key: &[u8; 16]) -> String {
        key.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// Encrypt exactly as the engine does: 16-byte fake
    /// header, first 16 body bytes XORed with the key.
    fn mv_encrypt(plain: &[u8], key: &[u8; 16]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(b"RPGMV\0\0\0\0\x03\x01\x01\x01\x01\x01\x01");
        assert_eq!(out.len(), 16);
        let mut body = plain.to_vec();
        for (index, byte) in body.iter_mut().take(16).enumerate() {
            *byte ^= key[index];
        }
        out.extend_from_slice(&body);
        out
    }

    /// CRC-32 (IEEE) for building well-formed PNG chunks.
    fn crc32(bytes: &[u8]) -> u32 {
        let mut table = [0u32; 256];
        for (index, slot) in table.iter_mut().enumerate() {
            let mut value = index as u32;
            for _ in 0..8 {
                value = if value & 1 == 1 {
                    0xEDB8_8320 ^ (value >> 1)
                } else {
                    value >> 1
                };
            }
            *slot = value;
        }
        let mut crc = 0xFFFF_FFFF_u32;
        for byte in bytes {
            crc = table[((crc ^ u32::from(*byte)) & 0xFF) as usize] ^ (crc >> 8);
        }
        crc ^ 0xFFFF_FFFF
    }

    /// A minimal well-formed WebP (VP8L): RIFF header
    /// whose size field accounts for every byte, the
    /// VP8L signature byte, and the packed 14-bit
    /// width/height-minus-one fields.
    fn webp_bytes(width: u32, height: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(b"WEBP");
        out.extend_from_slice(b"VP8L");
        out.extend_from_slice(&5_u32.to_le_bytes());
        out.push(0x2f);
        let w = width - 1;
        let h = height - 1;
        out.push((w & 0xff) as u8);
        out.push((((w >> 8) & 0x3f) | ((h & 0x3) << 6)) as u8);
        out.push(((h >> 2) & 0xff) as u8);
        out.push(((h >> 10) & 0x0f) as u8);
        out.push(0);
        let riff_size = (out.len() - 8) as u32;
        out[4..8].copy_from_slice(&riff_size.to_le_bytes());
        out
    }

    /// A minimal JPEG: SOI, one APP0 segment, a SOF0
    /// segment carrying the dimensions, EOI.
    fn jpeg_bytes(width: u32, height: u32) -> Vec<u8> {
        let mut out = vec![0xff, 0xd8];
        out.extend_from_slice(&[0xff, 0xe0, 0x00, 0x04, 0x00, 0x00]);
        out.extend_from_slice(&[0xff, 0xc0]);
        out.extend_from_slice(&11_u16.to_be_bytes());
        out.push(8);
        out.extend_from_slice(&(height as u16).to_be_bytes());
        out.extend_from_slice(&(width as u16).to_be_bytes());
        out.extend_from_slice(&[1, 1, 0x11, 0]);
        out.extend_from_slice(&[0xff, 0xd9]);
        out
    }

    /// A minimal well-formed PNG: signature, IHDR, IEND.
    fn png_bytes(width: u32, height: u32) -> Vec<u8> {
        let mut out = PNG_SIGNATURE.to_vec();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        out.extend_from_slice(&13_u32.to_be_bytes());
        out.extend_from_slice(b"IHDR");
        out.extend_from_slice(&ihdr);
        let mut crc_input = b"IHDR".to_vec();
        crc_input.extend_from_slice(&ihdr);
        out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
        out.extend_from_slice(&0_u32.to_be_bytes());
        out.extend_from_slice(b"IEND");
        out.extend_from_slice(&crc32(b"IEND").to_be_bytes());
        out
    }

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("fathom-mvmz-test-{}-{name}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn config_with_root(root: &Path) -> Config {
        Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap()
    }

    /// Build a game tree: `www/data/System.json` for MV
    /// layout, `data/System.json` at the root for MZ.
    fn build_tree(name: &str, mz_layout: bool, key: &[u8; 16]) -> PathBuf {
        let dir = scratch(name);
        let root = if mz_layout {
            dir.clone()
        } else {
            dir.join("www")
        };
        fs::create_dir_all(root.join("data")).unwrap();
        fs::create_dir_all(root.join("img/pictures")).unwrap();
        fs::write(
            root.join("data/System.json"),
            format!(
                "{{\"encryptionKey\":\"{}\",\"hasEncryptedImages\":true}}",
                key_hex(key)
            ),
        )
        .unwrap();
        dir
    }

    fn run_handler(dir: &Path) -> (PathBuf, Result<Value>) {
        let out = dir.join("out");
        let result = extract_rpgmaker_mv_images(
            &Registry::new(),
            &config_with_root(dir),
            &json!({"target": dir.display().to_string(), "output_dir": out.display().to_string()}),
        );
        (out, result)
    }

    fn first_status(value: &Value) -> String {
        value["findings"][1]["facts"]["entries"][0]["status"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }

    #[test]
    fn validation_decrypt_image_round_trip() {
        let key = synthetic_key();
        let plain = png_bytes(432, 384);
        let encrypted = mv_encrypt(&plain, &key);
        let (decrypted, payload) = decrypt_image(&encrypted, &key).unwrap();
        assert_eq!(decrypted, plain);
        assert_eq!(payload.kind, "png");
        assert_eq!(payload.dimensions, Some((432, 384)));
    }

    #[test]
    fn validation_decrypt_image_accepts_webp_and_jpeg() {
        let key = synthetic_key();
        let webp = webp_bytes(300, 200);
        let (decrypted, payload) = decrypt_image(&mv_encrypt(&webp, &key), &key).unwrap();
        assert_eq!(decrypted, webp);
        assert_eq!(payload.kind, "webp");
        assert_eq!(payload.dimensions, Some((300, 200)));
        let jpeg = jpeg_bytes(120, 90);
        let (decrypted, payload) = decrypt_image(&mv_encrypt(&jpeg, &key), &key).unwrap();
        assert_eq!(decrypted, jpeg);
        assert_eq!(payload.kind, "jpeg");
        assert_eq!(payload.dimensions, Some((120, 90)));
        // A RIFF payload whose size field lies is
        // refused, as is a truncated JPEG.
        let mut lying_webp = webp.clone();
        lying_webp[4] ^= 0xff;
        assert_eq!(
            decrypt_image(&mv_encrypt(&lying_webp, &key), &key),
            Err(DecryptRefusal::Unverified)
        );
        let truncated_jpeg = jpeg[..jpeg.len() - 2].to_vec();
        assert_eq!(
            decrypt_image(&mv_encrypt(&truncated_jpeg, &key), &key),
            Err(DecryptRefusal::Unverified)
        );
    }

    #[test]
    fn validation_handler_extracts_verified_webp_with_webp_extension() {
        let key = synthetic_key();
        let dir = build_tree("mv-webp", false, &key);
        let plain = webp_bytes(300, 200);
        fs::write(
            dir.join("www/img/pictures/title.rpgmvp"),
            mv_encrypt(&plain, &key),
        )
        .unwrap();
        let (out, result) = run_handler(&dir);
        let value = result.unwrap();
        assert_eq!(first_status(&value), "verified");
        assert_eq!(
            fs::read(out.join("img/pictures/title.webp")).unwrap(),
            plain
        );
        let manifest = fs::read_to_string(out.join("manifest.json")).unwrap();
        assert!(manifest.contains("\"kind\": \"webp\""));
        assert!(!manifest.contains(&key_hex(&key)));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validation_handler_extracts_verified_png_mv_layout() {
        let key = synthetic_key();
        let dir = build_tree("mv-ok", false, &key);
        let plain = png_bytes(64, 32);
        fs::write(
            dir.join("www/img/pictures/title.rpgmvp"),
            mv_encrypt(&plain, &key),
        )
        .unwrap();
        let (out, result) = run_handler(&dir);
        let value = result.unwrap();
        assert_eq!(first_status(&value), "verified");
        assert_eq!(fs::read(out.join("img/pictures/title.png")).unwrap(), plain);
        // The never-record law, checked against every
        // artifact the run produced.
        let manifest = fs::read_to_string(out.join("manifest.json")).unwrap();
        assert!(!manifest.contains(&key_hex(&key)));
        assert!(!format!("{value}").contains(&key_hex(&key)));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validation_handler_falls_back_to_engine_key_literal() {
        // The patched-engine shape: System.json is
        // stripped of the key and the engine's
        // readEncryptionkey carries it as a literal,
        // amid decoy empty assignments.
        let key = synthetic_key();
        let dir = build_tree("engine-key", false, &key);
        fs::write(
            dir.join("www/data/System.json"),
            "{\"hasEncryptedImages\":true}",
        )
        .unwrap();
        fs::create_dir_all(dir.join("www/js")).unwrap();
        fs::write(
            dir.join("www/js/rpg_core.js"),
            format!(
                "Decrypter._encryptionKey = \"\";\n\
                 var x = Decrypter._encryptionKey[0];\n\
                 Decrypter.readEncryptionkey = function() {{\n\
                 this._encryptionKey = \"{}\"\
                 .split(/(.{{2}})/).filter(Boolean);\n}};\n",
                key_hex(&key)
            ),
        )
        .unwrap();
        let plain = png_bytes(48, 48);
        fs::write(
            dir.join("www/img/pictures/title.rpgmvp"),
            mv_encrypt(&plain, &key),
        )
        .unwrap();
        let (out, result) = run_handler(&dir);
        let value = result.unwrap();
        assert_eq!(first_status(&value), "verified");
        assert_eq!(fs::read(out.join("img/pictures/title.png")).unwrap(), plain);
        let manifest = fs::read_to_string(out.join("manifest.json")).unwrap();
        assert!(manifest.contains("\"key_source\": \"engine_literal\""));
        assert!(!manifest.contains(&key_hex(&key)));
        assert!(!format!("{value}").contains(&key_hex(&key)));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validation_handler_extracts_verified_png_mz_layout() {
        let key = synthetic_key();
        let dir = build_tree("mz-ok", true, &key);
        let plain = png_bytes(960, 540);
        fs::write(
            dir.join("img/pictures/title.rpgmvp"),
            mv_encrypt(&plain, &key),
        )
        .unwrap();
        let (out, result) = run_handler(&dir);
        let value = result.unwrap();
        assert_eq!(first_status(&value), "verified");
        assert_eq!(fs::read(out.join("img/pictures/title.png")).unwrap(), plain);
        fs::remove_dir_all(&dir).ok();
    }

    /// A second synthetic key, distinct from
    /// `synthetic_key` in every byte — the re-encrypted
    /// subset's key in the multi-key fixtures.
    fn synthetic_key_b() -> [u8; 16] {
        let mut key = [0u8; 16];
        for (index, slot) in key.iter_mut().enumerate() {
            *slot = (index as u8).wrapping_mul(53).wrapping_add(7);
        }
        key
    }

    fn run_handler_out(dir: &Path, out_name: &str) -> (PathBuf, Result<Value>) {
        let out = dir.join(out_name);
        let result = extract_rpgmaker_mv_images(
            &Registry::new(),
            &config_with_root(dir),
            &json!({"target": dir.display().to_string(), "output_dir": out.display().to_string()}),
        );
        (out, result)
    }

    /// Build the #290 partition shape at fixture scale:
    /// System.json carries key A; three images are
    /// encrypted under A and two under key B, which
    /// appears nowhere in System.json — it is derivable
    /// only from the B images themselves.
    fn build_two_key_tree(name: &str) -> (PathBuf, [u8; 16], [u8; 16]) {
        let key_a = synthetic_key();
        let key_b = synthetic_key_b();
        assert_ne!(key_a, key_b);
        let dir = build_tree(name, false, &key_a);
        for stem in ["a1", "a2", "a3"] {
            fs::write(
                dir.join(format!("www/img/pictures/{stem}.rpgmvp")),
                mv_encrypt(&png_bytes(64, 32), &key_a),
            )
            .unwrap();
        }
        for stem in ["b1", "b2"] {
            fs::write(
                dir.join(format!("www/img/pictures/{stem}.rpgmvp")),
                mv_encrypt(&png_bytes(48, 48), &key_b),
            )
            .unwrap();
        }
        (dir, key_a, key_b)
    }

    fn cluster_totals(value: &Value) -> Value {
        value["findings"][0]["facts"]["key_clusters"].clone()
    }

    #[test]
    fn validation_handler_extracts_mz_underscore_names() {
        // MZ titles shipped from the editor carry the
        // real extension plus a trailing underscore
        // (title.png_) instead of .rpgmvp; the byte
        // format is identical, so discovery must accept
        // the underscore forms and the output name drops
        // the underscore for the container extension.
        let key = synthetic_key();
        let dir = build_tree("mz-underscore", true, &key);
        let plain = png_bytes(960, 540);
        fs::write(
            dir.join("img/pictures/title.png_"),
            mv_encrypt(&plain, &key),
        )
        .unwrap();
        let jpeg = jpeg_bytes(120, 90);
        fs::write(dir.join("img/pictures/photo.jpg_"), mv_encrypt(&jpeg, &key)).unwrap();
        let (out, result) = run_handler(&dir);
        let value = result.unwrap();
        let entries = &value["findings"][1]["facts"]["entries"];
        assert_eq!(entries.as_array().unwrap().len(), 2);
        assert_eq!(first_status(&value), "verified");
        assert_eq!(fs::read(out.join("img/pictures/title.png")).unwrap(), plain);
        assert_eq!(fs::read(out.join("img/pictures/photo.jpg")).unwrap(), jpeg);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validation_two_key_partition_clusters_and_reports() {
        let (dir, key_a, key_b) = build_two_key_tree("two-key");
        let (out, result) = run_handler(&dir);
        let value = result.unwrap();
        let entries = &value["findings"][1]["facts"]["entries"];
        assert_eq!(entries.as_array().unwrap().len(), 5);
        for entry in entries.as_array().unwrap() {
            assert_eq!(entry["status"], "verified");
        }
        // The partition of record: cluster 0 is the
        // System.json key (3 files), cluster 1 the
        // derived second key (2 files).
        assert_eq!(cluster_totals(&value), json!({"0": 3, "1": 2}));
        for entry in entries.as_array().unwrap() {
            let path = entry["path"].as_str().unwrap();
            let expected = if path.contains("/a") { 0 } else { 1 };
            assert_eq!(entry["key_cluster"], json!(expected), "row {path}");
        }
        assert_eq!(
            fs::read(out.join("img/pictures/b1.png")).unwrap(),
            png_bytes(48, 48)
        );
        // The never-record law covers derived keys too:
        // neither key's hex appears in any artifact.
        let manifest = fs::read_to_string(out.join("manifest.json")).unwrap();
        assert!(!manifest.contains(&key_hex(&key_a)));
        assert!(!manifest.contains(&key_hex(&key_b)));
        assert!(!format!("{value}").contains(&key_hex(&key_b)));
        fs::remove_dir_all(&dir).ok();
    }
    #[test]
    fn validation_twin_run_manifest_is_byte_identical() {
        let (dir, _key_a, _key_b) = build_two_key_tree("two-key-twin");
        let (out_one, result_one) = run_handler_out(&dir, "out-one");
        let (out_two, result_two) = run_handler_out(&dir, "out-two");
        result_one.unwrap();
        result_two.unwrap();
        assert_eq!(
            fs::read(out_one.join("manifest.json")).unwrap(),
            fs::read(out_two.join("manifest.json")).unwrap()
        );
        fs::remove_dir_all(&dir).ok();
    }

    // Rule 13 (2026-12-07, MZDEC reconciliation):
    // main's `adversarial_wrong_key_writes_nothing` is
    // retired here, superseded by
    // `validation_wrong_system_key_recovers_via_image_derivation`
    // below: a wrong System.json key no longer blocks a
    // title whose images carry the real key, because
    // each image derives its own candidate (see
    // exec-item9-methods.md in the
    // redteam-puzzle-research-20261207 record). The
    // retired test's core assertion -- the decrypt core
    // itself refuses a wrong key outright -- is
    // preserved inside the superseding test.
    #[test]
    fn validation_wrong_system_key_recovers_via_image_derivation() {
        let key = synthetic_key();
        let mut wrong = synthetic_key();
        wrong[0] ^= 0xFF;
        let dir = build_tree("wrong-key", false, &wrong);
        let plain = png_bytes(64, 32);
        fs::write(
            dir.join("www/img/pictures/title.rpgmvp"),
            mv_encrypt(&plain, &key),
        )
        .unwrap();
        // The decrypt core still refuses a wrong key
        // outright — clustering adds candidates, it does
        // not weaken verification.
        assert_eq!(
            decrypt_image(&mv_encrypt(&plain, &key), &wrong),
            Err(DecryptRefusal::Unverified)
        );
        // But the handler no longer depends on System.json
        // alone: the image derives its own key, which
        // becomes cluster 1 and verifies the file.
        let (out, result) = run_handler(&dir);
        let value = result.unwrap();
        assert_eq!(first_status(&value), "verified");
        assert_eq!(cluster_totals(&value), json!({"1": 1}));
        assert_eq!(fs::read(out.join("img/pictures/title.png")).unwrap(), plain);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn adversarial_unverifiable_file_in_multikey_tree_stays_unwritten() {
        let (dir, _key_a, _key_b) = build_two_key_tree("two-key-poisoned");
        // A third key encrypts a payload whose PNG check
        // can never pass (zero width sits past the keyed
        // region, so no key — not even its own derived
        // candidate — verifies it).
        let key_c = {
            let mut key = synthetic_key();
            key[0] ^= 0xA5;
            key
        };
        let bad_plain = png_bytes(0, 32);
        assert!(png_dimensions(&bad_plain).is_none());
        fs::write(
            dir.join("www/img/pictures/c1.rpgmvp"),
            mv_encrypt(&bad_plain, &key_c),
        )
        .unwrap();
        let (out, result) = run_handler(&dir);
        let value = result.unwrap();
        let entries = &value["findings"][1]["facts"]["entries"];
        let c_row = entries
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["path"].as_str().unwrap().contains("c1"))
            .unwrap();
        assert_eq!(c_row["status"], "unverified");
        assert!(c_row.get("key_cluster").is_none());
        assert!(!out.join("img/pictures/c1.png").exists());
        // The poisoned file creates no phantom cluster
        // and does not disturb the real partition.
        assert_eq!(cluster_totals(&value), json!({"0": 3, "1": 2}));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn adversarial_candidate_key_derivation_rejects_short_and_headerless() {
        let key = synthetic_key();
        let encrypted = mv_encrypt(&png_bytes(16, 16), &key);
        // Round-trip: a real encrypted PNG derives its
        // own key exactly.
        assert_eq!(mv_png_candidate_key(&encrypted), Some(key));
        // Shorter than header + keyed block: no candidate.
        assert_eq!(mv_png_candidate_key(&encrypted[..31]), None);
        assert_eq!(mv_png_candidate_key(b""), None);
        // No fake header: no candidate, even at length.
        assert_eq!(mv_png_candidate_key(&png_bytes(16, 16)), None);
    }

    #[test]
    fn adversarial_truncated_and_bad_header_write_nothing() {
        let key = synthetic_key();
        // Shorter than the fake header.
        assert_eq!(
            decrypt_image(b"RPGMV\0\0", &key),
            Err(DecryptRefusal::BadHeader)
        );
        // Fake header only, no body: decrypts to nothing,
        // which cannot verify as a PNG.
        assert_eq!(
            decrypt_image(&mv_encrypt(&[], &key), &key),
            Err(DecryptRefusal::Unverified)
        );
        // No fake header at all.
        assert_eq!(
            decrypt_image(&png_bytes(8, 8), &key),
            Err(DecryptRefusal::BadHeader)
        );
        let dir = build_tree("truncated", false, &key);
        fs::write(dir.join("www/img/pictures/short.rpgmvp"), b"RPGMV\0\0").unwrap();
        fs::write(dir.join("www/img/pictures/plain.rpgmvp"), png_bytes(8, 8)).unwrap();
        let (out, result) = run_handler(&dir);
        let value = result.unwrap();
        let entries = &value["findings"][1]["facts"]["entries"];
        assert_eq!(entries[0]["status"], "bad_header");
        assert_eq!(entries[1]["status"], "bad_header");
        assert!(!out.join("img/pictures/short.png").exists());
        assert!(!out.join("img/pictures/plain.png").exists());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn adversarial_missing_and_malformed_key_refuse() {
        let dir = scratch("no-key");
        fs::create_dir_all(dir.join("www/data")).unwrap();
        fs::create_dir_all(dir.join("www/img")).unwrap();
        fs::write(dir.join("www/data/System.json"), "{}").unwrap();
        let (_out, result) = run_handler(&dir);
        assert_eq!(result.unwrap_err().code, ErrorCode::UnsupportedTarget);
        fs::remove_dir_all(&dir).ok();

        // A malformed key refuses by shape; the error
        // must not echo the submitted key material.
        let dir = scratch("bad-key");
        fs::create_dir_all(dir.join("www/data")).unwrap();
        fs::create_dir_all(dir.join("www/img")).unwrap();
        let submitted = "not-a-real-key-value";
        fs::write(
            dir.join("www/data/System.json"),
            format!("{{\"encryptionKey\":\"{submitted}\"}}"),
        )
        .unwrap();
        let (_out, result) = run_handler(&dir);
        let error = result.unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedTarget);
        assert!(!error.message.contains(submitted));
        fs::remove_dir_all(&dir).ok();
    }
}
