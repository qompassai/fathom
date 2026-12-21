//! PGMMV (AGTK) "enc" resource decryption.
//!
//! BLOCH: origin_lane=ntranch (pixel-art full-RE programme,
//! 2026-12-20), content_label=sfw for the mechanism — the
//! stock Pixel Game Maker MV resource scheme, a published
//! format: `data/info.json` carries the entered key wrapped
//! under a fixed Weakfish-CBC unwrap (fixed IV below); each
//! resource file is framed `"enc"` + one padding-count byte
//! + a CBC payload under a per-file subkey derived by
//! XOR-ing the plaintext length into the operative key.
//! Operative keys of 8 bytes or fewer decrypt resources with
//! Weakfish-CBC; longer keys use Twofish-CBC. The scheme, its
//! constants and its derivation carry no title-specific
//! material: the only per-title input is the title's own
//! info.json, read from the target tree. Key material is
//! never written to the output tree or the manifest (the
//! manifest carries the operative key's SHA-256 and length
//! only, as the XOR verb carries its recovered key's hash).
//!
//! FAIL-CLOSED, in order:
//! - The target must be a PGMMV Resources tree: it must
//!   carry `data/info.json` with a base64 `key` field that
//!   unwraps to a non-empty operative key, else the whole
//!   call refuses before any file is touched.
//! - Per enc file: decryption must succeed (framing and
//!   block-length checks) AND the plaintext must verify
//!   mechanically by class — PNG/GIF/Ogg magic, a full JSON
//!   parse for `.json`, UTF-8 text for `.js`, RIFF magic for
//!   `.wav`; any other extension must at least not be empty.
//!   A file failing either check is `refused` BY NAME,
//!   written nowhere, and named in the manifest.
//! - Plain (unframed) files carry through byte-identical.
//!
//! The output tree root carries a deterministic manifest,
//! [`MANIFEST_FILE_NAME`] (sorted entries, no timestamps, no
//! absolute paths, no key material), which is also the
//! verb's Evidence finding. Originals are never modified.

use serde_json::{Value, json};
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, sha256_hex};
use fathom_core::limits::{GAME_WALK_DEPTH_MAX, GAME_WALK_FILES_MAX};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

/// Manifest file written at the decrypted tree's root.
pub const MANIFEST_FILE_NAME: &str = "pgmmv-decryption-manifest.json";

/// The scheme's fixed CBC IV (a published format constant).
const PGMMV_IV: [u8; 16] = [
    0xA0, 0x47, 0xE9, 0x3D, 0x23, 0x0A, 0x4C, 0x62, 0xA7, 0x44, 0xB1, 0xA4, 0xEE, 0x85, 0x7F, 0xBA,
];

fn mismatch(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

fn xor_bytes(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b.iter()).map(|(x, y)| x ^ y).collect()
}

fn rol_b(bs: &[u8], n: usize) -> Vec<u8> {
    let mut v = bs[n..].to_vec();
    v.extend_from_slice(&bs[..n]);
    v
}

fn ror_b(bs: &[u8], n: usize) -> Vec<u8> {
    let l = bs.len();
    let mut v = bs[l - n..].to_vec();
    v.extend_from_slice(&bs[..l - n]);
    v
}

/// One Weakfish block decryption (a fixed keyless rotate
/// permutation — the scheme's unwrap primitive).
fn weakfish_decrypt_block(block: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(16);
    b.extend(ror_b(&block[0..4], 1));
    b.extend(rol_b(&block[4..8], 1));
    b.extend(ror_b(&block[8..12], 1));
    b.extend(rol_b(&block[12..16], 1));
    ror_b(&b, 8)
}

/// One Weakfish block encryption (the exact inverse of
/// [`weakfish_decrypt_block`]; used by the roundtrip tests).
fn weakfish_encrypt_block(block: &[u8]) -> Vec<u8> {
    let joined = rol_b(block, 8);
    let mut b = Vec::with_capacity(16);
    b.extend(rol_b(&joined[0..4], 1));
    b.extend(ror_b(&joined[4..8], 1));
    b.extend(rol_b(&joined[8..12], 1));
    b.extend(ror_b(&joined[12..16], 1));
    b
}

fn weakfish_cbc_decrypt(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut prev = PGMMV_IV.to_vec();
    for chunk in data.chunks(16) {
        if chunk.len() != 16 {
            break;
        }
        let dec = weakfish_decrypt_block(chunk);
        out.extend(xor_bytes(&dec, &prev));
        prev = chunk.to_vec();
    }
    out
}

fn weakfish_cbc_encrypt(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut prev = PGMMV_IV.to_vec();
    for chunk in data.chunks(16) {
        let enc = weakfish_encrypt_block(&xor_bytes(chunk, &prev));
        prev = enc.clone();
        out.extend(enc);
    }
    out
}

/// Unwrap the operative key from info.json's stored form:
/// Weakfish-CBC decrypt with the fixed IV, NUL padding
/// stripped. An empty result is a refusal upstream.
pub fn pgmmv_unwrap_key(stored: &[u8]) -> Vec<u8> {
    let mut key = weakfish_cbc_decrypt(stored);
    while key.last() == Some(&0) {
        key.pop();
    }
    key
}

/// The per-file subkey: the plaintext length (little-endian,
/// trailing zero bytes dropped) XOR-ed into the key's head,
/// zero results rewritten to 0x01.
fn pgmmv_derive_subkey(key: &[u8], pt_len: usize) -> Vec<u8> {
    let le = (pt_len as u64).to_le_bytes();
    let mut nz = 8;
    while nz > 0 && le[nz - 1] == 0 {
        nz -= 1;
    }
    let ptl = &le[..nz];
    let mut xk: Vec<u8> = ptl
        .iter()
        .zip(key.iter())
        .map(|(x, y)| x ^ y)
        .map(|b| if b == 0 { 1 } else { b })
        .collect();
    xk.extend_from_slice(&key[xk.len()..]);
    xk
}

fn twofish_cbc_decrypt(data: &[u8], subkey: &[u8]) -> Option<Vec<u8>> {
    use twofish::Twofish;
    use twofish::cipher::{BlockCipherDecrypt, KeyInit, array::Array};
    let mut padded = subkey.to_vec();
    if padded.len() <= 16 {
        padded.resize(16, 0);
    } else if padded.len() <= 24 {
        padded.resize(24, 0);
    } else if padded.len() <= 32 {
        padded.resize(32, 0);
    } else {
        return None;
    }
    let cipher = Twofish::new_from_slice(&padded).ok()?;
    let mut out = Vec::with_capacity(data.len());
    let mut prev = PGMMV_IV;
    for chunk in data.chunks(16) {
        let block_bytes: [u8; 16] = chunk.try_into().ok()?;
        let mut block = Array::from(block_bytes);
        cipher.decrypt_block(&mut block);
        out.extend(xor_bytes(&block, &prev));
        prev = block_bytes;
    }
    Some(out)
}

fn twofish_cbc_encrypt(data: &[u8], subkey: &[u8]) -> Option<Vec<u8>> {
    use twofish::Twofish;
    use twofish::cipher::{BlockCipherEncrypt, KeyInit, array::Array};
    let mut padded = subkey.to_vec();
    if padded.len() <= 16 {
        padded.resize(16, 0);
    } else if padded.len() <= 24 {
        padded.resize(24, 0);
    } else if padded.len() <= 32 {
        padded.resize(32, 0);
    } else {
        return None;
    }
    let cipher = Twofish::new_from_slice(&padded).ok()?;
    let mut out = Vec::with_capacity(data.len());
    let mut prev = PGMMV_IV;
    for chunk in data.chunks(16) {
        let block_bytes: [u8; 16] = chunk.try_into().ok()?;
        let xored = xor_bytes(&block_bytes, &prev);
        let mut block = Array::from(<[u8; 16]>::try_from(xored.as_slice()).ok()?);
        cipher.encrypt_block(&mut block);
        prev = <[u8; 16]>::from(block);
        out.extend_from_slice(&prev);
    }
    Some(out)
}

/// Decrypt one resource payload under the operative key.
/// Unframed payloads return `None` (the caller carries them
/// through); framed payloads that fail the framing or block
/// checks also return `None` and are refused by the caller —
/// the two cases are distinguished by the framing check the
/// caller performs first.
pub fn pgmmv_decrypt_resource(data: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 4 || &data[0..3] != b"enc" {
        return None;
    }
    let pt_len = data.len().checked_sub(4 + data[3] as usize)?;
    let body = &data[4..];
    if body.is_empty() || !body.len().is_multiple_of(16) {
        return None;
    }
    let plain = if key.len() <= 8 {
        weakfish_cbc_decrypt(body)
    } else {
        twofish_cbc_decrypt(body, &pgmmv_derive_subkey(key, pt_len))?
    };
    if plain.len() < pt_len {
        return None;
    }
    Some(plain[..pt_len].to_vec())
}

/// Frame a plaintext payload as an enc resource (the exact
/// inverse of [`pgmmv_decrypt_resource`]; test support).
fn pgmmv_encrypt_resource(plain: &[u8], key: &[u8]) -> Vec<u8> {
    let pad = (16 - plain.len() % 16) % 16;
    let mut padded = plain.to_vec();
    padded.resize(plain.len() + pad, 0);
    let body = if key.len() <= 8 {
        weakfish_cbc_encrypt(&padded)
    } else {
        twofish_cbc_encrypt(&padded, &pgmmv_derive_subkey(key, plain.len()))
            .expect("twofish encrypt")
    };
    let mut out = b"enc".to_vec();
    out.push(pad as u8);
    out.extend(body);
    out
}

/// Mechanical plaintext verification by file class.
fn verify_plain(rel: &str, plain: &[u8]) -> Result<&'static str, String> {
    let lower = rel.to_ascii_lowercase();
    if lower.ends_with(".png") {
        if plain.starts_with(b"\x89PNG\r\n\x1a\n") {
            Ok("png")
        } else {
            Err("png magic mismatch".to_string())
        }
    } else if lower.ends_with(".gif") {
        if plain.starts_with(b"GIF89a") || plain.starts_with(b"GIF87a") {
            Ok("gif")
        } else {
            Err("gif magic mismatch".to_string())
        }
    } else if lower.ends_with(".ogg") {
        if plain.starts_with(b"OggS") {
            Ok("ogg")
        } else {
            Err("ogg magic mismatch".to_string())
        }
    } else if lower.ends_with(".wav") {
        if plain.starts_with(b"RIFF") {
            Ok("riff")
        } else {
            Err("riff magic mismatch".to_string())
        }
    } else if lower.ends_with(".json") {
        match serde_json::from_slice::<Value>(plain) {
            Ok(_) => Ok("json"),
            Err(error) => Err(format!("json parse failed: {error}")),
        }
    } else if lower.ends_with(".js") {
        match std::str::from_utf8(plain) {
            Ok(_) => Ok("text"),
            Err(_) => Err("not valid UTF-8 text".to_string()),
        }
    } else if plain.is_empty() {
        Err("empty plaintext".to_string())
    } else {
        Ok("unverified-class")
    }
}

struct WalkedFile {
    path: PathBuf,
    rel: String,
}

fn walk_tree(root: &Path) -> (Vec<WalkedFile>, bool) {
    let mut files = Vec::new();
    let mut capped = false;
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root.to_path_buf(), String::new(), 0)];
    while let Some((dir, prefix, depth)) = stack.pop() {
        if files.len() >= GAME_WALK_FILES_MAX || depth > GAME_WALK_DEPTH_MAX {
            capped = true;
            continue;
        }
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        let mut rows: Vec<(String, PathBuf, std::fs::FileType)> = Vec::new();
        for entry in entries.flatten() {
            if let Ok(kind) = entry.file_type() {
                rows.push((
                    entry.file_name().to_string_lossy().into_owned(),
                    entry.path(),
                    kind,
                ));
            }
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, path, kind) in rows {
            if files.len() >= GAME_WALK_FILES_MAX {
                capped = true;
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
                files.push(WalkedFile { path, rel });
            }
        }
    }
    files.sort_by(|a, b| a.rel.cmp(&b.rel));
    (files, capped)
}

fn write_output(out_dir: &Path, rel: &str, bytes: &[u8]) -> Result<String, FathomError> {
    let destination = out_dir.join(rel);
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent).map_err(|error| {
            FathomError::new(
                ErrorCode::ExecutionFailure,
                format!("cannot create output directory {}: {error}", parent.display()),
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

/// Decrypt a whole PGMMV Resources tree.
pub fn decrypt_pgmmv_resources(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let out_dir = paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;

    // The key is derived and proven BEFORE any output file
    // is touched: info.json must exist, carry a base64 key,
    // and unwrap to a non-empty operative key.
    let info_path = target.join("data/info.json");
    let info_bytes = std::fs::read(&info_path)
        .map_err(|error| mismatch(format!("cannot read data/info.json: {error}")))?;
    let info: Value = serde_json::from_slice(&info_bytes)
        .map_err(|error| mismatch(format!("data/info.json is not JSON: {error}")))?;
    let stored_b64 = info
        .get("key")
        .and_then(Value::as_str)
        .ok_or_else(|| mismatch("data/info.json carries no string `key` field".to_string()))?;
    use base64::Engine;
    let stored = base64::engine::general_purpose::STANDARD
        .decode(stored_b64)
        .map_err(|error| mismatch(format!("info.json key is not base64: {error}")))?;
    if stored.is_empty() || !stored.len().is_multiple_of(16) {
        return Err(mismatch(
            "info.json key does not decode to whole Weakfish blocks".to_string(),
        ));
    }
    let key = pgmmv_unwrap_key(&stored);
    if key.is_empty() {
        return Err(mismatch(
            "info.json key unwraps to an empty operative key".to_string(),
        ));
    }
    let key_sha256 = sha256_hex(&key);

    let (files, capped) = walk_tree(&target);
    let mut entries: Vec<Value> = Vec::new();
    let (mut decrypted, mut carried, mut refused) = (0u64, 0u64, 0u64);
    for file in &files {
        let bytes = match std::fs::read(&file.path) {
            Ok(bytes) => bytes,
            Err(error) => {
                refused += 1;
                entries.push(json!({
                    "source_path": file.rel, "action": "refused",
                    "reason": format!("cannot read source: {error}"),
                }));
                continue;
            }
        };
        if bytes.len() >= 3 && &bytes[0..3] == b"enc" {
            match pgmmv_decrypt_resource(&bytes, &key) {
                Some(plain) => match verify_plain(&file.rel, &plain) {
                    Ok(class) => {
                        let sha = write_output(&out_dir, &file.rel, &plain)?;
                        decrypted += 1;
                        entries.push(json!({
                            "source_path": file.rel, "action": "decrypted",
                            "class": class, "source_size": bytes.len(),
                            "output_size": plain.len(), "output_sha256": sha,
                        }));
                    }
                    Err(reason) => {
                        refused += 1;
                        entries.push(json!({
                            "source_path": file.rel, "action": "refused",
                            "reason": reason,
                        }));
                    }
                },
                None => {
                    refused += 1;
                    entries.push(json!({
                        "source_path": file.rel, "action": "refused",
                        "reason": "decryption failed (framing or block check)",
                    }));
                }
            }
        } else {
            let sha = write_output(&out_dir, &file.rel, &bytes)?;
            carried += 1;
            entries.push(json!({
                "source_path": file.rel, "action": "carried",
                "source_size": bytes.len(), "output_size": bytes.len(),
                "output_sha256": sha,
            }));
        }
    }
    let manifest = json!({
        "format": "fathom-pgmmv-decryption/1",
        "cipher_family": if key.len() <= 8 { "weakfish-cbc" } else { "twofish-cbc" },
        "key_len": key.len(),
        "key_sha256": key_sha256,
        "files": entries.len(),
        "decrypted": decrypted,
        "carried": carried,
        "refused": refused,
        "walk_capped": capped,
        "entries": entries,
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| mismatch(format!("cannot serialize manifest: {error}")))?;
    write_output(&out_dir, MANIFEST_FILE_NAME, &manifest_bytes)?;
    let mut evidence = Evidence::new("decrypt_pgmmv_resources", "game");
    evidence.add_finding(Finding::new(
        "pgmmv_decryption",
        Confidence::Observed,
        manifest,
    ));
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap_key(key: &[u8]) -> Vec<u8> {
        let mut padded = key.to_vec();
        let pad = (16 - padded.len() % 16) % 16;
        padded.resize(padded.len() + pad, 0);
        if padded.len() < 32 {
            padded.resize(32, 0);
        }
        weakfish_cbc_encrypt(&padded)
    }

    #[test]
    fn unwrap_roundtrip() {
        let key = b"seventeen-bytekey"; // 17 bytes -> twofish family
        assert_eq!(key.len(), 17);
        assert_eq!(pgmmv_unwrap_key(&wrap_key(key)), key.to_vec());
        let short = b"eightkey"; // 8 bytes -> weakfish family
        assert_eq!(pgmmv_unwrap_key(&wrap_key(short)), short.to_vec());
    }

    #[test]
    fn twofish_resource_roundtrip() {
        let key = b"seventeen-bytekey";
        let mut plain = b"\x89PNG\r\n\x1a\n".to_vec();
        plain.extend((0u8..200).collect::<Vec<u8>>());
        let framed = pgmmv_encrypt_resource(&plain, key);
        assert_eq!(&framed[0..3], b"enc");
        let back = pgmmv_decrypt_resource(&framed, key).expect("decrypt");
        assert_eq!(back, plain);
    }

    #[test]
    fn weakfish_resource_roundtrip() {
        let key = b"eightkey";
        let plain = b"OggS-fake-audio-payload-for-roundtrip!!".to_vec();
        let framed = pgmmv_encrypt_resource(&plain, key);
        let back = pgmmv_decrypt_resource(&framed, key).expect("decrypt");
        assert_eq!(back, plain);
    }

    #[test]
    fn refuses_unframed_and_truncated() {
        let key = b"seventeen-bytekey";
        assert!(pgmmv_decrypt_resource(b"plain bytes here", key).is_none());
        assert!(pgmmv_decrypt_resource(b"enc", key).is_none());
        assert!(pgmmv_decrypt_resource(b"enc\x00short", key).is_none());
    }

    #[test]
    fn verify_classes() {
        assert_eq!(verify_plain("img/001.png", b"\x89PNG\r\n\x1a\nrest").unwrap(), "png");
        assert!(verify_plain("img/001.png", b"not a png at all").is_err());
        assert_eq!(verify_plain("data/project.json", b"{\"a\": 1}").unwrap(), "json");
        assert!(verify_plain("data/project.json", b"{broken").is_err());
        assert_eq!(verify_plain("audio/x.ogg", b"OggSxxxx").unwrap(), "ogg");
    }
}
