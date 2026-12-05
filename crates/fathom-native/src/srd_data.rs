//! RPG Maker MV data files behind the SRD Data
//! Compressor (SumRndmDde): the plugin moves the whole
//! `data/*.json` database into `data/compressed/`, each
//! file stored as `LZString.compressToBase64(JSON)` —
//! the LZ-string format (pieroxy's lz-string) over its
//! base64 alphabet. A title shipped that way has no
//! plain `data/System.json`, so the MV/MZ lanes that
//! locate one refuse it outright; this lane restores
//! the plain database so the existing lanes (image,
//! audio, dialogue) can run against the materialised
//! tree.
//!
//! Fail-closed writes: a decompressed payload is
//! written only when it parses as JSON. A payload that
//! fails (not LZ-string data, corrupt source, valid
//! LZ stream carrying non-JSON text) is recorded in
//! the manifest as `unverified` and never written.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding};
use fathom_core::limits::{GAME_EXTRACT_BYTES_MAX, MV_FILE_BYTES_MAX, MV_FILES_MAX};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};

use crate::audio_re::write_atomic;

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

/// The LZ-string base64 alphabet; a character's value
/// is its index (so `=` is 64, a padding value whose
/// bits the reader never consumes).
const LZ_BASE64_ALPHABET: &[u8; 65] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";

/// Bit reader over the 6-bit LZ-string values: each
/// value is consumed MSB-first from a mask that starts
/// at 32 and shifts right, reloading the next value
/// when the mask empties (the format's reset value).
struct LzBitReader<'a> {
    values: &'a [u32],
    value: u32,
    position: u32,
    index: usize,
}

impl<'a> LzBitReader<'a> {
    fn new(values: &'a [u32]) -> Self {
        LzBitReader {
            values,
            value: values.first().copied().unwrap_or(0),
            position: 32,
            index: 1,
        }
    }

    fn read_bit(&mut self) -> u32 {
        let bit = u32::from(self.value & self.position != 0);
        self.position >>= 1;
        if self.position == 0 {
            self.position = 32;
            self.value = self.values.get(self.index).copied().unwrap_or(0);
            self.index += 1;
        }
        bit
    }

    fn read_bits(&mut self, count: u32) -> u32 {
        let mut bits = 0u32;
        let mut power = 1u32;
        for _ in 0..count {
            bits |= self.read_bit() * power;
            power <<= 1;
        }
        bits
    }
}

/// Decompress one LZ-string base64 payload (the
/// `decompressFromBase64` half of the format) into
/// its text. Returns `None` on any format violation:
/// a character outside the alphabet, a dictionary
/// reference past the dictionary, an exhausted stream
/// before the end marker, or output that is not
/// well-formed UTF-16.
pub fn lz_decompress_from_base64(input: &str) -> Option<String> {
    let trimmed = input.trim_end();
    if trimmed.is_empty() {
        return None;
    }
    let mut values: Vec<u32> = Vec::with_capacity(trimmed.len());
    for byte in trimmed.bytes() {
        let value = LZ_BASE64_ALPHABET.iter().position(|&b| b == byte)? as u32;
        values.push(value);
    }
    let length = values.len();
    let mut reader = LzBitReader::new(&values);
    // Dictionary slots 0..=2 are the format's control
    // codes (8-bit literal, 16-bit literal, end of
    // stream); the first entry lands at slot 3 and the
    // next free slot (`dict_size`) starts at 4.
    let mut dictionary: Vec<Vec<u16>> = vec![vec![0], vec![1], vec![2]];
    let mut dict_size = 4usize;
    let mut enlarge_in: u32 = 4;
    let mut num_bits: u32 = 3;
    let first = match reader.read_bits(2) {
        0 => reader.read_bits(8),
        1 => reader.read_bits(16),
        _ => return None,
    };
    if first > 0xFFFF {
        return None;
    }
    let mut w: Vec<u16> = vec![first as u16];
    dictionary.push(w.clone());
    let mut result: Vec<u16> = w.clone();
    loop {
        if reader.index > length {
            return None;
        }
        let mut code = reader.read_bits(num_bits);
        match code {
            0 | 1 => {
                let unit = if code == 0 {
                    reader.read_bits(8)
                } else {
                    reader.read_bits(16)
                };
                if unit > 0xFFFF {
                    return None;
                }
                dictionary.push(vec![unit as u16]);
                code = dict_size as u32;
                dict_size += 1;
                enlarge_in -= 1;
            }
            2 => return String::from_utf16(&result).ok(),
            _ => {}
        }
        if enlarge_in == 0 {
            enlarge_in = 1u32.checked_shl(num_bits)?;
            num_bits += 1;
        }
        let entry: Vec<u16> = match dictionary.get(code as usize) {
            Some(entry) => entry.clone(),
            None if code as usize == dict_size => {
                let mut entry = w.clone();
                entry.push(w[0]);
                entry
            }
            None => return None,
        };
        result.extend_from_slice(&entry);
        let mut added = w.clone();
        added.push(entry[0]);
        dictionary.push(added);
        dict_size += 1;
        enlarge_in -= 1;
        w = entry;
        if enlarge_in == 0 {
            enlarge_in = 1u32.checked_shl(num_bits)?;
            num_bits += 1;
        }
        // Bound the output by the extract budget so a
        // hostile stream cannot grow without limit.
        if (result.len() as u64) * 2 > GAME_EXTRACT_BYTES_MAX {
            return None;
        }
    }
}

/// Locate the game root: the target itself or its
/// `www` child must carry a `data/compressed`
/// directory (MV nests under `www`, MZ at the root).
fn locate_compressed_root(target: &Path) -> Result<PathBuf> {
    [target.to_path_buf(), target.join("www")]
        .into_iter()
        .find(|candidate| candidate.join("data/compressed").is_dir())
        .ok_or_else(|| {
            unsupported("no data/compressed directory under the target or its www directory".into())
        })
}

/// Decompress and extract the SRD-compressed data
/// files of a RPG Maker MV/MZ game (`data/compressed/
/// *.json`, LZ-string base64) into an output directory
/// under a target root as plain JSON, with a manifest;
/// payloads that do not decompress or do not parse as
/// JSON are recorded, never written.
pub fn extract_rpgmaker_mv_data(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_arg = require_str(args, "output_dir")?;
    let output_dir = paths::validate_output_dir(config, Path::new(output_arg))?;
    let mut evidence = Evidence::new("extract_rpgmaker_mv_data", "rpgmaker");
    let game_root = locate_compressed_root(&path)?;
    let compressed_dir = game_root.join("data/compressed");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&compressed_dir)
        .map_err(|error| mismatch(format!("cannot read compressed data directory: {error}")))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|entry| {
            entry.is_file()
                && entry
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        })
        .collect();
    files.sort();
    if files.len() > MV_FILES_MAX {
        return Err(resource(format!(
            "compressed data file count {} exceeds the bound ({MV_FILES_MAX})",
            files.len()
        )));
    }
    std::fs::create_dir_all(&output_dir)
        .map_err(|error| mismatch(format!("cannot create output directory: {error}")))?;
    let mut rows: Vec<Value> = Vec::new();
    let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
    let mut spent: u64 = 0;
    for file_path in &files {
        let status = process_data_file(file_path, &output_dir, &mut spent, &mut rows);
        *counts.entry(status).or_insert(0) += 1;
    }
    evidence.add_unknown(
        "retention",
        "directory targets carry no single subject hash; the manifest is written to the output directory but not proof-retained",
    );
    let manifest = json!({
        "entries": rows,
        "format": "RPG Maker MV data files (SRD Data Compressor: LZ-string base64)",
        "notes": [
            "each data/compressed/*.json payload is LZString.compressToBase64(JSON) as written by the SRD Data Compressor plugin; decompression restores the exact JSON text the game parses",
            "status extracted means the payload decompressed and the result parsed as JSON; payloads that fail either check are recorded as unverified and never written",
        ],
        "source": game_root.display().to_string(),
        "totals": {
            "entries": files.len(),
            "extracted": counts.get("extracted").copied().unwrap_or(0),
            "failed": counts.get("failed").copied().unwrap_or(0),
            "skipped_budget": counts.get("skipped_budget").copied().unwrap_or(0),
            "unverified": counts.get("unverified").copied().unwrap_or(0),
        },
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| mismatch(format!("cannot serialise manifest: {error}")))?;
    std::fs::write(output_dir.join("manifest.json"), &manifest_bytes)
        .map_err(|error| mismatch(format!("cannot write manifest: {error}")))?;
    evidence.coverage.examined = rows.len() as u64;
    evidence.coverage.total = rows.len() as u64;
    evidence.coverage.exhaustive = evidence.unknowns.is_empty();
    evidence.add_finding(Finding::new(
        "rpgmaker_mv_data_extract",
        Confidence::Observed,
        json!({
            "bytes_written": spent,
            "entries": files.len(),
            "format": "RPG Maker MV data files (SRD Data Compressor)",
            "game_root": game_root.display().to_string(),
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

/// Process one compressed data file: budget-check,
/// read, decompress, verify as JSON, and write only
/// on verification. Pushes the manifest row and
/// returns the row's status.
fn process_data_file(
    file_path: &Path,
    output_dir: &Path,
    spent: &mut u64,
    rows: &mut Vec<Value>,
) -> &'static str {
    let name = file_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_string();
    let size = file_path.metadata().map(|meta| meta.len()).unwrap_or(0);
    let mut row = json!({
        "bytes": size,
        "path": name,
    });
    if size > MV_FILE_BYTES_MAX || *spent + size > GAME_EXTRACT_BYTES_MAX {
        rows.push(row);
        return "skipped_budget";
    }
    let bytes = match std::fs::read(file_path) {
        Ok(bytes) => bytes,
        Err(_) => {
            rows.push(row);
            return "failed";
        }
    };
    let text = match std::str::from_utf8(&bytes) {
        Ok(text) => text,
        Err(_) => {
            rows.push(row);
            return "unverified";
        }
    };
    let plain = match lz_decompress_from_base64(text) {
        Some(plain) if serde_json::from_str::<Value>(&plain).is_ok() => plain,
        _ => {
            rows.push(row);
            return "unverified";
        }
    };
    let destination = output_dir.join(&name);
    match write_atomic(&destination, plain.as_bytes()) {
        Ok(digest) => {
            *spent += plain.len() as u64;
            row["artifact"] = json!({
                "bytes": plain.len(),
                "kind": "json",
                "path": name,
                "sha256": digest,
            });
            rows.push(row);
            "extracted"
        }
        Err(_) => {
            rows.push(row);
            "failed"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// Vectors produced by the reference LZ-string
    /// implementation (the copy shipped in a real MV
    /// title's `js/libs/lz-string.js`, run under node):
    /// (packed, plain) pairs.
    const VECTORS: &[(&str, &str)] = &[
        ("N4XyAA==", "{}"),
        (
            "NoOwrgNhA0DeBEBLAJvAXARmvEBDAtgKbrwAqhAzgC7zYgD2Vxa8APAIpiVUAEGaPAEKEA5ohAA+WvAAWAB3QYATAAYAvgF0gAA=",
            "[null,{\"id\":1,\"name\":\"Test\",\"note\":\"<Quest 1: Begin>\",\"hp\":120}]",
        ),
        (
            "N4Ig5ghgtgpgKgSwC4BsYgFwgMISWBAJxQAIBFAVxgGckTAxhkE6GQCYYQAaEagd2QGMALGpgDaIdiEBfioC83cYHqGQFcMgIoYQAXQ5IYADySYQKBADsYARgA6B/UYBMJUyACOFAPYaAJndumEw41YDsKgAK/ACe1Ai8ECggAL5AA==",
            "{\"gameTitle\":\"Catgirl Quest テスト\",\"switches\":[\"\",\"出発\",\"クリア\"],\"text\":\"line1\\nline2 \\\"quoted\\\" \\\\i[127]Physical\"}",
        ),
        (
            "IY18ZXTtyQA=",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
    ];

    #[test]
    fn validation_lz_decompress_reference_vectors() {
        for (packed, plain) in VECTORS {
            assert_eq!(
                lz_decompress_from_base64(packed).as_deref(),
                Some(*plain),
                "vector {packed}"
            );
        }
    }

    #[test]
    fn validation_lz_decompress_refuses_garbage() {
        assert_eq!(lz_decompress_from_base64(""), None);
        assert_eq!(lz_decompress_from_base64("!!!not-base64!!!"), None);
        assert_eq!(lz_decompress_from_base64("AAAA"), None);
        // Valid LZ stream carrying non-JSON is the
        // handler's refusal, not the decoder's: the
        // decoder itself returns the text.
        assert_eq!(
            lz_decompress_from_base64("IY18ZXTtyQA=").as_deref(),
            Some(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            )
        );
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fathom-srd-data-test-{}-{name}",
            std::process::id()
        ));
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

    #[test]
    fn validation_handler_extracts_and_refuses() {
        let dir = scratch("handler");
        let compressed = dir.join("www/data/compressed");
        fs::create_dir_all(&compressed).unwrap();
        fs::write(compressed.join("System.json"), VECTORS[0].0).unwrap();
        fs::write(compressed.join("Actors.json"), VECTORS[1].0).unwrap();
        // A valid LZ stream whose text is not JSON.
        fs::write(compressed.join("NotJson.json"), VECTORS[3].0).unwrap();
        // Not LZ-string data at all.
        fs::write(compressed.join("Garbage.json"), "hello world").unwrap();
        let out = dir.join("out");
        let value = extract_rpgmaker_mv_data(
            &Registry::new(),
            &config_with_root(&dir),
            &json!({"target": dir.display().to_string(), "output_dir": out.display().to_string()}),
        )
        .unwrap();
        assert_eq!(fs::read_to_string(out.join("System.json")).unwrap(), "{}");
        assert_eq!(
            fs::read_to_string(out.join("Actors.json")).unwrap(),
            VECTORS[1].1
        );
        assert!(!out.join("NotJson.json").exists());
        assert!(!out.join("Garbage.json").exists());
        let manifest: Value =
            serde_json::from_str(&fs::read_to_string(out.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["totals"]["extracted"], 2);
        assert_eq!(manifest["totals"]["unverified"], 2);
        let _ = value;
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validation_handler_refuses_plain_layout() {
        let dir = scratch("plain");
        fs::create_dir_all(dir.join("www/data")).unwrap();
        let result = extract_rpgmaker_mv_data(
            &Registry::new(),
            &config_with_root(&dir),
            &json!({"target": dir.display().to_string(), "output_dir": dir.join("out").display().to_string()}),
        );
        assert!(result.is_err());
        fs::remove_dir_all(&dir).ok();
    }
}
