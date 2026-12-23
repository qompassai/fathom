//! RPG Maker MV encrypted-holding census and Stamp
//! structural analysis: the semantics of the estate's
//! `mv_extract.py` instrument (Cowgirl Maid Milk Cafe
//! lane, 2026-12-20) carried into the fleet home of
//! record, the way `mz_data` carried `mz_extract.py`
//! for MZ.
//!
//! The MV layout nests the game under `www/` — often
//! one further level down inside the shipped tree —
//! and indirection through locale tables is the MV
//! norm (DKTools_Localization). The MZ verb locates
//! data only at the target or its `www` child and
//! computes no database-table or locale census, so it
//! does not serve this layout. The encrypted media
//! themselves (.rpgmvp / .rpgmvo) are served by
//! `extract_rpgmaker_mv_images` /
//! `extract_rpgmaker_mv_audio`; this rung serves the
//! two instrument modes those verbs do not:
//!
//! - `census_rpgmaker_mv_tree` — the instrument's
//!   census: whole-tree file census (count, bytes, by
//!   extension), the System.json summary (the
//!   encryption key is reported as a presence flag
//!   plus its SHA-256 digest; the key itself is never
//!   emitted), database table row counts, map / event
//!   / page / common-event counts, the event-command
//!   histogram over maps and common events, the locale
//!   table census (files and keys per language), and
//!   the dialogue walk reconciled in the same pass:
//!   assembled messages must number exactly the raw
//!   101 count and assembled lines exactly the raw
//!   401 count, or the census says
//!   `reconciled: false` — the counts are reported,
//!   never smoothed. The walk follows the instrument's
//!   grouping exactly: a 101 closes the open group and
//!   opens a new one (a group with no 401 lines still
//!   counts as a message), 102/402/403/404 never close
//!   a group, any other code closes it.
//! - `inspect_rpgmaker_mv_stamp` — the instrument's
//!   stamp analysis of an opaque Stamp.json-class
//!   blob: size, SHA-256, JSON test, base64 decode
//!   attempt, zlib / gzip / raw-deflate attempts on
//!   the decoded bytes, byte entropy, and the
//!   printable-string census. Structure only; no
//!   schema is guessed.
//!
//! Where the instrument would raise (an unparseable
//! data file, an oversize file), the rung records the
//! file in `data_files_unparsed` and continues: a
//! census that names its gaps, never a smoothed one.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding};
use fathom_core::limits::{GAME_WALK_DEPTH_MAX, GAME_WALK_FILES_MAX, MV_FILE_BYTES_MAX};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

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

/// Strip a UTF-8 BOM if present (MV editors write
/// BOM-prefixed JSON; serde_json refuses it).
fn strip_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// The database tables whose row counts the census
/// reports, in the instrument's order.
const TABLES: [&str; 12] = [
    "Actors",
    "Classes",
    "Skills",
    "Items",
    "Weapons",
    "Armors",
    "Enemies",
    "Troops",
    "States",
    "Animations",
    "Tilesets",
    "CommonEvents",
];

/// Collect every file under `root` (bounded walk,
/// sorted). Returns (path, size) pairs.
fn walk_files(root: &Path) -> Result<Vec<(PathBuf, u64)>> {
    let mut files: Vec<(PathBuf, u64)> = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > GAME_WALK_DEPTH_MAX {
            continue;
        }
        let mut entries: Vec<PathBuf> = std::fs::read_dir(&dir)
            .map_err(|error| mismatch(format!("cannot walk MV tree: {error}")))?
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .collect();
        entries.sort();
        for entry in entries {
            if entry.is_dir() {
                stack.push((entry, depth + 1));
            } else if entry.is_file() {
                if files.len() >= GAME_WALK_FILES_MAX {
                    return Err(resource(format!(
                        "MV tree exceeds the walk file bound ({GAME_WALK_FILES_MAX})"
                    )));
                }
                let size = entry.metadata().map(|meta| meta.len()).unwrap_or(0);
                files.push((entry, size));
            }
        }
    }
    files.sort();
    Ok(files)
}

/// Locate the MV `www` directory among the walked
/// files, in the instrument's priority order: the
/// target's own `www`, the target itself, then the
/// first `www/data/System.json` found below the
/// target (archives nest the game one level down).
fn locate_www(target: &Path, files: &[(PathBuf, u64)]) -> Option<PathBuf> {
    let has = |www: &Path| {
        files
            .iter()
            .any(|(path, _)| *path == www.join("data").join("System.json"))
    };
    let direct = target.join("www");
    if has(&direct) {
        return Some(direct);
    }
    if has(target) {
        return Some(target.to_path_buf());
    }
    for (path, _) in files {
        let components: Vec<String> = path
            .components()
            .map(|part| part.as_os_str().to_string_lossy().into_owned())
            .collect();
        if components.len() >= 3
            && components[components.len() - 3] == "www"
            && components[components.len() - 2] == "data"
            && components[components.len() - 1] == "System.json"
        {
            let mut www = path.clone();
            www.pop();
            www.pop();
            return Some(www);
        }
    }
    None
}

/// Read and parse one JSON file under the per-file
/// bound. `None` (recorded by the caller) when the
/// file is oversize, unreadable, not UTF-8, or does
/// not parse — the instrument raises in those cases;
/// the rung records and continues.
fn load_json(path: &Path) -> Option<Value> {
    let size = path.metadata().map(|meta| meta.len()).unwrap_or(0);
    if size > MV_FILE_BYTES_MAX {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(strip_bom(&bytes)).ok()
}

/// True for `Map<digits>.json` file names.
fn is_map_file(name: &str) -> bool {
    name.strip_prefix("Map")
        .and_then(|rest| rest.strip_suffix(".json"))
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

/// Aggregates accumulated while walking the parsed
/// data files, mirroring the instrument's census and
/// dialogue modes in one pass.
#[derive(Default)]
struct Census {
    maps: u64,
    map_events: u64,
    event_pages: u64,
    common_events: u64,
    histogram: BTreeMap<String, u64>,
    raw_101: u64,
    raw_401: u64,
    raw_102: u64,
    messages: u64,
    text_lines: u64,
    choice_sets: u64,
}

impl Census {
    /// One event command list, walked with the
    /// instrument's grouping: 101 closes the open
    /// group (even an empty one counts) and opens a
    /// new one; 401 appends a line while a group is
    /// open; 102 counts a choice set without closing;
    /// 402/403/404 are choice scaffolding and never
    /// close; any other code closes the open group.
    fn walk_command_list(&mut self, list: &Value) {
        let Some(commands) = list.as_array() else {
            return;
        };
        let mut open = false;
        let mut current: u64 = 0;
        for command in commands {
            let code = command.get("code").and_then(Value::as_u64).unwrap_or(0);
            *self.histogram.entry(code.to_string()).or_insert(0) += 1;
            match code {
                101 => {
                    self.raw_101 += 1;
                    if open {
                        self.messages += 1;
                        self.text_lines += current;
                    }
                    open = true;
                    current = 0;
                }
                401 => {
                    self.raw_401 += 1;
                    if open {
                        current += 1;
                    }
                }
                102 => {
                    self.raw_102 += 1;
                    self.choice_sets += 1;
                }
                402..=404 => {}
                _ => {
                    if open {
                        self.messages += 1;
                        self.text_lines += current;
                        open = false;
                        current = 0;
                    }
                }
            }
        }
        if open {
            self.messages += 1;
            self.text_lines += current;
        }
    }

    fn absorb_map(&mut self, value: &Value) {
        self.maps += 1;
        if let Some(events) = value.get("events").and_then(Value::as_array) {
            for event in events {
                if event.is_null() {
                    continue;
                }
                self.map_events += 1;
                if let Some(pages) = event.get("pages").and_then(Value::as_array) {
                    self.event_pages += pages.len() as u64;
                    for page in pages {
                        if let Some(list) = page.get("list") {
                            self.walk_command_list(list);
                        }
                    }
                }
            }
        }
    }

    fn absorb_common_events(&mut self, value: &Value) {
        if let Some(events) = value.as_array() {
            for event in events {
                if event.is_null() {
                    continue;
                }
                self.common_events += 1;
                if let Some(list) = event.get("list") {
                    self.walk_command_list(list);
                }
            }
        }
    }
}

/// Census an RPG Maker MV game tree (an extracted
/// game directory): whole-tree file census, the
/// System.json summary with the encryption key
/// reduced to a presence flag and its SHA-256
/// digest, database table row counts, map / event /
/// page / common-event counts, the event-command
/// histogram, the locale table census, and dialogue
/// counts reconciled against the raw 101/401 counts.
pub fn census_rpgmaker_mv_tree(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    if !target.is_dir() {
        return Err(unsupported("MV census target is not a directory".into()));
    }
    let mut evidence = Evidence::new("census_rpgmaker_mv_tree", "rpgmaker");
    let files = walk_files(&target)?;
    let total_bytes: u64 = files.iter().map(|(_, size)| *size).sum();
    let mut by_ext: BTreeMap<String, u64> = BTreeMap::new();
    for (path, _) in &files {
        let ext = path
            .extension()
            .and_then(|ext| ext.to_str())
            .map(|ext| format!(".{}", ext.to_lowercase()))
            .unwrap_or_default();
        *by_ext.entry(ext).or_insert(0) += 1;
    }
    let www = locate_www(&target, &files).ok_or_else(|| {
        unsupported("no www/data/System.json under the target (not an RPG Maker MV tree)".into())
    })?;
    let data_dir = www.join("data");
    let mut unparsed: Vec<String> = Vec::new();
    let rel = |path: &Path| {
        path.strip_prefix(&target)
            .unwrap_or(path)
            .display()
            .to_string()
    };

    // System summary. The encryption key is consumed
    // here and leaves only as a presence flag and the
    // SHA-256 digest of the key string as stored.
    let system_path = data_dir.join("System.json");
    let system_json = load_json(&system_path);
    if system_json.is_none() {
        unparsed.push(rel(&system_path));
    }
    let system = match &system_json {
        Some(value) => {
            let key = value.get("encryptionKey").and_then(Value::as_str);
            json!({
                "hasEncryptedAudio": value.get("hasEncryptedAudio").cloned().unwrap_or(Value::Null),
                "hasEncryptedImages": value.get("hasEncryptedImages").cloned().unwrap_or(Value::Null),
                "has_encryption_key": key.is_some_and(|text| !text.is_empty()),
                "encryption_key_sha256": key.map(|text| sha256_hex(text.as_bytes())),
                "switch_slots": value.get("switches").and_then(Value::as_array).map(|a| a.len() as u64).unwrap_or(0),
                "title_key": value.get("gameTitle").and_then(Value::as_str).map(|title| title.chars().take(40).collect::<String>()),
                "variable_slots": value.get("variables").and_then(Value::as_array).map(|a| a.len() as u64).unwrap_or(0),
            })
        }
        None => Value::Null,
    };

    // Database table row counts (non-null entries).
    let mut tables: BTreeMap<String, u64> = BTreeMap::new();
    for name in TABLES {
        let path = data_dir.join(format!("{name}.json"));
        if !path.is_file() {
            continue;
        }
        match load_json(&path) {
            Some(value) => {
                if let Some(rows) = value.as_array() {
                    tables.insert(
                        name.to_string(),
                        rows.iter().filter(|row| !row.is_null()).count() as u64,
                    );
                }
            }
            None => unparsed.push(rel(&path)),
        }
    }

    // Maps and common events: counts, histogram,
    // dialogue walk.
    let mut census = Census::default();
    let mut map_files: Vec<PathBuf> = files
        .iter()
        .map(|(path, _)| path.clone())
        .filter(|path| {
            path.parent() == Some(data_dir.as_path())
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(is_map_file)
        })
        .collect();
    map_files.sort();
    for path in &map_files {
        match load_json(path) {
            Some(value) => census.absorb_map(&value),
            None => unparsed.push(rel(path)),
        }
    }
    let ce_path = data_dir.join("CommonEvents.json");
    if ce_path.is_file() {
        match load_json(&ce_path) {
            Some(value) => census.absorb_common_events(&value),
            None => {
                if !unparsed.contains(&rel(&ce_path)) {
                    unparsed.push(rel(&ce_path));
                }
            }
        }
    }

    // Locale table census: files and top-level keys
    // per language directory under www/locales.
    let mut locales: BTreeMap<String, Value> = BTreeMap::new();
    let locales_dir = www.join("locales");
    if locales_dir.is_dir() {
        let mut lang_dirs: Vec<PathBuf> = std::fs::read_dir(&locales_dir)
            .map_err(|error| mismatch(format!("cannot read locales directory: {error}")))?
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.is_dir())
            .collect();
        lang_dirs.sort();
        for lang_dir in lang_dirs {
            let lang = lang_dir
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default()
                .to_string();
            let mut nfiles: u64 = 0;
            let mut keys: u64 = 0;
            let mut stack: Vec<PathBuf> = vec![lang_dir];
            while let Some(dir) = stack.pop() {
                let mut entries: Vec<PathBuf> = std::fs::read_dir(&dir)
                    .map_err(|error| mismatch(format!("cannot walk locale tree: {error}")))?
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
                            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
                    {
                        nfiles += 1;
                        if let Some(value) = load_json(&entry)
                            && let Some(object) = value.as_object()
                        {
                            keys += object.len() as u64;
                        }
                    }
                }
            }
            locales.insert(lang, json!({"files": nfiles, "keys": keys}));
        }
    }

    let dialogue = json!({
        "choice_sets": census.choice_sets,
        "messages": census.messages,
        "raw_counts": {
            "101": census.raw_101,
            "102": census.raw_102,
            "401": census.raw_401,
        },
        "reconciled": census.messages == census.raw_101 && census.text_lines == census.raw_401,
        "text_lines": census.text_lines,
    });
    let census_json = json!({
        "bytes": total_bytes,
        "by_ext": by_ext,
        "command_histogram": census.histogram,
        "common_events": census.common_events,
        "data_files_unparsed": unparsed,
        "dialogue": dialogue,
        "event_pages": census.event_pages,
        "files": files.len(),
        "format": "RPG Maker MV game tree (www layout)",
        "locales": locales,
        "map_events": census.map_events,
        "maps": census.maps,
        "notes": [
            "the encryption key is reported as a presence flag and its SHA-256 digest only; the key itself is never emitted",
            "dialogue messages are assembled from code 101/401 sequences across Map*.json and CommonEvents.json with the instrument's grouping (102/402/403/404 never close a group; an empty group still counts); reconciled is true exactly when messages equal the raw 101 count and text lines equal the raw 401 count",
            "data files that are oversize, unreadable, or unparseable are named in data_files_unparsed and excluded from the counts they would have fed; nothing is smoothed",
        ],
        "source": target.display().to_string(),
        "system": system,
        "tables": tables,
        "www_root": www.display().to_string(),
    });
    evidence.coverage.examined = files.len() as u64;
    evidence.coverage.total = files.len() as u64;
    evidence.coverage.exhaustive = unparsed.is_empty();
    if !unparsed.is_empty() {
        evidence.add_unknown(
            "data_files_unparsed",
            "some data files could not be parsed and are named in the census; their classes are undercounted by exactly those files",
        );
    }
    evidence.add_finding(Finding::new(
        "rpgmaker_mv_census",
        Confidence::Observed,
        census_json,
    ));
    Ok(evidence.to_value())
}

/// Attempt one decompression of `bytes`; on success
/// return (bytes, sha256, first-64-bytes lossy text).
/// Output is bounded at the per-file MV bound; a
/// stream that exceeds it is reported as failed.
fn try_decompress(kind: &str, bytes: &[u8]) -> Value {
    let mut reader: Box<dyn Read> = match kind {
        "zlib" => Box::new(flate2::read::ZlibDecoder::new(bytes)),
        "gzip" => Box::new(flate2::read::GzDecoder::new(bytes)),
        _ => Box::new(flate2::read::DeflateDecoder::new(bytes)),
    };
    let mut out: Vec<u8> = Vec::new();
    let ok = reader
        .by_ref()
        .take(MV_FILE_BYTES_MAX + 1)
        .read_to_end(&mut out)
        .is_ok()
        && out.len() as u64 <= MV_FILE_BYTES_MAX;
    if ok {
        json!({
            "bytes": out.len(),
            "first64": String::from_utf8_lossy(&out[..out.len().min(64)]).into_owned(),
            "ok": true,
            "sha256": sha256_hex(&out),
        })
    } else {
        json!({"ok": false})
    }
}

/// Analyse an opaque Stamp.json-class blob: size,
/// SHA-256, JSON test, base64 decode attempt, zlib /
/// gzip / raw-deflate attempts on the decoded bytes,
/// byte entropy, printable-string census. Structure
/// only; never guesses a schema.
pub fn inspect_rpgmaker_mv_stamp(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    if !target.is_file() {
        return Err(unsupported("stamp target is not a file".into()));
    }
    let size = target.metadata().map(|meta| meta.len()).unwrap_or(0);
    if size > MV_FILE_BYTES_MAX {
        return Err(resource(format!(
            "stamp file {size} bytes exceeds the bound ({MV_FILE_BYTES_MAX})"
        )));
    }
    let raw = std::fs::read(&target)
        .map_err(|error| mismatch(format!("cannot read stamp file: {error}")))?;
    let mut evidence = Evidence::new("inspect_rpgmaker_mv_stamp", "rpgmaker");

    // The instrument decodes ASCII ignoring errors,
    // then strips surrounding whitespace.
    let text: String = raw
        .iter()
        .filter(|byte| **byte < 0x80)
        .map(|byte| *byte as char)
        .collect();
    let trimmed = text.trim();
    let is_json = serde_json::from_str::<Value>(trimmed).is_ok();
    let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();

    let mut analysis = json!({
        "bytes": raw.len(),
        "is_json": is_json,
        "sha256": sha256_hex(&raw),
    });
    match base64::engine::general_purpose::STANDARD.decode(compact.as_bytes()) {
        Ok(decoded) => {
            analysis["base64_decodes"] = json!(true);
            analysis["base64_decoded_bytes"] = json!(decoded.len());
            analysis["decoded_sha256"] = json!(sha256_hex(&decoded));
            analysis["decoded_first16_hex"] = json!(
                decoded
                    .iter()
                    .take(16)
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            );
            for kind in ["zlib", "gzip", "raw_deflate"] {
                analysis[format!("decoded_{kind}")] = try_decompress(kind, &decoded);
            }
        }
        Err(_) => {
            analysis["base64_decodes"] = json!(false);
        }
    }

    // Shannon entropy in bits per byte, rounded to
    // three decimals (the instrument's precision).
    let entropy = if raw.is_empty() {
        0.0
    } else {
        let mut counts = [0u64; 256];
        for byte in &raw {
            counts[*byte as usize] += 1;
        }
        let n = raw.len() as f64;
        let sum: f64 = counts
            .iter()
            .filter(|count| **count > 0)
            .map(|count| {
                let p = *count as f64 / n;
                -p * p.log2()
            })
            .sum();
        (sum * 1000.0).round() / 1000.0
    };
    analysis["entropy_bits_per_byte"] = json!(entropy);

    // Printable-string census: runs of bytes in
    // [32, 127) of length >= 8.
    let mut strings: Vec<String> = Vec::new();
    let mut current: Vec<u8> = Vec::new();
    for byte in &raw {
        if (32..127).contains(byte) {
            current.push(*byte);
        } else {
            if current.len() >= 8 {
                strings.push(String::from_utf8_lossy(&current).into_owned());
            }
            current.clear();
        }
    }
    if current.len() >= 8 {
        strings.push(String::from_utf8_lossy(&current).into_owned());
    }
    analysis["printable_strings_ge8"] = json!(strings.len());
    analysis["string_samples"] = json!(strings.iter().take(8).collect::<Vec<_>>());

    evidence.coverage.examined = 1;
    evidence.coverage.total = 1;
    evidence.coverage.exhaustive = true;
    evidence.add_finding(Finding::new(
        "rpgmaker_mv_stamp",
        Confidence::Observed,
        analysis,
    ));
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fathom-mv-census-test-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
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

    const KEY: &str = "0123456789abcdef0123456789abcdef";
    const SYSTEM: &str = r#"{"gameTitle":"Fixture Title","switches":["","a"],"variables":[""],"hasEncryptedImages":true,"hasEncryptedAudio":true,"encryptionKey":"0123456789abcdef0123456789abcdef"}"#;
    const MAP001: &str = r#"{"events":[null,{"pages":[{"list":[{"code":101,"parameters":[]},{"code":401,"parameters":[""]},{"code":102,"parameters":[["x"],0]},{"code":402,"parameters":[0,"x"]},{"code":401,"parameters":["second"]},{"code":0,"parameters":[]}]}]}]}"#;
    const COMMON: &str = r#"[null,{"list":[{"code":101,"parameters":[]},{"code":401,"parameters":["ce line"]},{"code":0,"parameters":[]}]}]"#;

    fn build_fixture(dir: &Path) {
        let www = dir.join("www");
        let data = www.join("data");
        fs::create_dir_all(&data).unwrap();
        fs::create_dir_all(www.join("img/pictures")).unwrap();
        fs::create_dir_all(www.join("locales/en/sub")).unwrap();
        fs::write(data.join("System.json"), SYSTEM).unwrap();
        fs::write(data.join("Map001.json"), MAP001).unwrap();
        fs::write(data.join("CommonEvents.json"), COMMON).unwrap();
        fs::write(data.join("Actors.json"), "[null,{\"x\":1},{\"x\":2}]").unwrap();
        fs::write(www.join("locales/en/a.json"), "{\"k1\":1,\"k2\":2}").unwrap();
        fs::write(www.join("locales/en/sub/b.json"), "{\"k3\":3}").unwrap();
        fs::write(www.join("img/pictures/a.rpgmvp"), b"RPGMV-fake").unwrap();
        fs::write(dir.join("Game.exe"), b"MZ").unwrap();
    }

    fn census_finding(value: &Value) -> &Value {
        let text = value.to_string();
        assert!(
            !text.contains(KEY),
            "the encryption key must never appear in tool output"
        );
        &value["findings"][0]["facts"]
    }

    #[test]
    fn census_counts_reconcile_and_key_stays_secret() {
        let dir = scratch("census");
        build_fixture(&dir);
        let value = census_rpgmaker_mv_tree(
            &Registry::new(),
            &config_with_root(&dir),
            &json!({"target": dir.display().to_string()}),
        )
        .unwrap();
        let census = census_finding(&value);
        assert_eq!(census["files"], 8);
        assert_eq!(census["by_ext"][".json"], 6);
        assert_eq!(census["by_ext"][".rpgmvp"], 1);
        assert_eq!(census["by_ext"][".exe"], 1);
        assert_eq!(census["system"]["title_key"], "Fixture Title");
        assert_eq!(census["system"]["switch_slots"], 2);
        assert_eq!(census["system"]["variable_slots"], 1);
        assert_eq!(census["system"]["hasEncryptedImages"], true);
        assert_eq!(census["system"]["has_encryption_key"], true);
        assert_eq!(
            census["system"]["encryption_key_sha256"],
            sha256_hex(KEY.as_bytes())
        );
        assert_eq!(census["tables"]["Actors"], 2);
        assert_eq!(census["tables"]["CommonEvents"], 1);
        assert_eq!(census["maps"], 1);
        assert_eq!(census["map_events"], 1);
        assert_eq!(census["event_pages"], 1);
        assert_eq!(census["common_events"], 1);
        assert_eq!(census["command_histogram"]["101"], 2);
        assert_eq!(census["command_histogram"]["401"], 3);
        assert_eq!(census["command_histogram"]["102"], 1);
        assert_eq!(census["command_histogram"]["402"], 1);
        assert_eq!(census["command_histogram"]["0"], 2);
        // Map group: 101, 401(""), 102 (no close),
        // 402 (no close), 401("second"), 0 closes:
        // one message, two lines. CE group: one
        // message, one line.
        assert_eq!(census["dialogue"]["messages"], 2);
        assert_eq!(census["dialogue"]["text_lines"], 3);
        assert_eq!(census["dialogue"]["choice_sets"], 1);
        assert_eq!(census["dialogue"]["reconciled"], true);
        assert_eq!(census["locales"]["en"]["files"], 2);
        assert_eq!(census["locales"]["en"]["keys"], 3);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn census_empty_group_still_counts_as_message() {
        // The instrument's grouping: a 101 immediately
        // followed by another 101 closes an empty
        // group that still counts as a message (the
        // MZ walk differs here; the MV instrument
        // governs this rung).
        let dir = scratch("empty-group");
        let data = dir.join("www/data");
        fs::create_dir_all(&data).unwrap();
        fs::write(data.join("System.json"), SYSTEM).unwrap();
        fs::write(
            data.join("Map001.json"),
            r#"{"events":[{"pages":[{"list":[{"code":101,"parameters":[]},{"code":101,"parameters":[]},{"code":401,"parameters":["x"]},{"code":0,"parameters":[]}]}]}]}"#,
        )
        .unwrap();
        let value = census_rpgmaker_mv_tree(
            &Registry::new(),
            &config_with_root(&dir),
            &json!({"target": dir.display().to_string()}),
        )
        .unwrap();
        let census = census_finding(&value);
        assert_eq!(census["dialogue"]["messages"], 2);
        assert_eq!(census["dialogue"]["text_lines"], 1);
        assert_eq!(census["dialogue"]["reconciled"], true);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn census_finds_nested_www() {
        let dir = scratch("nested");
        let data = dir.join("Some Title").join("www").join("data");
        fs::create_dir_all(&data).unwrap();
        fs::write(data.join("System.json"), SYSTEM).unwrap();
        let value = census_rpgmaker_mv_tree(
            &Registry::new(),
            &config_with_root(&dir),
            &json!({"target": dir.display().to_string()}),
        )
        .unwrap();
        let census = census_finding(&value);
        assert_eq!(census["files"], 1);
        assert_eq!(census["system"]["has_encryption_key"], true);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn census_refuses_non_mv_tree() {
        let dir = scratch("refuse");
        fs::write(dir.join("readme.txt"), "hello").unwrap();
        let result = census_rpgmaker_mv_tree(
            &Registry::new(),
            &config_with_root(&dir),
            &json!({"target": dir.display().to_string()}),
        );
        assert!(result.is_err());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn stamp_plain_json_is_not_base64() {
        let dir = scratch("stamp-json");
        let file = dir.join("Stamp.json");
        fs::write(&file, "{\"a\": 1}").unwrap();
        let value = inspect_rpgmaker_mv_stamp(
            &Registry::new(),
            &config_with_root(&dir),
            &json!({"target": file.display().to_string()}),
        )
        .unwrap();
        let analysis = &value["findings"][0]["facts"];
        assert_eq!(analysis["is_json"], true);
        assert_eq!(analysis["base64_decodes"], false);
        assert_eq!(analysis["bytes"], 8);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn stamp_base64_zlib_round_trip() {
        use base64::engine::general_purpose::STANDARD;
        use flate2::write::ZlibEncoder;
        use std::io::Write as _;
        let dir = scratch("stamp-zlib");
        let mut encoder = ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(b"hello stamp").unwrap();
        let compressed = encoder.finish().unwrap();
        let blob = STANDARD.encode(&compressed);
        let file = dir.join("Stamp.json");
        fs::write(&file, &blob).unwrap();
        let value = inspect_rpgmaker_mv_stamp(
            &Registry::new(),
            &config_with_root(&dir),
            &json!({"target": file.display().to_string()}),
        )
        .unwrap();
        let analysis = &value["findings"][0]["facts"];
        assert_eq!(analysis["is_json"], false);
        assert_eq!(analysis["base64_decodes"], true);
        assert_eq!(analysis["base64_decoded_bytes"], compressed.len());
        assert_eq!(analysis["decoded_zlib"]["ok"], true);
        assert_eq!(analysis["decoded_zlib"]["bytes"], 11);
        assert_eq!(analysis["decoded_zlib"]["first64"], "hello stamp");
        assert_eq!(analysis["decoded_gzip"]["ok"], false);
        assert_eq!(analysis["decoded_raw_deflate"]["ok"], false);
        fs::remove_dir_all(&dir).ok();
    }
}
