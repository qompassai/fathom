//! RPG Maker MZ plain-JSON data trees: MZ ships its
//! database as plain `data/*.json` at the game root
//! (no `www` nesting, no compression), which the SRD
//! rung (`extract_rpgmaker_mv_data`) refuses — it
//! serves only the SRD Data Compressor layout. This
//! rung serves the plain MZ layout directly, with the
//! semantics of the estate's `mz_extract.py`
//! instrument (Sakurako lane, 2026-12-20) carried into
//! the fleet home of record:
//!
//! - every `data/*.json` file is parse-verified; a
//!   file that parses is copied verbatim to the
//!   output directory with its SHA-256 in the
//!   manifest, a file that does not parse is recorded
//!   as `unverified` and never written (fail-closed,
//!   the same discipline as the SRD rung);
//! - the manifest carries the census the instrument
//!   computes: the System.json summary (title, locale,
//!   switch/variable slots, encryption flags), map /
//!   event / page / common-event counts, tile totals,
//!   and the event-command histogram over maps and
//!   common events;
//! - dialogue is reconciled in the same pass: show-
//!   text messages assembled from code 101/401
//!   sequences must number exactly the raw 101 count,
//!   or the manifest says `reconciled: false` — the
//!   count is reported, never smoothed.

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

/// Strip a UTF-8 BOM if present (MZ editors write
/// BOM-prefixed JSON; serde_json refuses it).
fn strip_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes)
}

/// Locate the MZ game root: the target itself or its
/// `www` child, whichever holds a plain
/// `data/System.json`. A tree whose data lives only
/// under `data/compressed` is the SRD rung's target
/// and is refused here.
fn locate_mz_root(target: &Path) -> Result<PathBuf> {
    [target.to_path_buf(), target.join("www")]
        .into_iter()
        .find(|candidate| candidate.join("data/System.json").is_file())
        .ok_or_else(|| {
            unsupported(
                "no plain data/System.json under the target or its www directory \
                 (an SRD-compressed tree is extract_rpgmaker_mv_data's target)"
                    .into(),
            )
        })
}

/// True for `Map<digits>.json` file names.
fn is_map_file(name: &str) -> bool {
    name.strip_prefix("Map")
        .and_then(|rest| rest.strip_suffix(".json"))
        .is_some_and(|digits| {
            !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
        })
}

/// Aggregates accumulated while walking the parsed
/// data files, mirroring the instrument's census.
#[derive(Default)]
struct Census {
    maps: u64,
    tiles: u64,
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
    fn walk_command_list(&mut self, list: &Value) {
        let Some(commands) = list.as_array() else {
            return;
        };
        let mut current: Vec<String> = Vec::new();
        let mut open = false;
        let mut flush = |census: &mut Census, current: &mut Vec<String>, open: &mut bool| {
            if *open && !current.is_empty() {
                census.messages += 1;
                census.text_lines += current.len() as u64;
            }
            current.clear();
            *open = false;
        };
        for command in commands {
            let code = command.get("code").and_then(Value::as_u64).unwrap_or(0);
            *self.histogram.entry(code.to_string()).or_insert(0) += 1;
            match code {
                101 => {
                    self.raw_101 += 1;
                    flush(self, &mut current, &mut open);
                    open = true;
                }
                401 => {
                    self.raw_401 += 1;
                    if open {
                        if let Some(text) = command
                            .get("parameters")
                            .and_then(Value::as_array)
                            .and_then(|params| params.first())
                            .and_then(Value::as_str)
                        {
                            current.push(text.to_string());
                        }
                    }
                }
                102 => {
                    self.raw_102 += 1;
                    self.choice_sets += 1;
                }
                _ => {
                    if open {
                        flush(self, &mut current, &mut open);
                    }
                }
            }
        }
        flush(self, &mut current, &mut open);
    }

    fn absorb(&mut self, name: &str, value: &Value) {
        if is_map_file(name) {
            self.maps += 1;
            if let Some(data) = value.get("data").and_then(Value::as_array) {
                self.tiles += data.len() as u64;
            }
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
        } else if name == "CommonEvents.json" {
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

    fn to_json(&self) -> Value {
        json!({
            "command_histogram": self.histogram,
            "common_events": self.common_events,
            "event_pages": self.event_pages,
            "map_events": self.map_events,
            "maps": self.maps,
            "tiles": self.tiles,
        })
    }

    fn dialogue_json(&self) -> Value {
        json!({
            "choice_sets": self.choice_sets,
            "messages": self.messages,
            "raw_counts": {
                "101": self.raw_101,
                "102": self.raw_102,
                "401": self.raw_401,
            },
            "reconciled": self.messages == self.raw_101,
            "text_lines": self.text_lines,
        })
    }
}

/// Extract and census a RPG Maker MZ game's plain
/// data tree (`data/*.json` at the game root) into an
/// output directory under a target root: every file
/// that parses as JSON is copied verbatim with a
/// manifest; files that do not parse are recorded,
/// never written. The manifest carries the System
/// summary, the map/event census with the command
/// histogram, and the reconciled dialogue counts.
pub fn extract_rpgmaker_mz_data(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_arg = require_str(args, "output_dir")?;
    let output_dir = paths::validate_output_dir(config, Path::new(output_arg))?;
    let mut evidence = Evidence::new("extract_rpgmaker_mz_data", "rpgmaker");
    let game_root = locate_mz_root(&path)?;
    let data_dir = game_root.join("data");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&data_dir)
        .map_err(|error| mismatch(format!("cannot read data directory: {error}")))?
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
            "data file count {} exceeds the bound ({MV_FILES_MAX})",
            files.len()
        )));
    }
    std::fs::create_dir_all(&output_dir)
        .map_err(|error| mismatch(format!("cannot create output directory: {error}")))?;
    let mut rows: Vec<Value> = Vec::new();
    let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
    let mut spent: u64 = 0;
    let mut census = Census::default();
    let mut system_summary = Value::Null;
    for file_path in &files {
        let name = file_path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_string();
        let (status, parsed) = process_data_file(file_path, &output_dir, &mut spent, &mut rows);
        *counts.entry(status).or_insert(0) += 1;
        if let Some(value) = parsed {
            if name == "System.json" {
                system_summary = json!({
                    "hasEncryptedAudio": value.get("hasEncryptedAudio").cloned().unwrap_or(Value::Null),
                    "hasEncryptedImages": value.get("hasEncryptedImages").cloned().unwrap_or(Value::Null),
                    "locale": value.get("locale").cloned().unwrap_or(Value::Null),
                    "switch_slots": value.get("switches").and_then(Value::as_array).map(|a| a.len() as u64).unwrap_or(0),
                    "title": value.get("gameTitle").cloned().unwrap_or(Value::Null),
                    "variable_slots": value.get("variables").and_then(Value::as_array).map(|a| a.len() as u64).unwrap_or(0),
                });
            }
            census.absorb(&name, &value);
        }
    }
    evidence.add_unknown(
        "retention",
        "directory targets carry no single subject hash; the manifest is written to the output directory but not proof-retained",
    );
    let dialogue = census.dialogue_json();
    let manifest = json!({
        "census": census.to_json(),
        "dialogue": dialogue,
        "entries": rows,
        "format": "RPG Maker MZ data files (plain JSON)",
        "notes": [
            "each data/*.json payload is verified by parsing; verified files are copied verbatim and recorded with their SHA-256, files that fail to parse are recorded as unverified and never written",
            "dialogue messages are assembled from code 101/401 sequences across Map*.json and CommonEvents.json; reconciled is true exactly when the assembled message count equals the raw 101 count",
        ],
        "source": game_root.display().to_string(),
        "system": system_summary,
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
        "rpgmaker_mz_data_extract",
        Confidence::Observed,
        json!({
            "bytes_written": spent,
            "entries": files.len(),
            "format": "RPG Maker MZ data files (plain JSON)",
            "game_root": game_root.display().to_string(),
            "output_dir": output_dir.display().to_string(),
        }),
    ));
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({"entries": manifest["entries"], "returned": rows.len(), "total": rows.len()}),
    ));
    evidence.add_finding(Finding::new(
        "rpgmaker_mz_census",
        Confidence::Observed,
        json!({
            "census": manifest["census"],
            "dialogue": manifest["dialogue"],
            "system": manifest["system"],
        }),
    ));
    Ok(evidence.to_value())
}

/// Process one plain data file: budget-check, read,
/// parse-verify, copy verbatim only on verification,
/// and feed the census. Pushes the manifest row and
/// returns the row's status plus the parsed value
/// (for census absorption) when verification passed.
fn process_data_file(
    file_path: &Path,
    output_dir: &Path,
    spent: &mut u64,
    rows: &mut Vec<Value>,
) -> (&'static str, Option<Value>) {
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
        return ("skipped_budget", None);
    }
    let bytes = match std::fs::read(file_path) {
        Ok(bytes) => bytes,
        Err(_) => {
            rows.push(row);
            return ("failed", None);
        }
    };
    let parsed = match std::str::from_utf8(strip_bom(&bytes))
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(text).ok())
    {
        Some(value) => value,
        None => {
            rows.push(row);
            return ("unverified", None);
        }
    };
    let destination = output_dir.join(&name);
    match write_atomic(&destination, &bytes) {
        Ok(digest) => {
            *spent += bytes.len() as u64;
            row["artifact"] = json!({
                "bytes": bytes.len(),
                "kind": "json",
                "path": name,
                "sha256": digest,
            });
            rows.push(row);
            ("extracted", Some(parsed))
        }
        Err(_) => {
            rows.push(row);
            ("failed", None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fathom-mz-data-test-{}-{name}",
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

    const SYSTEM: &str = r#"{"gameTitle":"Fixture","locale":"en","switches":["","a"],"variables":[""],"hasEncryptedImages":false,"hasEncryptedAudio":true}"#;
    const MAP001: &str = r#"{"data":[0,1,2],"events":[null,{"pages":[{"list":[{"code":101,"parameters":[]},{"code":401,"parameters":["hello"]},{"code":401,"parameters":["world"]},{"code":102,"parameters":[["x"],0]},{"code":0,"parameters":[]}]}]}]}"#;
    const COMMON: &str = r#"[null,{"list":[{"code":101,"parameters":[]},{"code":401,"parameters":["ce line"]},{"code":0,"parameters":[]}]}]"#;

    #[test]
    fn validation_handler_extracts_censuses_and_refuses() {
        let dir = scratch("handler");
        let data = dir.join("data");
        fs::create_dir_all(&data).unwrap();
        fs::write(data.join("System.json"), SYSTEM).unwrap();
        fs::write(data.join("Map001.json"), MAP001).unwrap();
        fs::write(data.join("CommonEvents.json"), COMMON).unwrap();
        fs::write(data.join("Broken.json"), "{not json").unwrap();
        let out = dir.join("out");
        let value = extract_rpgmaker_mz_data(
            &Registry::new(),
            &config_with_root(&dir),
            &json!({"target": dir.display().to_string(), "output_dir": out.display().to_string()}),
        )
        .unwrap();
        assert_eq!(fs::read_to_string(out.join("System.json")).unwrap(), SYSTEM);
        assert_eq!(fs::read_to_string(out.join("Map001.json")).unwrap(), MAP001);
        assert!(!out.join("Broken.json").exists());
        let manifest: Value =
            serde_json::from_str(&fs::read_to_string(out.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["totals"]["extracted"], 3);
        assert_eq!(manifest["totals"]["unverified"], 1);
        assert_eq!(manifest["system"]["title"], "Fixture");
        assert_eq!(manifest["system"]["switch_slots"], 2);
        assert_eq!(manifest["system"]["variable_slots"], 1);
        assert_eq!(manifest["system"]["hasEncryptedAudio"], true);
        assert_eq!(manifest["census"]["maps"], 1);
        assert_eq!(manifest["census"]["tiles"], 3);
        assert_eq!(manifest["census"]["map_events"], 1);
        assert_eq!(manifest["census"]["event_pages"], 1);
        assert_eq!(manifest["census"]["common_events"], 1);
        assert_eq!(manifest["census"]["command_histogram"]["101"], 2);
        assert_eq!(manifest["census"]["command_histogram"]["401"], 3);
        assert_eq!(manifest["census"]["command_histogram"]["102"], 1);
        assert_eq!(manifest["dialogue"]["messages"], 2);
        assert_eq!(manifest["dialogue"]["text_lines"], 3);
        assert_eq!(manifest["dialogue"]["choice_sets"], 1);
        assert_eq!(manifest["dialogue"]["reconciled"], true);
        let _ = value;
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validation_handler_refuses_compressed_only_layout() {
        let dir = scratch("compressed");
        fs::create_dir_all(dir.join("data/compressed")).unwrap();
        let result = extract_rpgmaker_mz_data(
            &Registry::new(),
            &config_with_root(&dir),
            &json!({"target": dir.display().to_string(), "output_dir": dir.join("out").display().to_string()}),
        );
        assert!(result.is_err());
        fs::remove_dir_all(&dir).ok();
    }
}
