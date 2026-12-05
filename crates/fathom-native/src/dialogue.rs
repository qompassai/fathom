//! Dialogue & story extraction (R9): the story layer
//! as data, per engine, in the unified-manifest shape.
//!
//! RPG Maker MV/MZ: event commands in data/*.json are
//! plain JSON, so the dialogue is honestly extractable —
//! Show Text (101) opens a message, its text lines are
//! the following 401 commands, choices are 102. The
//! dump is JSONL (map/event/page, speaker where the
//! engine carries one — the MZ name box or a face name,
//! text) plus counts. The dialogue dump itself does
//! not reconstruct the story graph; that is
//! `reconstruct_rpgmaker_story_graph`'s surface
//! (transfer/call edges and per-page branch structure
//! over the same event programs, EB-9).
//!
//! Script formats (census_dialogue_tree): loose .rpy
//! sources yield labels, menus, choice options, say
//! lines, and jump/call edges — a real story graph.
//! Tyrano .ks yields labels, jump/call targets, and a
//! tag histogram. Naninovel .nani and Yarn sources
//! yield labels/commands/nodes. Compiled .rpyc exposes
//! only its RPC2 slot structure plus the printable
//! string runs that survive in the decompressed slot —
//! a strings-level census, labelled heuristic; label
//! and menu structure do not survive compilation in any
//! form this reader will claim. Ink .ink.json is
//! censused at the container level only.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::sha256_hex;
use fathom_core::evidence::{Confidence, Evidence, Finding};
use fathom_core::limits::{
    DIALOGUE_FILE_BYTES_MAX, DIALOGUE_FILES_MAX, DIALOGUE_ROWS_MAX, GAME_WALK_DEPTH_MAX,
    GAME_WALK_FILES_MAX,
};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, FathomError>;

fn mismatch(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

/// Read one bounded JSON document.
fn read_json(path: &Path) -> Result<Value> {
    let mut file = File::open(path)
        .map_err(|error| mismatch(format!("cannot open {}: {error}", path.display())))?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(DIALOGUE_FILE_BYTES_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| mismatch(format!("cannot read {}: {error}", path.display())))?;
    if bytes.len() as u64 > DIALOGUE_FILE_BYTES_MAX {
        return Err(mismatch(format!(
            "{} exceeds the dialogue file bound",
            path.display()
        )));
    }
    serde_json::from_slice(&bytes).map_err(|error| {
        mismatch(format!(
            "{} does not parse as JSON: {error}",
            path.display()
        ))
    })
}

// ------------------------------------------------------- RPG Maker

/// One dialogue message being assembled from a 101
/// header plus its 401 lines.
#[derive(Default)]
struct MessageBuilder {
    lines: Vec<String>,
    open: bool,
    speaker: Option<String>,
}

impl MessageBuilder {
    fn flush_into(&mut self, rows: &mut Vec<Value>, map: &str, event: u64, page: usize) {
        if self.open {
            rows.push(json!({
                "event": event,
                "map": map,
                "page": page,
                "speaker": self.speaker,
                "text": self.lines.join("\n"),
            }));
            self.lines.clear();
            self.open = false;
            self.speaker = None;
        }
    }
}

/// Walk one command list, appending message rows and
/// counting choice sets. Returns choice-set count.
fn walk_commands(
    commands: &Value,
    map: &str,
    event: u64,
    page: usize,
    rows: &mut Vec<Value>,
) -> usize {
    let mut choices = 0usize;
    let mut builder = MessageBuilder::default();
    let Some(list) = commands.as_array() else {
        return 0;
    };
    for command in list {
        let code = command["code"].as_u64().unwrap_or(0);
        let params = &command["parameters"];
        match code {
            101 => {
                builder.flush_into(rows, map, event, page);
                builder.open = true;
                // MZ name box is parameters[4]; the face
                // name (parameters[0]) is reported when no
                // name box exists.
                let name_box = params[4].as_str().unwrap_or("");
                let face = params[0].as_str().unwrap_or("");
                builder.speaker = if !name_box.is_empty() {
                    Some(name_box.to_string())
                } else if !face.is_empty() {
                    Some(face.to_string())
                } else {
                    None
                };
            }
            401 => {
                if builder.open {
                    builder
                        .lines
                        .push(params[0].as_str().unwrap_or("").to_string());
                }
            }
            102 => {
                builder.flush_into(rows, map, event, page);
                choices += 1;
            }
            _ => {}
        }
        if rows.len() > DIALOGUE_ROWS_MAX {
            break;
        }
    }
    builder.flush_into(rows, map, event, page);
    choices
}

/// Locate the data directory under a game root:
/// <root>/data, <root>/www/data, or the root itself.
fn locate_data_dir(root: &Path) -> Option<PathBuf> {
    [
        root.join("data"),
        root.join("www").join("data"),
        root.to_path_buf(),
    ]
    .into_iter()
    .find(|candidate| {
        candidate.join("System.json").is_file() || candidate.join("CommonEvents.json").is_file()
    })
}

pub fn extract_rpgmaker_dialogue(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let target = require_str(args, "target")?;
    let root = paths::validate_target(config, Path::new(target))?;
    let output_dir =
        paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let data_dir = locate_data_dir(&root).ok_or_else(|| {
        FathomError::new(
            ErrorCode::UnsupportedTarget,
            "no RPG Maker data directory (data/ or www/data with System.json) under the target",
        )
    })?;
    let mut names: Vec<PathBuf> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&data_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if (name.starts_with("Map") && name.ends_with(".json") && name != "MapInfos.json")
                || name == "CommonEvents.json"
            {
                names.push(path);
            }
        }
    }
    names.sort();
    if names.len() > DIALOGUE_FILES_MAX {
        return Err(FathomError::new(
            ErrorCode::ResourceConstraint,
            "data directory holds more dialogue files than the census bound",
        ));
    }
    let mut rows: Vec<Value> = Vec::new();
    let mut choice_sets = 0usize;
    let mut maps_with_dialogue = 0usize;
    for path in &names {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let document = read_json(path)?;
        let before = rows.len();
        if name == "CommonEvents.json" {
            if let Some(events) = document.as_array() {
                for event in events {
                    let Some(event) = event.as_object() else {
                        continue;
                    };
                    let id = event.get("id").and_then(Value::as_u64).unwrap_or(0);
                    choice_sets += walk_commands(&event["list"], "CommonEvents", id, 0, &mut rows);
                }
            }
        } else if let Some(events) = document["events"].as_array() {
            for event in events {
                let Some(event) = event.as_object() else {
                    continue;
                };
                let id = event.get("id").and_then(Value::as_u64).unwrap_or(0);
                if let Some(pages) = event["pages"].as_array() {
                    for (page_index, page) in pages.iter().enumerate() {
                        choice_sets +=
                            walk_commands(&page["list"], &name, id, page_index, &mut rows);
                    }
                }
            }
        }
        if rows.len() > before {
            maps_with_dialogue += 1;
        }
        if rows.len() > DIALOGUE_ROWS_MAX {
            break;
        }
    }
    let text_lines: usize = rows
        .iter()
        .map(|row| row["text"].as_str().unwrap_or("").matches('\n').count() + 1)
        .sum();
    std::fs::create_dir_all(&output_dir).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("cannot create dialogue output directory: {error}"),
        )
    })?;
    let mut jsonl = String::new();
    for row in &rows {
        jsonl.push_str(&serde_json::to_string(row).unwrap_or_default());
        jsonl.push('\n');
    }
    let dump_path = output_dir.join("dialogue.jsonl");
    let temp_path = output_dir.join("dialogue.jsonl.tmp");
    std::fs::write(&temp_path, jsonl.as_bytes()).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("cannot write dialogue dump: {error}"),
        )
    })?;
    std::fs::rename(&temp_path, &dump_path).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("cannot finish dialogue dump: {error}"),
        )
    })?;
    let counts = json!({
        "choice_sets": choice_sets,
        "files": names.len(),
        "maps_with_dialogue": maps_with_dialogue,
        "messages": rows.len(),
        "text_lines": text_lines,
    });
    let document = json!({
        "counts": counts,
        "dialogue_sha256": sha256_hex(jsonl.as_bytes()),
        "format": "RPG Maker MV/MZ event dialogue (JSONL dump)",
        "story_graph": Value::Null,
    });
    let (digest, retention_note) = match proof::retain_export(
        config,
        &sha256_hex(jsonl.as_bytes()),
        "rpgmaker_dialogue",
        &document,
    ) {
        Ok(digest) => (Some(digest), None),
        Err(error) => (None, Some(error.message)),
    };
    let mut evidence = Evidence::new("extract_rpgmaker_dialogue", "dialogue");
    evidence.add_finding(Finding::new(
        "dialogue",
        Confidence::Observed,
        json!({
            "choice_sets": choice_sets,
            "dump_file": "dialogue.jsonl",
            "dump_sha256": sha256_hex(jsonl.as_bytes()),
            "export_digest": digest,
            "files": names.len(),
            "format": "RPG Maker MV/MZ event dialogue (JSONL dump)",
            "maps_with_dialogue": maps_with_dialogue,
            "messages": rows.len(),
            "story_graph": Value::Null,
            "text_lines": text_lines,
        }),
    ));
    evidence.add_unknown(
        "story_graph",
        "this dump counts choices but does not reconstruct the graph; reconstruct_rpgmaker_story_graph rebuilds the transfer/branch layer from the same event programs",
    );
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "dialogue retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}


// ------------------------------------------------- story graph

/// RPG Maker MZ event-program story graph (EB-9): the
/// transfer/branch layer the dialogue rung counts but
/// does not reconstruct. Event logic is program — a
/// page's command list is a flat instruction stream
/// whose block structure rides on the `indent` field
/// plus the block codes (102/402/403/404 choices,
/// 111/411/412 conditional branches, 112/413 loops).
/// This rung walks every page of every map and every
/// common event, reconstructs the transfer graph
/// (201 direct + script reserveTransfer), the common
/// event call graph (117), and the per-page branch
/// structure (choice arms with command spans,
/// conditional then/else spans, labels and jumps),
/// into one queryable graph document. Structural
/// defects (an arm without its opener, a jump to an
/// undefined label, a transfer to an unknown map, an
/// unclosed block, a malformed command row) are
/// flagged in the document's diagnostics, never
/// silently dropped. A transfer by variable
/// designation (201 with designation 1) names its
/// target at runtime, so it is counted, not edged.

/// The six array fields of one page walk: everything
/// the graph document records per page.
#[derive(Default)]
struct PageWalk {
    branches: Vec<Value>,
    calls: Vec<Value>,
    choices: Vec<Value>,
    diagnostics: Vec<Value>,
    jumps: Vec<Value>,
    exits: usize,
    labels: Vec<Value>,
    loops: usize,
    transfers: Vec<Value>,
    variable_transfers: usize,
}

/// One open block on the structure stack.
struct BlockState {
    arms: Vec<Value>,
    choices: Vec<String>,
    command_index: usize,
    condition: Value,
    has_else: bool,
    indent: i64,
    kind: &'static str,
    open_arm: Option<(String, Option<i64>, usize)>,
}

impl BlockState {
    fn close_arm(&mut self, to: usize) {
        if let Some((kind, choice_index, from)) = self.open_arm.take() {
            self.arms.push(json!({
                "choice_index": choice_index,
                "from": from,
                "kind": kind,
                "to": to,
            }));
        }
    }
}

fn graph_diag(source: &Value, kind: &str, command_index: usize, detail: String) -> Value {
    json!({
        "command_index": command_index,
        "detail": detail,
        "kind": kind,
        "source": source,
    })
}

/// Walk one event page's command list, filling `walk`.
/// `source` identifies the page in every emitted row;
/// `map_names` / `ce_names` validate edge targets when
/// the title carries them (empty maps skip validation).
fn walk_page_commands(
    commands: &Value,
    source: &Value,
    map_names: &BTreeMap<u64, String>,
    ce_names: &BTreeMap<u64, String>,
    walk: &mut PageWalk,
) {
    let Some(list) = commands.as_array() else {
        walk.diagnostics.push(graph_diag(
            source,
            "malformed_page",
            0,
            "event page carries no command list array".to_string(),
        ));
        return;
    };
    let mut stack: Vec<BlockState> = Vec::new();
    let mut label_names: Vec<String> = Vec::new();
    for (index, command) in list.iter().enumerate() {
        let Some(code) = command.get("code").and_then(Value::as_u64) else {
            walk.diagnostics.push(graph_diag(
                source,
                "malformed_command",
                index,
                "command row carries no numeric code".to_string(),
            ));
            continue;
        };
        let indent = command.get("indent").and_then(Value::as_i64).unwrap_or(0);
        let params = command.get("parameters").cloned().unwrap_or(Value::Null);
        match code {
            102 => {
                let choices: Vec<String> = params[0]
                    .as_array()
                    .map(|items| {
                        items
                            .iter()
                            .map(|item| item.as_str().unwrap_or("").to_string())
                            .collect()
                    })
                    .unwrap_or_default();
                stack.push(BlockState {
                    arms: Vec::new(),
                    choices,
                    command_index: index,
                    condition: Value::Null,
                    has_else: false,
                    indent,
                    kind: "choice",
                    open_arm: None,
                });
            }
            402 | 403 => {
                let (kind, choice_index) = if code == 402 {
                    ("choice", params[0].as_i64())
                } else {
                    ("cancel", None)
                };
                match stack.last_mut() {
                    Some(block) if block.kind == "choice" => {
                        if block.indent != indent {
                            walk.diagnostics.push(graph_diag(
                                source,
                                "arm_indent_mismatch",
                                index,
                                format!(
                                    "choice arm at indent {indent}, block opened at indent {}",
                                    block.indent
                                ),
                            ));
                        }
                        block.close_arm(index.saturating_sub(1));
                        block.open_arm = Some((kind.to_string(), choice_index, index));
                    }
                    _ => {
                        walk.diagnostics.push(graph_diag(
                            source,
                            "arm_without_choice",
                            index,
                            format!("code {code} with no open choice block"),
                        ));
                    }
                }
            }
            404 => match stack.last() {
                Some(block) if block.kind == "choice" => {
                    let mut block = stack.pop().expect("last block checked present");
                    block.close_arm(index.saturating_sub(1));
                    walk.choices.push(json!({
                        "arms": block.arms,
                        "choices": block.choices,
                        "command_index": block.command_index,
                        "end_index": index,
                        "source": source,
                    }));
                }
                _ => {
                    walk.diagnostics.push(graph_diag(
                        source,
                        "block_end_without_choice",
                        index,
                        "code 404 with no open choice block".to_string(),
                    ));
                }
            },
            111 => {
                stack.push(BlockState {
                    arms: Vec::new(),
                    choices: Vec::new(),
                    command_index: index,
                    condition: params.clone(),
                    has_else: false,
                    indent,
                    kind: "branch",
                    open_arm: Some(("then".to_string(), None, index)),
                });
            }
            411 => match stack.last_mut() {
                Some(block) if block.kind == "branch" => {
                    if block.has_else {
                        walk.diagnostics.push(graph_diag(
                            source,
                            "duplicate_else",
                            index,
                            "second else arm in one conditional branch".to_string(),
                        ));
                    }
                    block.close_arm(index.saturating_sub(1));
                    block.has_else = true;
                    block.open_arm = Some(("else".to_string(), None, index));
                }
                _ => {
                    walk.diagnostics.push(graph_diag(
                        source,
                        "else_without_branch",
                        index,
                        "code 411 with no open conditional branch".to_string(),
                    ));
                }
            },
            412 => match stack.last() {
                Some(block) if block.kind == "branch" => {
                    let mut block = stack.pop().expect("last block checked present");
                    block.close_arm(index.saturating_sub(1));
                    walk.branches.push(json!({
                        "arms": block.arms,
                        "command_index": block.command_index,
                        "condition": block.condition,
                        "end_index": index,
                        "has_else": block.has_else,
                        "source": source,
                    }));
                }
                _ => {
                    walk.diagnostics.push(graph_diag(
                        source,
                        "block_end_without_branch",
                        index,
                        "code 412 with no open conditional branch".to_string(),
                    ));
                }
            },
            112 => {
                stack.push(BlockState {
                    arms: Vec::new(),
                    choices: Vec::new(),
                    command_index: index,
                    condition: Value::Null,
                    has_else: false,
                    indent,
                    kind: "loop",
                    open_arm: None,
                });
            }
            413 => match stack.last() {
                Some(block) if block.kind == "loop" => {
                    stack.pop();
                    walk.loops += 1;
                }
                _ => {
                    walk.diagnostics.push(graph_diag(
                        source,
                        "loop_end_without_loop",
                        index,
                        "code 413 with no open loop".to_string(),
                    ));
                }
            },
            115 => {
                walk.exits += 1;
            }
            117 => {
                let target = params[0].as_u64().unwrap_or(0);
                if !ce_names.is_empty() && !ce_names.contains_key(&target) {
                    walk.diagnostics.push(graph_diag(
                        source,
                        "call_to_unknown_common_event",
                        index,
                        format!("common event {target} is not in CommonEvents.json"),
                    ));
                }
                walk.calls.push(json!({
                    "command_index": index,
                    "common_event": target,
                    "source": source,
                }));
            }
            118 => {
                let name = params[0].as_str().unwrap_or("").to_string();
                if label_names.contains(&name) {
                    walk.diagnostics.push(graph_diag(
                        source,
                        "duplicate_label",
                        index,
                        format!("label {name:?} defined twice in one page"),
                    ));
                }
                label_names.push(name.clone());
                walk.labels.push(json!({
                    "command_index": index,
                    "name": name,
                    "source": source,
                }));
            }
            119 => {
                let name = params[0].as_str().unwrap_or("").to_string();
                walk.jumps.push(json!({
                    "command_index": index,
                    "label": name,
                    "source": source,
                }));
            }
            201 => {
                let designation = params[0].as_i64().unwrap_or(-1);
                if designation == 0 {
                    let to_map = params[1].as_u64().unwrap_or(0);
                    if !map_names.is_empty() && !map_names.contains_key(&to_map) {
                        walk.diagnostics.push(graph_diag(
                            source,
                            "transfer_to_unknown_map",
                            index,
                            format!("map {to_map} is not in MapInfos.json"),
                        ));
                    }
                    walk.transfers.push(json!({
                        "command_index": index,
                        "direction": params[4],
                        "fade": params[5],
                        "kind": "transfer",
                        "source": source,
                        "to_map": to_map,
                        "x": params[2],
                        "y": params[3],
                    }));
                } else {
                    walk.variable_transfers += 1;
                }
            }
            355 | 655 => {
                let text = params[0].as_str().unwrap_or("");
                if let Some(at_pos) = text.find("reserveTransfer(") {
                    let rest = &text[at_pos + "reserveTransfer(".len()..];
                    let digits: String =
                        rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                    if let Ok(to_map) = digits.parse::<u64>() {
                        walk.transfers.push(json!({
                            "command_index": index,
                            "kind": "script_transfer",
                            "source": source,
                            "to_map": to_map,
                        }));
                    }
                }
            }
            _ => {}
        }
    }
    for block in stack {
        walk.diagnostics.push(graph_diag(
            source,
            "unclosed_block",
            block.command_index,
            format!("{} block opened here is never closed", block.kind),
        ));
    }
    for jump in &walk.jumps {
        let name = jump["label"].as_str().unwrap_or("");
        if !label_names.iter().any(|label| label == name) {
            walk.diagnostics.push(graph_diag(
                source,
                "jump_to_undefined_label",
                jump["command_index"].as_u64().unwrap_or(0) as usize,
                format!("label {name:?} is not defined in this page"),
            ));
        }
    }
}

pub fn reconstruct_rpgmaker_story_graph(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let target = require_str(args, "target")?;
    let root = paths::validate_target(config, Path::new(target))?;
    let output_dir =
        paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let data_dir = locate_data_dir(&root).ok_or_else(|| {
        FathomError::new(
            ErrorCode::UnsupportedTarget,
            "no RPG Maker data directory (data/ or www/data with System.json) under the target",
        )
    })?;
    // Map and common-event name tables validate edge
    // targets; both are optional to the walk (a missing
    // table skips its validation, never the extraction).
    let mut map_names: BTreeMap<u64, String> = BTreeMap::new();
    if let Ok(document) = read_json(&data_dir.join("MapInfos.json"))
        && let Some(entries) = document.as_array()
    {
        for entry in entries {
            let Some(entry) = entry.as_object() else {
                continue;
            };
            if let (Some(id), Some(name)) = (
                entry.get("id").and_then(Value::as_u64),
                entry.get("name").and_then(Value::as_str),
            ) {
                map_names.insert(id, name.to_string());
            }
        }
    }
    let mut ce_names: BTreeMap<u64, String> = BTreeMap::new();
    let mut names: Vec<PathBuf> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&data_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if (name.starts_with("Map") && name.ends_with(".json") && name != "MapInfos.json")
                || name == "CommonEvents.json"
            {
                names.push(path);
            }
        }
    }
    names.sort();
    if names.len() > DIALOGUE_FILES_MAX {
        return Err(FathomError::new(
            ErrorCode::ResourceConstraint,
            "data directory holds more event files than the census bound",
        ));
    }
    let mut transfer_edges: Vec<Value> = Vec::new();
    let mut call_edges: Vec<Value> = Vec::new();
    let mut page_rows: Vec<Value> = Vec::new();
    let mut diagnostics: Vec<Value> = Vec::new();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let bump = |counts: &mut BTreeMap<&str, usize>, key: &'static str, by: usize| {
        *counts.entry(key).or_insert(0) += by;
    };
    for path in &names {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let document = read_json(path)?;
        if name == "CommonEvents.json" {
            let Some(events) = document.as_array() else {
                continue;
            };
            for event in events {
                let Some(event) = event.as_object() else {
                    continue;
                };
                let id = event.get("id").and_then(Value::as_u64).unwrap_or(0);
                if id > 0 {
                    ce_names.insert(
                        id,
                        event
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                    );
                }
            }
        }
    }
    // Second pass now that ce_names is complete (call
    // targets validate against the full table).
    for path in &names {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let document = read_json(path)?;
        if name == "CommonEvents.json" {
            let Some(events) = document.as_array() else {
                continue;
            };
            for event in events {
                let Some(event) = event.as_object() else {
                    continue;
                };
                let id = event.get("id").and_then(Value::as_u64).unwrap_or(0);
                bump(&mut counts, "common_events", 1);
                let source = json!({"common_event": id});
                let mut walk = PageWalk::default();
                walk_page_commands(&event["list"], &source, &map_names, &ce_names, &mut walk);
                absorb_page(
                    &mut walk,
                    &source,
                    &mut transfer_edges,
                    &mut call_edges,
                    &mut page_rows,
                    &mut diagnostics,
                    &mut counts,
                );
            }
        } else if let Some(events) = document["events"].as_array() {
            let map_id: u64 = name
                .trim_start_matches("Map")
                .trim_end_matches(".json")
                .parse()
                .unwrap_or(0);
            for event in events {
                let Some(event) = event.as_object() else {
                    continue;
                };
                let id = event.get("id").and_then(Value::as_u64).unwrap_or(0);
                bump(&mut counts, "map_events", 1);
                if let Some(pages) = event["pages"].as_array() {
                    for (page_index, page) in pages.iter().enumerate() {
                        bump(&mut counts, "pages", 1);
                        let source = json!({
                            "event": id,
                            "map": map_id,
                            "page": page_index,
                        });
                        let mut walk = PageWalk::default();
                        walk_page_commands(
                            &page["list"],
                            &source,
                            &map_names,
                            &ce_names,
                            &mut walk,
                        );
                        absorb_page(
                            &mut walk,
                            &source,
                            &mut transfer_edges,
                            &mut call_edges,
                            &mut page_rows,
                            &mut diagnostics,
                            &mut counts,
                        );
                    }
                }
            }
        }
    }
    let graph = json!({
        "call_edges": call_edges,
        "common_events": ce_names
            .iter()
            .map(|(id, name)| json!({"id": id, "name": name}))
            .collect::<Vec<_>>(),
        "counts": counts,
        "diagnostics": diagnostics,
        "format": "fathom-rpgmaker-story-graph/1",
        "maps": map_names
            .iter()
            .map(|(id, name)| json!({"id": id, "name": name}))
            .collect::<Vec<_>>(),
        "pages": page_rows,
        "transfer_edges": transfer_edges,
    });
    let text = serde_json::to_string_pretty(&graph).unwrap_or_default();
    std::fs::create_dir_all(&output_dir).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("cannot create story graph output directory: {error}"),
        )
    })?;
    let dump_path = output_dir.join("story-graph.json");
    let temp_path = output_dir.join("story-graph.json.tmp");
    std::fs::write(&temp_path, text.as_bytes()).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("cannot write story graph document: {error}"),
        )
    })?;
    std::fs::rename(&temp_path, &dump_path).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("cannot finish story graph document: {error}"),
        )
    })?;
    let document = json!({
        "counts": counts,
        "format": "RPG Maker MV/MZ event-program story graph (JSON document)",
        "graph_sha256": sha256_hex(text.as_bytes()),
    });
    let (digest, retention_note) = match proof::retain_export(
        config,
        &sha256_hex(text.as_bytes()),
        "rpgmaker_story_graph",
        &document,
    ) {
        Ok(digest) => (Some(digest), None),
        Err(error) => (None, Some(error.message)),
    };
    let mut evidence = Evidence::new("reconstruct_rpgmaker_story_graph", "dialogue");
    evidence.add_finding(Finding::new(
        "story_graph",
        Confidence::Observed,
        json!({
            "call_edges": graph["call_edges"].as_array().map(Vec::len).unwrap_or(0),
            "counts": counts,
            "diagnostics": graph["diagnostics"].as_array().map(Vec::len).unwrap_or(0),
            "dump_file": "story-graph.json",
            "dump_sha256": sha256_hex(text.as_bytes()),
            "export_digest": digest,
            "format": "RPG Maker MV/MZ event-program story graph (JSON document)",
            "transfer_edges": graph["transfer_edges"]
                .as_array()
                .map(Vec::len)
                .unwrap_or(0),
        }),
    ));
    evidence.add_unknown(
        "variable_designation_transfers",
        "transfers by variable designation (201 with designation 1) name their target map at runtime; they are counted in the graph document, not edged",
    );
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "story graph retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

/// Move one page walk's rows into the graph-wide
/// collections, counting as it goes. Pages with no
/// graph feature and no diagnostic are counted but
/// not itemised.
#[allow(clippy::too_many_arguments)]
fn absorb_page(
    walk: &mut PageWalk,
    source: &Value,
    transfer_edges: &mut Vec<Value>,
    call_edges: &mut Vec<Value>,
    page_rows: &mut Vec<Value>,
    diagnostics: &mut Vec<Value>,
    counts: &mut BTreeMap<&str, usize>,
) {
    *counts.entry("transfers").or_insert(0) += walk
        .transfers
        .iter()
        .filter(|t| t["kind"] == "transfer")
        .count();
    *counts.entry("script_transfers").or_insert(0) += walk
        .transfers
        .iter()
        .filter(|t| t["kind"] == "script_transfer")
        .count();
    *counts.entry("variable_transfers").or_insert(0) += walk.variable_transfers;
    *counts.entry("exits").or_insert(0) += walk.exits;
    *counts.entry("calls").or_insert(0) += walk.calls.len();
    *counts.entry("choice_sets").or_insert(0) += walk.choices.len();
    *counts.entry("conditional_branches").or_insert(0) += walk.branches.len();
    *counts.entry("loops").or_insert(0) += walk.loops;
    *counts.entry("labels").or_insert(0) += walk.labels.len();
    *counts.entry("jumps").or_insert(0) += walk.jumps.len();
    *counts.entry("diagnostics").or_insert(0) += walk.diagnostics.len();
    let has_features = !walk.transfers.is_empty()
        || !walk.calls.is_empty()
        || !walk.choices.is_empty()
        || !walk.branches.is_empty()
        || !walk.labels.is_empty()
        || !walk.jumps.is_empty()
        || !walk.diagnostics.is_empty();
    transfer_edges.append(&mut walk.transfers);
    call_edges.append(&mut walk.calls);
    diagnostics.append(&mut walk.diagnostics);
    if has_features {
        page_rows.push(json!({
            "branches": walk.branches,
            "choices": walk.choices,
            "jumps": walk.jumps,
            "labels": walk.labels,
            "source": source,
        }));
    }
}

// ------------------------------------------------- script formats

/// Per-file script census tallies.
#[derive(Default)]
struct ScriptTallies {
    choices: usize,
    edges: Vec<Value>,
    labels: Vec<String>,
    menus: usize,
    text_lines: usize,
    tags: BTreeMap<String, usize>,
}

/// Census one .rpy source. The quoted-line count is a
/// line-SHAPE census (narration or speaker-prefixed
/// quoted statements): in trees that ship engine or
/// SDK sources it also counts screen text and doc
/// strings, and it is named accordingly in the rows.
fn census_rpy(text: &str, tallies: &mut ScriptTallies) {
    let mut current_label = String::from("(toplevel)");
    let mut menu_indent: Option<usize> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        let indent = line.len() - line.trim_start().len();
        // A menu block ends when a non-blank line returns
        // to the menu's own indent or above.
        if let Some(menu_at) = menu_indent
            && !trimmed.is_empty()
            && indent <= menu_at
            && !trimmed.starts_with('"')
        {
            menu_indent = None;
        }
        if let Some(rest) = trimmed.strip_prefix("label ") {
            if let Some(name) = rest.trim_end_matches(':').split('(').next() {
                let name = name.trim().to_string();
                tallies.labels.push(name.clone());
                current_label = name;
                menu_indent = None;
            }
            continue;
        }
        if trimmed == "menu:" || trimmed.starts_with("menu ") {
            tallies.menus += 1;
            menu_indent = Some(indent);
            continue;
        }
        if menu_indent.is_some() && trimmed.starts_with('"') && trimmed.ends_with("\":") {
            tallies.choices += 1;
            continue;
        }
        for keyword in ["jump ", "call "] {
            if let Some(rest) = trimmed.strip_prefix(keyword) {
                let to = rest
                    .split([' ', '('])
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if !to.is_empty() {
                    tallies.edges.push(json!({
                        "from": current_label,
                        "kind": keyword.trim(),
                        "to": to,
                    }));
                }
            }
        }
        let is_say = trimmed.starts_with('"')
            || (trimmed.split_once(' ').is_some_and(|(head, rest)| {
                head.chars()
                    .all(|c| c.is_alphanumeric() || c == '_' || c == '.')
                    && rest.starts_with('"')
            }));
        if is_say {
            tallies.text_lines += 1;
        }
    }
}

/// Census one Tyrano .ks scenario.
fn census_ks(text: &str, tallies: &mut ScriptTallies) {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(label) = trimmed.strip_prefix('*') {
            let name = label.split(['|', ' ']).next().unwrap_or("").to_string();
            if !name.is_empty() {
                tallies.labels.push(name);
            }
            continue;
        }
        if trimmed.starts_with('[') {
            let tag = trimmed
                .trim_start_matches('[')
                .split([' ', ']'])
                .next()
                .unwrap_or("")
                .to_string();
            if !tag.is_empty() {
                *tallies.tags.entry(tag.clone()).or_insert(0) += 1;
            }
            if (tag == "jump" || tag == "call")
                && let Some(start) = trimmed.find("target=")
            {
                let rest = &trimmed[start + 7..];
                let to = rest
                    .trim_matches(|c| c == '"' || c == '*')
                    .split(['"', ' ', ']'])
                    .next()
                    .unwrap_or("")
                    .to_string();
                if !to.is_empty() {
                    tallies.edges.push(json!({
                        "from": tallies.labels.last().cloned().unwrap_or_default(),
                        "kind": tag,
                        "to": to,
                    }));
                }
            }
            continue;
        }
        if !trimmed.is_empty() && !trimmed.starts_with(';') && !trimmed.starts_with('#') {
            tallies.text_lines += 1;
        }
    }
}

/// Census one Naninovel .nani script.
fn census_nani(text: &str, tallies: &mut ScriptTallies) {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(label) = trimmed.strip_prefix("# ") {
            tallies.labels.push(label.trim().to_string());
            continue;
        }
        if let Some(command) = trimmed.strip_prefix('@') {
            let name = command.split([' ', '.']).next().unwrap_or("").to_string();
            if !name.is_empty() {
                *tallies.tags.entry(name.clone()).or_insert(0) += 1;
            }
            if name == "goto" {
                let to = command
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("")
                    .split('#')
                    .next_back()
                    .unwrap_or("")
                    .to_string();
                if !to.is_empty() {
                    tallies.edges.push(json!({
                        "from": tallies.labels.last().cloned().unwrap_or_default(),
                        "kind": "goto",
                        "to": to,
                    }));
                }
            }
            continue;
        }
        if !trimmed.is_empty() && !trimmed.starts_with(';') {
            tallies.text_lines += 1;
        }
    }
}

/// Scan decompressed bytes for printable UTF-8 runs of
/// at least 4 bytes (the strings(1) heuristic, capped).
fn string_runs(bytes: &[u8], cap: usize) -> (usize, Vec<String>) {
    let mut total = 0usize;
    let mut listed = Vec::new();
    let mut current: Vec<u8> = Vec::new();
    let flush = |current: &mut Vec<u8>, total: &mut usize, listed: &mut Vec<String>| {
        if current.len() >= 4 {
            *total += 1;
            if listed.len() < cap
                && let Ok(text) = std::str::from_utf8(current)
            {
                listed.push(text.to_string());
            }
        }
        current.clear();
    };
    for byte in bytes {
        if (0x20..0x7f).contains(byte) || *byte >= 0x80 {
            current.push(*byte);
        } else {
            flush(&mut current, &mut total, &mut listed);
        }
    }
    flush(&mut current, &mut total, &mut listed);
    (total, listed)
}

pub fn census_dialogue_tree(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let target = require_str(args, "target")?;
    let root = paths::validate_target(config, Path::new(target))?;
    let mut files: Vec<PathBuf> = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.clone(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > GAME_WALK_DEPTH_MAX {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        children.sort();
        for child in children {
            let Ok(metadata) = std::fs::symlink_metadata(&child) else {
                continue;
            };
            if metadata.file_type().is_symlink() {
                continue;
            }
            if metadata.is_dir() {
                stack.push((child, depth + 1));
            } else if metadata.is_file() {
                let name = child
                    .file_name()
                    .map(|n| n.to_string_lossy().to_lowercase())
                    .unwrap_or_default();
                if name.ends_with(".rpy")
                    || name.ends_with(".rpyc")
                    || name.ends_with(".ks")
                    || name.ends_with(".nani")
                    || name.ends_with(".yarn")
                    || name.ends_with(".ink.json")
                {
                    files.push(child);
                }
                if files.len() > DIALOGUE_FILES_MAX {
                    return Err(FathomError::new(
                        ErrorCode::ResourceConstraint,
                        "tree holds more dialogue files than the census bound",
                    ));
                }
            }
        }
    }
    files.sort();
    if files.len() > GAME_WALK_FILES_MAX {
        return Err(FathomError::new(
            ErrorCode::ResourceConstraint,
            "tree exceeds the game walk file bound",
        ));
    }
    let mut rows: Vec<Value> = Vec::new();
    let mut graph_nodes: Vec<String> = Vec::new();
    let mut graph_edges: Vec<Value> = Vec::new();
    let mut totals: BTreeMap<&str, usize> = BTreeMap::new();
    for path in &files {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .display()
            .to_string();
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        let mut file = File::open(path)
            .map_err(|error| mismatch(format!("cannot open dialogue file: {error}")))?;
        let mut bytes = Vec::new();
        file.by_ref()
            .take(DIALOGUE_FILE_BYTES_MAX + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| mismatch(format!("cannot read dialogue file: {error}")))?;
        if bytes.len() as u64 > DIALOGUE_FILE_BYTES_MAX {
            rows.push(json!({"file": rel, "status": "over_bound"}));
            continue;
        }
        let mut tallies = ScriptTallies::default();
        let kind;
        if name.ends_with(".rpy") {
            kind = "renpy_source";
            census_rpy(&String::from_utf8_lossy(&bytes), &mut tallies);
        } else if name.ends_with(".ks") {
            kind = "tyrano_scenario";
            census_ks(&String::from_utf8_lossy(&bytes), &mut tallies);
        } else if name.ends_with(".nani") {
            kind = "naninovel_script";
            census_nani(&String::from_utf8_lossy(&bytes), &mut tallies);
        } else if name.ends_with(".rpyc") {
            kind = "renpy_compiled";
            let (runs, listed) = string_runs(&bytes, 64);
            rows.push(json!({
                "file": rel,
                "kind": kind,
                "string_runs_listed": listed,
                "string_runs_total": runs,
            }));
            *totals.entry("rpyc_files").or_insert(0) += 1;
            *totals.entry("rpyc_string_runs").or_insert(0) += runs;
            continue;
        } else {
            kind = if name.ends_with(".yarn") {
                "yarn_source"
            } else {
                "ink_compiled"
            };
            let text = String::from_utf8_lossy(&bytes);
            let nodes = text.matches("title:").count();
            rows.push(json!({
                "file": rel,
                "kind": kind,
                "lines": text.lines().count(),
                "yarn_nodes": nodes,
            }));
            *totals.entry("other_files").or_insert(0) += 1;
            continue;
        }
        for label in &tallies.labels {
            graph_nodes.push(format!("{rel}#{label}"));
        }
        graph_edges.extend(tallies.edges.iter().cloned());
        *totals.entry("labels").or_insert(0) += tallies.labels.len();
        *totals.entry("choices").or_insert(0) += tallies.choices;
        *totals.entry("menus").or_insert(0) += tallies.menus;
        let text_key = if kind == "renpy_source" {
            "quoted_statement_lines"
        } else {
            "text_lines"
        };
        *totals.entry(text_key).or_insert(0) += tallies.text_lines;
        let tag_rows: Vec<Value> = tallies
            .tags
            .iter()
            .map(|(tag, count)| json!({"count": count, "tag": tag}))
            .collect();
        let mut row = json!({
            "choices": tallies.choices,
            "edges": tallies.edges.len(),
            "file": rel,
            "kind": kind,
            "labels": tallies.labels,
            "menus": tallies.menus,
            "tags": tag_rows,
        });
        row[text_key] = json!(tallies.text_lines);
        rows.push(row);
    }
    let document = json!({
        "files": rows,
        "format": "dialogue/story census (scripts as data)",
        "story_graph": {"edges": graph_edges, "nodes": graph_nodes},
        "totals": totals,
    });
    // Tree censuses bind to the census document's own
    // hash (the game-census pattern).
    let document_hash = sha256_hex(&serde_json::to_vec(&document).unwrap_or_default());
    let (digest, retention_note) =
        match proof::retain_export(config, &document_hash, "dialogue_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    let mut evidence = Evidence::new("census_dialogue_tree", "dialogue");
    evidence.add_finding(Finding::new(
        "dialogue",
        Confidence::Observed,
        json!({
            "export_digest": digest,
            "files": document["files"],
            "format": "dialogue/story census (scripts as data)",
            "story_graph": document["story_graph"],
            "totals": document["totals"],
        }),
    ));
    evidence.add_unknown(
        "rpyc_structure",
        "compiled Ren'Py label/menu structure does not survive in a form this reader claims; rpyc rows are a strings-level census (printable-run heuristic) over the raw file bytes",
    );
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "dialogue retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn scratch(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("fathom-dialogue-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn config(root: &Path) -> Config {
        Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\nallow_tools = [\"extract_rpgmaker_dialogue\", \"census_dialogue_tree\"]\n",
            root.join("state"),
            root
        ))
        .unwrap()
    }

    #[test]
    fn validation_rpgmaker_dialogue_dump() {
        let root = scratch("mv");
        let data = root.join("www").join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("System.json"), "{}").unwrap();
        let map = json!({
            "events": [null, {
                "id": 3,
                "pages": [{
                    "list": [
                        {"code": 101, "parameters": ["", 0, 0, 2, "Ada"]},
                        {"code": 401, "parameters": ["Hello there."]},
                        {"code": 401, "parameters": ["Second line."]},
                        {"code": 102, "parameters": [["Yes", "No"], 0, 0, 0, 0]},
                        {"code": 101, "parameters": ["FaceA", 0, 0, 2]},
                        {"code": 401, "parameters": ["Faced line."]}
                    ]
                }]
            }]
        });
        std::fs::write(data.join("Map001.json"), serde_json::to_vec(&map).unwrap()).unwrap();
        let out = root.join("out");
        let config = config(&root);
        let value = extract_rpgmaker_dialogue(
            &Registry::new(),
            &config,
            &json!({"output_dir": out.display().to_string(), "target": root.display().to_string()}),
        )
        .expect("extract");
        let facts = &value["findings"][0]["facts"];
        assert_eq!(facts["messages"], 2);
        assert_eq!(facts["choice_sets"], 1);
        let dump = std::fs::read_to_string(out.join("dialogue.jsonl")).unwrap();
        let first: Value = serde_json::from_str(dump.lines().next().unwrap()).unwrap();
        assert_eq!(first["speaker"], "Ada");
        assert_eq!(first["text"], "Hello there.\nSecond line.");
        let second: Value = serde_json::from_str(dump.lines().nth(1).unwrap()).unwrap();
        assert_eq!(second["speaker"], "FaceA");
    }

    #[test]
    fn validation_script_census_builds_graph() {
        let root = scratch("rpy");
        let game = root.join("game");
        std::fs::create_dir_all(&game).unwrap();
        std::fs::write(
            game.join("script.rpy"),
            "label start:\n    \"Narration line.\"\n    ada \"Hello.\"\n    menu:\n        \"Go left\":\n            jump left_path\n        \"Go right\":\n            jump right_path\nlabel left_path:\n    return\n",
        )
        .unwrap();
        let mut file = File::create(root.join("scenario.ks")).unwrap();
        file.write_all("*start\nHello text\n[jump target=\"*next\"]\n*next\n".as_bytes())
            .unwrap();
        let config = config(&root);
        let value = census_dialogue_tree(
            &Registry::new(),
            &config,
            &json!({"target": root.display().to_string()}),
        )
        .expect("census");
        let facts = &value["findings"][0]["facts"];
        assert_eq!(facts["totals"]["labels"], 4);
        assert_eq!(facts["totals"]["choices"], 2);
        assert_eq!(facts["story_graph"]["edges"].as_array().unwrap().len(), 3);
    }

    fn graph_config(root: &Path) -> Config {
        Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\nallow_tools = [\"reconstruct_rpgmaker_story_graph\"]\n",
            root.join("state"),
            root
        ))
        .unwrap()
    }

    fn write_graph_fixture(root: &Path, map_list: Value) {
        let data = root.join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("System.json"), "{}").unwrap();
        std::fs::write(
            data.join("MapInfos.json"),
            serde_json::to_vec(&json!([null, {"id": 1, "name": "Start"}, {"id": 2, "name": "Cave"}]))
                .unwrap(),
        )
        .unwrap();
        std::fs::write(
            data.join("CommonEvents.json"),
            serde_json::to_vec(&json!([null, {"id": 1, "name": "Heal", "list": []}])).unwrap(),
        )
        .unwrap();
        let map = json!({"events": [null, {"id": 5, "pages": [{"list": map_list}]}]});
        std::fs::write(data.join("Map001.json"), serde_json::to_vec(&map).unwrap()).unwrap();
    }

    #[test]
    fn validation_story_graph_reconstruction() {
        let root = scratch("graph");
        write_graph_fixture(
            &root,
            json!([
                {"code": 201, "indent": 0, "parameters": [0, 2, 3, 4, 2, 0]},
                {"code": 102, "indent": 0, "parameters": [["Yes", "No"], 0, 0, 0, 0]},
                {"code": 402, "indent": 0, "parameters": [0, "Yes"]},
                {"code": 117, "indent": 1, "parameters": [1]},
                {"code": 402, "indent": 0, "parameters": [1, "No"]},
                {"code": 111, "indent": 1, "parameters": [0, 1, 0]},
                {"code": 119, "indent": 1, "parameters": ["done"]},
                {"code": 411, "indent": 1, "parameters": []},
                {"code": 412, "indent": 1, "parameters": []},
                {"code": 404, "indent": 0, "parameters": []},
                {"code": 118, "indent": 0, "parameters": ["done"]},
                {"code": 115, "indent": 0, "parameters": []},
                {"code": 0, "indent": 0, "parameters": []}
            ]),
        );
        let out = root.join("out");
        let value = reconstruct_rpgmaker_story_graph(
            &Registry::new(),
            &graph_config(&root),
            &json!({"output_dir": out.display().to_string(), "target": root.display().to_string()}),
        )
        .unwrap();
        let facts = &value["findings"][0]["facts"];
        assert_eq!(facts["transfer_edges"], json!(1));
        assert_eq!(facts["call_edges"], json!(1));
        assert_eq!(facts["diagnostics"], json!(0));
        let graph: Value =
            serde_json::from_str(&std::fs::read_to_string(out.join("story-graph.json")).unwrap())
                .unwrap();
        let edge = &graph["transfer_edges"][0];
        assert_eq!(edge["to_map"], json!(2));
        assert_eq!(edge["x"], json!(3));
        assert_eq!(edge["kind"], json!("transfer"));
        let page = &graph["pages"][0];
        let choice = &page["choices"][0];
        assert_eq!(choice["choices"], json!(["Yes", "No"]));
        assert_eq!(choice["arms"].as_array().unwrap().len(), 2);
        let branch = &page["branches"][0];
        assert_eq!(branch["has_else"], json!(true));
        assert_eq!(graph["counts"]["jumps"], json!(1));
        assert_eq!(graph["counts"]["exits"], json!(1));
    }

    #[test]
    fn adversarial_story_graph_malformed_page_flagged_not_dropped() {
        // Refusal control: a choice arm with no opener, a
        // jump to an undefined label, and a transfer to
        // an unknown map must all land in diagnostics —
        // the page is flagged, never silently dropped,
        // and the run still completes.
        let root = scratch("graph-bad");
        write_graph_fixture(
            &root,
            json!([
                {"code": 402, "indent": 0, "parameters": [0, "Yes"]},
                {"code": 119, "indent": 0, "parameters": ["nowhere"]},
                {"code": 201, "indent": 0, "parameters": [0, 999, 1, 1, 0, 0]},
                {"code": 0, "indent": 0, "parameters": []}
            ]),
        );
        let out = root.join("out");
        let value = reconstruct_rpgmaker_story_graph(
            &Registry::new(),
            &graph_config(&root),
            &json!({"output_dir": out.display().to_string(), "target": root.display().to_string()}),
        )
        .unwrap();
        let facts = &value["findings"][0]["facts"];
        assert_eq!(facts["diagnostics"], json!(3));
        let graph: Value =
            serde_json::from_str(&std::fs::read_to_string(out.join("story-graph.json")).unwrap())
                .unwrap();
        let kinds: Vec<&str> = graph["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["kind"].as_str().unwrap_or(""))
            .collect();
        assert!(kinds.contains(&"arm_without_choice"), "{kinds:?}");
        assert!(kinds.contains(&"jump_to_undefined_label"), "{kinds:?}");
        assert!(kinds.contains(&"transfer_to_unknown_map"), "{kinds:?}");
    }
}
