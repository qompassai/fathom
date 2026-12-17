//! Maker-engine event-graph semantics (coverage G5, rung 5):
//! RPG Maker MV/MZ event commands -> estate scene-spec-shaped
//! event graphs.
//!
//! The census of record (translation-coverage-census-20261216,
//! seal 25d0282e…) found the maker population's mechanics are
//! declarative: game logic lives in `data/*.json` as structured
//! event-command codes, and the estate could extract the data
//! but had no semantic layer — no tool parsed event commands
//! into a graph (page conditions -> command list -> branches /
//! switches / variables) and no tool emitted the state model.
//! This module is that layer for the MV/MZ JSON shape, the
//! population's largest cleanly-readable family (44 holdings).
//!
//! Emission shape: one document per title whose envelope is
//! the landed estate scene spec (`torogao-scene/1`, the format
//! string torogao-cli's TG-SCENE loader validates: `format`,
//! `name`, `pack` are its required fields) carrying two
//! extension members: `state_schema` (switches / variables /
//! database census from System.json + the database files) and
//! `event_graphs` (map event pages, common events, troop pages
//! as typed node trees). The graph payload becomes a
//! first-class scene member under the scene-spec/2 revision —
//! that interaction is named in the rung record, not built here.
//!
//! Semantics = the command vocabulary mapped to estate
//! concepts: dialogue (101+401 assembled), choices
//! (102/402/403/404), conditionals (111/411/412), loops
//! (112/413), switches/variables/self-switches (121/122/123),
//! movement routes (205 with typed steps, 505 continuations),
//! transfers (201), battle processing (301/601/602/603/604),
//! shop processing (302+605), audio/picture/screen commands,
//! and the state-change family. Two classes are explicitly
//! UNMAPPED and preserved verbatim: plugin commands (356 MV /
//! 357 MZ) and script commands (355+655) — their payload is
//! JavaScript source, which this reader treats as untrusted
//! data: parsed as JSON, never executed, never evaluated.
//!
//! Losslessness floor: every emitted node carries `mv`, the
//! original command object(s) verbatim, and block nodes carry
//! their branch/close markers (`mv_else`, `mv_close`, branch
//! `mv_header`). Flattening a graph's nodes in traversal order
//! reproduces the source command list exactly; the module
//! tests prove it on fixtures and the rung gate proves it over
//! a full title. Unknown codes are nodes of kind `unmapped`
//! with class `unknown_code`, also verbatim.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, sha256_hex};
use fathom_core::limits::{DIALOGUE_FILE_BYTES_MAX, DIALOGUE_FILES_MAX, DIALOGUE_ROWS_MAX};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, FathomError>;

fn mismatch(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

fn unsupported(message: String) -> FathomError {
    FathomError::new(ErrorCode::UnsupportedTarget, message)
}

/// Read one bounded JSON document (the dialogue lane's bound).
fn read_json(path: &Path) -> Result<Value> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)
        .map_err(|error| mismatch(format!("cannot open {}: {error}", path.display())))?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take(DIALOGUE_FILE_BYTES_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| mismatch(format!("cannot read {}: {error}", path.display())))?;
    if bytes.len() as u64 > DIALOGUE_FILE_BYTES_MAX {
        return Err(mismatch(format!(
            "{} exceeds the data file bound",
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

fn locate_data_dir(root: &Path) -> Option<PathBuf> {
    [
        root.join("data"),
        root.join("www").join("data"),
        root.to_path_buf(),
    ]
    .into_iter()
    .find(|candidate| candidate.join("System.json").is_file())
}

fn p(command: &Value, index: usize) -> &Value {
    command
        .get("parameters")
        .and_then(Value::as_array)
        .and_then(|params| params.get(index))
        .unwrap_or(&Value::Null)
}

fn pi(command: &Value, index: usize) -> i64 {
    p(command, index).as_i64().unwrap_or(0)
}

fn ps(command: &Value, index: usize) -> String {
    p(command, index).as_str().unwrap_or_default().to_string()
}

// ---------------------------------------------------------- assembly

/// One assembled unit: a head command plus any continuation
/// commands the editor serialises after it (401 text lines
/// after 101, 505 route steps after 205, …). `fields` is the
/// semantic node skeleton; children/markers are attached by
/// the tree parser.
struct Unit {
    code: u64,
    indent: i64,
    mv: Vec<Value>,
    fields: Value,
}

fn audio_value(value: &Value) -> Value {
    json!({
        "name": value.get("name").and_then(Value::as_str).unwrap_or_default(),
        "volume": value.get("volume").cloned().unwrap_or(json!(90)),
        "pitch": value.get("pitch").cloned().unwrap_or(json!(100)),
        "pan": value.get("pan").cloned().unwrap_or(json!(0)),
    })
}

fn route_step(step: &Value) -> Value {
    let code = step.get("code").and_then(Value::as_u64).unwrap_or(0);
    let name = match code {
        0 => "end",
        1 => "move_down",
        2 => "move_left",
        3 => "move_right",
        4 => "move_up",
        5 => "move_lower_left",
        6 => "move_lower_right",
        7 => "move_upper_left",
        8 => "move_upper_right",
        9 => "move_random",
        10 => "move_toward_player",
        11 => "move_away_from_player",
        12 => "move_forward",
        13 => "move_backward",
        14 => "jump",
        15 => "wait",
        16 => "turn_down",
        17 => "turn_left",
        18 => "turn_right",
        19 => "turn_up",
        20 => "turn_90_right",
        21 => "turn_90_left",
        22 => "turn_180",
        23 => "turn_90_either",
        24 => "turn_random",
        25 => "turn_toward_player",
        26 => "turn_away_from_player",
        27 => "switch_on",
        28 => "switch_off",
        29 => "change_speed",
        30 => "change_frequency",
        31 => "walking_animation_on",
        32 => "walking_animation_off",
        33 => "stepping_animation_on",
        34 => "stepping_animation_off",
        35 => "transparent_on",
        36 => "transparent_off",
        37 => "through_on",
        38 => "through_off",
        39 => "change_opacity",
        40 => "change_blending",
        41 => "play_se",
        42 => "script",
        _ => "unknown_step",
    };
    let mut node = json!({"kind": name, "code": code, "mv": step});
    if code == 41 {
        node["audio"] = audio_value(p(step, 0));
    }
    node
}

fn route_value(route: &Value) -> Value {
    let steps = route
        .get("list")
        .and_then(Value::as_array)
        .map(|list| list.iter().map(route_step).collect::<Vec<_>>())
        .unwrap_or_default();
    json!({
        "repeat": route.get("repeat").cloned().unwrap_or(json!(false)),
        "skippable": route.get("skippable").cloned().unwrap_or(json!(false)),
        "wait": route.get("wait").cloned().unwrap_or(json!(false)),
        "steps": steps,
    })
}

/// Decode a 111 conditional-branch parameter list into a
/// named condition. The raw list survives in the node's `mv`;
/// this is the semantic reading.
fn condition_value(command: &Value) -> Value {
    let kind = pi(command, 0);
    let name = match kind {
        0 => "switch",
        1 => "variable",
        2 => "self_switch",
        3 => "timer",
        4 => "actor",
        5 => "enemy",
        6 => "character",
        7 => "gold",
        8 => "item",
        9 => "weapon",
        10 => "armor",
        11 => "button",
        12 => "script",
        13 => "vehicle",
        _ => "unknown",
    };
    let mut node = json!({"kind": name, "type": kind});
    match kind {
        0 => {
            node["switch_id"] = json!(pi(command, 1));
            node["value"] = json!(pi(command, 2) == 0);
        }
        1 => {
            node["variable_id"] = json!(pi(command, 1));
            node["operand"] = if pi(command, 2) == 0 {
                json!({"kind": "constant", "value": pi(command, 3)})
            } else {
                json!({"kind": "variable", "variable_id": pi(command, 3)})
            };
            node["operator"] = json!(match pi(command, 4) {
                0 => "==",
                1 => ">=",
                2 => "<=",
                3 => ">",
                4 => "<",
                _ => "!=",
            });
        }
        2 => {
            node["letter"] = json!(ps(command, 1));
            node["value"] = json!(pi(command, 2) == 0);
        }
        12 => {
            node["script"] = json!(ps(command, 1));
        }
        _ => {
            node["parameters"] = command.get("parameters").cloned().unwrap_or(json!([]));
        }
    }
    node
}

/// The semantic skeleton for one head command. Continuation
/// payloads (text lines, shop goods, script lines) are folded
/// in by the assembler, which passes them via `extra`.
fn semantic_fields(code: u64, command: &Value, extra: &Value) -> Value {
    let kind = match code {
        0 => "end_of_list",
        101 => "dialogue",
        102 => "show_choices",
        103 => "input_number",
        104 => "select_item",
        105 => "scrolling_text",
        108 => "comment",
        111 => "conditional_branch",
        112 => "loop",
        113 => "break_loop",
        115 => "exit_event_processing",
        117 => "call_common_event",
        118 => "label",
        119 => "jump_to_label",
        121 => "control_switches",
        122 => "control_variables",
        123 => "control_self_switch",
        124 => "control_timer",
        125 => "change_gold",
        126 => "change_items",
        127 => "change_weapons",
        128 => "change_armors",
        129 => "change_party_member",
        132 => "change_battle_bgm",
        133 => "change_battle_end_me",
        134 => "change_save_access",
        135 => "change_menu_access",
        136 => "change_encounter_access",
        137 => "change_formation_access",
        138 => "change_window_color",
        139 => "change_defeat_me",
        140 => "change_vehicle_bgm",
        201 => "transfer_player",
        202 => "set_vehicle_location",
        203 => "set_event_location",
        204 => "scroll_map",
        205 => "set_movement_route",
        206 => "get_on_off_vehicle",
        211 => "change_transparency",
        212 => "show_animation",
        213 => "show_balloon_icon",
        214 => "erase_event",
        216 => "gather_followers",
        221 => "fadeout_screen",
        222 => "fadein_screen",
        223 => "tint_screen",
        224 => "flash_screen",
        225 => "shake_screen",
        230 => "wait",
        231 => "show_picture",
        232 => "move_picture",
        233 => "rotate_picture",
        234 => "tint_picture",
        235 => "erase_picture",
        236 => "set_weather_effects",
        241 => "play_bgm",
        242 => "fadeout_bgm",
        243 => "save_bgm",
        244 => "replay_bgm",
        245 => "play_bgs",
        246 => "fadeout_bgs",
        249 => "play_me",
        250 => "play_se",
        251 => "stop_se",
        261 => "play_movie",
        301 => "battle_processing",
        302 => "shop_processing",
        303 => "name_input_processing",
        311 => "change_hp",
        312 => "change_mp",
        313 => "change_state",
        314 => "recover_all",
        315 => "change_exp",
        316 => "change_level",
        317 => "change_parameter",
        318 => "change_skill",
        319 => "change_equipment",
        320 => "change_name",
        321 => "change_class",
        322 => "change_actor_images",
        323 => "change_vehicle_image",
        324 => "change_profile",
        // 326 is absent from the MV command table of record;
        // its observed parameter shape [scope, id, operation,
        // operand_type, operand] is the TP-change form, and it
        // is mapped on that shape (rung record names this).
        326 => "change_tp",
        331 => "change_enemy_hp",
        332 => "change_enemy_mp",
        333 => "change_enemy_state",
        334 => "enemy_recover_all",
        335 => "enemy_appear",
        336 => "transform_enemy",
        337 => "show_battle_animation",
        339 => "force_action",
        340 => "abort_battle",
        342 => "change_enemy_tp",
        351 => "open_menu_screen",
        352 => "open_save_screen",
        353 => "game_over",
        354 => "return_to_title_screen",
        355 => "script",
        356 => "plugin_command",
        357 => "plugin_command",
        505 => "movement_route_step",
        _ => "unmapped",
    };
    let mut node = json!({"kind": kind, "code": code});
    if kind == "unmapped" {
        node["class"] = json!("unknown_code");
        return node;
    }
    if code == 355 || code == 356 || code == 357 {
        node["class"] = json!(if code == 355 {
            "script_unmapped"
        } else {
            "plugin_command_unmapped"
        });
        node["mapped"] = json!(false);
    }
    match code {
        101 => {
            node["speaker"] = json!({
                "face_name": ps(command, 0),
                "face_index": pi(command, 1),
                "background": pi(command, 2),
                "position": pi(command, 3),
                "name": p(command, 4),
            });
            node["lines"] = extra.clone();
        }
        102 => {
            node["options"] = p(command, 0).clone();
            node["cancel_type"] = json!(pi(command, 1));
            node["default_type"] = json!(pi(command, 2));
            node["position_type"] = json!(pi(command, 3));
            node["background"] = json!(pi(command, 4));
        }
        103 => {
            node["variable_id"] = json!(pi(command, 0));
            node["digits"] = json!(pi(command, 1));
        }
        104 => {
            node["variable_id"] = json!(pi(command, 0));
            node["item_type"] = json!(pi(command, 1));
        }
        105 => {
            node["speed"] = json!(pi(command, 0));
            node["no_fast_forward"] = p(command, 1).clone();
            node["lines"] = extra.clone();
        }
        108 => {
            node["text"] = extra.clone();
        }
        111 => {
            node["condition"] = condition_value(command);
        }
        117 => {
            node["common_event_id"] = json!(pi(command, 0));
        }
        118 | 119 => {
            node["name"] = json!(ps(command, 0));
        }
        121 => {
            node["start_id"] = json!(pi(command, 0));
            node["end_id"] = json!(pi(command, 1));
            node["operation"] = json!(if pi(command, 2) == 0 { "on" } else { "off" });
        }
        122 => {
            node["start_id"] = json!(pi(command, 0));
            node["end_id"] = json!(pi(command, 1));
            node["operation"] = json!(match pi(command, 2) {
                0 => "set",
                1 => "add",
                2 => "subtract",
                3 => "multiply",
                4 => "divide",
                _ => "modulo",
            });
            node["operand"] = match pi(command, 3) {
                0 => json!({"kind": "constant", "value": pi(command, 4)}),
                1 => json!({"kind": "variable", "variable_id": pi(command, 4)}),
                2 => json!({"kind": "random", "min": pi(command, 4), "max": pi(command, 5)}),
                3 => {
                    json!({"kind": "game_data", "data_type": pi(command, 4), "parameters": command.get("parameters").cloned().unwrap_or(json!([]))})
                }
                _ => json!({"kind": "script", "script": ps(command, 4)}),
            };
        }
        123 => {
            node["letter"] = json!(ps(command, 0));
            node["operation"] = json!(if pi(command, 1) == 0 { "on" } else { "off" });
        }
        201 => {
            node["designation"] = json!(if pi(command, 0) == 0 {
                json!({"kind": "direct", "map_id": pi(command, 1), "x": pi(command, 2), "y": pi(command, 3)})
            } else {
                json!({"kind": "by_variables", "map_variable": pi(command, 1), "x_variable": pi(command, 2), "y_variable": pi(command, 3)})
            });
            node["direction"] = json!(pi(command, 4));
            node["fade"] = json!(pi(command, 5));
        }
        204 => {
            node["direction"] = json!(pi(command, 0));
            node["distance"] = json!(pi(command, 1));
            node["speed"] = json!(pi(command, 2));
            node["wait"] = p(command, 3).clone();
        }
        205 => {
            node["target_id"] = json!(pi(command, 0));
            node["route"] = route_value(p(command, 1));
        }
        230 => {
            node["frames"] = json!(pi(command, 0));
        }
        241 | 245 | 249 | 250 => {
            node["audio"] = audio_value(p(command, 0));
        }
        301 => {
            node["troop"] = match pi(command, 0) {
                0 => json!({"kind": "direct", "troop_id": pi(command, 1)}),
                1 => json!({"kind": "by_variable", "variable_id": pi(command, 1)}),
                _ => json!({"kind": "same_as_random_encounter"}),
            };
            node["can_escape"] = p(command, 2).clone();
            node["can_lose"] = p(command, 3).clone();
        }
        302 => {
            node["goods"] = extra.clone();
            node["purchase_only"] = p(command, 1).clone();
        }
        355 => {
            node["lines"] = extra.clone();
        }
        356 => {
            node["command_text"] = json!(ps(command, 0));
        }
        357 => {
            node["plugin_name"] = json!(ps(command, 0));
            node["command_name"] = json!(ps(command, 1));
            node["arguments"] = p(command, 3).clone();
        }
        505 => {
            node["step"] = route_step(p(command, 0));
        }
        _ => {}
    }
    node
}

/// Assemble a raw command list into units, folding the
/// continuation codes the editor serialises after a head:
/// 401 after 101, 405 after 105, 408 after 108, 655 after
/// 355, 605 after 302, 505 after 205.
fn assemble(list: &[Value]) -> Vec<Unit> {
    let mut units: Vec<Unit> = Vec::new();
    for command in list {
        let code = command.get("code").and_then(Value::as_u64).unwrap_or(0);
        let indent = command.get("indent").and_then(Value::as_i64).unwrap_or(0);
        let continuation = match code {
            401 => Some(101u64),
            405 => Some(105),
            408 => Some(108),
            655 => Some(355),
            605 => Some(302),
            505 => Some(205),
            _ => None,
        };
        let folds = continuation.is_some_and(|head| {
            units
                .last()
                .is_some_and(|last| last.code == head && last.indent == indent)
        });
        if folds {
            let last = units.last_mut().expect("fold target checked above");
            last.mv.push(command.clone());
            match code {
                401 | 405 | 655 => {
                    let text = p(command, 0).as_str().map(str::to_owned);
                    let array = last.fields.get_mut("lines").and_then(Value::as_array_mut);
                    if let (Some(array), Some(text)) = (array, text) {
                        array.push(json!(text));
                    }
                }
                408 => {
                    let current = last
                        .fields
                        .get("text")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let joined = if current.is_empty() {
                        ps(command, 0)
                    } else {
                        format!("{current}\n{}", ps(command, 0))
                    };
                    last.fields["text"] = json!(joined);
                }
                605 => {
                    let goods = p(command, 0).clone();
                    if let Some(array) = last.fields.get_mut("goods").and_then(Value::as_array_mut)
                    {
                        array.push(goods);
                    }
                }
                _ => {}
            }
            continue;
        }
        let extra = match code {
            101 | 105 | 355 => json!([]),
            108 => json!(""),
            302 => json!([]),
            _ => Value::Null,
        };
        let mut fields = semantic_fields(code, command, &extra);
        if matches!(code, 101 | 105 | 355) {
            // The head command itself carries the first line
            // for 355; 101/105 lines live only in 401/405.
            if code == 355 {
                fields["lines"] = json!([ps(command, 0)]);
            }
        }
        units.push(Unit {
            code,
            indent,
            mv: vec![command.clone()],
            fields,
        });
    }
    units
}

// ---------------------------------------------------------- tree parse

const MARKERS: &[u64] = &[402, 403, 404, 411, 412, 413, 601, 602, 603, 604];

/// Parse an assembled unit stream into a node tree. Block
/// openers (111/102/112/301) consume their bodies and their
/// branch/close markers; markers are at the opener's indent,
/// bodies at indent + 1 (verified against corpus data).
/// Stray markers and indent anomalies become standalone
/// `branch_marker` nodes so flattening stays lossless on
/// malformed lists.
fn parse_units(units: &[Unit]) -> Vec<Value> {
    let mut pos = 0usize;
    parse_any(units, &mut pos, i64::MIN)
}

fn parse_any(units: &[Unit], pos: &mut usize, min_indent: i64) -> Vec<Value> {
    let mut nodes = Vec::new();
    while *pos < units.len() {
        let unit = &units[*pos];
        if unit.indent < min_indent {
            break;
        }
        let before = *pos;
        nodes.extend(parse_seq(units, pos, unit.indent));
        if *pos == before {
            // A stray marker or an indent anomaly: emit the
            // unit standalone so progress is guaranteed and
            // the flattening stays lossless.
            let mut node = units[*pos].fields.clone();
            node["kind"] = json!("branch_marker");
            node["mv"] = Value::Array(units[*pos].mv.clone());
            nodes.push(node);
            *pos += 1;
        }
    }
    nodes
}

fn parse_seq(units: &[Unit], pos: &mut usize, indent: i64) -> Vec<Value> {
    let mut nodes = Vec::new();
    while *pos < units.len() {
        let unit = &units[*pos];
        if unit.indent != indent || MARKERS.contains(&unit.code) {
            break;
        }
        match unit.code {
            111 => nodes.push(parse_conditional(units, pos)),
            102 => nodes.push(parse_branch_block(units, pos, &[402, 403], 404, "branches")),
            112 => nodes.push(parse_loop(units, pos)),
            301 => nodes.push(parse_branch_block(
                units,
                pos,
                &[601, 602, 603],
                604,
                "branches",
            )),
            _ => {
                let mut node = unit.fields.clone();
                node["mv"] = Value::Array(unit.mv.clone());
                *pos += 1;
                if *pos < units.len() && units[*pos].indent > indent {
                    let body = parse_any(units, pos, indent + 1);
                    if !body.is_empty() {
                        node["body"] = Value::Array(body);
                    }
                }
                nodes.push(node);
            }
        }
    }
    nodes
}

fn take_marker(units: &[Unit], pos: &mut usize, code: u64, indent: i64) -> Option<Value> {
    if *pos < units.len() && units[*pos].code == code && units[*pos].indent == indent {
        let mv = Value::Array(units[*pos].mv.clone());
        *pos += 1;
        Some(mv)
    } else {
        None
    }
}

fn parse_conditional(units: &[Unit], pos: &mut usize) -> Value {
    let head = &units[*pos];
    let indent = head.indent;
    let mut node = head.fields.clone();
    node["mv"] = Value::Array(head.mv.clone());
    *pos += 1;
    node["then"] = Value::Array(parse_seq(units, pos, indent + 1));
    if let Some(mv_else) = take_marker(units, pos, 411, indent) {
        node["mv_else"] = mv_else;
        node["else"] = Value::Array(parse_seq(units, pos, indent + 1));
    }
    if let Some(mv_close) = take_marker(units, pos, 412, indent) {
        node["mv_close"] = mv_close;
    }
    node
}

fn parse_loop(units: &[Unit], pos: &mut usize) -> Value {
    let head = &units[*pos];
    let indent = head.indent;
    let mut node = head.fields.clone();
    node["mv"] = Value::Array(head.mv.clone());
    *pos += 1;
    node["body"] = Value::Array(parse_seq(units, pos, indent + 1));
    if let Some(mv_close) = take_marker(units, pos, 413, indent) {
        node["mv_close"] = mv_close;
    }
    node
}

/// Shared shape for 102 (choices: headers 402/403, close 404)
/// and 301 (battle: headers 601/602/603, close 604).
fn parse_branch_block(
    units: &[Unit],
    pos: &mut usize,
    headers: &[u64],
    close: u64,
    field: &str,
) -> Value {
    let head = &units[*pos];
    let indent = head.indent;
    let mut node = head.fields.clone();
    node["mv"] = Value::Array(head.mv.clone());
    *pos += 1;
    let mut branches = Vec::new();
    while *pos < units.len() {
        let unit = &units[*pos];
        if unit.indent != indent || !headers.contains(&unit.code) {
            break;
        }
        let mut branch = json!({
            "on": p(&unit.mv[0], 0),
            "label": p(&unit.mv[0], 1),
            "mv_header": Value::Array(unit.mv.clone()),
        });
        *pos += 1;
        branch["nodes"] = Value::Array(parse_seq(units, pos, indent + 1));
        branches.push(branch);
    }
    node[field] = Value::Array(branches);
    if let Some(mv_close) = take_marker(units, pos, close, indent) {
        node["mv_close"] = mv_close;
    }
    node
}

/// Parse one raw MV command list into the emitted node tree.
pub fn parse_command_list(list: &[Value]) -> Vec<Value> {
    let units = assemble(list);
    parse_units(&units)
}

/// Flatten an emitted node tree back to the raw command
/// list: every node's `mv` commands in traversal order, with
/// branch headers, else markers, and close markers at their
/// original positions. This is the round-trip direction the
/// rung gate checks over a full title.
pub fn flatten_nodes(nodes: &[Value]) -> Vec<Value> {
    let mut out = Vec::new();
    for node in nodes {
        flatten_node(node, &mut out);
    }
    out
}

fn flatten_node(node: &Value, out: &mut Vec<Value>) {
    if let Some(mv) = node.get("mv").and_then(Value::as_array) {
        out.extend(mv.iter().cloned());
    }
    match node.get("kind").and_then(Value::as_str).unwrap_or_default() {
        "conditional_branch" => {
            if let Some(then) = node.get("then").and_then(Value::as_array) {
                for child in then {
                    flatten_node(child, out);
                }
            }
            if let Some(mv_else) = node.get("mv_else").and_then(Value::as_array) {
                out.extend(mv_else.iter().cloned());
            }
            if let Some(else_nodes) = node.get("else").and_then(Value::as_array) {
                for child in else_nodes {
                    flatten_node(child, out);
                }
            }
        }
        "show_choices" | "battle_processing" => {
            if let Some(branches) = node.get("branches").and_then(Value::as_array) {
                for branch in branches {
                    if let Some(header) = branch.get("mv_header").and_then(Value::as_array) {
                        out.extend(header.iter().cloned());
                    }
                    if let Some(children) = branch.get("nodes").and_then(Value::as_array) {
                        for child in children {
                            flatten_node(child, out);
                        }
                    }
                }
            }
        }
        _ => {
            if let Some(body) = node.get("body").and_then(Value::as_array) {
                for child in body {
                    flatten_node(child, out);
                }
            }
        }
    }
    if let Some(mv_close) = node.get("mv_close").and_then(Value::as_array) {
        out.extend(mv_close.iter().cloned());
    }
}

// ---------------------------------------------------------- state schema

struct Census {
    commands: usize,
    mapped: usize,
    unmapped: usize,
    per_code: BTreeMap<String, usize>,
    switch_refs: std::collections::BTreeSet<i64>,
    variable_refs: std::collections::BTreeSet<i64>,
}

impl Census {
    /// Count raw marker/header commands (branch headers,
    /// else/close markers) under their owning node's mapping.
    fn count_raw(&mut self, commands: &[Value], mapped: bool) {
        for command in commands {
            let code = command.get("code").and_then(Value::as_u64).unwrap_or(0);
            self.commands += 1;
            *self.per_code.entry(code.to_string()).or_insert(0) += 1;
            if mapped {
                self.mapped += 1;
            } else {
                self.unmapped += 1;
            }
        }
    }

    fn count_nodes(&mut self, nodes: &[Value]) {
        for node in nodes {
            let code = node.get("code").and_then(Value::as_u64).unwrap_or(0);
            let kind = node.get("kind").and_then(Value::as_str).unwrap_or_default();
            let is_mapped = node.get("mapped").and_then(Value::as_bool) != Some(false)
                && kind != "unmapped"
                && kind != "branch_marker";
            if let Some(mv) = node.get("mv").and_then(Value::as_array) {
                // Per-command counting (not per-node) so the
                // per-code table reconciles with a raw census
                // of the source lists, continuations included.
                self.count_raw(mv, is_mapped);
            }
            match code {
                121 => {
                    let start = node.get("start_id").and_then(Value::as_i64).unwrap_or(0);
                    let end = node.get("end_id").and_then(Value::as_i64).unwrap_or(0);
                    for id in start..=end {
                        self.switch_refs.insert(id);
                    }
                }
                122 => {
                    let start = node.get("start_id").and_then(Value::as_i64).unwrap_or(0);
                    let end = node.get("end_id").and_then(Value::as_i64).unwrap_or(0);
                    for id in start..=end {
                        self.variable_refs.insert(id);
                    }
                }
                111 => {
                    if let Some(condition) = node.get("condition") {
                        if let Some(id) = condition.get("switch_id").and_then(Value::as_i64) {
                            self.switch_refs.insert(id);
                        }
                        if let Some(id) = condition.get("variable_id").and_then(Value::as_i64) {
                            self.variable_refs.insert(id);
                        }
                    }
                }
                _ => {}
            }
            for field in ["then", "else", "body"] {
                if let Some(children) = node.get(field).and_then(Value::as_array) {
                    self.count_nodes(children);
                }
            }
            if let Some(branches) = node.get("branches").and_then(Value::as_array) {
                for branch in branches {
                    if let Some(header) = branch.get("mv_header").and_then(Value::as_array) {
                        self.count_raw(header, is_mapped);
                    }
                    if let Some(children) = branch.get("nodes").and_then(Value::as_array) {
                        self.count_nodes(children);
                    }
                }
            }
            for field in ["mv_else", "mv_close"] {
                if let Some(marker) = node.get(field).and_then(Value::as_array) {
                    self.count_raw(marker, is_mapped);
                }
            }
        }
    }
}

fn name_table(system: &Value, key: &str, referenced: &std::collections::BTreeSet<i64>) -> Value {
    let entries = system
        .get(key)
        .and_then(Value::as_array)
        .map(|array| {
            array
                .iter()
                .enumerate()
                .skip(1)
                .map(|(index, name)| {
                    json!({
                        "id": index,
                        "name": name,
                        "referenced": referenced.contains(&(index as i64)),
                    })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Value::Array(entries)
}

// ---------------------------------------------------------- the tool

pub fn extract_rpgmaker_mv_event_graphs(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let target = require_str(args, "target")?;
    let root = paths::validate_target(config, Path::new(target))?;
    let output_dir =
        paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let data_dir = locate_data_dir(&root).ok_or_else(|| {
        unsupported(
            "no RPG Maker data directory (data/ or www/data with System.json) under the target"
                .into(),
        )
    })?;

    let system_path = data_dir.join("System.json");
    let system = read_json(&system_path)?;
    let title = system
        .get("gameTitle")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();

    // Map names from MapInfos.json (array indexed by map id).
    let map_names: BTreeMap<u64, String> = match read_json(&data_dir.join("MapInfos.json")) {
        Ok(Value::Array(infos)) => infos
            .iter()
            .filter_map(|info| {
                let id = info.get("id")?.as_u64()?;
                let name = info.get("name")?.as_str()?.to_string();
                Some((id, name))
            })
            .collect(),
        _ => BTreeMap::new(),
    };

    let mut names: Vec<PathBuf> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&data_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if (name.starts_with("Map") && name.ends_with(".json") && name != "MapInfos.json")
                || name == "CommonEvents.json"
                || name == "Troops.json"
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

    let mut census = Census {
        commands: 0,
        mapped: 0,
        unmapped: 0,
        per_code: BTreeMap::new(),
        switch_refs: Default::default(),
        variable_refs: Default::default(),
    };
    let mut graphs: Vec<Value> = Vec::new();
    let mut total_nodes = 0usize;

    for path in &names {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let document = read_json(path)?;
        if name == "CommonEvents.json" {
            if let Some(events) = document.as_array() {
                for event in events {
                    let Some(event) = event.as_object() else {
                        continue;
                    };
                    let Some(list) = event.get("list").and_then(Value::as_array) else {
                        continue;
                    };
                    let nodes = parse_command_list(list);
                    census.count_nodes(&nodes);
                    if let Some(id) = event.get("switchId").and_then(Value::as_i64) {
                        census.switch_refs.insert(id);
                    }
                    total_nodes += nodes.len();
                    graphs.push(json!({
                        "kind": "common_event",
                        "id": event.get("id").cloned().unwrap_or(json!(0)),
                        "name": event.get("name").cloned().unwrap_or(Value::Null),
                        "trigger": event.get("trigger").cloned().unwrap_or(Value::Null),
                        "switch_id": event.get("switchId").cloned().unwrap_or(Value::Null),
                        "nodes": nodes,
                    }));
                }
            }
        } else if name == "Troops.json" {
            if let Some(troops) = document.as_array() {
                for troop in troops {
                    let Some(troop) = troop.as_object() else {
                        continue;
                    };
                    let Some(pages) = troop.get("pages").and_then(Value::as_array) else {
                        continue;
                    };
                    for (page_index, page) in pages.iter().enumerate() {
                        let Some(list) = page.get("list").and_then(Value::as_array) else {
                            continue;
                        };
                        let nodes = parse_command_list(list);
                        census.count_nodes(&nodes);
                        if let Some(id) = page
                            .get("condition")
                            .and_then(|condition| condition.get("switchId"))
                            .and_then(Value::as_i64)
                        {
                            census.switch_refs.insert(id);
                        }
                        total_nodes += nodes.len();
                        graphs.push(json!({
                            "kind": "troop_page",
                            "troop_id": troop.get("id").cloned().unwrap_or(json!(0)),
                            "troop_name": troop.get("name").cloned().unwrap_or(Value::Null),
                            "page": page_index,
                            "conditions": page.get("condition").cloned().unwrap_or(Value::Null),
                            "span": page.get("span").cloned().unwrap_or(Value::Null),
                            "nodes": nodes,
                        }));
                    }
                }
            }
        } else if let Some(events) = document.get("events").and_then(Value::as_array) {
            let map_id = name
                .trim_start_matches("Map")
                .trim_end_matches(".json")
                .parse::<u64>()
                .unwrap_or(0);
            for event in events {
                let Some(event) = event.as_object() else {
                    continue;
                };
                let Some(pages) = event.get("pages").and_then(Value::as_array) else {
                    continue;
                };
                for (page_index, page) in pages.iter().enumerate() {
                    let Some(list) = page.get("list").and_then(Value::as_array) else {
                        continue;
                    };
                    let nodes = parse_command_list(list);
                    census.count_nodes(&nodes);
                    if let Some(conditions) = page.get("conditions") {
                        for key in ["switch1Id", "switch2Id"] {
                            if let Some(id) = conditions.get(key).and_then(Value::as_i64) {
                                census.switch_refs.insert(id);
                            }
                        }
                        if let Some(id) = conditions.get("variableId").and_then(Value::as_i64) {
                            census.variable_refs.insert(id);
                        }
                    }
                    total_nodes += nodes.len();
                    let mut graph = json!({
                        "kind": "map_event_page",
                        "map_id": map_id,
                        "map_name": map_names.get(&map_id).cloned().unwrap_or_default(),
                        "event_id": event.get("id").cloned().unwrap_or(json!(0)),
                        "event_name": event.get("name").cloned().unwrap_or(Value::Null),
                        "page": page_index,
                        "conditions": page.get("conditions").cloned().unwrap_or(Value::Null),
                        "trigger": page.get("trigger").cloned().unwrap_or(Value::Null),
                        "nodes": nodes,
                    });
                    if let Some(route) = page.get("moveRoute") {
                        graph["move_route"] = route_value(route);
                    }
                    graphs.push(graph);
                }
            }
        }
        if census.commands > DIALOGUE_ROWS_MAX * 4 {
            return Err(FathomError::new(
                ErrorCode::ResourceConstraint,
                "event command census exceeds the bounded-work limit",
            ));
        }
    }

    // Database census for the state schema.
    let mut database_counts = BTreeMap::new();
    for file in [
        "Actors.json",
        "Animations.json",
        "Armors.json",
        "Classes.json",
        "Enemies.json",
        "Items.json",
        "Skills.json",
        "States.json",
        "Tilesets.json",
        "Weapons.json",
    ] {
        if let Ok(Value::Array(entries)) = read_json(&data_dir.join(file)) {
            let count = entries.iter().filter(|entry| !entry.is_null()).count();
            database_counts.insert(file.trim_end_matches(".json").to_lowercase(), count);
        }
    }

    let coverage = if census.commands == 0 {
        0.0
    } else {
        (census.mapped as f64) * 100.0 / (census.commands as f64)
    };
    let document = json!({
        "format": "torogao-scene/1",
        "name": if title.is_empty() { "rpgmaker-event-graphs".to_string() } else { title.clone() },
        "pack": "maker-event-graphs",
        "source": {
            "engine": "rpgmaker-mv-mz",
            "graph_format": "fathom-maker-event-graph/1",
            "spec_target": "torogao-scene/1",
            "tool": "extract_rpgmaker_mv_event_graphs",
        },
        "state_schema": {
            "switches": name_table(&system, "switches", &census.switch_refs),
            "variables": name_table(&system, "variables", &census.variable_refs),
            "database_counts": database_counts,
        },
        "coverage": {
            "commands": census.commands,
            "mapped": census.mapped,
            "unmapped": census.unmapped,
            "mapped_percent": coverage,
            "per_code": census.per_code,
        },
        "event_graphs": graphs,
    });
    let text = serde_json::to_string(&document)
        .map_err(|error| mismatch(format!("cannot serialise event graph document: {error}")))?;
    std::fs::create_dir_all(&output_dir).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("cannot create event graph output directory: {error}"),
        )
    })?;
    let dump_path = output_dir.join("event-graphs.json");
    let temp_path = output_dir.join("event-graphs.json.tmp");
    std::fs::write(&temp_path, text.as_bytes()).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("cannot write event graph document: {error}"),
        )
    })?;
    std::fs::rename(&temp_path, &dump_path).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("cannot finish event graph document: {error}"),
        )
    })?;

    let summary = json!({
        "commands": census.commands,
        "files": names.len(),
        "graphs": document["event_graphs"].as_array().map_or(0, Vec::len),
        "mapped": census.mapped,
        "mapped_percent": coverage,
        "nodes": total_nodes,
        "unmapped": census.unmapped,
    });
    let (digest, retention_note) = match proof::retain_export(
        config,
        &sha256_hex(text.as_bytes()),
        "rpgmaker_mv_event_graphs",
        &summary,
    ) {
        Ok(digest) => (Some(digest), None),
        Err(error) => (None, Some(error.message)),
    };
    let mut evidence = Evidence::new("extract_rpgmaker_mv_event_graphs", "rpgmaker");
    evidence.add_finding(Finding::new(
        "maker_event_graphs",
        Confidence::Observed,
        json!({
            "commands": census.commands,
            "dump_file": "event-graphs.json",
            "dump_sha256": sha256_hex(text.as_bytes()),
            "export_digest": digest,
            "files": names.len(),
            "format": "torogao-scene/1 envelope + fathom-maker-event-graph/1 payload",
            "graphs": document["event_graphs"].as_array().map_or(0, Vec::len),
            "mapped": census.mapped,
            "mapped_percent": coverage,
            "nodes": total_nodes,
            "title": title,
            "unmapped": census.unmapped,
        }),
    ));
    evidence.add_unknown(
        "plugin_and_script_semantics",
        "plugin commands (356/357) and script commands (355/655) are preserved verbatim as the explicitly unmapped classes; their JavaScript is data, never executed",
    );
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "event graph retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

// ---------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn cmd(code: u64, indent: i64, parameters: Value) -> Value {
        json!({"code": code, "indent": indent, "parameters": parameters})
    }

    fn fixture_list() -> Vec<Value> {
        vec![
            cmd(101, 0, json!(["FaceA", 0, 0, 2, "Ada"])),
            cmd(401, 0, json!(["Hello."])),
            cmd(401, 0, json!(["Second line."])),
            cmd(102, 0, json!([["Yes", "No"], 1, 0, 2, 0])),
            cmd(402, 0, json!([0, "Yes"])),
            cmd(111, 1, json!([0, 5, 0])),
            cmd(121, 2, json!([5, 5, 0])),
            cmd(0, 2, json!([])),
            cmd(411, 1, json!([])),
            cmd(122, 2, json!([7, 7, 0, 0, 3])),
            cmd(0, 2, json!([])),
            cmd(412, 1, json!([])),
            cmd(0, 1, json!([])),
            cmd(402, 0, json!([1, "No"])),
            cmd(0, 1, json!([])),
            cmd(404, 0, json!([])),
            cmd(
                205,
                0,
                json!([-1, {"list": [{"code": 1}, {"code": 15, "parameters": [30]}, {"code": 0}], "repeat": false, "skippable": false, "wait": true}]),
            ),
            cmd(505, 0, json!([{"code": 1}])),
            cmd(505, 0, json!([{"code": 15, "parameters": [30]}])),
            cmd(505, 0, json!([{"code": 0}])),
            cmd(356, 0, json!(["SomePlugin do thing"])),
            cmd(201, 0, json!([0, 2, 3, 4, 0, 0])),
            cmd(0, 0, json!([])),
        ]
    }

    #[test]
    fn validation_graph_shape_and_round_trip() {
        let list = fixture_list();
        let nodes = parse_command_list(&list);
        // dialogue assembled
        assert_eq!(nodes[0]["kind"], "dialogue");
        assert_eq!(nodes[0]["lines"], json!(["Hello.", "Second line."]));
        assert_eq!(nodes[0]["speaker"]["name"], "Ada");
        // choice with nested conditional
        let choice = &nodes[1];
        assert_eq!(choice["kind"], "show_choices");
        let branches = choice["branches"].as_array().unwrap();
        assert_eq!(branches.len(), 2);
        let conditional = &branches[0]["nodes"][0];
        assert_eq!(conditional["kind"], "conditional_branch");
        assert_eq!(conditional["condition"]["kind"], "switch");
        assert_eq!(conditional["condition"]["switch_id"], 5);
        assert_eq!(conditional["then"][0]["kind"], "control_switches");
        assert_eq!(conditional["else"][0]["kind"], "control_variables");
        // movement route with typed steps
        let route = &nodes[2];
        assert_eq!(route["kind"], "set_movement_route");
        assert_eq!(route["route"]["steps"][0]["kind"], "move_down");
        assert_eq!(route["route"]["steps"][1]["kind"], "wait");
        // plugin command is the explicitly unmapped class
        assert_eq!(nodes[3]["kind"], "plugin_command");
        assert_eq!(nodes[3]["mapped"], false);
        assert_eq!(nodes[3]["class"], "plugin_command_unmapped");
        // lossless round-trip
        assert_eq!(flatten_nodes(&nodes), list);
        // re-parse equivalence
        assert_eq!(parse_command_list(&flatten_nodes(&nodes)), nodes);
    }

    #[test]
    fn adversarial_malformed_lists_stay_lossless() {
        // Stray close marker, orphan continuation, unknown
        // code, indent jump, hostile plugin string.
        let list = vec![
            cmd(412, 0, json!([])),
            cmd(401, 0, json!(["orphan line"])),
            cmd(999, 0, json!(["<script>alert(1)</script>"])),
            cmd(121, 3, json!([1, 1, 0])),
            cmd(356, 0, json!(["$(rm -rf /)"])),
            cmd(0, 0, json!([])),
        ];
        let nodes = parse_command_list(&list);
        assert_eq!(flatten_nodes(&nodes), list);
        let kinds: Vec<&str> = nodes
            .iter()
            .map(|node| node["kind"].as_str().unwrap_or_default())
            .collect();
        assert!(kinds.contains(&"branch_marker"));
        assert!(kinds.contains(&"unmapped"));
        // The hostile strings are data in `mv`, never executed.
        let unknown = nodes
            .iter()
            .find(|node| node["kind"] == "unmapped")
            .unwrap();
        assert_eq!(unknown["class"], "unknown_code");
    }

    #[test]
    fn adversarial_battle_and_shop_blocks() {
        let list = vec![
            cmd(301, 0, json!([0, 1, true, false])),
            cmd(601, 0, json!([])),
            cmd(353, 1, json!([])),
            cmd(0, 1, json!([])),
            cmd(604, 0, json!([])),
            cmd(302, 0, json!([0, false])),
            cmd(605, 0, json!([[0, 1, 0, 100]])),
            cmd(605, 0, json!([[1, 2, 0, 50]])),
            cmd(0, 0, json!([])),
        ];
        let nodes = parse_command_list(&list);
        assert_eq!(nodes[0]["kind"], "battle_processing");
        assert_eq!(nodes[0]["branches"][0]["nodes"][0]["kind"], "game_over");
        assert_eq!(nodes[1]["kind"], "shop_processing");
        assert_eq!(nodes[1]["goods"].as_array().unwrap().len(), 2);
        assert_eq!(flatten_nodes(&nodes), list);
    }

    /// Full-title gate (ignored by default): set
    /// FATHOM_GATE_DATA_DIR to a title's data directory and
    /// every event list in it must round-trip exactly
    /// (parse -> flatten == source, parse -> emit -> re-parse
    /// == emit) with the census printed for the rung record.
    #[test]
    #[ignore]
    fn gate_full_title_round_trip() {
        let data_dir = std::env::var("FATHOM_GATE_DATA_DIR")
            .expect("FATHOM_GATE_DATA_DIR points at a title data directory");
        let data_dir = PathBuf::from(data_dir);
        let mut files: Vec<PathBuf> = std::fs::read_dir(&data_dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                (name.starts_with("Map") && name != "MapInfos.json")
                    || name == "CommonEvents.json"
                    || name == "Troops.json"
            })
            .collect();
        files.sort();
        let mut lists = 0usize;
        let mut census = Census {
            commands: 0,
            mapped: 0,
            unmapped: 0,
            per_code: BTreeMap::new(),
            switch_refs: Default::default(),
            variable_refs: Default::default(),
        };
        for path in &files {
            let document: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            let mut file_lists: Vec<&Vec<Value>> = Vec::new();
            if let Some(events) = document.as_array() {
                for event in events.iter().filter(|event| event.is_object()) {
                    if let Some(list) = event.get("list").and_then(Value::as_array) {
                        file_lists.push(list);
                    }
                    if let Some(pages) = event.get("pages").and_then(Value::as_array) {
                        for page in pages {
                            if let Some(list) = page.get("list").and_then(Value::as_array) {
                                file_lists.push(list);
                            }
                        }
                    }
                }
            }
            if let Some(events) = document.get("events").and_then(Value::as_array) {
                for event in events.iter().filter(|event| event.is_object()) {
                    if let Some(pages) = event.get("pages").and_then(Value::as_array) {
                        for page in pages {
                            if let Some(list) = page.get("list").and_then(Value::as_array) {
                                file_lists.push(list);
                            }
                        }
                    }
                }
            }
            for list in file_lists {
                lists += 1;
                let nodes = parse_command_list(list);
                assert_eq!(
                    &flatten_nodes(&nodes),
                    list,
                    "round-trip mismatch in {}",
                    path.display()
                );
                assert_eq!(
                    parse_command_list(&flatten_nodes(&nodes)),
                    nodes,
                    "re-parse mismatch in {}",
                    path.display()
                );
                census.count_nodes(&nodes);
            }
        }
        let percent = (census.mapped as f64) * 100.0 / (census.commands as f64);
        println!(
            "GATE files={} lists={} commands={} mapped={} unmapped={} mapped_percent={:.2}",
            files.len(),
            lists,
            census.commands,
            census.mapped,
            census.unmapped,
            percent
        );
        println!("GATE per_code={:?}", census.per_code);
        assert!(census.commands > 0);
    }

    fn scratch(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("fathom-maker-events-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn config(root: &Path) -> Config {
        Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\nallow_tools = [\"extract_rpgmaker_mv_event_graphs\"]\n",
            root.join("state"),
            root
        ))
        .unwrap()
    }

    #[test]
    fn validation_tool_run_emits_scene_shaped_document() {
        let root = scratch("mv");
        let data = root.join("www").join("data");
        std::fs::create_dir_all(&data).unwrap();
        let mut system_file = std::fs::File::create(data.join("System.json")).unwrap();
        system_file
            .write_all(b"{\"gameTitle\": \"Fixture Quest\", \"switches\": [null, \"Met Ada\"], \"variables\": [null, \"Gold\"]}")
            .unwrap();
        std::fs::write(
            data.join("MapInfos.json"),
            serde_json::to_vec(&json!([null, {"id": 1, "name": "Town"}])).unwrap(),
        )
        .unwrap();
        let map = json!({
            "events": [null, {
                "id": 1,
                "name": "Ada",
                "pages": [{
                    "conditions": {"switch1Valid": true, "switch1Id": 1},
                    "trigger": 0,
                    "list": fixture_list(),
                }]
            }]
        });
        std::fs::write(data.join("Map001.json"), serde_json::to_vec(&map).unwrap()).unwrap();
        let common = json!([null, {"id": 1, "name": "Greet", "trigger": 0, "switchId": 1, "list": [
            {"code": 101, "indent": 0, "parameters": ["", 0, 0, 2]},
            {"code": 401, "indent": 0, "parameters": ["Hi."]},
            {"code": 0, "indent": 0, "parameters": []}
        ]}]);
        std::fs::write(
            data.join("CommonEvents.json"),
            serde_json::to_vec(&common).unwrap(),
        )
        .unwrap();
        let out = root.join("out");
        let value = extract_rpgmaker_mv_event_graphs(
            &Registry::new(),
            &config(&root),
            &json!({"output_dir": out.display().to_string(), "target": root.display().to_string()}),
        )
        .expect("extract");
        let facts = &value["findings"][0]["facts"];
        assert_eq!(facts["title"], "Fixture Quest");
        assert!(facts["mapped_percent"].as_f64().unwrap() > 90.0);
        let document: Value =
            serde_json::from_slice(&std::fs::read(out.join("event-graphs.json")).unwrap()).unwrap();
        assert_eq!(document["format"], "torogao-scene/1");
        assert_eq!(document["name"], "Fixture Quest");
        assert_eq!(document["state_schema"]["switches"][0]["name"], "Met Ada");
        assert_eq!(document["state_schema"]["switches"][0]["referenced"], true);
        // Round-trip over the emitted graphs.
        let graphs = document["event_graphs"].as_array().unwrap();
        assert_eq!(graphs.len(), 2);
        let map_graph = graphs
            .iter()
            .find(|graph| graph["kind"] == "map_event_page")
            .unwrap();
        assert_eq!(
            flatten_nodes(map_graph["nodes"].as_array().unwrap()),
            fixture_list()
        );
    }
}
