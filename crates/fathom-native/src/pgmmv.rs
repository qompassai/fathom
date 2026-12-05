//! Pixel Game Maker MV (AGTK) project census.
//!
//! A PGMMV title ships its entire game definition as one
//! plain JSON document, `data/project.json`: folder-nested
//! lists of scenes, objects, animations, and texts, where
//! behaviour is a graph of actions joined by links and each
//! action carries a command list whose entries are objects
//! with one payload key naming the command (plus an optional
//! `children` list for nested commands). This census expands
//! the folder trees to leaves and reports the structural
//! facts: leaf counts per list, placed scene parts, action
//! and link totals, the command vocabulary with counts, the
//! link-condition vocabulary with counts, the registered
//! plugin files, and the player object id. Nothing is
//! executed and no referenced asset is opened.
//!
//! Fail-closed by name: a non-JSON payload, a JSON root that
//! is not an object, or a document missing any of the three
//! identity lists (sceneList / objectList / animationList)
//! is a refusal, never an empty success.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read as IoRead;
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::ARCHIVE_TARGET_BYTES_MAX;
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, FathomError>;

/// Read bound for one project document (the census loads it whole).
const PGMMV_PROJECT_BYTES_MAX: u64 = 1_073_741_824;

fn mismatch(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

/// Expand a folder-nested list to its leaf entries: an entry
/// with `folder: true` and a `children` array contributes its
/// children, recursively; every other entry is a leaf.
fn leaves(list: &Value) -> Vec<&Value> {
    let mut out = Vec::new();
    if let Some(items) = list.as_array() {
        for item in items {
            if item.get("folder").and_then(Value::as_bool) == Some(true)
                && let Some(children) = item.get("children")
            {
                out.extend(leaves(children));
                continue;
            }
            out.push(item);
        }
    }
    out
}

fn count_commands(cmds: &Value, vocab: &mut BTreeMap<String, u64>, total: &mut u64) {
    if let Some(items) = cmds.as_array() {
        for cmd in items {
            if let Some(obj) = cmd.as_object() {
                for (key, _) in obj {
                    if key != "children" {
                        *vocab.entry(key.clone()).or_insert(0) += 1;
                        *total += 1;
                    }
                }
                if let Some(children) = obj.get("children") {
                    count_commands(children, vocab, total);
                }
            }
        }
    }
}

/// The census core: project JSON bytes in, structural facts out.
fn pgmmv_project_facts(bytes: &[u8]) -> Result<Value> {
    let doc: Value = serde_json::from_slice(bytes)
        .map_err(|error| mismatch(format!("not a JSON document: {error}")))?;
    let root = doc
        .as_object()
        .ok_or_else(|| mismatch("project root is not a JSON object".to_string()))?;
    for key in ["sceneList", "objectList", "animationList"] {
        if !root.get(key).is_some_and(Value::is_array) {
            return Err(mismatch(format!(
                "not a PGMMV project: identity list {key} missing or not an array"
            )));
        }
    }
    let scenes = leaves(&doc["sceneList"]);
    let objects = leaves(&doc["objectList"]);
    let animations = leaves(&doc["animationList"]);
    let texts = root.get("textList").map(leaves).unwrap_or_default();

    let mut scene_parts: u64 = 0;
    for scene in &scenes {
        scene_parts += scene
            .get("partList")
            .and_then(Value::as_array)
            .map_or(0, |parts| parts.len() as u64);
    }

    let mut actions: u64 = 0;
    let mut links: u64 = 0;
    let mut commands: u64 = 0;
    let mut command_vocab: BTreeMap<String, u64> = BTreeMap::new();
    let mut condition_vocab: BTreeMap<String, u64> = BTreeMap::new();

    for object in &objects {
        if let Some(items) = object.get("actionList").and_then(Value::as_array) {
            actions += items.len() as u64;
            for action in items {
                if let Some(cmds) = action.get("objCommandList") {
                    count_commands(cmds, &mut command_vocab, &mut commands);
                }
            }
        }
        if let Some(items) = object
            .get("commonActionSettingList")
            .and_then(Value::as_array)
        {
            for entry in items {
                if let Some(cmds) = entry.get("objCommandList") {
                    count_commands(cmds, &mut command_vocab, &mut commands);
                }
            }
        }
        if let Some(link_list) = object.get("actionLinkList").and_then(Value::as_array) {
            links += link_list.len() as u64;
            for link in link_list {
                if let Some(cond) = link.get("linkCondition").and_then(Value::as_object) {
                    for key in cond.keys() {
                        *condition_vocab.entry(key.clone()).or_insert(0) += 1;
                    }
                }
            }
        }
    }
    for scene in &scenes {
        if let Some(parts) = scene.get("partList").and_then(Value::as_array) {
            for part in parts {
                if let Some(items) = part.get("actionList").and_then(Value::as_array) {
                    actions += items.len() as u64;
                    for action in items {
                        if let Some(cmds) = action.get("objCommandList") {
                            count_commands(cmds, &mut command_vocab, &mut commands);
                        }
                    }
                }
                if let Some(link_list) = part.get("actionLinkList").and_then(Value::as_array) {
                    links += link_list.len() as u64;
                    for link in link_list {
                        if let Some(cond) = link.get("linkCondition").and_then(Value::as_object) {
                            for key in cond.keys() {
                                *condition_vocab.entry(key.clone()).or_insert(0) += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    // Plugin registrations. The shipped player document carries
    // them in the top-level, folder-nested pluginList, each leaf
    // naming its file under filename; the editor-side document
    // nests a flat list under file.pluginList with fileName.
    // Read the shipped shape first, the editor shape as fallback.
    let mut plugin_names: Vec<String> = Vec::new();
    if let Some(plugins) = root.get("pluginList") {
        for plugin in leaves(plugins) {
            if let Some(name) = plugin
                .get("filename")
                .or_else(|| plugin.get("fileName"))
                .and_then(Value::as_str)
            {
                plugin_names.push(name.to_string());
            }
        }
    }
    if plugin_names.is_empty()
        && let Some(plugins) = root
            .get("file")
            .and_then(|file| file.get("pluginList"))
            .and_then(Value::as_array)
    {
        for plugin in plugins {
            if let Some(name) = plugin
                .get("fileName")
                .or_else(|| plugin.get("filename"))
                .and_then(Value::as_str)
            {
                plugin_names.push(name.to_string());
            }
        }
    }
    // Player object id. The shipped document carries per-player
    // object id lists in playerCharacter (player 1 first); the
    // editor-side document uses playerObjectList entries.
    let player_object_id = root
        .get("playerCharacter")
        .and_then(Value::as_array)
        .and_then(|players| players.first())
        .and_then(Value::as_array)
        .and_then(|ids| ids.first())
        .cloned()
        .or_else(|| {
            root.get("playerObjectList")
                .and_then(Value::as_array)
                .and_then(|list| list.first())
                .and_then(|entry| entry.get("objectId"))
                .cloned()
        })
        .unwrap_or(Value::Null);

    Ok(json!({
        "leaf_scenes": scenes.len(),
        "leaf_objects": objects.len(),
        "leaf_animations": animations.len(),
        "leaf_texts": texts.len(),
        "scene_parts": scene_parts,
        "actions": actions,
        "links": links,
        "commands": commands,
        "command_vocabulary": command_vocab,
        "link_condition_vocabulary": condition_vocab,
        "plugin_count": plugin_names.len(),
        "plugins": plugin_names,
        "player_object_id": player_object_id,
    }))
}

pub fn census_pgmmv_project(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, ARCHIVE_TARGET_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let file_len = subject.size_bytes;
    if file_len > PGMMV_PROJECT_BYTES_MAX {
        return Err(FathomError::new(
            ErrorCode::ResourceConstraint,
            "project document exceeds the PGMMV census read bound",
        ));
    }
    let mut evidence = Evidence::new("census_pgmmv_project", "game");
    evidence.subject = Some(subject);
    let mut file =
        File::open(&path).map_err(|error| mismatch(format!("cannot open project: {error}")))?;
    let mut bytes = Vec::with_capacity(file_len as usize);
    file.read_to_end(&mut bytes)
        .map_err(|error| mismatch(format!("cannot read project: {error}")))?;
    let mut facts = pgmmv_project_facts(&bytes)?;
    facts["target_sha256"] = json!(sha256);
    let retained = json!({
        "leaf_objects": facts["leaf_objects"],
        "commands": facts["commands"],
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "pgmmv_project_census", &retained) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    facts["export_digest"] = json!(digest);
    evidence.add_finding(Finding::new("pgmmv_project", Confidence::Observed, facts));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Value {
        json!({
            "sceneList": [
                {"folder": true, "children": [
                    {"name": "S1", "partList": [
                        {"actionList": [{"objCommandList": [{"wait": {}}]}],
                         "actionLinkList": [{"linkCondition": {"waitTime": {}}}]}
                    ]}
                ]},
                {"name": "S2", "partList": []}
            ],
            "objectList": [
                {"folder": true, "children": [
                    {"id": 7, "name": "O1",
                     "actionList": [{"objCommandList": [
                         {"switchVariableChange": {}, "children": [{"soundPlay": {}}]},
                         {"wait": {}}
                     ]}],
                     "actionLinkList": [{"linkCondition": {"hpZero": {}}}],
                     "commonActionSettingList": [{"objCommandList": [{"objectCreate": {}}]}]}
                ]}
            ],
            "animationList": [{"name": "A1"}],
            "textList": [{"name": "T1"}, {"name": "T2"}],
            "file": {"pluginList": [{"fileName": "001.js"}, {"fileName": "002.js"}]},
            "playerObjectList": [{"objectId": 7}]
        })
    }

    #[test]
    fn counts_leaves_commands_and_vocab() {
        let bytes = serde_json::to_vec(&fixture()).unwrap();
        let facts = pgmmv_project_facts(&bytes).unwrap();
        assert_eq!(facts["leaf_scenes"], 2);
        assert_eq!(facts["leaf_objects"], 1);
        assert_eq!(facts["leaf_animations"], 1);
        assert_eq!(facts["leaf_texts"], 2);
        assert_eq!(facts["scene_parts"], 1);
        assert_eq!(facts["actions"], 2);
        assert_eq!(facts["links"], 2);
        // object: switchVariableChange + nested soundPlay + wait = 3, common objectCreate = 1; scene part: wait = 1.
        assert_eq!(facts["commands"], 5);
        assert_eq!(facts["command_vocabulary"]["wait"], 2);
        assert_eq!(facts["command_vocabulary"]["switchVariableChange"], 1);
        assert_eq!(facts["command_vocabulary"]["soundPlay"], 1);
        assert_eq!(facts["command_vocabulary"]["objectCreate"], 1);
        assert_eq!(facts["link_condition_vocabulary"]["waitTime"], 1);
        assert_eq!(facts["link_condition_vocabulary"]["hpZero"], 1);
        assert_eq!(facts["plugin_count"], 2);
        assert_eq!(facts["player_object_id"], 7);
    }

    #[test]
    fn shipped_shape_plugins_and_player() {
        // The shipped player document: top-level folder-nested
        // pluginList with filename leaves, and playerCharacter
        // per-player object id lists.
        let doc = json!({
            "sceneList": [{"name": "S1", "partList": []}],
            "objectList": [{"id": 6, "name": "PLAYER", "actionList": [], "actionLinkList": []}],
            "animationList": [{"name": "A1"}],
            "textList": [],
            "pluginList": [
                {"folder": true, "children": [
                    {"filename": "plugins/004.js"},
                    {"filename": "plugins/010.js"}
                ]},
                {"filename": "plugins/017.JS"}
            ],
            "playerCharacter": [[6], [], [], []]
        });
        let bytes = serde_json::to_vec(&doc).unwrap();
        let facts = pgmmv_project_facts(&bytes).unwrap();
        assert_eq!(facts["plugin_count"], 3);
        assert_eq!(facts["plugins"][0], "plugins/004.js");
        assert_eq!(facts["plugins"][2], "plugins/017.JS");
        assert_eq!(facts["player_object_id"], 6);
    }

    #[test]
    fn refuses_non_json() {
        assert!(pgmmv_project_facts(b"\x89PNG not json").is_err());
    }

    #[test]
    fn refuses_json_without_identity_lists() {
        assert!(pgmmv_project_facts(br#"{"sceneList": []}"#).is_err());
        assert!(pgmmv_project_facts(br#"[1, 2, 3]"#).is_err());
    }
}
