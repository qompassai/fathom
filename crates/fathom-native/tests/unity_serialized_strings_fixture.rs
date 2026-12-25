//! End-to-end gate for `extract_unity_serialized_strings`
//! over synthetic SerializedFiles (format 22, type trees
//! disabled — the shipped-build shape) carrying GameObject
//! and TextMesh objects in the fixed layouts the rung
//! decodes. The layouts and the spot values mirror the
//! Maji_Iki data lane's in-lane parser proof (validated
//! byte-for-byte against the level0 object table of the
//! title's real SerializedFiles); every byte here is
//! synthetic. The gate asserts the decoded names/texts,
//! per-file and total counts, and that a payload which
//! does not fit the fixed layout is named as a decode
//! anomaly — counted, never dropped, never invented.

use std::fs;
use std::path::PathBuf;

use fathom_core::config::Config;
use fathom_core::registry::Registry;
use serde_json::{Value, json};

fn aligned_string(out: &mut Vec<u8>, text: &str) {
    out.extend_from_slice(&(text.len() as i32).to_le_bytes());
    out.extend_from_slice(text.as_bytes());
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn pptr(out: &mut Vec<u8>, file_id: i32, path_id: i64) {
    out.extend_from_slice(&file_id.to_le_bytes());
    out.extend_from_slice(&path_id.to_le_bytes());
}

fn game_object_payload(components: &[(i32, i64)], layer: i32, name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(components.len() as i32).to_le_bytes());
    for (file_id, path_id) in components {
        pptr(&mut out, *file_id, *path_id);
    }
    out.extend_from_slice(&layer.to_le_bytes());
    aligned_string(&mut out, name);
    out
}

fn text_mesh_payload(game_object: i64, text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    pptr(&mut out, 0, game_object);
    aligned_string(&mut out, text);
    out
}

/// One SerializedFile (format 22, type trees disabled)
/// holding GameObject (class 1) and TextMesh (class 102)
/// objects, in the layout the in-module census builders
/// use. Objects are (path_id, class_id, payload).
fn build_serialized_file(objects: &[(i64, i32, Vec<u8>)]) -> Vec<u8> {
    let mut meta: Vec<u8> = Vec::new();
    meta.extend_from_slice(b"6000.2.8f1\0");
    meta.extend_from_slice(&0_u32.to_le_bytes());
    meta.push(0); // type trees disabled
    meta.extend_from_slice(&3_u32.to_le_bytes());
    for (index, class_id) in [1_i32, 102, 28].into_iter().enumerate() {
        meta.extend_from_slice(&class_id.to_le_bytes());
        meta.push(0);
        meta.extend_from_slice(&(index as i16).to_le_bytes());
        meta.extend_from_slice(&[0x52; 16]);
    }
    meta.extend_from_slice(&(objects.len() as u32).to_le_bytes());
    let mut start: u64 = 0;
    for (path_id, class_id, payload) in objects {
        while !meta.len().is_multiple_of(4) {
            meta.push(0);
        }
        meta.extend_from_slice(&path_id.to_le_bytes());
        meta.extend_from_slice(&start.to_le_bytes());
        meta.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        meta.extend_from_slice(
            &(match *class_id {
                1 => 0_i32,
                102 => 1,
                _ => 2,
            })
            .to_le_bytes(),
        );
        start += payload.len() as u64;
    }
    meta.extend_from_slice(&0_i32.to_le_bytes()); // script types: none
    meta.extend_from_slice(&0_i32.to_le_bytes()); // externals: none
    let data_offset = 48 + meta.len() as u64;
    let file_size = data_offset + start;
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(&(meta.len() as u32).to_be_bytes());
    out.extend_from_slice(&(file_size as u32).to_be_bytes());
    out.extend_from_slice(&22_u32.to_be_bytes());
    out.extend_from_slice(&(data_offset as u32).to_be_bytes());
    out.push(0);
    out.extend_from_slice(&[0; 3]);
    out.extend_from_slice(&(meta.len() as u32).to_be_bytes());
    out.extend_from_slice(&file_size.to_be_bytes());
    out.extend_from_slice(&data_offset.to_be_bytes());
    out.extend_from_slice(&0_i64.to_be_bytes());
    out.extend_from_slice(&meta);
    for (_, _, payload) in objects {
        out.extend_from_slice(payload);
    }
    out
}

fn fixture_dir(test_name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "fathom-native-test-{}-unity-strings-fixture-{test_name}",
        std::process::id()
    ));
    let data_dir = root.join("SFData_Data");
    fs::create_dir_all(&data_dir).unwrap();
    // level0: two GameObjects, one TextMesh, one corrupt
    // TextMesh (declared string length runs past the
    // payload), one object of an unrelated class.
    let level0 = build_serialized_file(&[
        (
            574,
            1,
            game_object_payload(&[(0, 9001), (0, 9002)], 0, "MenuTouch3(挿入用)"),
        ),
        (100, 1, game_object_payload(&[], 5, "Root")),
        (7177, 102, text_mesh_payload(574, "ソフィア魔法学園")),
        (7178, 102, {
            let mut out = Vec::new();
            pptr(&mut out, 0, 574);
            out.extend_from_slice(&9999_i32.to_le_bytes());
            out.extend_from_slice(b"short");
            out
        }),
        (300, 28, vec![0; 16]),
    ]);
    fs::write(data_dir.join("level0"), level0).unwrap();
    // sharedassets0.assets: one of each class.
    let shared = build_serialized_file(&[
        (41, 1, game_object_payload(&[(0, 9003)], 0, "SharedRoot")),
        (42, 102, text_mesh_payload(41, "SharedLabel")),
    ]);
    fs::write(data_dir.join("sharedassets0.assets"), shared).unwrap();
    root
}

fn run_extract(target: &std::path::Path) -> Value {
    let root = target
        .ancestors()
        .find(|path| path.join("SFData_Data").is_dir())
        .unwrap()
        .to_path_buf();
    let config = Config::from_toml_str(&format!(
        "state_dir = {:?}\ntarget_roots = [{:?}]\n",
        root.join("state"),
        root,
    ))
    .unwrap();
    let value = fathom_native::unity::extract_unity_serialized_strings(
        &Registry::new(),
        &config,
        &json!({"target": target.display().to_string()}),
    )
    .unwrap();
    value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["kind"] == "unity_serialized_strings")
        .map(|finding| finding["facts"].clone())
        .unwrap()
}

#[test]
fn validation_extract_decodes_game_object_names_and_text_mesh_texts() {
    let root = fixture_dir("decodes-strings");
    let data_dir = root.join("SFData_Data");
    let facts = run_extract(&data_dir);
    assert_eq!(facts["total_game_object_names"], 3);
    assert_eq!(facts["total_text_mesh_texts"], 2);
    assert_eq!(facts["total_strings"], 5);
    assert_eq!(facts["decode_anomaly_count"], 1);
    let rows = facts["strings"].as_array().unwrap();
    assert_eq!(rows.len(), 5);
    let by_key = |file: &str, path_id: i64| {
        rows.iter()
            .find(|row| row["file"] == file && row["path_id"] == path_id)
            .unwrap_or_else(|| panic!("no row for {file}:{path_id}"))
    };
    let menu = by_key("level0", 574);
    assert_eq!(menu["class"], "GameObject");
    assert_eq!(menu["field"], "m_Name");
    assert_eq!(menu["text"], "MenuTouch3(挿入用)");
    let label = by_key("level0", 7177);
    assert_eq!(label["class"], "TextMesh");
    assert_eq!(label["field"], "m_Text");
    assert_eq!(label["text"], "ソフィア魔法学園");
    assert_eq!(by_key("sharedassets0.assets", 41)["text"], "SharedRoot");
    assert_eq!(by_key("sharedassets0.assets", 42)["text"], "SharedLabel");
    // The corrupt TextMesh is named as an anomaly, and the
    // unrelated-class object produced no row.
    let anomalies = facts["decode_anomalies"].as_array().unwrap();
    assert_eq!(anomalies.len(), 1);
    assert!(anomalies[0].as_str().unwrap().contains("7178"));
    assert!(rows.iter().all(|row| row["path_id"] != 300));
    let files = facts["files"].as_array().unwrap();
    assert_eq!(files.len(), 2);
    let level0 = files.iter().find(|f| f["file"] == "level0").unwrap();
    assert_eq!(level0["unity_version"], "6000.2.8f1");
    assert_eq!(level0["object_count"], 5);
    assert_eq!(level0["game_object_names"], 2);
    assert_eq!(level0["text_mesh_texts"], 1);
    fs::remove_dir_all(&root).ok();
}

#[test]
fn validation_extract_accepts_a_single_file_target() {
    let root = fixture_dir("single-file");
    let file = root.join("SFData_Data").join("level0");
    let facts = run_extract(&file);
    assert_eq!(facts["total_game_object_names"], 2);
    assert_eq!(facts["total_text_mesh_texts"], 1);
    assert_eq!(facts["files"].as_array().unwrap().len(), 1);
    fs::remove_dir_all(&root).ok();
}
