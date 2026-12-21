//! Gate for the class-filtered value retention of
//! `expand_unity_monobehaviours` (the R1 cure: the run-wide
//! 4,096 value-sample cap dropped 12,841 of 17,433
//! PlayMakerFSM payloads on Succubus Successor because the
//! cap is a prefix in decode order across every class in the
//! file). The corpus here is synthetic and bulk: one
//! SerializedFile holding 5,000 WidgetConfig behaviours
//! followed by 3,000 EnemyConfig behaviours, so the
//! unfiltered run's prefix cap retains only widgets, and a
//! filtered run must still retain every enemy. Fixture DLLs
//! are shared with `unity_expand_fixture.rs`; all values are
//! synthetic.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use fathom_core::config::Config;
use fathom_core::registry::Registry;
use serde_json::{Value, json};

const WIDGETS: usize = 5_000;
const ENEMIES: usize = 3_000;
const RETAINED_MAX: usize = 4_096;

fn fixture_dll(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/unity_expand")
        .join(name);
    fs::read(&path).unwrap_or_else(|error| panic!("fixture {} unreadable: {error}", path.display()))
}

fn aligned_string(out: &mut Vec<u8>, text: &str) {
    out.extend_from_slice(&(text.len() as i32).to_le_bytes());
    out.extend_from_slice(text.as_bytes());
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

fn mono_script_payload(class: &str, namespace: &str, assembly: &str) -> Vec<u8> {
    let mut out = Vec::new();
    aligned_string(&mut out, class);
    out.extend_from_slice(&0_i32.to_le_bytes());
    out.extend_from_slice(&[0; 16]);
    aligned_string(&mut out, class);
    aligned_string(&mut out, namespace);
    aligned_string(&mut out, assembly);
    out.push(0);
    out
}

fn behaviour_payload(script_path: i64, fields: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0_i32.to_le_bytes());
    out.extend_from_slice(&4242_i64.to_le_bytes());
    out.push(1);
    out.extend_from_slice(&[0; 3]);
    out.extend_from_slice(&0_i32.to_le_bytes());
    out.extend_from_slice(&script_path.to_le_bytes());
    aligned_string(&mut out, "");
    out.extend_from_slice(fields);
    out
}

fn field_string(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    aligned_string(&mut out, text);
    out
}

fn field_string_array(items: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(items.len() as i32).to_le_bytes());
    for item in items {
        aligned_string(&mut out, item);
    }
    out
}

fn widget_fields() -> Vec<u8> {
    let mut fields = Vec::new();
    fields.extend_from_slice(&10_i32.to_le_bytes());
    fields.extend_from_slice(&5_i32.to_le_bytes());
    fields.extend_from_slice(&field_string("Starter"));
    fields.extend_from_slice(&field_string_array(&["A", "B"]));
    fields.extend_from_slice(&1.5_f32.to_le_bytes());
    fields.extend_from_slice(&1_i32.to_le_bytes());
    fields.extend_from_slice(&0_i32.to_le_bytes());
    fields.extend_from_slice(&777_i64.to_le_bytes());
    fields
}

fn enemy_fields(level: i32) -> Vec<u8> {
    let mut fields = Vec::new();
    fields.extend_from_slice(&level.to_le_bytes());
    fields.extend_from_slice(&100_i32.to_le_bytes());
    fields.extend_from_slice(&field_string("bg/bulk"));
    fields
}

/// One SerializedFile (format 22, type trees disabled) in
/// the fixture layout: the two MonoScripts, then every
/// widget behaviour, then every enemy behaviour — decode
/// order puts the whole widget population ahead of the
/// first enemy, so the run-wide prefix cap starves the
/// enemy class entirely.
fn build_bulk_serialized_file(widgets: usize, enemies: usize) -> Vec<u8> {
    let mut objects: Vec<(i64, i64, Vec<u8>)> = Vec::new();
    objects.push((
        1001,
        115,
        mono_script_payload("WidgetConfig", "Game.Config", "Game.Core"),
    ));
    objects.push((
        1002,
        115,
        mono_script_payload("EnemyConfig", "Game.Config", "Game.Core"),
    ));
    let fields = widget_fields();
    for index in 0..widgets {
        objects.push((10_000 + index as i64, 114, behaviour_payload(1001, &fields)));
    }
    for index in 0..enemies {
        objects.push((
            20_000 + index as i64,
            114,
            behaviour_payload(1002, &enemy_fields(index as i32)),
        ));
    }
    let mut meta: Vec<u8> = Vec::new();
    meta.extend_from_slice(b"6000.3.12f1\0");
    meta.extend_from_slice(&0_u32.to_le_bytes());
    meta.push(0); // type trees disabled
    meta.extend_from_slice(&2_u32.to_le_bytes());
    for (index, class_id) in [114_i32, 115].into_iter().enumerate() {
        meta.extend_from_slice(&class_id.to_le_bytes());
        meta.push(0);
        meta.extend_from_slice(&(index as i16).to_le_bytes());
        if class_id == 114 {
            meta.extend_from_slice(&[0x51; 16]);
        }
        meta.extend_from_slice(&[0x52; 16]);
    }
    meta.extend_from_slice(&(objects.len() as u32).to_le_bytes());
    let mut start: u64 = 0;
    for (path_id, class_id, payload) in &objects {
        while !meta.len().is_multiple_of(4) {
            meta.push(0);
        }
        meta.extend_from_slice(&path_id.to_le_bytes());
        meta.extend_from_slice(&(start as u32).to_le_bytes());
        meta.extend_from_slice(&0_u32.to_le_bytes());
        start += payload.len() as u64;
        meta.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        meta.extend_from_slice(&(if *class_id == 115 { 1_i32 } else { 0 }).to_le_bytes());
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
    for (_, _, payload) in &objects {
        out.extend_from_slice(payload);
    }
    out
}

fn run_bulk(test_name: &str, extra: Value) -> Value {
    run_bulk_sized(test_name, WIDGETS, ENEMIES, extra)
}

fn run_bulk_sized(test_name: &str, widgets: usize, enemies: usize, extra: Value) -> Value {
    let root = std::env::temp_dir().join(format!(
        "fathom-native-test-{}-unity-expand-value-filter-{test_name}",
        std::process::id()
    ));
    let data_dir = root.join("F6Data_Data");
    let managed = data_dir.join("Managed");
    fs::create_dir_all(&managed).unwrap();
    fs::write(
        managed.join("UnityEngine.CoreModule.dll"),
        fixture_dll("UnityEngine.CoreModule.dll"),
    )
    .unwrap();
    fs::write(managed.join("Game.Core.dll"), fixture_dll("Game.Core.dll")).unwrap();
    fs::write(
        data_dir.join("globalgamemanagers.assets"),
        build_bulk_serialized_file(widgets, enemies),
    )
    .unwrap();
    let config = Config::from_toml_str(&format!(
        "state_dir = {:?}\ntarget_roots = [{:?}]\n",
        root.join("state"),
        root,
    ))
    .unwrap();
    let mut args = json!({"target": data_dir.display().to_string()});
    if let (Some(args_map), Some(extra_map)) = (args.as_object_mut(), extra.as_object()) {
        for (key, value) in extra_map {
            args_map.insert(key.clone(), value.clone());
        }
    }
    let value =
        fathom_native::unity_expand::expand_unity_monobehaviours(&Registry::new(), &config, &args)
            .unwrap();
    fs::remove_dir_all(&root).ok();
    value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["kind"] == "unity_monobehaviour_expansion")
        .map(|finding| finding["facts"].clone())
        .unwrap()
}

fn samples(facts: &Value) -> &Vec<Value> {
    facts["value_samples"].as_array().unwrap()
}

/// The unfiltered run keeps its historical shape — a
/// decode-order prefix up to the run-wide cap — and the
/// values it did not retain are now counted, not silent.
#[test]
fn validation_unfiltered_prefix_kept_and_omission_counted() {
    let facts = run_bulk("unfiltered", json!({}));
    assert_eq!(facts["decoded"], (WIDGETS + ENEMIES) as u64);
    assert_eq!(facts["refused"], 0);
    let retained = samples(&facts);
    assert_eq!(retained.len(), RETAINED_MAX);
    assert!(
        retained
            .iter()
            .all(|sample| sample["path_id"].as_i64().unwrap() < 20_000),
        "unfiltered prefix must be all widgets"
    );
    assert_eq!(
        facts["value_samples_omitted"],
        (WIDGETS + ENEMIES - RETAINED_MAX) as u64
    );
}

/// A filtered run retains every payload of the named class
/// even though the class sits entirely past the run-wide
/// prefix cap.
#[test]
fn validation_filtered_class_fully_retained_past_run_cap() {
    let facts = run_bulk(
        "filtered-enemy",
        json!({"value_sample_classes": ["EnemyConfig"]}),
    );
    assert_eq!(facts["decoded"], (WIDGETS + ENEMIES) as u64);
    let retained = samples(&facts);
    assert_eq!(retained.len(), ENEMIES);
    let levels: BTreeSet<i64> = retained
        .iter()
        .map(|sample| sample["values"]["Level"].as_i64().unwrap())
        .collect();
    assert_eq!(levels.len(), ENEMIES);
    assert_eq!(*levels.first().unwrap(), 0);
    assert_eq!(*levels.last().unwrap(), (ENEMIES - 1) as i64);
    assert!(
        retained
            .iter()
            .all(|sample| { sample["class"].as_str().unwrap().ends_with(".EnemyConfig") })
    );
    assert_eq!(facts["value_samples_omitted"], 0);
    let by_class = &facts["value_samples_by_class"];
    let enemy_key = by_class
        .as_object()
        .unwrap()
        .keys()
        .find(|key| key.ends_with(".EnemyConfig"))
        .unwrap()
        .clone();
    assert_eq!(by_class[&enemy_key]["decoded"], ENEMIES as u64);
    assert_eq!(by_class[&enemy_key]["retained"], ENEMIES as u64);
    assert_eq!(by_class[&enemy_key]["omitted"], 0);
    assert_eq!(by_class[&enemy_key]["truncated"], false);
    assert_eq!(
        facts["value_samples_filter_unmatched"],
        json!([]),
        "a matched selector must not be reported unmatched"
    );
}

/// A selector naming no class in the holding retains
/// nothing, decodes everything, and is reported unmatched
/// by name — never an error, never an everything-match.
#[test]
fn adversarial_unknown_class_reports_unmatched_and_retains_nothing() {
    let facts = run_bulk(
        "filtered-unknown",
        json!({"value_sample_classes": ["NoSuchClass"]}),
    );
    assert_eq!(facts["decoded"], (WIDGETS + ENEMIES) as u64);
    assert_eq!(samples(&facts).len(), 0);
    assert_eq!(facts["value_samples_omitted"], 0);
    assert_eq!(
        facts["value_samples_filter_unmatched"],
        json!(["NoSuchClass"])
    );
}

/// A named class larger than the per-class cap is retained
/// up to the cap and the excess is reported per class as a
/// named truncation — never silently dropped.
#[test]
fn adversarial_filtered_class_past_per_class_cap_reports_truncation() {
    let facts = run_bulk(
        "filtered-widget",
        json!({"value_sample_classes": ["WidgetConfig"]}),
    );
    assert_eq!(samples(&facts).len(), RETAINED_MAX);
    assert_eq!(
        facts["value_samples_omitted"],
        (WIDGETS - RETAINED_MAX) as u64
    );
    let by_class = &facts["value_samples_by_class"];
    let widget_key = by_class
        .as_object()
        .unwrap()
        .keys()
        .find(|key| key.ends_with(".WidgetConfig"))
        .unwrap()
        .clone();
    assert_eq!(by_class[&widget_key]["decoded"], WIDGETS as u64);
    assert_eq!(by_class[&widget_key]["retained"], RETAINED_MAX as u64);
    assert_eq!(
        by_class[&widget_key]["omitted"],
        (WIDGETS - RETAINED_MAX) as u64
    );
    assert_eq!(by_class[&widget_key]["truncated"], true);
}

/// A malformed filter is refused by name before any work:
/// an empty selector list is a caller error, not a silent
/// fall-back to the unfiltered run.
#[test]
fn adversarial_empty_filter_refused_by_name() {
    let root = std::env::temp_dir().join(format!(
        "fathom-native-test-{}-unity-expand-value-filter-empty",
        std::process::id()
    ));
    let data_dir = root.join("F6Data_Data");
    fs::create_dir_all(data_dir.join("Managed")).unwrap();
    let config = Config::from_toml_str(&format!(
        "state_dir = {:?}\ntarget_roots = [{:?}]\n",
        root.join("state"),
        root,
    ))
    .unwrap();
    let error = fathom_native::unity_expand::expand_unity_monobehaviours(
        &Registry::new(),
        &config,
        &json!({"target": data_dir.display().to_string(), "value_sample_classes": []}),
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("value_sample_classes"),
        "refusal must name the argument: {error}"
    );
    fs::remove_dir_all(&root).ok();
}

/// A caller-set per-class limit recovers a class larger
/// than the default cap in full: the class that truncates
/// at the default cap retains everything when the limit
/// covers it, and the record carries the applied limit.
#[test]
fn validation_caller_limit_recovers_class_past_default_cap() {
    let widgets = RETAINED_MAX + 404;
    let facts = run_bulk_sized(
        "limit-recovers",
        widgets,
        0,
        json!({"value_sample_classes": ["WidgetConfig"], "value_sample_class_limit": widgets}),
    );
    assert_eq!(samples(&facts).len(), widgets);
    assert_eq!(facts["value_samples_omitted"], 0);
    assert_eq!(facts["value_samples_class_limit"], widgets as u64);
    let by_class = &facts["value_samples_by_class"];
    let widget_key = by_class
        .as_object()
        .unwrap()
        .keys()
        .find(|key| key.ends_with(".WidgetConfig"))
        .unwrap()
        .clone();
    assert_eq!(by_class[&widget_key]["decoded"], widgets as u64);
    assert_eq!(by_class[&widget_key]["retained"], widgets as u64);
    assert_eq!(by_class[&widget_key]["omitted"], 0);
    assert_eq!(by_class[&widget_key]["truncated"], false);
}

/// The limit is refused by name when it cannot mean
/// anything: without a filter (it would be silently
/// ignored), at zero, past the named ceiling, or as a
/// non-integer — never clamped into a different bound
/// than the caller asked for.
#[test]
fn adversarial_class_limit_refusals_are_named() {
    for (case, extra, named) in [
        (
            "no-filter",
            json!({"value_sample_class_limit": 8192}),
            "value_sample_class_limit",
        ),
        (
            "zero",
            json!({"value_sample_classes": ["WidgetConfig"], "value_sample_class_limit": 0}),
            "value_sample_class_limit",
        ),
        (
            "past-ceiling",
            json!({"value_sample_classes": ["WidgetConfig"], "value_sample_class_limit": 65_537}),
            "value_sample_class_limit",
        ),
        (
            "not-integer",
            json!({"value_sample_classes": ["WidgetConfig"], "value_sample_class_limit": "4500"}),
            "value_sample_class_limit",
        ),
        (
            "bytes-no-filter",
            json!({"value_sample_class_bytes_limit": 1_048_576}),
            "value_sample_class_bytes_limit",
        ),
        (
            "bytes-zero",
            json!({"value_sample_classes": ["WidgetConfig"], "value_sample_class_bytes_limit": 0}),
            "value_sample_class_bytes_limit",
        ),
        (
            "bytes-past-ceiling",
            json!({"value_sample_classes": ["WidgetConfig"], "value_sample_class_bytes_limit": 268_435_457}),
            "value_sample_class_bytes_limit",
        ),
    ] {
        let root = std::env::temp_dir().join(format!(
            "fathom-native-test-{}-unity-expand-value-filter-limit-{case}",
            std::process::id()
        ));
        let data_dir = root.join("F6Data_Data");
        fs::create_dir_all(data_dir.join("Managed")).unwrap();
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let mut args = json!({"target": data_dir.display().to_string()});
        if let (Some(args_map), Some(extra_map)) = (args.as_object_mut(), extra.as_object()) {
            for (key, value) in extra_map {
                args_map.insert(key.clone(), value.clone());
            }
        }
        let error = fathom_native::unity_expand::expand_unity_monobehaviours(
            &Registry::new(),
            &config,
            &args,
        )
        .unwrap_err();
        assert!(
            error.to_string().contains(named),
            "case {case}: refusal must name the argument: {error}"
        );
        fs::remove_dir_all(&root).ok();
    }
}

/// The per-class byte budget is a real bound, and a
/// caller-set one replaces it exactly: with a small
/// bytes limit the class stops retaining early and the
/// excess is reported as a truncation with exact counts;
/// the record carries the applied budget.
#[test]
fn validation_caller_bytes_limit_bounds_and_is_reported() {
    let facts = run_bulk_sized(
        "bytes-limit",
        300,
        0,
        json!({"value_sample_classes": ["WidgetConfig"], "value_sample_class_bytes_limit": 10_000}),
    );
    assert_eq!(facts["value_samples_class_bytes_limit"], 10_000);
    let by_class = &facts["value_samples_by_class"];
    let widget_key = by_class
        .as_object()
        .unwrap()
        .keys()
        .find(|key| key.ends_with(".WidgetConfig"))
        .unwrap()
        .clone();
    let widget = &by_class[&widget_key];
    assert_eq!(widget["decoded"], 300);
    assert!(
        widget["retained"].as_u64().unwrap() < 300,
        "byte budget must stop retention early: {widget}"
    );
    assert_eq!(
        widget["retained"].as_u64().unwrap() + widget["omitted"].as_u64().unwrap(),
        300,
        "retained + omitted must reconcile with decoded: {widget}"
    );
    assert_eq!(widget["truncated"], true);
    assert_eq!(
        samples(&facts).len() as u64,
        widget["retained"].as_u64().unwrap()
    );
}
