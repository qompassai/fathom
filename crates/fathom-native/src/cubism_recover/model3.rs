//! model3.json synthesis, reference closure (gate G2), and
//! companion schema checks (gate G5).
//!
//! Schema facts are the CubismSpecs `FileFormats/*.json.md`
//! required keys as carried in Azoth's format dossier §2
//! (2026-11-17); the checks are written from that text, the
//! schemas themselves are not vendored. Where a count field's
//! definition is not stated there (userdata3
//! `TotalUserDataSize`), the emitted value's definition is
//! named in the manifest, not presented as verified.

use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

/// One model3 file reference: its role and its path as written.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct Reference {
    pub(super) path: String,
    pub(super) role: &'static str,
}

/// What a synthesized model3.json names.
#[derive(Default)]
pub(super) struct Model3Parts {
    pub(super) display_info: Option<String>,
    pub(super) expressions: Vec<String>,
    pub(super) eye_blink_ids: Vec<String>,
    pub(super) lip_sync_ids: Vec<String>,
    pub(super) moc: String,
    pub(super) motions: Vec<String>,
    pub(super) physics: Option<String>,
    pub(super) pose: Option<String>,
    pub(super) textures: Vec<String>,
    pub(super) user_data: Option<String>,
}

/// The motion group recovered clips are filed under: the
/// original group names do not survive Unity import.
pub(super) const MOTION_GROUP: &str = "Clips";

/// Build a model3.json document (Version 3).
pub(super) fn synthesize(parts: &Model3Parts) -> Value {
    let mut refs = Map::new();
    refs.insert("Moc".to_string(), json!(parts.moc));
    refs.insert("Textures".to_string(), json!(parts.textures));
    if let Some(path) = &parts.physics {
        refs.insert("Physics".to_string(), json!(path));
    }
    if let Some(path) = &parts.display_info {
        refs.insert("DisplayInfo".to_string(), json!(path));
    }
    if let Some(path) = &parts.user_data {
        refs.insert("UserData".to_string(), json!(path));
    }
    if let Some(path) = &parts.pose {
        refs.insert("Pose".to_string(), json!(path));
    }
    if !parts.expressions.is_empty() {
        let entries: Vec<Value> = parts
            .expressions
            .iter()
            .enumerate()
            .map(|(index, path)| json!({"Name": format!("expression_{index:03}"), "File": path}))
            .collect();
        refs.insert("Expressions".to_string(), json!(entries));
    }
    if !parts.motions.is_empty() {
        let entries: Vec<Value> = parts.motions.iter().map(|m| json!({"File": m})).collect();
        refs.insert("Motions".to_string(), json!({ MOTION_GROUP: entries }));
    }
    let mut doc = Map::new();
    doc.insert("Version".to_string(), json!(3));
    doc.insert("FileReferences".to_string(), Value::Object(refs));
    let mut groups = Vec::new();
    if !parts.eye_blink_ids.is_empty() {
        groups.push(json!({"Target": "Parameter", "Name": "EyeBlink", "Ids": parts.eye_blink_ids}));
    }
    if !parts.lip_sync_ids.is_empty() {
        groups.push(json!({"Target": "Parameter", "Name": "LipSync", "Ids": parts.lip_sync_ids}));
    }
    if !groups.is_empty() {
        doc.insert("Groups".to_string(), json!(groups));
    }
    Value::Object(doc)
}

fn push_str(
    out: &mut Vec<Reference>,
    role: &'static str,
    value: Option<&Value>,
) -> Result<(), String> {
    match value {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(path)) => {
            out.push(Reference {
                path: path.clone(),
                role,
            });
            Ok(())
        }
        Some(_) => Err(format!("FileReferences.{role} is not a string")),
    }
}

/// Every file a model3.json references, in document order.
pub(super) fn references(doc: &Value) -> Result<Vec<Reference>, String> {
    let refs = doc
        .get("FileReferences")
        .and_then(Value::as_object)
        .ok_or_else(|| "model3.json has no FileReferences object".to_string())?;
    let mut out = Vec::new();
    push_str(&mut out, "Moc", refs.get("Moc"))?;
    for role in ["Physics", "Pose", "DisplayInfo", "UserData", "MotionSync"] {
        push_str(&mut out, role, refs.get(role))?;
    }
    if let Some(textures) = refs.get("Textures") {
        let list = textures
            .as_array()
            .ok_or_else(|| "FileReferences.Textures is not an array".to_string())?;
        for texture in list {
            push_str(&mut out, "Texture", Some(texture))?;
        }
    }
    if let Some(expressions) = refs.get("Expressions") {
        let list = expressions
            .as_array()
            .ok_or_else(|| "FileReferences.Expressions is not an array".to_string())?;
        for entry in list {
            push_str(&mut out, "Expression", entry.get("File"))?;
        }
    }
    if let Some(motions) = refs.get("Motions") {
        let groups = motions
            .as_object()
            .ok_or_else(|| "FileReferences.Motions is not an object".to_string())?;
        for list in groups.values() {
            let list = list
                .as_array()
                .ok_or_else(|| "a Motions group is not an array".to_string())?;
            for entry in list {
                push_str(&mut out, "Motion", entry.get("File"))?;
                push_str(&mut out, "Sound", entry.get("Sound"))?;
                push_str(&mut out, "MotionSync", entry.get("MotionSync"))?;
            }
        }
    }
    Ok(out)
}

/// Normalize a reference path relative to the model3.json's
/// directory. None when it is absolute, escapes upward, or is
/// empty — a reference that can never be confined.
pub(super) fn normalize(path: &str) -> Option<String> {
    if path.is_empty() || path.starts_with('/') || path.starts_with('\\') || path.contains(':') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for component in path.split(['/', '\\']) {
        match component {
            "" | "." => {}
            ".." => return None,
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

/// Gate G2 (a)+(b) over one model's file set.
pub(super) fn closure(doc: &Value, model3_name: &str, present: &BTreeSet<String>) -> Value {
    let refs = match references(doc) {
        Ok(refs) => refs,
        Err(error) => return json!({"pass": false, "error": error}),
    };
    let mut missing = Vec::new();
    let mut unconfined = Vec::new();
    let mut referenced: BTreeSet<String> = BTreeSet::new();
    let mut duplicates = Vec::new();
    for reference in &refs {
        match normalize(&reference.path) {
            None => unconfined.push(json!({"role": reference.role, "path": reference.path})),
            Some(path) => {
                if !present.contains(&path) {
                    missing.push(json!({"role": reference.role, "path": path}));
                }
                if !referenced.insert(path.clone()) {
                    duplicates.push(path);
                }
            }
        }
    }
    let orphans: Vec<&String> = present
        .iter()
        .filter(|path| path.as_str() != model3_name && !referenced.contains(*path))
        .collect();
    let pass = missing.is_empty() && unconfined.is_empty() && orphans.is_empty();
    json!({
        "duplicates": duplicates,
        "missing": missing,
        "orphans": orphans,
        "pass": pass,
        "references": refs.len(),
        "unconfined": unconfined,
    })
}

fn require<'a>(doc: &'a Value, key: &str, errors: &mut Vec<String>) -> Option<&'a Value> {
    let value = doc.get(key);
    if value.is_none() {
        errors.push(format!("missing required key {key}"));
    }
    value
}

fn require_array<'a>(doc: &'a Value, key: &str, errors: &mut Vec<String>) -> &'a [Value] {
    match require(doc, key, errors) {
        Some(Value::Array(list)) => list,
        Some(_) => {
            errors.push(format!("{key} is not an array"));
            &[]
        }
        None => &[],
    }
}

fn count_matches(meta: Option<&Value>, key: &str, actual: usize, errors: &mut Vec<String>) {
    match meta.and_then(|m| m.get(key)).and_then(Value::as_u64) {
        Some(declared) if declared == actual as u64 => {}
        Some(declared) => errors.push(format!("Meta.{key} declares {declared}, actual {actual}")),
        None => errors.push(format!("Meta.{key} missing or not an integer")),
    }
}

/// Parse one motion3 flat segment array: (segments, points).
pub(super) fn motion3_segment_counts(segments: &[Value]) -> Result<(usize, usize), String> {
    if segments.len() < 2 {
        return Err("segment array shorter than its first point".to_string());
    }
    let mut position = 2usize;
    let mut segment_count = 0usize;
    let mut point_count = 1usize;
    while position < segments.len() {
        let kind = segments[position]
            .as_f64()
            .ok_or_else(|| "segment identifier is not a number".to_string())?;
        let points = match kind as i64 {
            0 | 2 | 3 if kind.fract() == 0.0 => 1,
            1 if kind.fract() == 0.0 => 3,
            _ => return Err(format!("unknown segment identifier {kind}")),
        };
        position += 1 + 2 * points;
        if position > segments.len() {
            return Err("segment runs past the end of the array".to_string());
        }
        segment_count += 1;
        point_count += points;
    }
    Ok((segment_count, point_count))
}

/// Gate G5: schema checks for one companion document. `kind`
/// is the file suffix family (model3, physics3, motion3, cdi3,
/// exp3, userdata3).
pub(super) fn schema_check(kind: &str, doc: &Value) -> Value {
    let mut errors: Vec<String> = Vec::new();
    match kind {
        "model3" => {
            require(doc, "Version", &mut errors);
            if let Some(refs) = require(doc, "FileReferences", &mut errors) {
                if !refs.get("Moc").is_some_and(Value::is_string) {
                    errors.push("FileReferences.Moc missing or not a string".to_string());
                }
                if !refs.get("Textures").is_some_and(Value::is_array) {
                    errors.push("FileReferences.Textures missing or not an array".to_string());
                }
            }
        }
        "physics3" => {
            require(doc, "Version", &mut errors);
            let meta = require(doc, "Meta", &mut errors);
            let settings = require_array(doc, "PhysicsSettings", &mut errors);
            let (mut inputs, mut outputs, mut vertices) = (0usize, 0usize, 0usize);
            for setting in settings {
                for key in ["Id", "Input", "Output", "Vertices", "Normalization"] {
                    if setting.get(key).is_none() {
                        errors.push(format!("a physics setting lacks {key}"));
                    }
                }
                inputs += setting
                    .get("Input")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                outputs += setting
                    .get("Output")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                vertices += setting
                    .get("Vertices")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
            }
            count_matches(meta, "PhysicsSettingCount", settings.len(), &mut errors);
            count_matches(meta, "TotalInputCount", inputs, &mut errors);
            count_matches(meta, "TotalOutputCount", outputs, &mut errors);
            count_matches(meta, "VertexCount", vertices, &mut errors);
            for key in ["EffectiveForces", "PhysicsDictionary"] {
                if meta.and_then(|m| m.get(key)).is_none() {
                    errors.push(format!("Meta.{key} missing"));
                }
            }
        }
        "motion3" => {
            require(doc, "Version", &mut errors);
            let meta = require(doc, "Meta", &mut errors);
            let curves = require_array(doc, "Curves", &mut errors);
            for key in ["Duration", "Fps"] {
                if !meta.and_then(|m| m.get(key)).is_some_and(Value::is_number) {
                    errors.push(format!("Meta.{key} missing or not a number"));
                }
            }
            let (mut segments, mut points) = (0usize, 0usize);
            for curve in curves {
                match curve.get("Target").and_then(Value::as_str) {
                    Some("Model" | "Parameter" | "PartOpacity") => {}
                    other => errors.push(format!("curve Target {other:?} is not in the enum")),
                }
                if !curve.get("Id").is_some_and(Value::is_string) {
                    errors.push("a curve lacks a string Id".to_string());
                }
                match curve.get("Segments").and_then(Value::as_array) {
                    Some(list) => match motion3_segment_counts(list) {
                        Ok((s, p)) => {
                            segments += s;
                            points += p;
                        }
                        Err(error) => errors.push(error),
                    },
                    None => errors.push("a curve lacks a Segments array".to_string()),
                }
            }
            count_matches(meta, "CurveCount", curves.len(), &mut errors);
            count_matches(meta, "TotalSegmentCount", segments, &mut errors);
            count_matches(meta, "TotalPointCount", points, &mut errors);
        }
        "cdi3" => {
            require(doc, "Version", &mut errors);
            for entry in require_array(doc, "Parameters", &mut errors) {
                for key in ["Id", "GroupId", "Name"] {
                    if entry.get(key).is_none() {
                        errors.push(format!("a cdi3 parameter lacks {key}"));
                    }
                }
            }
            require_array(doc, "ParameterGroups", &mut errors);
            for entry in require_array(doc, "Parts", &mut errors) {
                for key in ["Id", "Name"] {
                    if entry.get(key).is_none() {
                        errors.push(format!("a cdi3 part lacks {key}"));
                    }
                }
            }
        }
        "exp3" => {
            if doc.get("Type").and_then(Value::as_str) != Some("Live2D Expression") {
                errors.push("Type is not \"Live2D Expression\"".to_string());
            }
            for key in ["FadeInTime", "FadeOutTime"] {
                if doc
                    .get(key)
                    .is_some_and(|time| !time.as_f64().is_some_and(|n| n >= 0.0))
                {
                    errors.push(format!("invalid {key}"));
                }
            }
            for param in require_array(doc, "Parameters", &mut errors) {
                if !param["Id"].is_string()
                    || !param["Value"].is_number()
                    || param.get("Blend").is_some_and(|blend| {
                        !matches!(blend.as_str(), Some("Add" | "Multiply" | "Overwrite"))
                    })
                {
                    errors.push("invalid expression parameter".to_string());
                }
            }
        }
        "pose3" => {
            if doc["Type"].as_str() != Some("Live2D Pose") {
                errors.push("Type is not Live2D Pose".into());
            }
            if doc.get("FadeInTime").is_some_and(|time| !time.is_number()) {
                errors.push("FadeInTime is not numeric".into());
            }
            for group in require_array(doc, "Groups", &mut errors) {
                if !group.as_array().is_some_and(|parts| {
                    parts.iter().all(|part| {
                        part["Id"].is_string()
                            && part.get("Link").is_none_or(|links| {
                                links
                                    .as_array()
                                    .is_some_and(|ids| ids.iter().all(Value::is_string))
                            })
                    })
                }) {
                    errors.push("invalid pose group".into());
                }
            }
        }
        "userdata3" => {
            require(doc, "Version", &mut errors);
            let meta = require(doc, "Meta", &mut errors);
            let list = require_array(doc, "UserData", &mut errors);
            count_matches(meta, "UserDataCount", list.len(), &mut errors);
            for entry in list {
                for key in ["Target", "Id", "Value"] {
                    if entry.get(key).is_none() {
                        errors.push(format!("a userdata3 entry lacks {key}"));
                    }
                }
            }
        }
        other => errors.push(format!("no schema check for {other}")),
    }
    errors.truncate(32);
    json!({"kind": kind, "pass": errors.is_empty(), "errors": errors})
}

/// The companion family of a file name, by suffix.
pub(super) fn companion_kind(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    [
        ("model3.json", "model3"),
        ("physics3.json", "physics3"),
        ("motion3.json", "motion3"),
        ("cdi3.json", "cdi3"),
        ("exp3.json", "exp3"),
        ("userdata3.json", "userdata3"),
    ]
    .into_iter()
    .find(|(suffix, _)| lower.ends_with(suffix))
    .map(|(_, kind)| kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn present(paths: &[&str]) -> BTreeSet<String> {
        paths.iter().map(|p| (*p).to_string()).collect()
    }

    #[test]
    fn validation_synthesized_model3_closes() {
        let parts = Model3Parts {
            moc: "m.moc3".into(),
            textures: vec!["m.2048/texture_00.png".into()],
            physics: Some("m.physics3.json".into()),
            motions: vec!["motions/idle.motion3.json".into()],
            eye_blink_ids: vec!["ParamEyeLOpen".into()],
            ..Model3Parts::default()
        };
        let doc = synthesize(&parts);
        assert_eq!(schema_check("model3", &doc)["pass"], true);
        let set = present(&[
            "m.model3.json",
            "m.moc3",
            "m.2048/texture_00.png",
            "m.physics3.json",
            "motions/idle.motion3.json",
        ]);
        let gate = closure(&doc, "m.model3.json", &set);
        assert_eq!(gate["pass"], true, "{gate}");
        assert_eq!(gate["references"], 4);
    }

    #[test]
    fn validation_motion3_counts() {
        // first point, linear, bezier, stepped
        let seg: Vec<Value> = [
            0.0, 0.0, 0.0, 1.0, 1.0, 1.0, 1.2, 1.0, 1.5, 1.0, 1.8, 2.0, 2.0, 3.0, 0.0,
        ]
        .iter()
        .map(|v| json!(v))
        .collect();
        assert_eq!(motion3_segment_counts(&seg).unwrap(), (3, 6));
        let doc = json!({"Version": 3,
            "Meta": {"Duration": 3.0, "Fps": 30.0, "CurveCount": 1, "TotalSegmentCount": 3, "TotalPointCount": 6},
            "Curves": [{"Target": "Parameter", "Id": "ParamAngleX", "Segments": seg}]});
        assert_eq!(schema_check("motion3", &doc)["pass"], true);
    }

    #[test]
    fn validation_normalize_paths() {
        assert_eq!(normalize("a/./b.png").as_deref(), Some("a/b.png"));
        assert_eq!(normalize("a\\b.png").as_deref(), Some("a/b.png"));
    }

    #[test]
    fn adversarial_closure_missing_texture_fails() {
        let doc = json!({"Version": 3, "FileReferences": {"Moc": "m.moc3", "Textures": ["t.png"]}});
        let gate = closure(
            &doc,
            "m.model3.json",
            &present(&["m.model3.json", "m.moc3"]),
        );
        assert_eq!(gate["pass"], false);
        assert_eq!(gate["missing"][0]["path"], "t.png");
    }

    #[test]
    fn adversarial_closure_escape_and_absolute_refused() {
        let doc = json!({"Version": 3, "FileReferences": {"Moc": "../m.moc3", "Textures": ["/etc/t.png", "c:t.png"]}});
        let gate = closure(&doc, "m.model3.json", &present(&["m.model3.json"]));
        assert_eq!(gate["pass"], false);
        assert_eq!(gate["unconfined"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn adversarial_closure_orphan_and_duplicate_detected() {
        let doc = json!({"Version": 3, "FileReferences": {"Moc": "m.moc3", "Textures": ["t.png", "./t.png"]}});
        let gate = closure(
            &doc,
            "m.model3.json",
            &present(&["m.model3.json", "m.moc3", "t.png", "stray.bin"]),
        );
        assert_eq!(gate["pass"], false);
        assert_eq!(gate["orphans"][0], "stray.bin");
        assert_eq!(gate["duplicates"][0], "t.png");
    }

    #[test]
    fn adversarial_motion3_lying_counts_fail() {
        let doc = json!({"Version": 3,
            "Meta": {"Duration": 1.0, "Fps": 30.0, "CurveCount": 2, "TotalSegmentCount": 9, "TotalPointCount": 9},
            "Curves": [{"Target": "Bogus", "Id": "X", "Segments": [0.0, 0.0, 7.0, 1.0, 1.0]}]});
        let result = schema_check("motion3", &doc);
        assert_eq!(result["pass"], false);
        assert!(result["errors"].as_array().unwrap().len() >= 3);
    }

    #[test]
    fn adversarial_physics3_count_mismatch_fails() {
        let doc = json!({"Version": 3, "Meta": {"PhysicsSettingCount": 2, "TotalInputCount": 0,
            "TotalOutputCount": 0, "VertexCount": 0, "EffectiveForces": {}, "PhysicsDictionary": []},
            "PhysicsSettings": []});
        assert_eq!(schema_check("physics3", &doc)["pass"], false);
    }

    #[test]
    fn adversarial_model3_wrong_types_rejected() {
        assert!(references(&json!({"FileReferences": {"Moc": 3}})).is_err());
        assert!(references(&json!({"FileReferences": {"Textures": "x"}})).is_err());
        assert!(references(&json!({})).is_err());
    }
}
