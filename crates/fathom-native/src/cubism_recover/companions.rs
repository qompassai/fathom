//! Small companions rebuilt from per-node components (W5b).
//!
//! - cdi3 from `CubismDisplayInfoParameterName` /
//!   `CubismDisplayInfoPartName` (fields Name, DisplayName). The
//!   parameter GroupId and the ParameterGroups table do not
//!   survive Unity import; they are emitted empty and the loss
//!   is recorded in the manifest.
//! - userdata3 from `CubismUserDataTag._body` (Id, Value), Target
//!   "ArtMesh". `Meta.TotalUserDataSize` is emitted as the sum of
//!   the values' UTF-8 byte lengths — a definition this rung has
//!   not verified against a primary source (no held title ships
//!   both forms), stated in the manifest.
//!
//! Expression and pose mappings use the published CubismSpecs JSON
//! formats and the decoded Unity fields described in Live2D's manuals.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

/// A display-info entry: (Id, Name, DisplayName).
pub(super) struct DisplayName {
    pub(super) display: String,
    pub(super) id: String,
    pub(super) name: String,
}

fn label(entry: &DisplayName) -> &str {
    if entry.name.is_empty() {
        &entry.display
    } else {
        &entry.name
    }
}

/// Build cdi3.json.
pub(super) fn cdi3(parameters: &[DisplayName], parts: &[DisplayName]) -> Value {
    let parameters: Vec<Value> = parameters
        .iter()
        .map(|p| json!({"Id": p.id, "GroupId": "", "Name": label(p)}))
        .collect();
    let parts: Vec<Value> = parts
        .iter()
        .map(|p| json!({"Id": p.id, "Name": label(p)}))
        .collect();
    json!({"Version": 3, "Parameters": parameters, "ParameterGroups": [], "Parts": parts})
}

/// Convert a decoded expression asset. Unknown blend encodings need evidence
/// before they can be converted.
pub(super) fn exp3(asset: &Value) -> Result<Value, String> {
    if asset["Type"].as_str() != Some("Live2D Expression") {
        return Err("expression Type is missing or invalid".into());
    }
    let mut doc = json!({"Type": "Live2D Expression"});
    for key in ["FadeInTime", "FadeOutTime"] {
        if let Some(time) = asset.get(key) {
            if !time.as_f64().is_some_and(|n| n >= 0.0) {
                return Err(format!("invalid expression {key}"));
            }
            doc[key] = time.clone();
        }
    }
    let parameters = asset["Parameters"]
        .as_array()
        .ok_or("missing expression Parameters")?;
    let mut entries = Vec::with_capacity(parameters.len());
    for parameter in parameters {
        let id = parameter["Id"]
            .as_str()
            .ok_or("invalid expression parameter Id")?;
        let value = &parameter["Value"];
        if !value.is_number() {
            return Err("invalid expression parameter Value".into());
        }
        let mut entry = json!({"Id": id, "Value": value});
        if let Some(blend) = parameter.get("Blend") {
            entry["Blend"] = json!(match blend.as_str() {
                Some("Add" | "Additive") => "Add",
                Some("Multiply") => "Multiply",
                Some("Overwrite" | "Override") => "Overwrite",
                _ => return Err("unrecognized expression parameter Blend".into()),
            });
        }
        entries.push(entry);
    }
    doc["Parameters"] = json!(entries);
    Ok(doc)
}

/// Reassemble pose groups from decoded CubismPosePart fields and owner IDs.
/// Fade-in is optional in pose3 and is not carried by these components.
pub(super) fn pose3(parts: &[(String, Value)]) -> Result<Value, String> {
    let mut indexed = BTreeMap::new();
    let mut ids = BTreeSet::new();
    for (id, part) in parts {
        let group = part["GroupIndex"]
            .as_u64()
            .ok_or("invalid pose GroupIndex")?;
        let index = part["PartIndex"].as_u64().ok_or("invalid pose PartIndex")?;
        let mut entry = json!({"Id": id});
        if let Some(links) = part.get("Link") {
            let links = links.as_array().ok_or("invalid pose Link")?;
            if !links.iter().all(Value::is_string) {
                return Err("invalid pose Link ID".into());
            }
            entry["Link"] = json!(links);
        }
        if !ids.insert(id) || indexed.insert((group, index), entry).is_some() {
            return Err("duplicate pose part ID or group slot".into());
        }
    }
    let mut groups: Vec<Vec<Value>> = Vec::new();
    for ((group, index), entry) in indexed {
        if usize::try_from(group) == Ok(groups.len()) && index == 0 {
            groups.push(Vec::new());
        }
        if usize::try_from(group).ok().and_then(|g| g.checked_add(1)) != Some(groups.len()) {
            return Err("non-contiguous pose group indexes".into());
        }
        let current = groups.last_mut().ok_or("missing first pose group")?;
        if usize::try_from(index) != Ok(current.len()) {
            return Err("non-contiguous pose part indexes".into());
        }
        current.push(entry);
    }
    Ok(json!({"Type": "Live2D Pose", "Groups": groups}))
}

/// Build userdata3.json from (Id, Value) pairs.
pub(super) fn userdata3(entries: &[(String, String)]) -> Value {
    let size: usize = entries.iter().map(|(_, value)| value.len()).sum();
    let list: Vec<Value> = entries
        .iter()
        .map(|(id, value)| json!({"Target": "ArtMesh", "Id": id, "Value": value}))
        .collect();
    json!({"Version": 3, "Meta": {"UserDataCount": list.len(), "TotalUserDataSize": size}, "UserData": list})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cubism_recover::model3::schema_check;

    #[test]
    fn validation_cdi3_and_userdata3_pass_schema() {
        let params = [DisplayName {
            id: "ParamAngleX".into(),
            name: "Angle X".into(),
            display: String::new(),
        }];
        let parts = [DisplayName {
            id: "PartArm".into(),
            name: String::new(),
            display: "Arm".into(),
        }];
        let doc = cdi3(&params, &parts);
        assert_eq!(schema_check("cdi3", &doc)["pass"], true);
        assert_eq!(doc["Parts"][0]["Name"], "Arm");
        let ud = userdata3(&[("ArtMesh1".into(), "héllo".into())]);
        assert_eq!(schema_check("userdata3", &ud)["pass"], true);
        assert_eq!(ud["Meta"]["TotalUserDataSize"], 6);
    }

    #[test]
    fn adversarial_empty_inputs_still_schema_valid() {
        assert_eq!(schema_check("cdi3", &cdi3(&[], &[]))["pass"], true);
        assert_eq!(schema_check("userdata3", &userdata3(&[]))["pass"], true);
    }
    // After field expansion, the expression ScriptableObject and the
    // pose MonoBehaviours have these deterministic synthetic records.
    fn synthetic_assets() -> (Value, Vec<(String, Value)>) {
        let expression = json!({
            "Type": "Live2D Expression", "FadeInTime": 0.25, "FadeOutTime": 0.5,
            "Parameters": [
                {"Id": "ParamAngle", "Value": -0.5, "Blend": "Additive"},
                {"Id": "ParamEye", "Value": 0.75, "Blend": "Multiply"},
                {"Id": "ParamMouth", "Value": 1, "Blend": "Override"}
            ]
        });
        let parts = vec![
            (
                "PartFront".into(),
                json!({"GroupIndex": 0, "PartIndex": 0, "Link": ["PartSleeve", "PartCuff"]}),
            ),
            (
                "PartBack".into(),
                json!({"GroupIndex": 0, "PartIndex": 1, "Link": []}),
            ),
            ("PartHat".into(), json!({"GroupIndex": 1, "PartIndex": 0})),
        ];
        (expression, parts)
    }

    #[test]
    fn validation_synthetic_expression_pose_round_trip() {
        let (expression, mut parts) = synthetic_assets();
        let mut exp_json = exp3(&expression).unwrap();
        assert_eq!(schema_check("exp3", &exp_json)["pass"], true);
        assert_eq!(exp_json["Parameters"][0]["Blend"], "Add");
        assert_eq!(exp_json["Parameters"][2]["Blend"], "Overwrite");

        // Rebuild the fixture's Unity-side expression labels from the
        // JSON format, then check the complete decoded record.
        for param in exp_json["Parameters"].as_array_mut().unwrap() {
            param["Blend"] = json!(match param["Blend"].as_str().unwrap() {
                "Add" => "Additive",
                "Overwrite" => "Override",
                "Multiply" => "Multiply",
                mode => panic!("unexpected expression Blend {mode}"),
            });
        }
        assert_eq!(exp_json, expression);

        parts.reverse();
        let pose_json = pose3(&parts).unwrap();
        assert_eq!(schema_check("pose3", &pose_json)["pass"], true);
        let mut rebuilt = Vec::new();
        for (group_index, group) in pose_json["Groups"].as_array().unwrap().iter().enumerate() {
            for (part_index, part) in group.as_array().unwrap().iter().enumerate() {
                let mut fields = json!({"GroupIndex": group_index, "PartIndex": part_index});
                if let Some(links) = part.get("Link") {
                    fields["Link"] = links.clone();
                }
                rebuilt.push((part["Id"].as_str().unwrap().to_owned(), fields));
            }
        }
        parts.reverse();
        assert_eq!(rebuilt, parts);
    }

    #[test]
    fn adversarial_unmapped_blend_and_invalid_pose_slots_rejected() {
        let (mut expression, mut pose) = synthetic_assets();
        expression["Parameters"][0]["Blend"] = json!(99);
        assert!(exp3(&expression).is_err());
        pose[0].1["PartIndex"] = json!(1);
        assert!(pose3(&pose).is_err());
        pose[0].1["PartIndex"] = json!(u64::MAX);
        assert!(pose3(&pose).is_err());
    }
}
