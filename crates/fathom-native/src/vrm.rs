//! VRM humanoid-mapping verifier (verify-and-report only).
//!
//! Clean-room reader for the publicly documented VRM extension
//! over glTF 2.0 binary (GLB): the 0.x `VRM` extension
//! (`humanoid.humanBones`, `blendShapeMaster.blendShapeGroups`)
//! and the 1.0 `VRMC_vrm` extension (`humanoid.humanBones`,
//! `expressions`). It verifies the humanoid map's *claims* against
//! the model's own node names — the W3 cross-check (2026-12-01)
//! proved the map is a claim, not ground truth: FLEUR_V2's `jaw`
//! slot points at the hair node `J_Sec_Hair2_05`.
//!
//! BLOCH: origin_lane=ntranch (proving-ground harvest W3),
//! content_label=sfw — basis stated at source: purely the VRM
//! standard mechanism (bone correspondence + preset vocabulary),
//! no worked content. Fixtures are synthetic, built from the
//! cross-check's published mapping tables.
//!
//! Findings, never cures (the rig cure belongs to canonical-base
//! lanes): `mis_mapped` (a core bone claims a node whose name
//! marks a different class — a hair/secondary node, or an eye/jaw
//! bone claiming a node with no eye/jaw marker), `unmapped`
//! (a required humanoid bone absent from the map), `dangling`
//! (a bone claims a node index outside the node table, or two
//! bones claim one node). Non-standard expression presets are
//! reported as `non_standard_preset` FINDINGS, not failures:
//! the verdict is `clean` when there are no mapping defects,
//! whatever presets a model adds.

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::ARCHIVE_TARGET_BYTES_MAX;
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

use crate::glbpack::parse_glb_json;

/// Required humanoid bones (VRM core set): a map missing one of
/// these is `unmapped` for that bone.
pub const REQUIRED_BONES: [&str; 16] = [
    "hips",
    "spine",
    "neck",
    "head",
    "leftUpperLeg",
    "leftLowerLeg",
    "leftFoot",
    "rightUpperLeg",
    "rightLowerLeg",
    "rightFoot",
    "leftUpperArm",
    "leftLowerArm",
    "leftHand",
    "rightUpperArm",
    "rightLowerArm",
    "rightHand",
];

/// Standard VRM preset vocabulary (0.x presetName values plus the
/// 1.0 preset names). Anything else — including the `unknown`
/// presetName a non-standard group carries — is a finding.
pub const STANDARD_PRESETS: [&str; 29] = [
    "neutral",
    "a",
    "i",
    "u",
    "e",
    "o",
    "aa",
    "ih",
    "ou",
    "ee",
    "oh",
    "joy",
    "angry",
    "sorrow",
    "sad",
    "fun",
    "happy",
    "relaxed",
    "surprised",
    "lookup",
    "lookdown",
    "lookleft",
    "lookright",
    "blink",
    "blink_l",
    "blink_r",
    "blinkleft",
    "blinkright",
    "viseme",
];

#[derive(Debug, Clone, PartialEq)]
pub struct Finding2 {
    pub kind: String,
    pub bone: Option<String>,
    pub node: Option<String>,
    pub detail: String,
}

#[derive(Debug)]
pub enum VrmOutcome {
    Verified {
        spec: String,
        mappings: usize,
        findings: Vec<Finding2>,
        presets: Vec<String>,
        non_standard_presets: Vec<String>,
    },
    Refused(String),
}

fn node_names(root: &Value) -> Vec<String> {
    root.get("nodes")
        .and_then(|n| n.as_array())
        .map(|a| {
            a.iter()
                .map(|n| {
                    n.get("name")
                        .and_then(|s| s.as_str())
                        .unwrap_or("<unnamed>")
                        .to_string()
                })
                .collect()
        })
        .unwrap_or_default()
}

/// (spec label, (bone, node-index) pairs, (group, presetName) pairs)
type Extracted = (String, Vec<(String, u64)>, Vec<(String, String)>);

/// Extract (bone, node-index) pairs + preset (name, presetName)
/// pairs from either VRM spec generation.
fn extract(root: &Value) -> Option<Extracted> {
    let ext = root.get("extensions")?;
    if let Some(vrm) = ext.get("VRMC_vrm") {
        let mut bones = Vec::new();
        if let Some(hb) = vrm
            .get("humanoid")
            .and_then(|h| h.get("humanBones"))
            .and_then(|b| b.as_object())
        {
            for (bone, v) in hb {
                if let Some(node) = v.get("node").and_then(|n| n.as_u64()) {
                    bones.push((bone.clone(), node));
                }
            }
        }
        let mut presets = Vec::new();
        if let Some(preset) = vrm
            .get("expressions")
            .and_then(|e| e.get("preset"))
            .and_then(|p| p.as_object())
        {
            for name in preset.keys() {
                presets.push((name.clone(), name.to_lowercase()));
            }
        }
        return Some(("VRMC_vrm 1.0".into(), bones, presets));
    }
    if let Some(vrm) = ext.get("VRM") {
        let mut bones = Vec::new();
        if let Some(hb) = vrm
            .get("humanoid")
            .and_then(|h| h.get("humanBones"))
            .and_then(|b| b.as_array())
        {
            for entry in hb {
                if let (Some(bone), Some(node)) = (
                    entry.get("bone").and_then(|b| b.as_str()),
                    entry.get("node").and_then(|n| n.as_u64()),
                ) {
                    bones.push((bone.to_string(), node));
                }
            }
        }
        let mut presets = Vec::new();
        if let Some(groups) = vrm
            .get("blendShapeMaster")
            .and_then(|b| b.get("blendShapeGroups"))
            .and_then(|g| g.as_array())
        {
            for g in groups {
                let name = g
                    .get("name")
                    .and_then(|n| n.as_str())
                    .unwrap_or("<unnamed>");
                let preset = g.get("presetName").and_then(|n| n.as_str()).unwrap_or("");
                presets.push((name.to_string(), preset.to_string()));
            }
        }
        return Some(("VRM 0.x".into(), bones, presets));
    }
    None
}

pub fn verify_vrm(bytes: &[u8]) -> VrmOutcome {
    let root = match parse_glb_json(bytes) {
        Ok(v) => v,
        Err(r) => return VrmOutcome::Refused(r),
    };
    let (spec, bones, presets) = match extract(&root) {
        Some(x) => x,
        None => {
            return VrmOutcome::Refused(
                "no VRM extension (neither VRM 0.x nor VRMC_vrm 1.0) in this GLB".into(),
            );
        }
    };
    let names = node_names(&root);
    let mut findings: Vec<Finding2> = Vec::new();
    let mut by_node: BTreeMap<u64, String> = BTreeMap::new();
    let mut mapped: Vec<String> = Vec::new();
    for (bone, node) in &bones {
        mapped.push(bone.clone());
        if let Some(prev) = by_node.insert(*node, bone.clone()) {
            findings.push(Finding2 {
                kind: "dangling".into(),
                bone: Some(bone.clone()),
                node: names.get(*node as usize).cloned(),
                detail: format!("bones {prev} and {bone} both claim node {node}"),
            });
        }
        let node_name = match names.get(*node as usize) {
            Some(n) => n.clone(),
            None => {
                findings.push(Finding2 {
                    kind: "dangling".into(),
                    bone: Some(bone.clone()),
                    node: None,
                    detail: format!(
                        "bone {bone} claims node {node}, outside the {}-node table",
                        names.len()
                    ),
                });
                continue;
            }
        };
        let lower = node_name.to_lowercase();
        // The FLEUR_V2 class: a core humanoid bone claiming a hair
        // or secondary (J_Sec_*) node is mis-mapped by name.
        if lower.contains("hair") || lower.contains("_sec_") {
            findings.push(Finding2 {
                kind: "mis_mapped".into(),
                bone: Some(bone.clone()),
                node: Some(node_name.clone()),
                detail: format!("bone {bone} maps to hair/secondary node {node_name}"),
            });
            continue;
        }
        // Eye and jaw bones must claim nodes carrying their marker.
        let marker = if bone.contains("Eye") {
            Some("eye")
        } else if bone.as_str() == "jaw" {
            Some("jaw")
        } else {
            None
        };
        if let Some(m) = marker
            && !lower.contains(m)
        {
            findings.push(Finding2 {
                kind: "mis_mapped".into(),
                bone: Some(bone.clone()),
                node: Some(node_name.clone()),
                detail: format!(
                    "bone {bone} maps to node {node_name}, which carries no {m} marker"
                ),
            });
        }
    }
    for req in REQUIRED_BONES {
        if !mapped.iter().any(|b| b == req) {
            findings.push(Finding2 {
                kind: "unmapped".into(),
                bone: Some(req.to_string()),
                node: None,
                detail: format!("required humanoid bone {req} is absent from the map"),
            });
        }
    }
    let mut preset_names = Vec::new();
    let mut non_standard = Vec::new();
    for (name, preset) in &presets {
        preset_names.push(name.clone());
        let p = preset.to_lowercase();
        if p == "unknown" || !STANDARD_PRESETS.contains(&p.as_str()) {
            non_standard.push(name.clone());
            findings.push(Finding2 {
                kind: "non_standard_preset".into(),
                bone: None,
                node: None,
                detail: format!(
                    "expression group {name} carries non-standard presetName {preset:?} (finding, not a failure)"
                ),
            });
        }
    }
    preset_names.sort();
    non_standard.sort();
    VrmOutcome::Verified {
        spec,
        mappings: bones.len(),
        findings,
        presets: preset_names,
        non_standard_presets: non_standard,
    }
}

/// `verify_vrm_humanoid` — verify one VRM file's humanoid map.
pub fn verify_vrm_humanoid(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    let bytes = std::fs::read(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot read vrm target {}: {error}", target.display()),
        )
    })?;
    let file_name = target
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let report = match verify_vrm(&bytes) {
        VrmOutcome::Verified {
            spec,
            mappings,
            findings,
            presets,
            non_standard_presets,
        } => {
            let defects = findings
                .iter()
                .filter(|f| f.kind != "non_standard_preset")
                .count();
            json!({
                "file": file_name,
                "outcome": if defects == 0 { "verified_clean" } else { "verified_with_defects" },
                "spec": spec,
                "mappings_checked": mappings,
                "defects": defects,
                "presets": presets,
                "non_standard_presets": non_standard_presets,
                "findings": findings.iter().map(|f| json!({
                    "kind": f.kind, "bone": f.bone, "node": f.node, "detail": f.detail,
                })).collect::<Vec<_>>(),
            })
        }
        VrmOutcome::Refused(r) => json!({
            "file": file_name,
            "outcome": "refused",
            "reason": r,
        }),
    };
    let mut evidence_record = Evidence::new("verify_vrm_humanoid", "game");
    if let Ok(subject) = subject_for_file_with_bound(&target, ARCHIVE_TARGET_BYTES_MAX) {
        evidence_record.subject = Some(subject);
    }
    evidence_record.add_finding(Finding::new(
        "vrm_humanoid_verification",
        Confidence::Observed,
        report,
    ));
    Ok(evidence_record.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::glbpack::make_glb;

    /// Build a synthetic VRM 0.x GLB from a mapping table of the
    /// shape the W3 cross-check published: (bone, node-name) pairs
    /// plus (group, presetName) expression groups. Node indices are
    /// assigned in table order.
    fn make_vrm(mapping: &[(&str, &str)], groups: &[(&str, &str)]) -> Vec<u8> {
        let nodes: Vec<Value> = mapping.iter().map(|(_, n)| json!({"name": n})).collect();
        let human_bones: Vec<Value> = mapping
            .iter()
            .enumerate()
            .map(|(i, (b, _))| json!({"bone": b, "node": i}))
            .collect();
        let groups_json: Vec<Value> = groups
            .iter()
            .map(|(n, p)| json!({"name": n, "presetName": p, "binds": []}))
            .collect();
        make_glb(&json!({
            "asset": {"version": "2.0"},
            "nodes": nodes,
            "extensions": {
                "VRM": {
                    "humanoid": {"humanBones": human_bones},
                    "blendShapeMaster": {"blendShapeGroups": groups_json},
                }
            }
        }))
    }

    // The FLEUR_V2 mapping of record (W3 cross-check §Humanoid map):
    // 55 bones, jaw -> J_Sec_Hair2_05.
    fn fleur_mapping() -> Vec<(String, String)> {
        let raw = "hips:J_Bip_C_Hips spine:J_Bip_C_Spine chest:J_Bip_C_Chest upperChest:J_Bip_C_UpperChest neck:J_Bip_C_Neck head:J_Bip_C_Head leftEye:J_Adj_L_FaceEye rightEye:J_Adj_R_FaceEye jaw:J_Sec_Hair2_05 leftUpperLeg:J_Bip_L_UpperLeg leftLowerLeg:J_Bip_L_LowerLeg leftFoot:J_Bip_L_Foot leftToes:J_Bip_L_ToeBase rightUpperLeg:J_Bip_R_UpperLeg rightLowerLeg:J_Bip_R_LowerLeg rightFoot:J_Bip_R_Foot rightToes:J_Bip_R_ToeBase leftShoulder:J_Bip_L_Shoulder leftUpperArm:J_Bip_L_UpperArm leftLowerArm:J_Bip_L_LowerArm leftHand:J_Bip_L_Hand rightShoulder:J_Bip_R_Shoulder rightUpperArm:J_Bip_R_UpperArm rightLowerArm:J_Bip_R_LowerArm rightHand:J_Bip_R_Hand leftThumbProximal:J_Bip_L_Thumb1 leftThumbIntermediate:J_Bip_L_Thumb2 leftThumbDistal:J_Bip_L_Thumb3 leftIndexProximal:J_Bip_L_Index1 leftIndexIntermediate:J_Bip_L_Index2 leftIndexDistal:J_Bip_L_Index3 leftMiddleProximal:J_Bip_L_Middle1 leftMiddleIntermediate:J_Bip_L_Middle2 leftMiddleDistal:J_Bip_L_Middle3 leftRingProximal:J_Bip_L_Ring1 leftRingIntermediate:J_Bip_L_Ring2 leftRingDistal:J_Bip_L_Ring3 leftLittleProximal:J_Bip_L_Little1 leftLittleIntermediate:J_Bip_L_Little2 leftLittleDistal:J_Bip_L_Little3 rightThumbProximal:J_Bip_R_Thumb1 rightThumbIntermediate:J_Bip_R_Thumb2 rightThumbDistal:J_Bip_R_Thumb3 rightIndexProximal:J_Bip_R_Index1 rightIndexIntermediate:J_Bip_R_Index2 rightIndexDistal:J_Bip_R_Index3 rightMiddleProximal:J_Bip_R_Middle1 rightMiddleIntermediate:J_Bip_R_Middle2 rightMiddleDistal:J_Bip_R_Middle3 rightRingProximal:J_Bip_R_Ring1 rightRingIntermediate:J_Bip_R_Ring2 rightRingDistal:J_Bip_R_Ring3 rightLittleProximal:J_Bip_R_Little1 rightLittleIntermediate:J_Bip_R_Little2 rightLittleDistal:J_Bip_R_Little3";
        raw.split(' ')
            .map(|p| {
                let (b, n) = p.split_once(':').unwrap();
                (b.to_string(), n.to_string())
            })
            .collect()
    }

    fn standard_groups() -> Vec<(&'static str, &'static str)> {
        vec![
            ("Neutral", "neutral"),
            ("A", "a"),
            ("I", "i"),
            ("U", "u"),
            ("E", "e"),
            ("O", "o"),
            ("Blink", "blink"),
            ("Joy", "joy"),
            ("Angry", "angry"),
            ("Sorrow", "sorrow"),
            ("Fun", "fun"),
        ]
    }

    // Positive control: the FLEUR_V2 jaw mis-mapping is flagged BY NAME.
    #[test]
    fn control_fleur_jaw_flagged_by_name() {
        let mapping = fleur_mapping();
        let refs: Vec<(&str, &str)> = mapping
            .iter()
            .map(|(b, n)| (b.as_str(), n.as_str()))
            .collect();
        let bytes = make_vrm(&refs, &standard_groups());
        match verify_vrm(&bytes) {
            VrmOutcome::Verified {
                mappings, findings, ..
            } => {
                assert_eq!(mappings, 55);
                let mis: Vec<&Finding2> =
                    findings.iter().filter(|f| f.kind == "mis_mapped").collect();
                assert_eq!(mis.len(), 1, "{findings:?}");
                assert_eq!(mis[0].bone.as_deref(), Some("jaw"));
                assert_eq!(mis[0].node.as_deref(), Some("J_Sec_Hair2_05"));
                assert!(
                    findings.iter().all(|f| f.kind == "mis_mapped"),
                    "no other findings expected: {findings:?}"
                );
            }
            o => panic!("expected Verified, got {o:?}"),
        }
    }

    // Clean set: the VANASYA-class map (54 bones, no jaw) with only
    // standard presets verifies clean.
    #[test]
    fn clean_mapping_set_passes() {
        let mapping: Vec<(String, String)> = fleur_mapping()
            .into_iter()
            .filter(|(b, _)| b != "jaw")
            .collect();
        let refs: Vec<(&str, &str)> = mapping
            .iter()
            .map(|(b, n)| (b.as_str(), n.as_str()))
            .collect();
        let bytes = make_vrm(&refs, &standard_groups());
        match verify_vrm(&bytes) {
            VrmOutcome::Verified {
                mappings,
                findings,
                non_standard_presets,
                ..
            } => {
                assert_eq!(mappings, 54);
                assert!(findings.is_empty(), "{findings:?}");
                assert!(non_standard_presets.is_empty());
            }
            o => panic!("expected Verified, got {o:?}"),
        }
    }

    // Non-standard preset: reported as a finding, not a failure.
    #[test]
    fn surprised_preset_is_finding_not_failure() {
        let mapping: Vec<(String, String)> = fleur_mapping()
            .into_iter()
            .filter(|(b, _)| b != "jaw")
            .collect();
        let refs: Vec<(&str, &str)> = mapping
            .iter()
            .map(|(b, n)| (b.as_str(), n.as_str()))
            .collect();
        let mut groups = standard_groups();
        groups.push(("Surprised", "unknown"));
        let bytes = make_vrm(&refs, &groups);
        match verify_vrm(&bytes) {
            VrmOutcome::Verified {
                findings,
                non_standard_presets,
                ..
            } => {
                assert_eq!(non_standard_presets, vec!["Surprised".to_string()]);
                assert_eq!(findings.len(), 1);
                assert_eq!(findings[0].kind, "non_standard_preset");
            }
            o => panic!("expected Verified, got {o:?}"),
        }
    }

    #[test]
    fn missing_required_bone_is_unmapped() {
        let mapping: Vec<(String, String)> = fleur_mapping()
            .into_iter()
            .filter(|(b, _)| b != "jaw" && b != "head")
            .collect();
        let refs: Vec<(&str, &str)> = mapping
            .iter()
            .map(|(b, n)| (b.as_str(), n.as_str()))
            .collect();
        let bytes = make_vrm(&refs, &standard_groups());
        match verify_vrm(&bytes) {
            VrmOutcome::Verified { findings, .. } => {
                assert!(
                    findings
                        .iter()
                        .any(|f| f.kind == "unmapped" && f.bone.as_deref() == Some("head"))
                );
            }
            o => panic!("expected Verified, got {o:?}"),
        }
    }

    #[test]
    fn non_vrm_glb_refused() {
        let bytes = make_glb(&json!({"asset": {"version": "2.0"}, "nodes": []}));
        assert!(matches!(verify_vrm(&bytes), VrmOutcome::Refused(_)));
        assert!(matches!(verify_vrm(&bytes[..8]), VrmOutcome::Refused(_)));
    }

    fn run_vrm(test_name: &str, bytes: &[u8]) -> Value {
        let root = std::env::temp_dir().join(format!(
            "fathom-vrm-test-{}-{test_name}",
            std::process::id()
        ));
        let dir = root.join("game");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("model.vrm"), bytes).unwrap();
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let args = json!({"target": dir.join("model.vrm").to_string_lossy()});
        verify_vrm_humanoid(&Registry::new(), &config, &args).unwrap()
    }

    #[test]
    fn handler_flags_fleur_jaw() {
        let mapping = fleur_mapping();
        let refs: Vec<(&str, &str)> = mapping
            .iter()
            .map(|(b, n)| (b.as_str(), n.as_str()))
            .collect();
        let value = run_vrm("fleur", &make_vrm(&refs, &standard_groups()));
        let text = value.to_string();
        assert!(text.contains("verified_with_defects"), "{text}");
        assert!(text.contains("J_Sec_Hair2_05"), "{text}");
        assert!(text.contains("\"mappings_checked\":55"), "{text}");
    }
}
