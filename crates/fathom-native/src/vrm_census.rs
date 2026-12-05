//! VRM model census reader (game-extract lane).
//!
//! Full census of one VRM model file — the 0.x `VRM` extension
//! and the 1.0 `VRMC_vrm` extension (with `VRMC_springBone` and
//! `VRMC_materials_mtoon`) over glTF 2.0 binary (GLB): humanoid
//! bone mapping, blendshape / expression groups with their morph
//! binds, spring-bone secondary motion (collider groups and
//! joint chains), MToon / material properties, mesh / primitive /
//! morph counts, first-person and look-at settings, and the
//! file's embedded meta block.
//!
//! The meta licence block is a census field, carried **verbatim**,
//! and it is a safety property, not a convenience: a VRM file
//! carries its own licence terms, and an intake tool that does
//! not read them is how unlicensed Hub models slip in. The 0.x
//! licence name is a closed enum in the VRM spec, so the census
//! classifies it against that enum; a claim outside the enum —
//! or `Other` with no licence URL — is **refused by name, never
//! defaulted** to a permissive reading. A file with no meta block
//! at all is likewise refused: there is no licence to census.
//! VRM 1.0 carries free-form permission fields plus a licence
//! URL instead of the enum; those are carried verbatim and the
//! URL is classified against the Creative Commons canonical
//! URLs the spec's own examples use.
//!
//! Honesty contract: every count is mechanical, taken from the
//! file's own tables (accessor counts for triangles, skin joint
//! lists, per-primitive target lists). Morph target *names* are
//! reported only where the file carries them
//! (`meshes[].extras.targetNames`); UniVRM-0.44-era exports carry
//! none, so their binds resolve to (mesh, index) pairs with a
//! null target name — the census says so rather than inventing
//! names. Structural inconsistencies the census can see (a
//! humanoid bone or bind or spring joint claiming an index
//! outside its table, two bones claiming one node, a required
//! humanoid bone absent) are reported as named `anomalies`,
//! never silently mis-censused. Judging the humanoid map's
//! *claims* against node names is the sibling verifier's job
//! (`verify_vrm_humanoid`); this rung records the file as it is.
//!
//! BLOCH: origin_lane=ntranch (platform-adaptation plan V-1,
//! 2026-12-04), content_label=sfw — basis stated at source:
//! purely the VRM standard mechanism (extension census + licence
//! carriage), proven on the CC0 VRoid β specimen corpus. No
//! worked content crosses.

use serde_json::{Value, json};
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::ARCHIVE_TARGET_BYTES_MAX;
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

use crate::glbpack::parse_glb_json;
use crate::vrm::REQUIRED_BONES;

/// The closed VRM 0.x `meta.licenseName` enum (VRM 0.x spec).
/// A 0.x file claiming a name outside this set is claiming terms
/// the census does not recognise.
const LICENCE_NAMES_0X: [&str; 9] = [
    "Redistribution_Prohibited",
    "CC0",
    "CC_BY",
    "CC_BY_NC",
    "CC_BY_SA",
    "CC_BY_NC_SA",
    "CC_BY_ND",
    "CC_BY_NC_ND",
    "Other",
];

fn as_array(value: &Value) -> Vec<&Value> {
    value
        .as_array()
        .map(|a| a.iter().collect())
        .unwrap_or_default()
}

fn get_str<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(|v| v.as_str())
}

fn get_u64(value: &Value, key: &str) -> Option<u64> {
    value.get(key).and_then(|v| v.as_u64())
}

fn node_name(nodes: &[&Value], index: u64) -> Option<String> {
    nodes
        .get(index as usize)
        .and_then(|n| get_str(n, "name").map(|s| s.to_string()))
}

fn refused(reason: impl Into<String>) -> Value {
    json!({"outcome": "refused", "reason": reason.into()})
}

fn refused_with_licence(reason: impl Into<String>, licence: Value) -> Value {
    json!({"outcome": "refused", "reason": reason.into(), "licence": licence})
}

/// Classify the 0.x meta licence block. Returns the census
/// licence object, or a refusal document when the claim is not
/// recognisable.
fn classify_licence_0x(meta: &Value) -> Result<Value, Value> {
    let name = get_str(meta, "licenseName").unwrap_or("");
    if !LICENCE_NAMES_0X.contains(&name) {
        return Err(refused_with_licence(
            format!(
                "meta licenceName {name:?} is not a licence name the census recognises \
                 (the VRM 0.x enum is closed); refusing rather than defaulting its terms"
            ),
            json!({"block": meta, "classification": "unrecognised"}),
        ));
    }
    if name == "Other" {
        let url = get_str(meta, "otherLicenseUrl").unwrap_or("");
        if url.is_empty() {
            return Err(refused_with_licence(
                "meta licenceName is \"Other\" but otherLicenseUrl is empty: \
                 the licence terms are claimed to live at a URL the file does not give",
                json!({"block": meta, "classification": "other_without_url"}),
            ));
        }
    }
    let classification = match name {
        "Redistribution_Prohibited" => "redistribution_prohibited",
        "CC0" => "cc0",
        "CC_BY" => "cc_by",
        "CC_BY_NC" => "cc_by_nc",
        "CC_BY_SA" => "cc_by_sa",
        "CC_BY_NC_SA" => "cc_by_nc_sa",
        "CC_BY_ND" => "cc_by_nd",
        "CC_BY_NC_ND" => "cc_by_nc_nd",
        _ => "other",
    };
    Ok(json!({
        "block": meta,
        "licence_name": name,
        "classification": classification,
    }))
}

/// Classify the 1.0 meta block: free-form permission fields are
/// carried verbatim; the licence URL is matched against the
/// Creative Commons canonical URLs.
fn classify_licence_1_0(meta: &Value) -> Value {
    let url = get_str(meta, "licenseUrl").unwrap_or("");
    let other = get_str(meta, "otherLicenseUrl").unwrap_or("");
    let classification = if url.contains("creativecommons.org/publicdomain/zero/1.0") {
        "cc0"
    } else if url.contains("creativecommons.org/licenses/by-nc-nd/4.0") {
        "cc_by_nc_nd"
    } else if url.contains("creativecommons.org/licenses/by-nc-sa/4.0") {
        "cc_by_nc_sa"
    } else if url.contains("creativecommons.org/licenses/by-nc/4.0") {
        "cc_by_nc"
    } else if url.contains("creativecommons.org/licenses/by-sa/4.0") {
        "cc_by_sa"
    } else if url.contains("creativecommons.org/licenses/by-nd/4.0") {
        "cc_by_nd"
    } else if url.contains("creativecommons.org/licenses/by/4.0") {
        "cc_by"
    } else if !other.is_empty() {
        "other"
    } else if !url.is_empty() {
        "url_declared"
    } else {
        "no_url_declared"
    };
    json!({
        "block": meta,
        "licence_url": url,
        "classification": classification,
    })
}

/// Census one VRM file's bytes. The return value is the census
/// report document: `outcome` is `"censused"` or `"refused"`
/// (with a named `reason`), so a batch driver gets a per-file
/// verdict and a refused file is never silently mis-censused.
pub fn census_vrm_document(bytes: &[u8]) -> Value {
    let root = match parse_glb_json(bytes) {
        Ok(v) => v,
        Err(r) => return refused(r),
    };
    let extensions = root.get("extensions").cloned().unwrap_or(Value::Null);
    let nodes = root.get("nodes").cloned().unwrap_or(Value::Null);
    let node_list = as_array(&nodes);
    let mut anomalies: Vec<String> = Vec::new();

    let extensions_used: Vec<String> = root
        .get("extensionsUsed")
        .map(|e| {
            as_array(e)
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    // ---- Spec detection: 0.x `VRM` or 1.0 `VRMC_vrm`. ----------
    let vrm0 = extensions.get("VRM").cloned();
    let vrm1 = extensions.get("VRMC_vrm").cloned();
    let (spec, vrm) = match (&vrm0, &vrm1) {
        (Some(_), Some(_)) => {
            return refused(
                "GLB carries both the VRM 0.x and VRMC_vrm 1.0 extensions; \
                 the census does not guess which is authoritative",
            );
        }
        (Some(v), None) => ("VRM 0.x", v.clone()),
        (None, Some(v)) => ("VRM 1.0", v.clone()),
        (None, None) => {
            return refused("no VRM extension (neither VRM 0.x nor VRMC_vrm 1.0) in this GLB");
        }
    };
    let ext_key = if spec == "VRM 0.x" { "VRM" } else { "VRMC_vrm" };
    if !extensions_used.iter().any(|e| e == ext_key) {
        anomalies.push(format!(
            "extensionsUsed does not list {ext_key}, though the extension block is present"
        ));
    }

    // ---- Meta / licence (refusal gate before any census). -----
    let meta = vrm.get("meta").cloned();
    let licence = match (&meta, spec) {
        (None, _) => {
            return refused(
                "VRM extension carries no meta block: the file states no licence \
                 terms, so there is nothing safe to census it under",
            );
        }
        (Some(m), "VRM 0.x") => match classify_licence_0x(m) {
            Ok(l) => l,
            Err(doc) => return doc,
        },
        (Some(m), _) => classify_licence_1_0(m),
    };

    // ---- Meshes, primitives, morphs, triangles. ---------------
    let accessors = root.get("accessors").cloned().unwrap_or(Value::Null);
    let accessor_list = as_array(&accessors);
    let meshes_v = root.get("meshes").cloned().unwrap_or(Value::Null);
    let mesh_list = as_array(&meshes_v);
    let materials_v = root.get("materials").cloned().unwrap_or(Value::Null);
    let material_list = as_array(&materials_v);

    let mut mesh_rows: Vec<Value> = Vec::new();
    let mut total_prims = 0u64;
    let mut total_targets = 0u64;
    let mut max_targets = 0u64;
    let mut total_triangles = 0u64;
    // Per-mesh target counts, kept for bind validation.
    let mut mesh_target_counts: Vec<Vec<u64>> = Vec::new();
    for (mi, mesh) in mesh_list.iter().enumerate() {
        let prims = mesh
            .get("primitives")
            .map(|p| as_array(p))
            .unwrap_or_default();
        let target_names = mesh
            .get("extras")
            .and_then(|e| e.get("targetNames"))
            .cloned();
        let mut prim_rows: Vec<Value> = Vec::new();
        let mut counts: Vec<u64> = Vec::new();
        for prim in &prims {
            total_prims += 1;
            let targets = prim
                .get("targets")
                .map(|t| as_array(t).len() as u64)
                .unwrap_or(0);
            counts.push(targets);
            total_targets += targets;
            max_targets = max_targets.max(targets);
            let triangles = match prim.get("indices").and_then(|i| i.as_u64()) {
                Some(ai) => {
                    accessor_list
                        .get(ai as usize)
                        .and_then(|a| get_u64(a, "count"))
                        .unwrap_or(0)
                        / 3
                }
                None => {
                    prim.get("attributes")
                        .and_then(|a| a.get("POSITION"))
                        .and_then(|p| p.as_u64())
                        .and_then(|ai| accessor_list.get(ai as usize))
                        .and_then(|a| get_u64(a, "count"))
                        .unwrap_or(0)
                        / 3
                }
            };
            total_triangles += triangles;
            let material_index = prim.get("material").and_then(|m| m.as_u64());
            prim_rows.push(json!({
                "material_index": material_index,
                "material_name": material_index
                    .and_then(|i| material_list.get(i as usize))
                    .and_then(|m| get_str(m, "name").map(|s| s.to_string())),
                "targets": targets,
                "triangles": triangles,
            }));
        }
        if let Some(first) = counts.first()
            && counts.iter().any(|c| c != first)
        {
            anomalies.push(format!(
                "mesh {} ({}) primitives disagree on morph target count: {counts:?}",
                mi,
                get_str(mesh, "name").unwrap_or("<unnamed>")
            ));
        }
        mesh_target_counts.push(counts.clone());
        mesh_rows.push(json!({
            "index": mi,
            "name": get_str(mesh, "name"),
            "primitive_count": prims.len(),
            "targets_per_primitive": counts,
            "target_names": target_names,
            "primitives": prim_rows,
        }));
    }

    // ---- Skins. ------------------------------------------------
    let skins_v = root.get("skins").cloned().unwrap_or(Value::Null);
    let skin_rows: Vec<Value> = as_array(&skins_v)
        .iter()
        .enumerate()
        .map(|(si, skin)| {
            json!({
                "index": si,
                "name": get_str(skin, "name"),
                "joints": skin
                    .get("joints")
                    .map(|j| as_array(j).len())
                    .unwrap_or(0),
                "skeleton": skin
                    .get("skeleton")
                    .and_then(|s| s.as_u64())
                    .and_then(|i| node_name(&node_list, i)),
            })
        })
        .collect();

    // ---- Humanoid mapping. --------------------------------------
    let humanoid_v = vrm.get("humanoid").cloned().unwrap_or(Value::Null);
    let mut humanoid_entries: Vec<Value> = Vec::new();
    let mut mapped_bones: Vec<String> = Vec::new();
    let mut claimed_nodes: Vec<(u64, String)> = Vec::new();
    if spec == "VRM 0.x" {
        let bones = humanoid_v
            .get("humanBones")
            .map(|b| as_array(b))
            .unwrap_or_default();
        for entry in bones {
            let bone = get_str(entry, "bone").unwrap_or("<unnamed>").to_string();
            let node = get_u64(entry, "node").unwrap_or(u64::MAX);
            if mapped_bones.contains(&bone) {
                anomalies.push(format!(
                    "humanoid bone {bone} is mapped more than once in the 0.x humanBones table"
                ));
            }
            mapped_bones.push(bone.clone());
            check_node_claim(
                &mut anomalies,
                &mut claimed_nodes,
                &node_list,
                &bone,
                node,
                "humanoid bone",
            );
            humanoid_entries.push(json!({
                "bone": bone,
                "node": if node == u64::MAX { Value::Null } else { json!(node) },
                "node_name": node_name(&node_list, node),
                "use_default_values": entry.get("useDefaultValues"),
            }));
        }
    } else {
        // 1.0: humanBones is an object {boneName: {node}}.
        let mut pairs: Vec<(String, Value)> = Vec::new();
        if let Some(obj) = humanoid_v.get("humanBones").and_then(|b| b.as_object()) {
            for (bone, entry) in obj {
                pairs.push((bone.clone(), entry.clone()));
            }
        }
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        for (bone, entry) in pairs {
            let node = get_u64(&entry, "node").unwrap_or(u64::MAX);
            mapped_bones.push(bone.clone());
            check_node_claim(
                &mut anomalies,
                &mut claimed_nodes,
                &node_list,
                &bone,
                node,
                "humanoid bone",
            );
            humanoid_entries.push(json!({
                "bone": bone,
                "node": if node == u64::MAX { Value::Null } else { json!(node) },
                "node_name": node_name(&node_list, node),
            }));
        }
    }
    let missing_required: Vec<String> = REQUIRED_BONES
        .iter()
        .filter(|b| !mapped_bones.iter().any(|m| m.as_str() == **b))
        .map(|b| b.to_string())
        .collect();
    for bone in &missing_required {
        anomalies.push(format!(
            "required humanoid bone {bone} is absent from the humanoid map"
        ));
    }
    // 0.x humanoid carries tuning fields beside the bone table;
    // carry them verbatim minus the table itself.
    let humanoid_extra = if spec == "VRM 0.x" {
        let mut extra = humanoid_v.clone();
        if let Some(obj) = extra.as_object_mut() {
            obj.remove("humanBones");
        }
        extra
    } else {
        Value::Null
    };

    // ---- Blendshape / expression groups. ------------------------
    let (groups, group_count, bind_count, material_value_count) = if spec == "VRM 0.x" {
        census_groups_0x(&vrm, &mesh_list, &mesh_target_counts, &mut anomalies)
    } else {
        census_groups_1_0(&vrm, &node_list, &mesh_target_counts, &mut anomalies)
    };

    // ---- Secondary motion (spring bone). ------------------------
    let secondary = if spec == "VRM 0.x" {
        census_spring_0x(&vrm, &node_list, &mut anomalies)
    } else {
        census_spring_1_0(&extensions, &node_list, &mut anomalies)
    };

    // ---- First person / look-at. --------------------------------
    let first_person = if spec == "VRM 0.x" {
        census_first_person_0x(&vrm, &node_list, &mut anomalies)
    } else {
        census_first_person_1_0(&vrm, &node_list, &mut anomalies)
    };

    // ---- Materials (MToon census). -------------------------------
    let materials = if spec == "VRM 0.x" {
        census_materials_0x(&vrm, &material_list, &mut anomalies)
    } else {
        census_materials_1_0(&material_list)
    };

    json!({
        "outcome": "censused",
        "spec": spec,
        "exporter_version": get_str(&vrm, "exporterVersion"),
        "spec_version": get_str(&vrm, "specVersion"),
        "asset": root.get("asset").cloned().unwrap_or(Value::Null),
        "extensions_used": extensions_used,
        "counts": {
            "nodes": node_list.len(),
            "meshes": mesh_list.len(),
            "primitives": total_prims,
            "morph_target_instances": total_targets,
            "morph_targets_max_per_primitive": max_targets,
            "triangles": total_triangles,
            "materials": material_list.len(),
            "textures": root.get("textures").map(|t| as_array(t).len()).unwrap_or(0),
            "images": root.get("images").map(|t| as_array(t).len()).unwrap_or(0),
            "skins": skin_rows.len(),
            "animations": root.get("animations").map(|t| as_array(t).len()).unwrap_or(0),
            "blendshape_groups": group_count,
            "blendshape_binds": bind_count,
            "blendshape_material_values": material_value_count,
        },
        "meshes": mesh_rows,
        "skins": skin_rows,
        "humanoid": {
            "entries": humanoid_entries,
            "count": mapped_bones.len(),
            "missing_required": missing_required,
            "extra_fields": humanoid_extra,
        },
        "blendshapes": {"groups": groups},
        "secondary_motion": secondary,
        "first_person": first_person,
        "materials": materials,
        "licence": licence,
        "anomalies": anomalies,
    })
}

/// Shared node-claim check for humanoid / spring tables: an
/// index outside the node table, or a node claimed twice, is a
/// named anomaly.
fn check_node_claim(
    anomalies: &mut Vec<String>,
    claimed: &mut Vec<(u64, String)>,
    nodes: &[&Value],
    bone: &str,
    node: u64,
    what: &str,
) {
    if node == u64::MAX || node as usize >= nodes.len() {
        anomalies.push(format!(
            "{what} {bone} claims node {node}, outside the {}-node table",
            nodes.len()
        ));
        return;
    }
    if let Some((_, prev)) = claimed.iter().find(|(n, _)| *n == node) {
        anomalies.push(format!("{what}s {prev} and {bone} both claim node {node}"));
    }
    claimed.push((node, bone.to_string()));
}

/// 0.x blendshape groups: name / presetName / binds /
/// materialValues / isBinary, with binds resolved to mesh names
/// and (where the file carries them) target names.
fn census_groups_0x(
    vrm: &Value,
    meshes: &[&Value],
    mesh_target_counts: &[Vec<u64>],
    anomalies: &mut Vec<String>,
) -> (Vec<Value>, usize, usize, usize) {
    let groups_v = vrm
        .get("blendShapeMaster")
        .and_then(|b| b.get("blendShapeGroups"))
        .cloned()
        .unwrap_or(Value::Null);
    let mut rows: Vec<Value> = Vec::new();
    let mut bind_total = 0usize;
    let mut material_total = 0usize;
    for group in as_array(&groups_v) {
        let name = get_str(group, "name").unwrap_or("<unnamed>").to_string();
        let binds_v = group.get("binds").cloned().unwrap_or(Value::Null);
        let mut bind_rows: Vec<Value> = Vec::new();
        for bind in as_array(&binds_v) {
            bind_total += 1;
            let mesh_index = get_u64(bind, "mesh").unwrap_or(u64::MAX);
            let target_index = get_u64(bind, "index").unwrap_or(u64::MAX);
            let mesh_name = meshes
                .get(mesh_index as usize)
                .and_then(|m| get_str(m, "name").map(|s| s.to_string()));
            let target_name = meshes
                .get(mesh_index as usize)
                .and_then(|m| m.get("extras"))
                .and_then(|e| e.get("targetNames"))
                .and_then(|t| t.as_array())
                .and_then(|names| names.get(target_index as usize))
                .and_then(|n| n.as_str().map(|s| s.to_string()));
            if mesh_index == u64::MAX || mesh_index as usize >= meshes.len() {
                anomalies.push(format!(
                    "blendshape group {name} binds mesh {mesh_index}, outside the {}-mesh table",
                    meshes.len()
                ));
            } else if let Some(counts) = mesh_target_counts.get(mesh_index as usize)
                && let Some(min) = counts.iter().min()
                && target_index >= *min
            {
                anomalies.push(format!(
                    "blendshape group {name} binds target index {target_index} on mesh \
                     {mesh_index}, which carries {min} morph targets per primitive"
                ));
            }
            bind_rows.push(json!({
                "mesh": if mesh_index == u64::MAX { Value::Null } else { json!(mesh_index) },
                "mesh_name": mesh_name,
                "index": if target_index == u64::MAX { Value::Null } else { json!(target_index) },
                "target_name": target_name,
                "weight": bind.get("weight").cloned().unwrap_or(Value::Null),
            }));
        }
        let material_values = group
            .get("materialValues")
            .cloned()
            .unwrap_or_else(|| json!([]));
        material_total += as_array(&material_values).len();
        rows.push(json!({
            "name": name,
            "preset": get_str(group, "presetName"),
            "is_binary": group.get("isBinary").cloned().unwrap_or(Value::Null),
            "binds": bind_rows,
            "material_values": material_values,
        }));
    }
    let count = rows.len();
    (rows, count, bind_total, material_total)
}

/// 1.0 expressions: the preset map and the custom map, each
/// entry's morph-target binds resolved to node names, plus its
/// material colour / texture transform binds verbatim.
fn census_groups_1_0(
    vrm: &Value,
    nodes: &[&Value],
    mesh_target_counts: &[Vec<u64>],
    anomalies: &mut Vec<String>,
) -> (Vec<Value>, usize, usize, usize) {
    let expressions = vrm.get("expressions").cloned().unwrap_or(Value::Null);
    let mut rows: Vec<Value> = Vec::new();
    let mut bind_total = 0usize;
    let mut material_total = 0usize;
    for (kind, key) in [("preset", "preset"), ("custom", "custom")] {
        let Some(map) = expressions.get(key).and_then(|m| m.as_object()) else {
            continue;
        };
        let mut names: Vec<&String> = map.keys().collect();
        names.sort();
        for name in names {
            let entry = &map[name];
            let binds_v = entry
                .get("morphTargetBinds")
                .cloned()
                .unwrap_or(Value::Null);
            let mut bind_rows: Vec<Value> = Vec::new();
            for bind in as_array(&binds_v) {
                bind_total += 1;
                let node = get_u64(bind, "node").unwrap_or(u64::MAX);
                let target_index = get_u64(bind, "index").unwrap_or(u64::MAX);
                if node == u64::MAX || node as usize >= nodes.len() {
                    anomalies.push(format!(
                        "expression {name} binds node {node}, outside the {}-node table",
                        nodes.len()
                    ));
                } else if let Some(mesh_index) =
                    nodes[node as usize].get("mesh").and_then(|m| m.as_u64())
                    && let Some(counts) = mesh_target_counts.get(mesh_index as usize)
                    && let Some(min) = counts.iter().min()
                    && target_index >= *min
                {
                    anomalies.push(format!(
                        "expression {name} binds target index {target_index} on mesh \
                         {mesh_index}, which carries {min} morph targets per primitive"
                    ));
                }
                bind_rows.push(json!({
                    "node": if node == u64::MAX { Value::Null } else { json!(node) },
                    "node_name": node_name(nodes, node),
                    "index": if target_index == u64::MAX { Value::Null } else { json!(target_index) },
                    "weight": bind.get("weight").cloned().unwrap_or(Value::Null),
                }));
            }
            let color_binds = entry
                .get("materialColorBinds")
                .cloned()
                .unwrap_or_else(|| json!([]));
            let texture_binds = entry
                .get("textureTransformBinds")
                .cloned()
                .unwrap_or_else(|| json!([]));
            material_total += as_array(&color_binds).len() + as_array(&texture_binds).len();
            rows.push(json!({
                "name": name,
                "preset": if kind == "preset" { json!(name) } else { Value::Null },
                "kind": kind,
                "is_binary": entry.get("isBinary").cloned().unwrap_or(Value::Null),
                "binds": bind_rows,
                "material_color_binds": color_binds,
                "texture_transform_binds": texture_binds,
            }));
        }
    }
    let count = rows.len();
    (rows, count, bind_total, material_total)
}

/// 0.x secondary animation: collider groups and spring bone
/// groups, with node references resolved to names.
fn census_spring_0x(vrm: &Value, nodes: &[&Value], anomalies: &mut Vec<String>) -> Value {
    let secondary = vrm
        .get("secondaryAnimation")
        .cloned()
        .unwrap_or(Value::Null);
    let collider_groups_v = secondary
        .get("colliderGroups")
        .cloned()
        .unwrap_or(Value::Null);
    let mut collider_rows: Vec<Value> = Vec::new();
    let mut collider_total = 0usize;
    for (gi, group) in as_array(&collider_groups_v).iter().enumerate() {
        let node = get_u64(group, "node").unwrap_or(u64::MAX);
        if node == u64::MAX || node as usize >= nodes.len() {
            anomalies.push(format!(
                "spring collider group {gi} claims node {node}, outside the {}-node table",
                nodes.len()
            ));
        }
        let colliders = group.get("colliders").cloned().unwrap_or_else(|| json!([]));
        collider_total += as_array(&colliders).len();
        collider_rows.push(json!({
            "index": gi,
            "node": if node == u64::MAX { Value::Null } else { json!(node) },
            "node_name": node_name(nodes, node),
            "colliders": colliders,
        }));
    }
    let bone_groups_v = secondary.get("boneGroups").cloned().unwrap_or(Value::Null);
    let mut bone_rows: Vec<Value> = Vec::new();
    let mut joint_total = 0usize;
    for (gi, group) in as_array(&bone_groups_v).iter().enumerate() {
        let bones_v = group.get("bones").cloned().unwrap_or(Value::Null);
        let bone_indices = as_array(&bones_v);
        joint_total += bone_indices.len();
        let mut joint_rows: Vec<Value> = Vec::new();
        for bone in &bone_indices {
            let node = bone.as_u64().unwrap_or(u64::MAX);
            if node == u64::MAX || node as usize >= nodes.len() {
                anomalies.push(format!(
                    "spring bone group {gi} claims joint node {node}, outside the {}-node table",
                    nodes.len()
                ));
            }
            joint_rows.push(json!({
                "node": if node == u64::MAX { Value::Null } else { json!(node) },
                "node_name": node_name(nodes, node),
            }));
        }
        let collider_refs = group
            .get("colliderGroups")
            .cloned()
            .unwrap_or_else(|| json!([]));
        for r in as_array(&collider_refs) {
            if let Some(ri) = r.as_u64()
                && ri as usize >= collider_rows.len()
            {
                anomalies.push(format!(
                    "spring bone group {gi} references collider group {ri}, \
                     outside the {}-group table",
                    collider_rows.len()
                ));
            }
        }
        bone_rows.push(json!({
            "index": gi,
            "comment": get_str(group, "comment"),
            "joints": joint_rows,
            "joint_count": bone_indices.len(),
            "collider_group_refs": collider_refs,
            "stiffiness": group.get("stiffiness").cloned().unwrap_or(Value::Null),
            "gravity_power": group.get("gravityPower").cloned().unwrap_or(Value::Null),
            "gravity_dir": group.get("gravityDir").cloned().unwrap_or(Value::Null),
            "drag_force": group.get("dragForce").cloned().unwrap_or(Value::Null),
            "center": group.get("center").cloned().unwrap_or(Value::Null),
            "hit_radius": group.get("hitRadius").cloned().unwrap_or(Value::Null),
        }));
    }
    json!({
        "source_extension": "VRM.secondaryAnimation",
        "collider_groups": collider_rows,
        "collider_group_count": as_array(&collider_groups_v).len(),
        "collider_count": collider_total,
        "bone_groups": bone_rows,
        "bone_group_count": as_array(&bone_groups_v).len(),
        "joint_count": joint_total,
    })
}

/// 1.0 spring bone: the separate `VRMC_springBone` extension.
fn census_spring_1_0(extensions: &Value, nodes: &[&Value], anomalies: &mut Vec<String>) -> Value {
    let Some(spring) = extensions.get("VRMC_springBone") else {
        return json!({
            "source_extension": null,
            "collider_group_count": 0,
            "collider_count": 0,
            "bone_group_count": 0,
            "joint_count": 0,
        });
    };
    let colliders_v = spring.get("colliders").cloned().unwrap_or(Value::Null);
    let mut collider_rows: Vec<Value> = Vec::new();
    for (ci, collider) in as_array(&colliders_v).iter().enumerate() {
        let node = get_u64(collider, "node").unwrap_or(u64::MAX);
        if node == u64::MAX || node as usize >= nodes.len() {
            anomalies.push(format!(
                "springBone collider {ci} claims node {node}, outside the {}-node table",
                nodes.len()
            ));
        }
        collider_rows.push(json!({
            "index": ci,
            "node": if node == u64::MAX { Value::Null } else { json!(node) },
            "node_name": node_name(nodes, node),
            "shape": collider.get("shape").cloned().unwrap_or(Value::Null),
        }));
    }
    let groups_v = spring.get("colliderGroups").cloned().unwrap_or(Value::Null);
    let springs_v = spring.get("springs").cloned().unwrap_or(Value::Null);
    let mut spring_rows: Vec<Value> = Vec::new();
    let mut joint_total = 0usize;
    for (si, spring_row) in as_array(&springs_v).iter().enumerate() {
        let joints_v = spring_row.get("joints").cloned().unwrap_or(Value::Null);
        let joints = as_array(&joints_v);
        joint_total += joints.len();
        let joint_rows: Vec<Value> = joints
            .iter()
            .map(|joint| {
                let node = get_u64(joint, "node").unwrap_or(u64::MAX);
                if node == u64::MAX || node as usize >= nodes.len() {
                    anomalies.push(format!(
                        "springBone spring {si} claims joint node {node}, \
                         outside the {}-node table",
                        nodes.len()
                    ));
                }
                json!({
                    "node": if node == u64::MAX { Value::Null } else { json!(node) },
                    "node_name": node_name(nodes, node),
                    "hit_radius": joint.get("hitRadius").cloned().unwrap_or(Value::Null),
                    "stiffness": joint.get("stiffness").cloned().unwrap_or(Value::Null),
                    "gravity_power": joint.get("gravityPower").cloned().unwrap_or(Value::Null),
                    "gravity_dir": joint.get("gravityDir").cloned().unwrap_or(Value::Null),
                    "drag_force": joint.get("dragForce").cloned().unwrap_or(Value::Null),
                })
            })
            .collect();
        spring_rows.push(json!({
            "index": si,
            "name": get_str(spring_row, "name"),
            "joints": joint_rows,
            "joint_count": joints.len(),
            "center": spring_row.get("center").cloned().unwrap_or(Value::Null),
            "collider_group_refs": spring_row
                .get("colliderGroups")
                .cloned()
                .unwrap_or_else(|| json!([])),
        }));
    }
    json!({
        "source_extension": "VRMC_springBone",
        "spec_version": get_str(spring, "specVersion"),
        "colliders": collider_rows,
        "collider_count": collider_rows.len(),
        "collider_groups": groups_v,
        "collider_group_count": as_array(&groups_v).len(),
        "springs": spring_rows,
        "bone_group_count": spring_rows.len(),
        "joint_count": joint_total,
    })
}

fn census_first_person_0x(vrm: &Value, nodes: &[&Value], anomalies: &mut Vec<String>) -> Value {
    let fp = vrm.get("firstPerson").cloned().unwrap_or(Value::Null);
    let bone = fp.get("firstPersonBone").and_then(|b| b.as_u64());
    if let Some(b) = bone
        && b as usize >= nodes.len()
    {
        anomalies.push(format!(
            "firstPersonBone claims node {b}, outside the {}-node table",
            nodes.len()
        ));
    }
    let annotations = fp
        .get("meshAnnotations")
        .cloned()
        .unwrap_or_else(|| json!([]));
    json!({
        "first_person_bone": bone,
        "first_person_bone_name": bone.and_then(|b| node_name(nodes, b)),
        "first_person_bone_offset": fp.get("firstPersonBoneOffset").cloned().unwrap_or(Value::Null),
        "mesh_annotations": annotations,
        "look_at_type": get_str(&fp, "lookAtTypeName"),
        "look_at_horizontal_inner": fp.get("lookAtHorizontalInner").cloned().unwrap_or(Value::Null),
        "look_at_horizontal_outer": fp.get("lookAtHorizontalOuter").cloned().unwrap_or(Value::Null),
        "look_at_vertical_down": fp.get("lookAtVerticalDown").cloned().unwrap_or(Value::Null),
        "look_at_vertical_up": fp.get("lookAtVerticalUp").cloned().unwrap_or(Value::Null),
    })
}

fn census_first_person_1_0(vrm: &Value, nodes: &[&Value], anomalies: &mut Vec<String>) -> Value {
    let fp = vrm.get("firstPerson").cloned().unwrap_or(Value::Null);
    let annotations_v = fp.get("meshAnnotations").cloned().unwrap_or(Value::Null);
    let mut annotation_rows: Vec<Value> = Vec::new();
    for ann in as_array(&annotations_v) {
        let node = get_u64(ann, "node").unwrap_or(u64::MAX);
        if node == u64::MAX || node as usize >= nodes.len() {
            anomalies.push(format!(
                "firstPerson meshAnnotation claims node {node}, outside the {}-node table",
                nodes.len()
            ));
        }
        annotation_rows.push(json!({
            "node": if node == u64::MAX { Value::Null } else { json!(node) },
            "node_name": node_name(nodes, node),
            "type": get_str(ann, "type"),
        }));
    }
    let look_at = vrm.get("lookAt").cloned().unwrap_or(Value::Null);
    json!({
        "mesh_annotations": annotation_rows,
        "look_at_type": get_str(&look_at, "type"),
        "look_at_range_map_horizontal_inner": look_at
            .get("rangeMapHorizontalInner")
            .cloned()
            .unwrap_or(Value::Null),
        "look_at_range_map_horizontal_outer": look_at
            .get("rangeMapHorizontalOuter")
            .cloned()
            .unwrap_or(Value::Null),
        "look_at_range_map_vertical_down": look_at
            .get("rangeMapVerticalDown")
            .cloned()
            .unwrap_or(Value::Null),
        "look_at_range_map_vertical_up": look_at
            .get("rangeMapVerticalUp")
            .cloned()
            .unwrap_or(Value::Null),
    })
}

/// 0.x materials: the `materialProperties` table is the MToon
/// census of record; it is joined to the glTF material table by
/// index and carried with its property maps verbatim.
fn census_materials_0x(
    vrm: &Value,
    gltf_materials: &[&Value],
    anomalies: &mut Vec<String>,
) -> Vec<Value> {
    let props_v = vrm
        .get("materialProperties")
        .cloned()
        .unwrap_or(Value::Null);
    let props = as_array(&props_v);
    if props.len() != gltf_materials.len() {
        anomalies.push(format!(
            "materialProperties carries {} entries against {} glTF materials",
            props.len(),
            gltf_materials.len()
        ));
    }
    props
        .iter()
        .enumerate()
        .map(|(i, m)| {
            json!({
                "index": i,
                "name": get_str(m, "name"),
                "gltf_name": gltf_materials
                    .get(i)
                    .and_then(|g| get_str(g, "name").map(|s| s.to_string())),
                "shader": get_str(m, "shader"),
                "render_queue": m.get("renderQueue").cloned().unwrap_or(Value::Null),
                "float_properties": m.get("floatProperties").cloned().unwrap_or(Value::Null),
                "vector_properties": m.get("vectorProperties").cloned().unwrap_or(Value::Null),
                "texture_properties": m.get("textureProperties").cloned().unwrap_or(Value::Null),
                "keyword_map": m.get("keywordMap").cloned().unwrap_or(Value::Null),
                "tag_map": m.get("tagMap").cloned().unwrap_or(Value::Null),
            })
        })
        .collect()
}

/// 1.0 materials: the glTF material table, with the
/// `VRMC_materials_mtoon` and unlit extension carriage per
/// material.
fn census_materials_1_0(gltf_materials: &[&Value]) -> Vec<Value> {
    gltf_materials
        .iter()
        .enumerate()
        .map(|(i, m)| {
            let exts = m.get("extensions").cloned().unwrap_or(Value::Null);
            let mtoon = exts.get("VRMC_materials_mtoon");
            json!({
                "index": i,
                "name": get_str(m, "name"),
                "alpha_mode": get_str(m, "alphaMode"),
                "double_sided": m.get("doubleSided").cloned().unwrap_or(Value::Null),
                "unlit": exts.get("KHR_materials_unlit").is_some(),
                "mtoon": mtoon.is_some(),
                "mtoon_spec_version": mtoon.and_then(|t| get_str(t, "specVersion")),
            })
        })
        .collect()
}

/// `census_vrm` — census one VRM model file.
pub fn census_vrm(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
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
    let mut report = census_vrm_document(&bytes);
    if let Some(obj) = report.as_object_mut() {
        obj.insert("file".to_string(), json!(file_name));
    }
    let mut evidence_record = Evidence::new("census_vrm", "game");
    if let Ok(subject) = subject_for_file_with_bound(&target, ARCHIVE_TARGET_BYTES_MAX) {
        evidence_record.subject = Some(subject);
    }
    evidence_record.add_finding(Finding::new("vrm_census", Confidence::Observed, report));
    Ok(evidence_record.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::glbpack::make_glb;

    const BONES16: [&str; 16] = [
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

    fn nodes16() -> Vec<Value> {
        (0..16)
            .map(|i| json!({"name": format!("J_Bip_{i}")}))
            .collect()
    }

    /// A small complete VRM 0.x document: 16 required humanoid
    /// bones, one face mesh with two named morph targets, the
    /// five viseme groups + blink + joy, one spring collider
    /// group and bone group, one MToon material, CC0 meta.
    fn vrm0_doc() -> Value {
        let human_bones: Vec<Value> = BONES16
            .iter()
            .enumerate()
            .map(|(i, b)| json!({"bone": b, "node": i, "useDefaultValues": true}))
            .collect();
        let group = |name: &str, preset: &str, index: u64| {
            json!({
                "name": name,
                "presetName": preset,
                "binds": [{"mesh": 0, "index": index, "weight": 100}],
                "materialValues": [],
            })
        };
        json!({
            "asset": {"version": "2.0", "generator": "fixture"},
            "extensionsUsed": ["VRM"],
            "nodes": nodes16(),
            "skins": [{"joints": (0..16).collect::<Vec<_>>() }],
            "accessors": [{"count": 6}, {"count": 3}],
            "meshes": [{
                "name": "Face",
                "extras": {"targetNames": ["Mth_A", "Eye_Blink"]},
                "primitives": [{
                    "material": 0,
                    "indices": 0,
                    "attributes": {"POSITION": 1},
                    "targets": [{"POSITION": 1}, {"POSITION": 1}],
                }],
            }],
            "materials": [{"name": "FaceMat"}],
            "extensions": {
                "VRM": {
                    "exporterVersion": "UniVRM-0.44",
                    "meta": {
                        "title": "Fixture",
                        "author": "Tester",
                        "licenseName": "CC0",
                        "allowedUserName": "Everyone",
                    },
                    "humanoid": {"humanBones": human_bones},
                    "blendShapeMaster": {"blendShapeGroups": [
                        group("A", "a", 0),
                        group("I", "i", 1),
                        group("U", "u", 0),
                        group("E", "e", 1),
                        group("O", "o", 0),
                        group("Blink", "blink", 1),
                        group("Joy", "joy", 0),
                    ]},
                    "secondaryAnimation": {
                        "colliderGroups": [{
                            "node": 3,
                            "colliders": [{"offset": {"x": 0, "y": 0, "z": 0}, "radius": 0.1}],
                        }],
                        "boneGroups": [{
                            "comment": "hair",
                            "bones": [4, 5],
                            "colliderGroups": [0],
                            "stiffiness": 0.5,
                            "gravityPower": 1.0,
                            "gravityDir": {"x": 0, "y": -1, "z": 0},
                            "dragForce": 0.5,
                            "center": 0,
                            "hitRadius": 0.02,
                        }],
                    },
                    "firstPerson": {
                        "firstPersonBone": 3,
                        "firstPersonBoneOffset": {"x": 0, "y": 0.06, "z": 0},
                        "meshAnnotations": [],
                        "lookAtTypeName": "Bone",
                    },
                    "materialProperties": [{
                        "name": "FaceMat",
                        "shader": "VRM/MToon",
                        "renderQueue": 2000,
                        "floatProperties": {"_ShadeToony": 0.9},
                        "vectorProperties": {},
                        "textureProperties": {},
                        "keywordMap": {},
                        "tagMap": {},
                    }],
                }
            }
        })
    }

    #[test]
    fn census_vrm_0x_full_document() {
        let report = census_vrm_document(&make_glb(&vrm0_doc()));
        assert_eq!(report["outcome"], "censused");
        assert_eq!(report["spec"], "VRM 0.x");
        assert_eq!(report["counts"]["nodes"], 16);
        assert_eq!(report["counts"]["triangles"], 2);
        assert_eq!(report["counts"]["morph_target_instances"], 2);
        assert_eq!(report["counts"]["blendshape_groups"], 7);
        assert_eq!(report["counts"]["blendshape_binds"], 7);
        assert_eq!(report["humanoid"]["count"], 16);
        assert_eq!(report["humanoid"]["missing_required"], json!([]));
        assert_eq!(report["licence"]["classification"], "cc0");
        assert_eq!(report["licence"]["block"]["title"], "Fixture");
        assert_eq!(report["secondary_motion"]["collider_count"], 1);
        assert_eq!(report["secondary_motion"]["joint_count"], 2);
        assert_eq!(report["materials"][0]["shader"], "VRM/MToon");
        // The bind on group A resolves to the file's own target name.
        let groups = report["blendshapes"]["groups"].as_array().unwrap();
        assert_eq!(groups[0]["binds"][0]["target_name"], "Mth_A");
        assert_eq!(groups[0]["binds"][0]["mesh_name"], "Face");
        assert_eq!(report["anomalies"], json!([]));
    }

    #[test]
    fn census_vrm_truncated_glb_is_refused_by_name() {
        let bytes = make_glb(&vrm0_doc());
        let report = census_vrm_document(&bytes[..bytes.len() / 2]);
        assert_eq!(report["outcome"], "refused");
        assert!(
            report["reason"].as_str().unwrap().contains("truncated"),
            "reason names the truncation: {report}"
        );
    }

    #[test]
    fn census_vrm_non_vrm_glb_is_refused_by_name() {
        let doc = json!({
            "asset": {"version": "2.0"},
            "nodes": [{"name": "Root"}],
        });
        let report = census_vrm_document(&make_glb(&doc));
        assert_eq!(report["outcome"], "refused");
        assert!(
            report["reason"]
                .as_str()
                .unwrap()
                .contains("no VRM extension"),
            "reason names the missing extension: {report}"
        );
    }

    #[test]
    fn census_vrm_unrecognised_licence_is_refused_not_defaulted() {
        let mut doc = vrm0_doc();
        doc["extensions"]["VRM"]["meta"]["licenseName"] = json!("CC_BY_NC_ND_PLUS");
        let report = census_vrm_document(&make_glb(&doc));
        assert_eq!(report["outcome"], "refused");
        let reason = report["reason"].as_str().unwrap();
        assert!(
            reason.contains("CC_BY_NC_ND_PLUS"),
            "reason names the claim: {reason}"
        );
        assert_eq!(report["licence"]["classification"], "unrecognised");
        // The verbatim block still travels with the refusal.
        assert_eq!(
            report["licence"]["block"]["licenseName"],
            "CC_BY_NC_ND_PLUS"
        );
    }

    #[test]
    fn census_vrm_other_licence_without_url_is_refused() {
        let mut doc = vrm0_doc();
        doc["extensions"]["VRM"]["meta"] = json!({"title": "Fixture", "licenseName": "Other"});
        let report = census_vrm_document(&make_glb(&doc));
        assert_eq!(report["outcome"], "refused");
        assert_eq!(report["licence"]["classification"], "other_without_url");
    }

    #[test]
    fn census_vrm_missing_meta_is_refused() {
        let mut doc = vrm0_doc();
        doc["extensions"]["VRM"]
            .as_object_mut()
            .unwrap()
            .remove("meta");
        let report = census_vrm_document(&make_glb(&doc));
        assert_eq!(report["outcome"], "refused");
        assert!(
            report["reason"].as_str().unwrap().contains("no meta block"),
            "reason names the missing block: {report}"
        );
    }

    #[test]
    fn census_vrm_dangling_bind_is_a_named_anomaly() {
        let mut doc = vrm0_doc();
        doc["extensions"]["VRM"]["blendShapeMaster"]["blendShapeGroups"][0]["binds"][0]["index"] =
            json!(9);
        let report = census_vrm_document(&make_glb(&doc));
        assert_eq!(report["outcome"], "censused");
        let anomalies = report["anomalies"].as_array().unwrap();
        assert_eq!(anomalies.len(), 1);
        assert!(
            anomalies[0].as_str().unwrap().contains("group A"),
            "anomaly names the group: {anomalies:?}"
        );
    }

    #[test]
    fn census_vrm_missing_required_bone_is_named() {
        let mut doc = vrm0_doc();
        doc["extensions"]["VRM"]["humanoid"]["humanBones"]
            .as_array_mut()
            .unwrap()
            .retain(|e| e["bone"] != "head");
        let report = census_vrm_document(&make_glb(&doc));
        assert_eq!(report["humanoid"]["missing_required"], json!(["head"]));
        assert!(
            report["anomalies"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a.as_str().unwrap().contains("head")),
            "anomaly names the missing bone: {report}"
        );
    }

    /// A small VRM 1.0 document: VRMC_vrm with the object-form
    /// humanoid map, a preset expression with one morph bind,
    /// and a VRMC_springBone spring with one joint.
    fn vrm1_doc() -> Value {
        let mut human_bones = serde_json::Map::new();
        for (i, b) in BONES16.iter().enumerate() {
            human_bones.insert(b.to_string(), json!({"node": i}));
        }
        let mut nodes = nodes16();
        nodes[0]["mesh"] = json!(0);
        json!({
            "asset": {"version": "2.0", "generator": "fixture-1.0"},
            "extensionsUsed": ["VRMC_vrm", "VRMC_springBone", "VRMC_materials_mtoon"],
            "nodes": nodes,
            "accessors": [{"count": 3}, {"count": 3}],
            "meshes": [{
                "name": "Face",
                "primitives": [{
                    "material": 0,
                    "indices": 0,
                    "attributes": {"POSITION": 1},
                    "targets": [{"POSITION": 1}],
                }],
            }],
            "materials": [{
                "name": "FaceMat",
                "extensions": {"VRMC_materials_mtoon": {"specVersion": "1.0"}},
            }],
            "extensions": {
                "VRMC_vrm": {
                    "specVersion": "1.0",
                    "meta": {
                        "name": "Fixture1",
                        "version": "1",
                        "authors": ["Tester"],
                        "licenseUrl": "https://creativecommons.org/publicdomain/zero/1.0/",
                        "avatarPermission": "onlyAuthor",
                        "allowRedistribution": false,
                    },
                    "humanoid": {"humanBones": human_bones},
                    "expressions": {
                        "preset": {
                            "happy": {
                                "morphTargetBinds": [{"node": 0, "index": 0, "weight": 1.0}],
                                "materialColorBinds": [],
                                "textureTransformBinds": [],
                            }
                        },
                        "custom": {},
                    },
                    "lookAt": {"type": "bone"},
                    "firstPerson": {
                        "meshAnnotations": [{"node": 3, "type": "bothView"}],
                    },
                },
                "VRMC_springBone": {
                    "specVersion": "1.0",
                    "colliders": [{
                        "node": 1,
                        "shape": {"sphere": {"offset": [0, 0, 0], "radius": 0.1}},
                    }],
                    "colliderGroups": [{"name": "g", "colliders": [0]}],
                    "springs": [{
                        "name": "s",
                        "joints": [{
                            "node": 2,
                            "hitRadius": 0.02,
                            "stiffness": 1.0,
                            "gravityPower": 1.0,
                            "gravityDir": [0, -1, 0],
                            "dragForce": 0.5,
                        }],
                        "colliderGroups": [0],
                    }],
                }
            }
        })
    }

    #[test]
    fn census_vrm_1_0_full_document() {
        let report = census_vrm_document(&make_glb(&vrm1_doc()));
        assert_eq!(report["outcome"], "censused");
        assert_eq!(report["spec"], "VRM 1.0");
        assert_eq!(report["humanoid"]["count"], 16);
        assert_eq!(report["humanoid"]["missing_required"], json!([]));
        assert_eq!(report["licence"]["classification"], "cc0");
        assert_eq!(report["licence"]["block"]["name"], "Fixture1");
        assert_eq!(report["counts"]["blendshape_groups"], 1);
        assert_eq!(report["counts"]["blendshape_binds"], 1);
        assert_eq!(
            report["secondary_motion"]["source_extension"],
            "VRMC_springBone"
        );
        assert_eq!(report["secondary_motion"]["joint_count"], 1);
        assert_eq!(report["secondary_motion"]["collider_count"], 1);
        assert_eq!(report["materials"][0]["mtoon"], true);
        assert_eq!(report["first_person"]["look_at_type"], "bone");
        assert_eq!(report["anomalies"], json!([]));
    }
}
