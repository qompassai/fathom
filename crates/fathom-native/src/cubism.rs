//! Cubism model census reader (game-extract lane).
//!
//! Censuses one Live2D model directory in its loose,
//! post-extraction form: the `.model3.json` file references
//! and parameter groups, the `.cdi3.json` display record when
//! shipped, any `.exp3.json` expressions, and the `.moc3`
//! binary itself — header, canvas info, part / drawable /
//! parameter ID tables read structurally from the binary's
//! own offset table.
//!
//! Honesty contract: the moc3 offset-table layout (count
//! info at entry 0, canvas info at entry 1, part IDs at
//! entry 3, drawable IDs at entry 33, parameter IDs at
//! entry 50) is implemented in full for moc3 version 5 —
//! the layout verified against the estate's eight
//! shipped-model fixtures (three titles, 2026-11-02). For
//! versions 2, 3 and 4 the same core layout (counts,
//! canvas, the three ID tables, parameter ranges at
//! entries 51-53) is verified empirically (2026-12-20,
//! Hypnosis Knight-Princess v1.02: all 110 shipped models,
//! versions 2/3/4, 480-entry offset tables; parameter
//! ranges finite with min <= default <= max on 110/110,
//! canvas sane on 110/110, count fields 0/5 reconciled
//! against the models' own cdi3 records — parts exact on
//! 90/102 parseable records with the remainder off by one
//! part slot in either direction, parameters exact on
//! 99/102; the moc3's own tables are the census of
//! record, the cdi3 is the cross-check). The extended
//! sections below (deformers, bindings, geometry, draw
//! order, parent indices) remain version-5-only: on older
//! versions they are recorded as unrecorded, never parsed
//! by analogy. Versions outside 2-5 fail closed as
//! unsupported. Drawable parent-part indices are located by a
//! range-validated scan of the arrays following the
//! drawable ID table and are reported with the array's file
//! offset so the attribution is auditable; when no array
//! validates, parent parts are recorded as unrecorded.
//! Section map, deformer table, and parameter bindings
//! (the matrix-3 extension, 2026-12-08): the census also
//! emits the moc3's full offset-table section map (every
//! nonzero entry with its offset and span to the next
//! distinct offset or EOF, labelled where this reader has
//! a verified assignment, unlabelled otherwise), the
//! deformer table (IDs, types, parent part/deformer, warp
//! grid dimensions and keyform counts, rotation base
//! angles - entries 11, 15-17, 21, 23, 24, 27, 28), and
//! the resolved binding layer (parameter bindings,
//! entries 56, 57, 75-77, closed against count-info
//! field 13; keyform bindings, entries 72-74, closed
//! against fields 11 and 12; object references at
//! entries 12, 19, 25, 34 under the keyform-count
//! product identity). Each is
//! validated all-or-nothing like the geometry sections
//! and recorded as unrecorded when it does not reconcile.
//!
//! Deformer keyform data (the deformer-recovery extension,
//! 2026-12-27): the census also recovers the deformer
//! keyforms' own data — each warp keyform's grid points
//! from the head of the keyform-position array (entry 71),
//! where keyform windows pack in warp-ordinal order at
//! (rows+1) × (cols+1) xy points per keyform, zero-padded
//! to a multiple of 16 floats, with the per-record scalar
//! and float-offset tables at entries 59 and 60 and the
//! keyform-unit begins at entry 20; and each rotation
//! keyform's seven parallel f32 fields at entries 61–67
//! (a constant-1.0 scalar, the angle in degrees, the
//! origin x/y, a per-deformer scale, and two zero fields),
//! grouped by rotation ordinal via entries 26/27 and
//! closed against count-info field 8. The layout was
//! identified arithmetically on seven shipped specimens
//! (closure exact on 7/7; lane account: hatch
//! ~/workspace/live2d-engines-20261227/FATHOM-DEFORMER-ACCOUNT.md).
//! Two new-generation features are reported by extent
//! only, their semantics not identified: entry-60 records
//! past the warp keyforms on the two largest specimens,
//! and keyform slots past the drawable-owned ones; the
//! reader bounds and counts them without interpreting
//! them, and five of the seven specimens are complete
//! files carrying neither.
//! Parent-part attribution prefers the format's own
//! entry-39 table over the historical scan (see
//! direct_parent_indices): the scan's first range-valid
//! array after the drawable ID table is, on real shipped
//! models, the keyform-count table (entry 36) whenever
//! every keyform count is a valid part index, and the
//! scan's attribution silently displaced the true table -
//! which then also failed the geometry cross-check and
//! dropped geometry for every such model (reproduced
//! 2026-12-08 on Radium + all five Hypnotic Eyes models:
//! geometry unrecorded 6/6 before this cure).
//!
//! Drawable geometry and draw order (the G3 extension):
//! per-drawable vertex counts, UVs, position indices,
//! clipping-mask indices, texture numbers, drawable flags,
//! parent-deformer indices, and per-keyform vertex
//! positions / opacities / draw orders are read from the
//! offset-table entries the estate's lumen importer map
//! assigns to them (entries 35–48, 68–71, 78–80), and the
//! draw-order group table from entries 81–87. That section
//! map is the OpenL2D community layout as implemented and
//! layout-verified by the estate's lumen moc3 parser
//! against official sample models; this reader implements
//! it for version 5 only, like the rest of the reader.
//! Geometry is reported only when every count identity
//! reconciles (UV totals, index totals, per-drawable
//! ranges, keyform position windows, mask ranges); a file
//! whose geometry sections do not reconcile records
//! geometry as unrecorded, never partially or by analogy.
//! The draw-order group table is validated the same way
//! and recorded separately, so a file can carry geometry
//! without a validated draw-order table and vice versa.
//!
//! Content census (R8): `.exp3.json` parameter values and
//! blends, `.motion3.json` curve facts, and the
//! `.physics3.json` document are censused as content, not
//! just references. The physics3 document is carried
//! **verbatim** (the full parsed JSON) in the retained
//! census document: physics is the leakiest mapping seam
//! downstream (multi-input blends, normalization, non-tip
//! outputs), so no field is summarized away at this
//! layer. A model directory without `.model3.json`
//! censuses the binary alone and states that group bindings
//! are unrecorded — several shipped games drive blink and
//! gaze by parameter name and ship no group record at all.

use serde_json::{Value, json};
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::{
    CUBISM_ART_MESH_KEYFORMS_MAX, CUBISM_DRAW_ORDER_GROUP_OBJECTS_MAX,
    CUBISM_DRAW_ORDER_GROUPS_MAX, CUBISM_DRAWABLE_MASKS_MAX, CUBISM_DRAWABLES_MAX,
    CUBISM_ID_SLOT_BYTES, CUBISM_KEYFORM_POSITIONS_MAX, CUBISM_PARAMETERS_MAX, CUBISM_PARTS_MAX,
    CUBISM_POSITION_INDICES_MAX, CUBISM_UV_VALUES_MAX, FILE_COUNT_MAX, TARGET_BYTES_MAX,
};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};

/// Offset-table entry indices in the version-5 moc3 layout.
const CANVAS_INFO_ENTRY: usize = 1;
const COUNT_INFO_ENTRY: usize = 0;
const DRAWABLE_FLAGS_ENTRY: usize = 42;
const DRAWABLE_IDS_ENTRY: usize = 33;
const DRAWABLE_MASKS_ENTRY: usize = 80;
const DRAW_ORDER_GROUP_MAXIMUMS_ENTRY: usize = 84;
const DRAW_ORDER_GROUP_MINIMUMS_ENTRY: usize = 85;
const DRAW_ORDER_GROUP_OBJECT_BEGINS_ENTRY: usize = 81;
const DRAW_ORDER_GROUP_OBJECT_COUNTS_ENTRY: usize = 82;
const DRAW_ORDER_OBJECT_INDICES_ENTRY: usize = 87;
const DRAW_ORDER_OBJECT_TYPES_ENTRY: usize = 86;
const KEYFORM_POSITIONS_ENTRY: usize = 71;
const MESH_BEGIN_INDICES_ENTRY: usize = 35;
const MESH_COUNTS_ENTRY: usize = 36;
const MESH_KEYFORM_DRAW_ORDERS_ENTRY: usize = 69;
const MESH_KEYFORM_OPACITIES_ENTRY: usize = 68;
const MESH_KEYFORM_POSITION_BEGINS_ENTRY: usize = 70;
const MESH_MASK_BEGIN_INDICES_ENTRY: usize = 47;
const MESH_MASK_COUNTS_ENTRY: usize = 48;
const MESH_PARENT_DEFORMER_INDICES_ENTRY: usize = 40;
const MESH_PARENT_PART_INDICES_ENTRY: usize = 39;
const MESH_POSITION_INDEX_BEGIN_INDICES_ENTRY: usize = 45;
const MESH_POSITION_INDEX_COUNTS_ENTRY: usize = 46;
const MESH_TEXTURE_NUMBERS_ENTRY: usize = 41;
const MESH_UV_BEGIN_INDICES_ENTRY: usize = 44;
const MESH_VERTEX_COUNTS_ENTRY: usize = 43;
const PARAMETER_DEFAULTS_ENTRY: usize = 53;
const PARAMETER_IDS_ENTRY: usize = 50;
const PARAMETER_MAXIMA_ENTRY: usize = 51;
const PARAMETER_MINIMA_ENTRY: usize = 52;
const PART_IDS_ENTRY: usize = 3;
const BINDING_KEY_BEGINS_ENTRY: usize = 75;
const BINDING_KEY_COUNTS_ENTRY: usize = 76;
const DEFORMER_KEYFORM_BINDING_ENTRY: usize = 12;
const DEFORMER_SPECIFIC_INDICES_ENTRY: usize = 18;
const KEYFORM_BINDING_BEGINS_ENTRY: usize = 73;
const KEYFORM_BINDING_COUNTS_ENTRY: usize = 74;
const KEYS_ENTRY: usize = 77;
const MESH_KEYFORM_BINDING_ENTRY: usize = 34;
const PARAMETER_BINDING_INDEX_ENTRY: usize = 72;
const ROTATION_KEYFORM_BINDING_ENTRY: usize = 25;
const WARP_KEYFORM_BINDING_ENTRY: usize = 19;
const COUNT_KEYFORM_BINDING_INDEX_FIELD: usize = 11;
const COUNT_KEYFORM_BINDINGS_FIELD: usize = 12;
const COUNT_KEYS_FIELD: usize = 14;
const COUNT_PARAM_BINDINGS_FIELD: usize = 13;
const DEFORMER_IDS_ENTRY: usize = 11;
const DEFORMER_PARENT_DEFORMER_ENTRY: usize = 16;
const DEFORMER_PARENT_PART_ENTRY: usize = 15;
const DEFORMER_TYPES_ENTRY: usize = 17;
const PARAM_BINDING_BEGINS_ENTRY: usize = 56;
const PARAM_BINDING_COUNTS_ENTRY: usize = 57;
const PART_PARENT_INDICES_ENTRY: usize = 9;
const ROTATION_BASE_ANGLES_ENTRY: usize = 28;
const ROTATION_KEYFORM_COUNTS_ENTRY: usize = 27;
const WARP_COLS_ENTRY: usize = 24;
const WARP_KEYFORM_COUNTS_ENTRY: usize = 21;
const WARP_ROWS_ENTRY: usize = 23;
const WARP_KEYFORM_BEGINS_ENTRY: usize = 20;
const ROTATION_KEYFORM_BEGINS_ENTRY: usize = 26;
const DEFORMER_KEYFORM_SCALARS_ENTRY: usize = 59;
const DEFORMER_KEYFORM_POSITION_BEGINS_ENTRY: usize = 60;
const ROTATION_KEYFORM_SCALAR_A_ENTRY: usize = 61;
const ROTATION_KEYFORM_ANGLES_ENTRY: usize = 62;
const ROTATION_KEYFORM_ORIGIN_X_ENTRY: usize = 63;
const ROTATION_KEYFORM_ORIGIN_Y_ENTRY: usize = 64;
const ROTATION_KEYFORM_SCALAR_B_ENTRY: usize = 65;
const ROTATION_KEYFORM_FIELD_66_ENTRY: usize = 66;
const ROTATION_KEYFORM_FIELD_67_ENTRY: usize = 67;
/// Count-info field 8: the total rotation keyform count
/// (identified 2026-12-27 — it equals the sum of the
/// entry-27 counts on every specimen examined).
const COUNT_ROTATION_KEYFORMS_FIELD: usize = 8;
const POSITION_INDICES_ENTRY: usize = 79;
const UVS_ENTRY: usize = 78;

/// Count-info field indices past the first eight, in the
/// version-5 layout (the count info table carries 32 i32
/// fields; the reader's original eight are fields 0–7).
const COUNT_ART_MESH_KEYFORMS_FIELD: usize = 9;
const COUNT_DRAWABLE_MASKS_FIELD: usize = 17;
const COUNT_DRAW_ORDER_GROUP_OBJECTS_FIELD: usize = 19;
const COUNT_DRAW_ORDER_GROUPS_FIELD: usize = 18;
const COUNT_KEYFORM_POSITIONS_FIELD: usize = 10;
const COUNT_POSITION_INDICES_FIELD: usize = 16;
const COUNT_UVS_FIELD: usize = 15;
/// Count-info fields read by this reader, in field order
/// past the original eight: art-mesh keyforms, keyform
/// positions, UV values, position indices, drawable masks,
/// draw-order groups, draw-order group objects.
const EXTENDED_COUNT_FIELDS: [usize; 7] = [
    COUNT_ART_MESH_KEYFORMS_FIELD,
    COUNT_KEYFORM_POSITIONS_FIELD,
    COUNT_UVS_FIELD,
    COUNT_POSITION_INDICES_FIELD,
    COUNT_DRAWABLE_MASKS_FIELD,
    COUNT_DRAW_ORDER_GROUPS_FIELD,
    COUNT_DRAW_ORDER_GROUP_OBJECTS_FIELD,
];

/// The standard Cubism parameter vocabulary (the hand
/// census's STANDARD_40) plus the three channel names the
/// estate's ground-truth census counts as standard on the
/// antalion models — ParamBrowL_UpDown, ParamBrowR_UpDown,
/// ParamMouthOpen — which occur in no other corpus model.
const STANDARD_PARAMETERS: [&str; 43] = [
    "ParamAngleX",
    "ParamAngleY",
    "ParamAngleZ",
    "ParamArmLA",
    "ParamArmRA",
    "ParamArmLB",
    "ParamArmRB",
    "ParamHandL",
    "ParamHandR",
    "ParamEyeLOpen",
    "ParamEyeROpen",
    "ParamEyeLSmile",
    "ParamEyeRSmile",
    "ParamEyeBallX",
    "ParamEyeBallY",
    "ParamEyeBallForm",
    "ParamBrowLY",
    "ParamBrowRY",
    "ParamBrowLX",
    "ParamBrowRX",
    "ParamBrowLAngle",
    "ParamBrowRAngle",
    "ParamBrowLForm",
    "ParamBrowRForm",
    "ParamBrowL_UpDown",
    "ParamBrowR_UpDown",
    "ParamMouthForm",
    "ParamMouthOpen",
    "ParamMouthOpenY",
    "ParamCheek",
    "ParamBodyAngleX",
    "ParamBodyAngleY",
    "ParamBodyAngleZ",
    "ParamHairFront",
    "ParamHairSide",
    "ParamHairBack",
    "ParamHairFluffy",
    "ParamShoulderY",
    "ParamBustX",
    "ParamBustY",
    "ParamBaseX",
    "ParamBaseY",
    "ParamBreath",
];

/// Lowercase substrings marking an eye parameter (the hand
/// census's key set).
const EYE_PARAMETER_KEYS: [&str; 6] = ["eye", "blink", "blick", "brow", "gaze", "heart"];

fn mismatch(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message.into())
        .with_target("cubism model")
}

fn resource(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::ResourceConstraint, message.into()).with_target("cubism model")
}

fn truncated(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::Truncated, message.into()).with_target("cubism model")
}

fn unsupported(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::UnsupportedTarget, message.into()).with_target("cubism model")
}

/// Read one file whose size was checked against the target
/// bound before the read.
fn read_bounded(path: &Path) -> Result<Vec<u8>, FathomError> {
    let metadata = std::fs::metadata(path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot stat {}: {error}", path.display()),
        )
    })?;
    if metadata.len() > TARGET_BYTES_MAX {
        return Err(resource(format!(
            "{} declares {} bytes, over TARGET_BYTES_MAX ({TARGET_BYTES_MAX})",
            path.display(),
            metadata.len()
        )));
    }
    std::fs::read(path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot read {}: {error}", path.display()),
        )
    })
}

/// List a model directory: files at the top level and in
/// immediate subdirectories (texture sets ship in a sibling
/// folder in some rips), as (relative path, full path) pairs
/// sorted by relative path.
fn list_model_files(dir: &Path) -> Result<Vec<(String, PathBuf)>, FathomError> {
    let mut listing: Vec<(String, PathBuf)> = Vec::new();
    let mut subdirs: Vec<PathBuf> = Vec::new();
    let entries = std::fs::read_dir(dir).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot list model directory {}: {error}", dir.display()),
        )
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("cannot read a model directory entry: {error}"),
            )
        })?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() {
            subdirs.push(path);
        } else {
            listing.push((name, path));
        }
    }
    for subdir in subdirs {
        let sub_name = subdir
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let entries = std::fs::read_dir(&subdir).map_err(|error| {
            FathomError::new(
                ErrorCode::TargetUnavailable,
                format!(
                    "cannot list model subdirectory {}: {error}",
                    subdir.display()
                ),
            )
        })?;
        for entry in entries {
            let entry = entry.map_err(|error| {
                FathomError::new(
                    ErrorCode::TargetUnavailable,
                    format!("cannot read a model subdirectory entry: {error}"),
                )
            })?;
            let path = entry.path();
            if !path.is_dir() {
                let name = entry.file_name().to_string_lossy().into_owned();
                listing.push((format!("{sub_name}/{name}"), path));
            }
        }
    }
    if listing.len() > FILE_COUNT_MAX {
        return Err(resource(format!(
            "model directory holds {} files, over FILE_COUNT_MAX ({FILE_COUNT_MAX})",
            listing.len()
        )));
    }
    listing.sort();
    Ok(listing)
}

fn file_name_of(relative: &str) -> &str {
    relative.rsplit('/').next().unwrap_or(relative)
}

fn find_in_listing<'a>(
    listing: &'a [(String, PathBuf)],
    suffix: &str,
) -> Vec<&'a (String, PathBuf)> {
    listing
        .iter()
        .filter(|(relative, _)| relative.to_lowercase().ends_with(suffix))
        .collect()
}

/// The PNG pixel size from its header, when the file is one.
fn png_size(path: &Path) -> Option<(u32, u32)> {
    use std::io::Read;
    let mut head = [0_u8; 24];
    let mut file = std::fs::File::open(path).ok()?;
    file.read_exact(&mut head).ok()?;
    if &head[..8] != b"\x89PNG\r\n\x1a\n" {
        return None;
    }
    Some((
        u32::from_be_bytes(head[16..20].try_into().unwrap()),
        u32::from_be_bytes(head[20..24].try_into().unwrap()),
    ))
}

/// The parsed `.model3.json` record.
struct Model3 {
    expressions: Vec<Value>,
    file: String,
    groups: Vec<Value>,
    moc: Option<String>,
    motions: Vec<Value>,
    physics: Option<String>,
    pose: Option<String>,
    textures: Vec<String>,
    version: Option<Value>,
}

fn load_model3(listing: &[(String, PathBuf)]) -> Result<Option<Model3>, FathomError> {
    let candidates = find_in_listing(listing, ".model3.json");
    let Some((relative, path)) = candidates.first() else {
        return Ok(None);
    };
    let bytes = read_bounded(path)?;
    let document: Value = serde_json::from_slice(&bytes)
        .map_err(|error| mismatch(format!("{relative} is not valid JSON: {error}")))?;
    let references = &document["FileReferences"];
    let string_list = |value: &Value| -> Vec<String> {
        value
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    let optional_string = |value: &Value| -> Option<String> { value.as_str().map(str::to_string) };
    let expressions = references["Expressions"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|item| {
                    json!({
                        "file": item["File"],
                        "name": item["Name"],
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let mut motions: Vec<Value> = Vec::new();
    if let Some(groups) = references["Motions"].as_object() {
        let mut names: Vec<&String> = groups.keys().collect();
        names.sort();
        for name in names {
            let files = groups[name]
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| item["File"].as_str().map(str::to_string))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            motions.push(json!({"files": files, "group": name}));
        }
    }
    let groups = document["Groups"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|item| {
                    json!({
                        "ids": if item["Ids"].is_null() {
                            json!([])
                        } else {
                            item["Ids"].clone()
                        },
                        "name": item["Name"],
                        "target": item["Target"],
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(Some(Model3 {
        expressions,
        file: relative.clone(),
        groups,
        moc: optional_string(&references["Moc"]),
        motions,
        physics: optional_string(&references["Physics"]),
        pose: optional_string(&references["Pose"]),
        textures: string_list(&references["Textures"]),
        version: if document["Version"].is_null() {
            None
        } else {
            Some(document["Version"].clone())
        },
    }))
}

/// The parsed `.cdi3.json` display record.
struct Cdi3 {
    file: String,
    parameter_groups: Vec<Value>,
    parameters: Vec<Value>,
    parts: Vec<Value>,
}

fn load_cdi3(listing: &[(String, PathBuf)]) -> Result<Option<Cdi3>, FathomError> {
    let candidates = find_in_listing(listing, ".cdi3.json");
    let Some((relative, path)) = candidates.first() else {
        return Ok(None);
    };
    let bytes = read_bounded(path)?;
    let document: Value = serde_json::from_slice(&bytes)
        .map_err(|error| mismatch(format!("{relative} is not valid JSON: {error}")))?;
    let rows = |key: &str, fields: &[&str]| -> Vec<Value> {
        document[key]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .map(|item| {
                        let mut row = serde_json::Map::new();
                        for field in fields {
                            row.insert((*field).to_string(), item[field].clone());
                        }
                        Value::Object(row)
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    Ok(Some(Cdi3 {
        file: relative.clone(),
        parameter_groups: rows("ParameterGroups", &["Id", "Name"]),
        parameters: rows(
            "Parameters",
            &["Id", "Name", "GroupId", "Min", "Max", "Default"],
        ),
        parts: rows("Parts", &["Id", "Name"]),
    }))
}

/// Census one shipped `.exp3.json` expression file.
fn load_expressions(listing: &[(String, PathBuf)]) -> Result<Vec<Value>, FathomError> {
    let mut expressions: Vec<Value> = Vec::new();
    for (relative, path) in find_in_listing(listing, ".exp3.json") {
        let bytes = read_bounded(path)?;
        let document: Value = serde_json::from_slice(&bytes)
            .map_err(|error| mismatch(format!("{relative} is not valid JSON: {error}")))?;
        let parameters: Vec<String> = document["Parameters"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item["Id"].as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let eye_parameters: Vec<String> = parameters
            .iter()
            .filter(|id| {
                let lowered = id.to_lowercase();
                EYE_PARAMETER_KEYS.iter().any(|key| lowered.contains(key))
            })
            .cloned()
            .collect();
        let parameter_values: Vec<Value> = document["Parameters"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .map(|item| {
                        json!({
                            "blend": item["Blend"],
                            "id": item["Id"],
                            "value": item["Value"],
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        expressions.push(json!({
            "eye_parameters": eye_parameters,
            "file": relative,
            "parameter_values": parameter_values,
            "parameters": parameters,
            "type": document["Type"],
        }));
    }
    Ok(expressions)
}

/// Load the model's `.physics3.json` content when one
/// is in the directory: the document **verbatim** plus
/// a structural summary (settings, per-setting vertex /
/// input / output counts). The raw document is the
/// jiggle-parameter source for downstream rig mapping;
/// nothing in it is summarized away.
fn load_physics3(listing: &[(String, PathBuf)]) -> Result<Option<Value>, FathomError> {
    let Some((relative, path)) = find_in_listing(listing, ".physics3.json").first() else {
        return Ok(None);
    };
    let bytes = read_bounded(path)?;
    let document: Value = serde_json::from_slice(&bytes)
        .map_err(|error| mismatch(format!("{relative} is not valid JSON: {error}")))?;
    let settings: Vec<Value> = document["PhysicsSettings"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|setting| {
                    json!({
                        "id": setting["Id"],
                        "inputs": setting["Input"].as_array().map_or(0, Vec::len),
                        "normalization": setting["Normalization"],
                        "outputs": setting["Output"].as_array().map_or(0, Vec::len),
                        "vertices": setting["Vertices"].as_array().map_or(0, Vec::len),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(Some(json!({
        "file": relative,
        "meta": document["Meta"],
        "raw": document,
        "settings": settings,
        "version": document["Version"],
    })))
}

/// Load content facts for every `.motion3.json` in the
/// directory: duration, fps, curve/target census from
/// the file's own Meta and Curves records.
fn load_motions_content(listing: &[(String, PathBuf)]) -> Result<Vec<Value>, FathomError> {
    let mut motions: Vec<Value> = Vec::new();
    for (relative, path) in find_in_listing(listing, ".motion3.json") {
        let bytes = read_bounded(path)?;
        let document: Value = serde_json::from_slice(&bytes)
            .map_err(|error| mismatch(format!("{relative} is not valid JSON: {error}")))?;
        let meta = &document["Meta"];
        let mut targets: std::collections::BTreeMap<String, u64> =
            std::collections::BTreeMap::new();
        if let Some(curves) = document["Curves"].as_array() {
            for curve in curves {
                if let Some(target) = curve["Target"].as_str() {
                    *targets.entry(target.to_string()).or_insert(0) += 1;
                }
            }
        }
        motions.push(json!({
            "curve_count": meta["CurveCount"],
            "duration": meta["Duration"],
            "file": relative,
            "fps": meta["Fps"],
            "targets": targets,
            "total_point_count": meta["TotalPointCount"],
            "total_segment_count": meta["TotalSegmentCount"],
            "user_data_count": meta["UserDataCount"],
        }));
    }
    Ok(motions)
}

/// Little-endian u32 at a byte offset, bounds-checked.
fn read_u32le(bytes: &[u8], offset: usize) -> Result<u32, FathomError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| truncated("moc3 ends mid-word"))?;
    Ok(u32::from_le_bytes(slice.try_into().unwrap()))
}

/// Little-endian f32 at a byte offset, bounds-checked.
fn read_f32le(bytes: &[u8], offset: usize) -> Result<f32, FathomError> {
    Ok(f32::from_bits(read_u32le(bytes, offset)?))
}

/// Read `count` little-endian f32 values at a file offset
/// taken from the moc3 offset table.
fn read_f32_array(bytes: &[u8], offset: u32, count: u32) -> Result<Vec<f32>, FathomError> {
    let start = offset as usize;
    let end = start
        .checked_add((count as usize).saturating_mul(4))
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| truncated("moc3 float array overruns the file"))?;
    let slice = &bytes[start..end];
    let mut values = Vec::with_capacity(count as usize);
    for index in 0..count as usize {
        values.push(f32::from_le_bytes(
            slice[index * 4..index * 4 + 4].try_into().unwrap(),
        ));
    }
    Ok(values)
}

/// Read `count` little-endian i32 values at a file offset
/// taken from the moc3 offset table.
fn read_i32_array(bytes: &[u8], offset: u32, count: u32) -> Result<Vec<i32>, FathomError> {
    let start = offset as usize;
    let end = start
        .checked_add((count as usize).saturating_mul(4))
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| truncated("moc3 integer array overruns the file"))?;
    let slice = &bytes[start..end];
    let mut values = Vec::with_capacity(count as usize);
    for index in 0..count as usize {
        values.push(i32::from_le_bytes(
            slice[index * 4..index * 4 + 4].try_into().unwrap(),
        ));
    }
    Ok(values)
}

/// Read `count` little-endian i16 values at a file offset
/// taken from the moc3 offset table.
fn read_i16_array(bytes: &[u8], offset: u32, count: u32) -> Result<Vec<i16>, FathomError> {
    let start = offset as usize;
    let end = start
        .checked_add((count as usize).saturating_mul(2))
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| truncated("moc3 short array overruns the file"))?;
    let slice = &bytes[start..end];
    let mut values = Vec::with_capacity(count as usize);
    for index in 0..count as usize {
        values.push(i16::from_le_bytes(
            slice[index * 2..index * 2 + 2].try_into().unwrap(),
        ));
    }
    Ok(values)
}

/// One 64-byte ID slot: printable ASCII up to the first NUL
/// (or the full slot), never empty.
fn parse_id_slot(slot: &[u8], table: &str) -> Result<String, FathomError> {
    let end = slot
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(slot.len());
    let head = &slot[..end];
    if head.is_empty() || !head.iter().all(|byte| (0x20..=0x7E).contains(byte)) {
        return Err(mismatch(format!(
            "moc3 {table} ID slot is empty or holds non-printable bytes"
        )));
    }
    Ok(head.iter().map(|byte| *byte as char).collect())
}

/// Read one ID table (count × 64-byte slots) at a file
/// offset taken from the moc3 offset table.
fn read_id_table(
    bytes: &[u8],
    offset: u32,
    count: u32,
    table: &str,
) -> Result<Vec<String>, FathomError> {
    let start = offset as usize;
    let _end = (count as usize)
        .checked_mul(CUBISM_ID_SLOT_BYTES)
        .and_then(|span| start.checked_add(span))
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| truncated(format!("moc3 {table} ID table overruns the file")))?;
    let mut ids = Vec::with_capacity(count as usize);
    for index in 0..count as usize {
        let slot_start = start + index * CUBISM_ID_SLOT_BYTES;
        let slot = &bytes[slot_start..slot_start + CUBISM_ID_SLOT_BYTES];
        ids.push(parse_id_slot(slot, table)?);
    }
    Ok(ids)
}

/// Locate the drawable parent-part index array: the first
/// i32 array among the offset-table entries following the
/// drawable ID table whose every value names a part (or
/// -1, no parent). Returns the values and the file offset.
fn find_parent_indices(
    bytes: &[u8],
    offsets: &[u32],
    drawable_count: u32,
    part_count: u32,
) -> Option<(Vec<i32>, u32)> {
    let count = drawable_count as usize;
    let last = (DRAWABLE_IDS_ENTRY + 33).min(offsets.len());
    for &offset in offsets.iter().take(last).skip(DRAWABLE_IDS_ENTRY + 1) {
        let start = offset as usize;
        let Some(end) = start.checked_add(count * 4) else {
            continue;
        };
        if end > bytes.len() {
            continue;
        }
        let mut values = Vec::with_capacity(count);
        let mut valid = true;
        for index in 0..count {
            let raw = &bytes[start + index * 4..start + index * 4 + 4];
            let value = i32::from_le_bytes(raw.try_into().unwrap());
            if value < -1 || value >= part_count as i32 {
                valid = false;
                break;
            }
            values.push(value);
        }
        if valid {
            return Some((values, offset));
        }
    }
    None
}

/// One keyform of one drawable: the scalars the moc3
/// carries for it plus its vertex positions (x, y pairs,
/// in keyform-position array order).
struct DrawableKeyform {
    draw_order: f32,
    opacity: f32,
    position_begin: i32,
    positions: Vec<f32>,
}

/// The geometry of one drawable (art mesh), as the moc3
/// carries it: UV pairs and triangle indices in the
/// format's own arrays, the clipping-mask drawable
/// indices, and one keyform record per stored keyform.
struct DrawableGeometry {
    drawable_flag: u8,
    indices: Vec<i16>,
    keyforms: Vec<DrawableKeyform>,
    masks: Vec<i32>,
    parent_deformer_index: i32,
    /// The parent part named by the format's own parent
    /// table (entry 39), read directly; the census row's
    /// `parent_part_index` keeps the original scan-based
    /// attribution, and the two are cross-checked in the
    /// geometry validation.
    parent_part_index: i32,
    texture_number: i32,
    uvs: Vec<f32>,
    vertex_count: i32,
}

/// One draw-order group: its recorded draw-order range
/// and the objects it orders, as (type, index) pairs
/// (type 0 = art mesh / drawable, 1 = part).
struct DrawOrderGroup {
    maximum: i32,
    minimum: i32,
    objects: Vec<(i32, i32)>,
}

/// A count-info field as a bounded usize: negative or
/// over-max fields decline the section that needs them.
fn bounded_count(value: i64, max: usize) -> Option<usize> {
    if value < 0 || value as usize > max {
        return None;
    }
    Some(value as usize)
}

/// A stored i32 begin/count pair as a checked range
/// inside a table of `table_len` rows.
fn checked_range(begin: i32, count: i32, table_len: usize) -> Option<(usize, usize)> {
    if begin < 0 || count < 0 {
        return None;
    }
    let begin = begin as usize;
    let end = begin.checked_add(count as usize)?;
    if end > table_len {
        return None;
    }
    Some((begin, end))
}

/// The format's own drawable parent-part table (entry
/// 39), read directly and range-validated. Returns the
/// values and the table's file offset, like the scan it
/// supersedes as the primary attribution.
fn direct_parent_indices(
    bytes: &[u8],
    offsets: &[u32],
    drawable_count: u32,
    part_count: u32,
) -> Option<(Vec<i32>, u32)> {
    if offsets.len() <= MESH_PARENT_PART_INDICES_ENTRY {
        return None;
    }
    let offset = offsets[MESH_PARENT_PART_INDICES_ENTRY];
    let values = read_i32_array(bytes, offset, drawable_count).ok()?;
    if values
        .iter()
        .any(|value| *value < -1 || *value >= part_count as i32)
    {
        return None;
    }
    Some((values, offset))
}

/// The moc3 section map: one row per offset-table entry
/// with a nonzero offset, its span running to the next
/// distinct offset or to EOF. Labels name only the
/// assignments this reader has verified; every other
/// entry is carried unlabelled rather than guessed.
fn section_map(bytes: &[u8], offsets: &[u32]) -> Vec<Value> {
    let label = |entry: usize| -> Option<&'static str> {
        Some(match entry {
            COUNT_INFO_ENTRY => "count_info",
            CANVAS_INFO_ENTRY => "canvas_info",
            PART_IDS_ENTRY => "part_ids",
            PART_PARENT_INDICES_ENTRY => "part_parent_indices",
            DEFORMER_IDS_ENTRY => "deformer_ids",
            DEFORMER_PARENT_PART_ENTRY => "deformer_parent_parts",
            DEFORMER_PARENT_DEFORMER_ENTRY => "deformer_parent_deformers",
            DEFORMER_TYPES_ENTRY => "deformer_types",
            WARP_KEYFORM_BEGINS_ENTRY => "warp_keyform_begins",
            WARP_KEYFORM_COUNTS_ENTRY => "warp_keyform_counts",
            WARP_ROWS_ENTRY => "warp_grid_rows",
            WARP_COLS_ENTRY => "warp_grid_cols",
            ROTATION_KEYFORM_BEGINS_ENTRY => "rotation_keyform_begins",
            ROTATION_KEYFORM_COUNTS_ENTRY => "rotation_keyform_counts",
            ROTATION_BASE_ANGLES_ENTRY => "rotation_base_angles",
            DEFORMER_KEYFORM_SCALARS_ENTRY => "deformer_keyform_scalars",
            DEFORMER_KEYFORM_POSITION_BEGINS_ENTRY => "deformer_keyform_position_begins",
            ROTATION_KEYFORM_SCALAR_A_ENTRY => "rotation_keyform_scalar_a",
            ROTATION_KEYFORM_ANGLES_ENTRY => "rotation_keyform_angles",
            ROTATION_KEYFORM_ORIGIN_X_ENTRY => "rotation_keyform_origin_x",
            ROTATION_KEYFORM_ORIGIN_Y_ENTRY => "rotation_keyform_origin_y",
            ROTATION_KEYFORM_SCALAR_B_ENTRY => "rotation_keyform_scalar_b",
            ROTATION_KEYFORM_FIELD_66_ENTRY => "rotation_keyform_field_66",
            ROTATION_KEYFORM_FIELD_67_ENTRY => "rotation_keyform_field_67",
            DRAWABLE_IDS_ENTRY => "drawable_ids",
            MESH_BEGIN_INDICES_ENTRY => "mesh_keyform_begins",
            MESH_COUNTS_ENTRY => "mesh_keyform_counts",
            MESH_PARENT_PART_INDICES_ENTRY => "drawable_parent_parts",
            MESH_PARENT_DEFORMER_INDICES_ENTRY => "drawable_parent_deformers",
            MESH_TEXTURE_NUMBERS_ENTRY => "drawable_texture_numbers",
            DRAWABLE_FLAGS_ENTRY => "drawable_flags",
            MESH_VERTEX_COUNTS_ENTRY => "drawable_vertex_counts",
            MESH_UV_BEGIN_INDICES_ENTRY => "drawable_uv_begins",
            MESH_POSITION_INDEX_BEGIN_INDICES_ENTRY => "drawable_index_begins",
            MESH_POSITION_INDEX_COUNTS_ENTRY => "drawable_index_counts",
            MESH_MASK_BEGIN_INDICES_ENTRY => "drawable_mask_begins",
            MESH_MASK_COUNTS_ENTRY => "drawable_mask_counts",
            PARAMETER_IDS_ENTRY => "parameter_ids",
            PARAMETER_MAXIMA_ENTRY => "parameter_maxima",
            PARAMETER_MINIMA_ENTRY => "parameter_minima",
            PARAMETER_DEFAULTS_ENTRY => "parameter_defaults",
            PARAM_BINDING_BEGINS_ENTRY => "parameter_binding_begins",
            PARAM_BINDING_COUNTS_ENTRY => "parameter_binding_counts",
            MESH_KEYFORM_OPACITIES_ENTRY => "mesh_keyform_opacities",
            MESH_KEYFORM_DRAW_ORDERS_ENTRY => "mesh_keyform_draw_orders",
            MESH_KEYFORM_POSITION_BEGINS_ENTRY => "mesh_keyform_position_begins",
            KEYFORM_POSITIONS_ENTRY => "keyform_positions",
            PARAMETER_BINDING_INDEX_ENTRY => "parameter_binding_index",
            KEYFORM_BINDING_BEGINS_ENTRY => "keyform_binding_begins",
            KEYFORM_BINDING_COUNTS_ENTRY => "keyform_binding_counts",
            BINDING_KEY_BEGINS_ENTRY => "parameter_binding_key_begins",
            BINDING_KEY_COUNTS_ENTRY => "binding_key_counts",
            KEYS_ENTRY => "keys",
            MESH_KEYFORM_BINDING_ENTRY => "mesh_keyform_binding_indices",
            DEFORMER_KEYFORM_BINDING_ENTRY => "deformer_keyform_binding_indices",
            WARP_KEYFORM_BINDING_ENTRY => "warp_keyform_binding_indices",
            ROTATION_KEYFORM_BINDING_ENTRY => "rotation_keyform_binding_indices",
            DEFORMER_SPECIFIC_INDICES_ENTRY => "deformer_specific_indices",
            UVS_ENTRY => "uvs",
            POSITION_INDICES_ENTRY => "position_indices",
            DRAWABLE_MASKS_ENTRY => "drawable_masks",
            DRAW_ORDER_GROUP_OBJECT_BEGINS_ENTRY => "draw_order_group_begins",
            DRAW_ORDER_GROUP_OBJECT_COUNTS_ENTRY => "draw_order_group_counts",
            DRAW_ORDER_GROUP_MAXIMUMS_ENTRY => "draw_order_group_maximums",
            DRAW_ORDER_GROUP_MINIMUMS_ENTRY => "draw_order_group_minimums",
            DRAW_ORDER_OBJECT_TYPES_ENTRY => "draw_order_object_types",
            DRAW_ORDER_OBJECT_INDICES_ENTRY => "draw_order_object_indices",
            _ => return None,
        })
    };
    let mut distinct: Vec<u32> = offsets.iter().copied().filter(|o| *o != 0).collect();
    distinct.sort_unstable();
    distinct.dedup();
    offsets
        .iter()
        .enumerate()
        .filter(|(_, offset)| **offset != 0)
        .map(|(entry, offset)| {
            let start = *offset as usize;
            let end = distinct
                .iter()
                .find(|o| **o as usize > start)
                .map_or(bytes.len(), |o| *o as usize);
            json!({
                "entry": entry,
                "label": label(entry),
                "offset": offset,
                "span_bytes": end.saturating_sub(start),
            })
        })
        .collect()
}

/// One deformer of the moc3 deformer table.
struct DeformerRow {
    base_angle: Option<f32>,
    grid_cols: Option<i32>,
    grid_rows: Option<i32>,
    id: String,
    keyform_count: Option<i32>,
    kind: &'static str,
    parent_deformer_index: i32,
    parent_part_index: i32,
}

/// Parse and validate the deformer table (entries 11,
/// 15-17, 21, 23, 24, 27, 28). Returns None when any
/// section is missing or fails validation: type values
/// must be 0 (warp) or 1 (rotation) and their counts must
/// reconcile with the count table's warp/rotation split;
/// parents must name an existing part/deformer or -1;
/// warp grids and keyform counts must be positive.
fn parse_deformers(
    bytes: &[u8],
    offsets: &[u32],
    deformer_count: u32,
    warp_count: u32,
    rotation_count: u32,
    part_count: u32,
) -> Option<Vec<DeformerRow>> {
    if offsets.len() <= ROTATION_BASE_ANGLES_ENTRY {
        return None;
    }
    let ids = read_id_table(
        bytes,
        offsets[DEFORMER_IDS_ENTRY],
        deformer_count,
        "deformer",
    )
    .ok()?;
    let types = read_i32_array(bytes, offsets[DEFORMER_TYPES_ENTRY], deformer_count).ok()?;
    let parent_parts =
        read_i32_array(bytes, offsets[DEFORMER_PARENT_PART_ENTRY], deformer_count).ok()?;
    let parent_deformers = read_i32_array(
        bytes,
        offsets[DEFORMER_PARENT_DEFORMER_ENTRY],
        deformer_count,
    )
    .ok()?;
    let warp_rows = read_i32_array(bytes, offsets[WARP_ROWS_ENTRY], warp_count).ok()?;
    let warp_cols = read_i32_array(bytes, offsets[WARP_COLS_ENTRY], warp_count).ok()?;
    let warp_keyforms =
        read_i32_array(bytes, offsets[WARP_KEYFORM_COUNTS_ENTRY], warp_count).ok()?;
    let rotation_keyforms = read_i32_array(
        bytes,
        offsets[ROTATION_KEYFORM_COUNTS_ENTRY],
        rotation_count,
    )
    .ok()?;
    let base_angles =
        read_f32_array(bytes, offsets[ROTATION_BASE_ANGLES_ENTRY], rotation_count).ok()?;
    if types.iter().filter(|t| **t == 0).count() as u32 != warp_count
        || types.iter().filter(|t| **t == 1).count() as u32 != rotation_count
    {
        return None;
    }
    if warp_rows.iter().any(|v| *v <= 0)
        || warp_cols.iter().any(|v| *v <= 0)
        || warp_keyforms.iter().any(|v| *v <= 0)
        || rotation_keyforms.iter().any(|v| *v <= 0)
        || base_angles.iter().any(|v| !v.is_finite())
    {
        return None;
    }
    let mut warp_ordinal = 0_usize;
    let mut rotation_ordinal = 0_usize;
    let mut rows = Vec::with_capacity(deformer_count as usize);
    for index in 0..deformer_count as usize {
        if parent_parts[index] < -1
            || parent_parts[index] >= part_count as i32
            || parent_deformers[index] < -1
            || parent_deformers[index] >= deformer_count as i32
        {
            return None;
        }
        let (kind, grid_rows, grid_cols, keyform_count, base_angle) = match types[index] {
            0 => {
                let row = (
                    "warp",
                    Some(warp_rows[warp_ordinal]),
                    Some(warp_cols[warp_ordinal]),
                    Some(warp_keyforms[warp_ordinal]),
                    None,
                );
                warp_ordinal += 1;
                row
            }
            1 => {
                let row = (
                    "rotation",
                    None,
                    None,
                    Some(rotation_keyforms[rotation_ordinal]),
                    Some(base_angles[rotation_ordinal]),
                );
                rotation_ordinal += 1;
                row
            }
            _ => return None,
        };
        rows.push(DeformerRow {
            base_angle,
            grid_cols,
            grid_rows,
            id: ids[index].clone(),
            keyform_count,
            kind,
            parent_deformer_index: parent_deformers[index],
            parent_part_index: parent_parts[index],
        });
    }
    Some(rows)
}

/// One warp deformer keyform: its grid points (x, y
/// pairs, (rows+1) × (cols+1) of them), the per-record
/// scalar at entry 59, and its float offset into the
/// keyform-position array (entry 60, cross-checked
/// against the computed packing).
struct WarpKeyformData {
    grid: Vec<f32>,
    opacity: f32,
    position_begin: i32,
}

/// One rotation deformer keyform: the seven parallel
/// f32 fields at entries 61–67. `opacity` (entry 61) is
/// constant 1.0 on every specimen examined;
/// `keyform_scale` (entry 65) is constant per deformer —
/// 1/pixels-per-unit for root deformers, 1.0 for nested
/// ones; entries 66/67 are zero on every specimen and
/// are carried uninterpreted.
struct RotationKeyformData {
    angle_degrees: f32,
    field_66: f32,
    field_67: f32,
    keyform_scale: f32,
    opacity: f32,
    origin_x: f32,
    origin_y: f32,
}

/// The entry-60 records past the warp keyforms, present
/// only on new-generation specimens: their extent is
/// identified (offsets into the keyform-position array
/// between the drawable region and the tail region),
/// their semantics are not. Reported, never interpreted.
struct DeformerExtraRecords {
    count: usize,
    position_begins: Vec<i32>,
    region_begin: i32,
    region_end: i32,
}

/// The deformer keyform data sections, recovered whole
/// or not at all (see parse_deformer_keyforms).
struct DeformerKeyformData {
    /// Keyform slots (entry 70) past the drawable-owned
    /// ones — the new-generation tail slots; counted,
    /// not interpreted.
    extra_keyform_slots: usize,
    extra_records: Option<DeformerExtraRecords>,
    /// Per rotation ordinal, its keyforms in order.
    rotation: Vec<Vec<RotationKeyformData>>,
    /// Per warp ordinal, its keyforms in order.
    warp: Vec<Vec<WarpKeyformData>>,
}

/// Parse and validate the deformer keyform data
/// sections (entries 20, 26, 59–67, 71), given the
/// validated deformer table. Returns None when any
/// identity the recovery rests on fails: the keyform-
/// unit begins (entries 20/26) must be the cumulative
/// sums of the table's keyform counts; count-info
/// field 8 must equal the total rotation keyform count;
/// every warp keyform's entry-60 offset must equal the
/// computed packing cursor ((rows+1) × (cols+1) xy
/// points per keyform, zero-padded to a multiple of 16
/// floats, in warp-ordinal order from the head of the
/// keyform-position array); the first keyform slot's
/// begin (entry 70) must equal the warp prefix length;
/// and every value read must be finite. The entry-60
/// records past the warp keyforms (new-generation
/// files) are bounded and reported, not interpreted.
#[allow(clippy::too_many_arguments)]
fn parse_deformer_keyforms(
    bytes: &[u8],
    offsets: &[u32],
    rows: &[DeformerRow],
    record_space: i64,
    rotation_keyforms_total: i64,
    slot_total: i64,
    positions_total: i64,
    drawable_count: u32,
) -> Option<DeformerKeyformData> {
    if offsets.len() <= ROTATION_KEYFORM_FIELD_67_ENTRY {
        return None;
    }
    let warps: Vec<&DeformerRow> = rows.iter().filter(|row| row.kind == "warp").collect();
    let rotations: Vec<&DeformerRow> = rows.iter().filter(|row| row.kind == "rotation").collect();
    let warp_total: usize = warps.iter().try_fold(0_usize, |sum, row| {
        sum.checked_add(row.keyform_count? as usize)
    })?;
    let rotation_total: usize = rotations.iter().try_fold(0_usize, |sum, row| {
        sum.checked_add(row.keyform_count? as usize)
    })?;
    if rotation_keyforms_total != rotation_total as i64 {
        return None;
    }
    let record_space = bounded_count(record_space, CUBISM_ART_MESH_KEYFORMS_MAX)?;
    if record_space < warp_total {
        return None;
    }
    let slot_total = bounded_count(slot_total, CUBISM_ART_MESH_KEYFORMS_MAX)?;
    let positions_total = bounded_count(positions_total, CUBISM_KEYFORM_POSITIONS_MAX)?;
    // The keyform-unit begins must be the cumulative
    // sums of the table's keyform counts.
    let check_begins = |entry: usize, group: &[&DeformerRow]| -> Option<Vec<i32>> {
        let begins = read_i32_array(bytes, offsets[entry], group.len() as u32).ok()?;
        let mut cursor = 0_i32;
        for (index, row) in group.iter().enumerate() {
            if begins[index] != cursor {
                return None;
            }
            cursor = cursor.checked_add(row.keyform_count?)?;
        }
        Some(begins)
    };
    check_begins(WARP_KEYFORM_BEGINS_ENTRY, &warps)?;
    check_begins(ROTATION_KEYFORM_BEGINS_ENTRY, &rotations)?;
    let scalars = read_f32_array(
        bytes,
        offsets[DEFORMER_KEYFORM_SCALARS_ENTRY],
        u32::try_from(record_space).ok()?,
    )
    .ok()?;
    let record_begins = read_i32_array(
        bytes,
        offsets[DEFORMER_KEYFORM_POSITION_BEGINS_ENTRY],
        u32::try_from(record_space).ok()?,
    )
    .ok()?;
    if !scalars.iter().all(|value| value.is_finite()) {
        return None;
    }
    let positions = read_f32_array(
        bytes,
        offsets[KEYFORM_POSITIONS_ENTRY],
        u32::try_from(positions_total).ok()?,
    )
    .ok()?;
    let slot_begins = read_i32_array(
        bytes,
        offsets[MESH_KEYFORM_POSITION_BEGINS_ENTRY],
        u32::try_from(slot_total).ok()?,
    )
    .ok()?;
    // Drawable-owned slots: the per-drawable keyform
    // counts (entry 36) partition the head of the slot
    // space; any slots past them are the new-generation
    // tail slots, counted here and interpreted nowhere.
    let mesh_counts = read_i32_array(bytes, offsets[MESH_COUNTS_ENTRY], drawable_count).ok()?;
    if mesh_counts.iter().any(|count| *count < 0) {
        return None;
    }
    let drawable_slots: usize = mesh_counts.iter().map(|count| *count as usize).sum();
    if drawable_slots > slot_total {
        return None;
    }
    // The warp prefix: keyform windows in warp-ordinal
    // order, each cross-checked against entry 60.
    let mut warp_data: Vec<Vec<WarpKeyformData>> = Vec::with_capacity(warps.len());
    let mut cursor: usize = 0;
    let mut record: usize = 0;
    for row in &warps {
        let grid_floats = ((row.grid_rows? as usize).checked_add(1)?)
            .checked_mul((row.grid_cols? as usize).checked_add(1)?)?
            .checked_mul(2)?;
        let padded = grid_floats.next_multiple_of(16);
        let mut keyforms = Vec::with_capacity(row.keyform_count? as usize);
        for _ in 0..row.keyform_count? {
            if record_begins[record] != i32::try_from(cursor).ok()? {
                return None;
            }
            let grid_end = cursor.checked_add(grid_floats)?;
            let window_end = cursor.checked_add(padded)?;
            let grid = positions.get(cursor..grid_end)?.to_vec();
            if !grid.iter().all(|value| value.is_finite())
                || positions
                    .get(grid_end..window_end)?
                    .iter()
                    .any(|value| *value != 0.0)
            {
                return None;
            }
            keyforms.push(WarpKeyformData {
                grid,
                opacity: scalars[record],
                position_begin: record_begins[record],
            });
            cursor = window_end;
            record += 1;
        }
        warp_data.push(keyforms);
    }
    // The drawable keyform windows start where the warp
    // prefix ends: the first slot's begin is the prefix
    // length (files with no slots carry no check).
    if slot_total > 0 && slot_begins[0] != i32::try_from(cursor).ok()? {
        return None;
    }
    // The rotation records: seven parallel f32 arrays
    // of length R, grouped by rotation ordinal.
    let read_rotation_array = |entry: usize| -> Option<Vec<f32>> {
        let values =
            read_f32_array(bytes, offsets[entry], u32::try_from(rotation_total).ok()?).ok()?;
        if values.iter().all(|value| value.is_finite()) {
            Some(values)
        } else {
            None
        }
    };
    let scalar_a = read_rotation_array(ROTATION_KEYFORM_SCALAR_A_ENTRY)?;
    let angles = read_rotation_array(ROTATION_KEYFORM_ANGLES_ENTRY)?;
    let origin_xs = read_rotation_array(ROTATION_KEYFORM_ORIGIN_X_ENTRY)?;
    let origin_ys = read_rotation_array(ROTATION_KEYFORM_ORIGIN_Y_ENTRY)?;
    let scalar_b = read_rotation_array(ROTATION_KEYFORM_SCALAR_B_ENTRY)?;
    let field_66 = read_rotation_array(ROTATION_KEYFORM_FIELD_66_ENTRY)?;
    let field_67 = read_rotation_array(ROTATION_KEYFORM_FIELD_67_ENTRY)?;
    let mut rotation_data: Vec<Vec<RotationKeyformData>> = Vec::with_capacity(rotations.len());
    let mut at: usize = 0;
    for row in &rotations {
        let mut keyforms = Vec::with_capacity(row.keyform_count? as usize);
        for _ in 0..row.keyform_count? {
            keyforms.push(RotationKeyformData {
                angle_degrees: angles[at],
                field_66: field_66[at],
                field_67: field_67[at],
                keyform_scale: scalar_b[at],
                opacity: scalar_a[at],
                origin_x: origin_xs[at],
                origin_y: origin_ys[at],
            });
            at += 1;
        }
        rotation_data.push(keyforms);
    }
    // The new-generation extra records: bounded and
    // reported, never interpreted.
    let extra_records = if record_space > warp_total {
        let begins: Vec<i32> = record_begins[warp_total..record_space].to_vec();
        if begins
            .iter()
            .any(|begin| *begin < 0 || *begin as usize > positions_total)
            || begins.windows(2).any(|pair| pair[0] > pair[1])
            || begins[0] < i32::try_from(cursor).ok()?
        {
            return None;
        }
        let last = *begins.last()?;
        let region_end = slot_begins
            .iter()
            .filter(|begin| **begin > last)
            .min()
            .copied()
            .unwrap_or(i32::try_from(positions_total).ok()?);
        Some(DeformerExtraRecords {
            count: begins.len(),
            position_begins: begins.clone(),
            region_begin: begins[0],
            region_end,
        })
    } else {
        None
    };
    Some(DeformerKeyformData {
        extra_keyform_slots: slot_total - drawable_slots,
        extra_records,
        rotation: rotation_data,
        warp: warp_data,
    })
}

/// The count-info fields the binding layer closes
/// against: the parameter-binding-index table length
/// (field 11), keyform bindings (12), parameter
/// bindings (13), and the keys table length (14).
#[derive(Clone, Copy)]
struct BindingLayout {
    index_len: i64,
    keyform_bindings: i64,
    keys: i64,
    parameter_bindings: i64,
}

/// Parse and validate the moc3 binding layer, resolved
/// to the objects it drives. Three tables, each closed
/// arithmetically — the shipped layout, closure-verified
/// over the estate specimen corpus (118/118 shipped
/// specimens with bindings, 2026-12-27):
///
/// - Parameter bindings (count field 13) are a global
///   table; entries 56/57 give each parameter's ownership
///   range, and the ranges of the parameters that carry
///   bindings must partition [0, total) exactly. Each
///   binding's keys sit at entries 75 (begin) / 76
///   (count) in the keys array (entry 77, count field
///   14) and must be finite and strictly increasing.
/// - Entry 72 is the parameter-binding-index table
///   (count field 11): flattened axis references.
///   Entries 73/74 give each keyform binding's slice of
///   it (count field 12); the slices must partition the
///   table exactly and every entry must name a parameter
///   binding.
/// - Objects reference keyform bindings: meshes entry
///   34, deformers entry 12 (unified), cross-checked
///   per deformer against the warp (entry 19) /
///   rotation (entry 25) tables via the type (17) and
///   specific-index (18) entries. The deformer
///   cross-check runs when the file carries those
///   tables sized to their classes — every shipped
///   specimen does; estate-writer files carry none,
///   and for those the deformer attribution is empty.
///   An object's keyform
///   count must equal the product of its binding's
///   axes' key counts — 1 when unbound. In every
///   shipped specimen (119/119) keyform binding 0 is
///   the empty binding (zero axes) and unbound objects
///   reference it; no shipped object reference is -1,
///   though -1 is accepted here as the same claim.
///
/// Returns the per-parameter rows and the resolved
/// keyform-binding rows, or None — bindings unrecorded —
/// when any identity fails.
fn parse_parameter_bindings(
    bytes: &[u8],
    offsets: &[u32],
    parameter_count: u32,
    layout: BindingLayout,
    drawable_count: u32,
    deformer_count: u32,
    warp_count: u32,
    rotation_count: u32,
) -> Option<(Vec<Value>, Vec<Value>)> {
    if offsets.len() <= KEYS_ENTRY
        || layout.parameter_bindings < 0
        || layout.index_len < 0
        || layout.keyform_bindings < 0
        || layout.keys < 0
    {
        return None;
    }
    let total = usize::try_from(layout.parameter_bindings).ok()?;
    let index_len = usize::try_from(layout.index_len).ok()?;
    let keyform_total = usize::try_from(layout.keyform_bindings).ok()?;
    let keys_total = usize::try_from(layout.keys).ok()?;
    let begins =
        read_i32_array(bytes, offsets[PARAM_BINDING_BEGINS_ENTRY], parameter_count).ok()?;
    let counts =
        read_i32_array(bytes, offsets[PARAM_BINDING_COUNTS_ENTRY], parameter_count).ok()?;
    if counts.iter().any(|count| *count < 0) {
        return None;
    }
    // Parameter ownership of the binding table: an exact
    // partition of [0, total); also yields each binding's
    // owning parameter.
    let mut owner: Vec<usize> = vec![usize::MAX; total];
    let mut ranges: Vec<(i32, i32)> = Vec::new();
    for index in 0..parameter_count as usize {
        if counts[index] == 0 {
            continue;
        }
        if begins[index] < 0 {
            return None;
        }
        let end = begins[index].checked_add(counts[index])?;
        ranges.push((begins[index], end));
        for binding in begins[index] as usize..end as usize {
            if binding >= total || owner[binding] != usize::MAX {
                return None;
            }
            owner[binding] = index;
        }
    }
    ranges.sort_unstable();
    let mut cursor = 0_i32;
    for (begin, end) in &ranges {
        if *begin != cursor {
            return None;
        }
        cursor = *end;
    }
    if cursor as usize != total {
        return None;
    }
    // Keys: every binding's window must fit the keys
    // table and be strictly increasing.
    let total32 = u32::try_from(total).ok()?;
    let key_begins = read_i32_array(bytes, offsets[BINDING_KEY_BEGINS_ENTRY], total32).ok()?;
    let key_counts = read_i32_array(bytes, offsets[BINDING_KEY_COUNTS_ENTRY], total32).ok()?;
    let keys = read_f32_array(bytes, offsets[KEYS_ENTRY], u32::try_from(keys_total).ok()?).ok()?;
    let mut binding_keys: Vec<Vec<f32>> = Vec::with_capacity(total);
    for binding in 0..total {
        if key_counts[binding] <= 0 || key_begins[binding] < 0 {
            return None;
        }
        let begin = key_begins[binding] as usize;
        let end = begin.checked_add(key_counts[binding] as usize)?;
        if end > keys_total {
            return None;
        }
        let window = &keys[begin..end];
        if window.iter().any(|key| !key.is_finite())
            || window.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return None;
        }
        binding_keys.push(window.to_vec());
    }
    // Keyform bindings: slices of the index table, an
    // exact partition; every entry names a parameter
    // binding.
    let index_table = read_i32_array(
        bytes,
        offsets[PARAMETER_BINDING_INDEX_ENTRY],
        u32::try_from(index_len).ok()?,
    )
    .ok()?;
    if index_table
        .iter()
        .any(|entry| *entry < 0 || *entry as usize >= total)
    {
        return None;
    }
    let keyform_total32 = u32::try_from(keyform_total).ok()?;
    let kf_begins = read_i32_array(bytes, offsets[KEYFORM_BINDING_BEGINS_ENTRY], keyform_total32)
        .ok()?;
    let kf_counts = read_i32_array(bytes, offsets[KEYFORM_BINDING_COUNTS_ENTRY], keyform_total32)
        .ok()?;
    let mut axes_of: Vec<Vec<usize>> = Vec::with_capacity(keyform_total);
    {
        let mut slices: Vec<(i32, i32)> = Vec::with_capacity(keyform_total);
        for binding in 0..keyform_total {
            if kf_counts[binding] < 0 || kf_begins[binding] < 0 {
                return None;
            }
            slices.push((
                kf_begins[binding],
                kf_begins[binding].checked_add(kf_counts[binding])?,
            ));
        }
        let mut sorted = slices.clone();
        sorted.sort_unstable();
        let mut cursor = 0_i32;
        for (begin, end) in &sorted {
            if *begin != cursor {
                return None;
            }
            cursor = *end;
        }
        if cursor as usize != index_len {
            return None;
        }
        for (begin, end) in &slices {
            axes_of.push(
                index_table[*begin as usize..*end as usize]
                    .iter()
                    .map(|entry| *entry as usize)
                    .collect(),
            );
        }
    }
    let product_of = |binding: i32| -> Option<usize> {
        if binding == -1 {
            return Some(1);
        }
        if binding < 0 || binding as usize >= keyform_total {
            return None;
        }
        axes_of[binding as usize]
            .iter()
            .try_fold(1_usize, |product, axis| {
                product.checked_mul(key_counts[*axis] as usize)
            })
    };
    // Object references and the product identity.
    let mesh_bindings =
        read_i32_array(bytes, offsets[MESH_KEYFORM_BINDING_ENTRY], drawable_count).ok()?;
    let mesh_counts = read_i32_array(bytes, offsets[MESH_COUNTS_ENTRY], drawable_count).ok()?;
    let mut bound_drawables: Vec<Vec<usize>> = vec![Vec::new(); keyform_total];
    for (drawable, (binding, count)) in mesh_bindings.iter().zip(&mesh_counts).enumerate() {
        if *count < 0 || product_of(*binding)? != *count as usize {
            return None;
        }
        if *binding >= 0 {
            bound_drawables[*binding as usize].push(drawable);
        }
    }
    let mut bound_deformers: Vec<Vec<usize>> = vec![Vec::new(); keyform_total];
    // The deformer leg runs only when the file carries
    // the deformer binding tables (entries 12, 18, 19,
    // 25) sized to their classes, judged by each entry's
    // span to the next entry's offset. Every shipped
    // specimen carries them; estate-writer files do not
    // (the spec names no deformer binding targets), and
    // for those the deformer attribution stays empty
    // rather than failing the whole layer.
    let deformer_tables_present = [
        (DEFORMER_KEYFORM_BINDING_ENTRY, deformer_count),
        (DEFORMER_SPECIFIC_INDICES_ENTRY, deformer_count),
        (WARP_KEYFORM_BINDING_ENTRY, warp_count),
        (ROTATION_KEYFORM_BINDING_ENTRY, rotation_count),
    ]
    .iter()
    .all(|(entry, count)| {
        (offsets[entry + 1] as usize).saturating_sub(offsets[*entry] as usize)
            >= (*count as usize) * 4
    });
    if deformer_tables_present {
        let deformer_bindings =
            read_i32_array(bytes, offsets[DEFORMER_KEYFORM_BINDING_ENTRY], deformer_count).ok()?;
        let deformer_types =
            read_i32_array(bytes, offsets[DEFORMER_TYPES_ENTRY], deformer_count).ok()?;
        let specific =
            read_i32_array(bytes, offsets[DEFORMER_SPECIFIC_INDICES_ENTRY], deformer_count).ok()?;
        let warp_bindings =
            read_i32_array(bytes, offsets[WARP_KEYFORM_BINDING_ENTRY], warp_count).ok()?;
        let rotation_bindings =
            read_i32_array(bytes, offsets[ROTATION_KEYFORM_BINDING_ENTRY], rotation_count).ok()?;
        let warp_counts =
            read_i32_array(bytes, offsets[WARP_KEYFORM_COUNTS_ENTRY], warp_count).ok()?;
        let rotation_counts =
            read_i32_array(bytes, offsets[ROTATION_KEYFORM_COUNTS_ENTRY], rotation_count).ok()?;
        let (mut warp_seen, mut rotation_seen) = (0_usize, 0_usize);
        for (deformer, binding) in deformer_bindings.iter().enumerate() {
            let (class_bindings, class_counts, seen) = match deformer_types[deformer] {
                0 => (&warp_bindings, &warp_counts, &mut warp_seen),
                1 => (&rotation_bindings, &rotation_counts, &mut rotation_seen),
                _ => return None,
            };
            let specific_index = specific[deformer];
            if specific_index < 0 || specific_index as usize >= class_bindings.len() {
                return None;
            }
            if class_bindings[specific_index as usize] != *binding {
                return None;
            }
            let count = class_counts[specific_index as usize];
            if count < 0 || product_of(*binding)? != count as usize {
                return None;
            }
            *seen += 1;
            if *binding >= 0 {
                bound_deformers[*binding as usize].push(deformer);
            }
        }
        if warp_seen != warp_count as usize || rotation_seen != rotation_count as usize {
            return None;
        }
    }
    // Rows: per-parameter bindings with their keys, and
    // keyform bindings with resolved axes and the
    // objects that reference them.
    let mut rows = Vec::with_capacity(parameter_count as usize);
    for index in 0..parameter_count as usize {
        let begin = begins[index] as usize;
        let end = begin + counts[index] as usize;
        rows.push(json!({
            "bindings": (begin..end)
                .map(|binding| {
                    json!({
                        "key_count": key_counts[binding],
                        "keys": binding_keys[binding],
                    })
                })
                .collect::<Vec<_>>(),
            "parameter_index": index,
        }));
    }
    let keyform_rows = axes_of
        .iter()
        .enumerate()
        .map(|(binding, axes)| {
            json!({
                "axes": axes
                    .iter()
                    .map(|axis| {
                        json!({
                            "keys": binding_keys[*axis],
                            "parameter_binding": axis,
                            "parameter_index": owner[*axis],
                        })
                    })
                    .collect::<Vec<_>>(),
                "deformers": bound_deformers[binding],
                "drawables": bound_drawables[binding],
                "index": binding,
            })
        })
        .collect::<Vec<_>>();
    Some((rows, keyform_rows))
}

/// Parse and validate the drawable geometry sections.
/// Returns None — geometry unrecorded — when any section
/// is missing, out of bounds, or fails a count identity:
/// the UV total must equal the sum of per-drawable vertex
/// counts × 2, the position-index total must equal the
/// sum of per-drawable index counts, every index must
/// name a vertex of its own drawable, every mask must
/// name a drawable, and every keyform position window
/// must fit the keyform-position array.
fn parse_geometry(
    bytes: &[u8],
    offsets: &[u32],
    extended_counts: &[i64; 7],
    drawable_count: u32,
    deformer_count: u32,
    part_count: u32,
) -> Option<Vec<DrawableGeometry>> {
    if offsets.len() <= UVS_ENTRY {
        return None;
    }
    let drawables = drawable_count as usize;
    let mesh_keyforms = bounded_count(extended_counts[0], CUBISM_ART_MESH_KEYFORMS_MAX)?;
    let keyform_positions_total = bounded_count(extended_counts[1], CUBISM_KEYFORM_POSITIONS_MAX)?;
    let uv_total = bounded_count(extended_counts[2], CUBISM_UV_VALUES_MAX)?;
    let position_indices_total = bounded_count(extended_counts[3], CUBISM_POSITION_INDICES_MAX)?;
    let masks_total = bounded_count(extended_counts[4], CUBISM_DRAWABLE_MASKS_MAX)?;
    let vertex_counts =
        read_i32_array(bytes, offsets[MESH_VERTEX_COUNTS_ENTRY], drawable_count).ok()?;
    let uv_begins =
        read_i32_array(bytes, offsets[MESH_UV_BEGIN_INDICES_ENTRY], drawable_count).ok()?;
    let index_begins = read_i32_array(
        bytes,
        offsets[MESH_POSITION_INDEX_BEGIN_INDICES_ENTRY],
        drawable_count,
    )
    .ok()?;
    let index_counts = read_i32_array(
        bytes,
        offsets[MESH_POSITION_INDEX_COUNTS_ENTRY],
        drawable_count,
    )
    .ok()?;
    let mask_begins = read_i32_array(
        bytes,
        offsets[MESH_MASK_BEGIN_INDICES_ENTRY],
        drawable_count,
    )
    .ok()?;
    let mask_counts =
        read_i32_array(bytes, offsets[MESH_MASK_COUNTS_ENTRY], drawable_count).ok()?;
    let texture_numbers =
        read_i32_array(bytes, offsets[MESH_TEXTURE_NUMBERS_ENTRY], drawable_count).ok()?;
    let parent_deformers = read_i32_array(
        bytes,
        offsets[MESH_PARENT_DEFORMER_INDICES_ENTRY],
        drawable_count,
    )
    .ok()?;
    let parent_parts = read_i32_array(
        bytes,
        offsets[MESH_PARENT_PART_INDICES_ENTRY],
        drawable_count,
    )
    .ok()?;
    let keyform_begins =
        read_i32_array(bytes, offsets[MESH_BEGIN_INDICES_ENTRY], drawable_count).ok()?;
    let keyform_counts = read_i32_array(bytes, offsets[MESH_COUNTS_ENTRY], drawable_count).ok()?;
    let flags_start = offsets[DRAWABLE_FLAGS_ENTRY] as usize;
    let flags = bytes.get(flags_start..flags_start.checked_add(drawables)?)?;
    let keyform_opacities = read_f32_array(
        bytes,
        offsets[MESH_KEYFORM_OPACITIES_ENTRY],
        u32::try_from(mesh_keyforms).ok()?,
    )
    .ok()?;
    let keyform_draw_orders = read_f32_array(
        bytes,
        offsets[MESH_KEYFORM_DRAW_ORDERS_ENTRY],
        u32::try_from(mesh_keyforms).ok()?,
    )
    .ok()?;
    let keyform_position_begins = read_i32_array(
        bytes,
        offsets[MESH_KEYFORM_POSITION_BEGINS_ENTRY],
        u32::try_from(mesh_keyforms).ok()?,
    )
    .ok()?;
    let keyform_positions = read_f32_array(
        bytes,
        offsets[KEYFORM_POSITIONS_ENTRY],
        u32::try_from(keyform_positions_total).ok()?,
    )
    .ok()?;
    let uvs = read_f32_array(bytes, offsets[UVS_ENTRY], u32::try_from(uv_total).ok()?).ok()?;
    let position_indices = read_i16_array(
        bytes,
        offsets[POSITION_INDICES_ENTRY],
        u32::try_from(position_indices_total).ok()?,
    )
    .ok()?;
    let all_masks = read_i32_array(
        bytes,
        offsets[DRAWABLE_MASKS_ENTRY],
        u32::try_from(masks_total).ok()?,
    )
    .ok()?;
    if !uvs.iter().all(|value| value.is_finite())
        || !keyform_positions.iter().all(|value| value.is_finite())
        || !keyform_opacities.iter().all(|value| value.is_finite())
        || !keyform_draw_orders.iter().all(|value| value.is_finite())
    {
        return None;
    }
    // Count identities: the per-drawable tables must
    // reconcile exactly with the global array totals.
    let mut uv_sum: usize = 0;
    let mut index_sum: usize = 0;
    for index in 0..drawables {
        if vertex_counts[index] < 0 || index_counts[index] < 0 {
            return None;
        }
        uv_sum = uv_sum.checked_add((vertex_counts[index] as usize).checked_mul(2)?)?;
        index_sum = index_sum.checked_add(index_counts[index] as usize)?;
    }
    if uv_sum != uv_total || index_sum != position_indices_total {
        return None;
    }
    let mut geometry = Vec::with_capacity(drawables);
    for index in 0..drawables {
        let vertex_count = vertex_counts[index];
        let (uv_begin, uv_end) =
            checked_range(uv_begins[index], vertex_count.checked_mul(2)?, uv_total)?;
        let (index_begin, index_end) = checked_range(
            index_begins[index],
            index_counts[index],
            position_indices_total,
        )?;
        let indices = &position_indices[index_begin..index_end];
        if indices
            .iter()
            .any(|vertex| *vertex < 0 || *vertex as i32 >= vertex_count)
        {
            return None;
        }
        let (mask_begin, mask_end) =
            checked_range(mask_begins[index], mask_counts[index], masks_total)?;
        let masks = &all_masks[mask_begin..mask_end];
        // Mask indices name a drawable, or are -1, the
        // format's no-mask sentinel (Radium carries 14 in
        // its 86-entry mask table; a reader that requires
        // every mask to name a drawable declines geometry
        // for the whole model - reproduced 2026-12-08).
        if masks
            .iter()
            .any(|mask| *mask < -1 || (*mask >= 0 && *mask as usize >= drawables))
        {
            return None;
        }
        if texture_numbers[index] < 0
            || parent_deformers[index] < -1
            || parent_deformers[index] >= deformer_count as i32
            || parent_parts[index] < -1
            || parent_parts[index] >= part_count as i32
        {
            return None;
        }
        let (keyform_begin, keyform_end) =
            checked_range(keyform_begins[index], keyform_counts[index], mesh_keyforms)?;
        if keyform_begin == keyform_end {
            return None;
        }
        let mut keyforms = Vec::with_capacity(keyform_end - keyform_begin);
        for keyform in keyform_begin..keyform_end {
            let position_begin = keyform_position_begins[keyform];
            let (begin, end) = checked_range(
                position_begin,
                vertex_count.checked_mul(2)?,
                keyform_positions_total,
            )?;
            keyforms.push(DrawableKeyform {
                draw_order: keyform_draw_orders[keyform],
                opacity: keyform_opacities[keyform],
                position_begin,
                positions: keyform_positions[begin..end].to_vec(),
            });
        }
        geometry.push(DrawableGeometry {
            drawable_flag: flags[index],
            indices: indices.to_vec(),
            keyforms,
            masks: masks.to_vec(),
            parent_deformer_index: parent_deformers[index],
            parent_part_index: parent_parts[index],
            texture_number: texture_numbers[index],
            uvs: uvs[uv_begin..uv_end].to_vec(),
            vertex_count,
        });
    }
    Some(geometry)
}

/// Parse and validate the draw-order group table.
/// Returns None — draw order unrecorded — when the table
/// is missing, out of bounds, or names an object that
/// does not exist. A file with zero groups validates as
/// an empty table.
fn parse_draw_order(
    bytes: &[u8],
    offsets: &[u32],
    extended_counts: &[i64; 7],
    drawable_count: u32,
    part_count: u32,
) -> Option<Vec<DrawOrderGroup>> {
    if offsets.len() <= DRAW_ORDER_OBJECT_INDICES_ENTRY {
        return None;
    }
    let groups_total = bounded_count(extended_counts[5], CUBISM_DRAW_ORDER_GROUPS_MAX)?;
    let objects_total = bounded_count(extended_counts[6], CUBISM_DRAW_ORDER_GROUP_OBJECTS_MAX)?;
    let begins = read_i32_array(
        bytes,
        offsets[DRAW_ORDER_GROUP_OBJECT_BEGINS_ENTRY],
        u32::try_from(groups_total).ok()?,
    )
    .ok()?;
    let counts = read_i32_array(
        bytes,
        offsets[DRAW_ORDER_GROUP_OBJECT_COUNTS_ENTRY],
        u32::try_from(groups_total).ok()?,
    )
    .ok()?;
    let maximums = read_i32_array(
        bytes,
        offsets[DRAW_ORDER_GROUP_MAXIMUMS_ENTRY],
        u32::try_from(groups_total).ok()?,
    )
    .ok()?;
    let minimums = read_i32_array(
        bytes,
        offsets[DRAW_ORDER_GROUP_MINIMUMS_ENTRY],
        u32::try_from(groups_total).ok()?,
    )
    .ok()?;
    let types = read_i32_array(
        bytes,
        offsets[DRAW_ORDER_OBJECT_TYPES_ENTRY],
        u32::try_from(objects_total).ok()?,
    )
    .ok()?;
    let indices = read_i32_array(
        bytes,
        offsets[DRAW_ORDER_OBJECT_INDICES_ENTRY],
        u32::try_from(objects_total).ok()?,
    )
    .ok()?;
    let mut groups = Vec::with_capacity(groups_total);
    for group in 0..groups_total {
        if minimums[group] > maximums[group] {
            return None;
        }
        let (begin, end) = checked_range(begins[group], counts[group], objects_total)?;
        let mut objects = Vec::with_capacity(end - begin);
        for at in begin..end {
            let valid = match types[at] {
                0 => indices[at] >= 0 && indices[at] < drawable_count as i32,
                1 => indices[at] >= 0 && indices[at] < part_count as i32,
                _ => false,
            };
            if !valid {
                return None;
            }
            objects.push((types[at], indices[at]));
        }
        groups.push(DrawOrderGroup {
            maximum: maximums[group],
            minimum: minimums[group],
            objects,
        });
    }
    Some(groups)
}

/// The moc3 binary census.
struct Moc3 {
    canvas: Option<Value>,
    counts: [u32; 8],
    deformer_split_consistent: bool,
    deformer_keyforms: Option<DeformerKeyformData>,
    deformers_table: Option<Vec<DeformerRow>>,
    parameter_bindings: Option<Vec<Value>>,
    keyform_bindings: Option<Vec<Value>>,
    section_map: Vec<Value>,
    draw_order_groups: Option<Vec<DrawOrderGroup>>,
    drawables: Vec<String>,
    /// The extended count-info fields (see
    /// EXTENDED_COUNT_FIELDS), as signed values so a
    /// negative field is reported, not wrapped.
    extended_counts: [i64; 7],
    /// Per-drawable geometry in drawable order, when the
    /// geometry sections validate (see parse_geometry).
    geometry: Option<Vec<DrawableGeometry>>,
    id_table_offsets: [u32; 3],
    /// (min, max, default) per parameter in parameter
    /// order, from the moc3's own range arrays; None when
    /// the offset table is too short to hold them or a
    /// value is not finite.
    parameter_ranges: Option<Vec<(f32, f32, f32)>>,
    parameters: Vec<String>,
    parent_indices: Option<(Vec<i32>, u32)>,
    parts: Vec<String>,
    version: u8,
}

fn parse_moc3(bytes: &[u8]) -> Result<Moc3, FathomError> {
    if bytes.len() < 68 {
        return Err(truncated(
            "moc3 is shorter than its header and offset table",
        ));
    }
    if &bytes[..4] != b"MOC3" {
        let magic: String = bytes[..4].iter().map(|byte| *byte as char).collect();
        return Err(unsupported(format!("not a moc3 (magic '{magic}')")));
    }
    let version = bytes[4];
    if !(2..=5).contains(&version) {
        return Err(unsupported(format!(
            "moc3 version {version} is not implemented (supported: 2-5 — the core offset-table layout is verified for 2, 3 and 4, the full layout for 5)"
        )));
    }
    // The extended sections (deformer / binding / geometry /
    // draw-order readers and the extended count fields) are
    // verified for version 5 only; older versions take the
    // core census and record those sections as unrecorded.
    let full_layout = version == 5;
    if bytes[5] != 0 {
        return Err(unsupported(format!(
            "moc3 byte-order flag {} is not implemented (supported: 0, little-endian)",
            bytes[5]
        )));
    }
    let count_info_at = read_u32le(bytes, 64 + COUNT_INFO_ENTRY * 4)? as usize;
    if count_info_at < 68 || !(count_info_at - 64).is_multiple_of(4) {
        return Err(mismatch(format!(
            "moc3 count-info offset {count_info_at} does not follow the offset table"
        )));
    }
    let entry_count = (count_info_at - 64) / 4;
    if entry_count <= PARAMETER_IDS_ENTRY {
        return Err(unsupported(format!(
            "moc3 offset table holds {entry_count} entries; the verified version-5 layout needs at least {}",
            PARAMETER_IDS_ENTRY + 1
        )));
    }
    let mut offsets = Vec::with_capacity(entry_count);
    for index in 0..entry_count {
        offsets.push(read_u32le(bytes, 64 + index * 4)?);
    }
    let mut counts = [0_u32; 8];
    for (index, count) in counts.iter_mut().enumerate() {
        *count = read_u32le(bytes, count_info_at + index * 4)?;
    }
    // The extended count fields live past the first eight;
    // a count info table too short to hold them leaves
    // them at -1, which the geometry readers decline.
    let mut extended_counts = [-1_i64; 7];
    if full_layout {
        for (slot, field) in EXTENDED_COUNT_FIELDS.iter().enumerate() {
            if count_info_at + (field + 1) * 4 <= bytes.len() {
                extended_counts[slot] = read_u32le(bytes, count_info_at + field * 4)? as i32 as i64;
            }
        }
    }
    let (parts, deformers, warp, rotation, drawables, parameters) = (
        counts[0], counts[1], counts[2], counts[3], counts[4], counts[5],
    );
    if parts as usize > CUBISM_PARTS_MAX {
        return Err(resource(format!(
            "moc3 declares {parts} parts, over CUBISM_PARTS_MAX ({CUBISM_PARTS_MAX})"
        )));
    }
    if drawables as usize > CUBISM_DRAWABLES_MAX {
        return Err(resource(format!(
            "moc3 declares {drawables} drawables, over CUBISM_DRAWABLES_MAX ({CUBISM_DRAWABLES_MAX})"
        )));
    }
    if parameters as usize > CUBISM_PARAMETERS_MAX {
        return Err(resource(format!(
            "moc3 declares {parameters} parameters, over CUBISM_PARAMETERS_MAX ({CUBISM_PARAMETERS_MAX})"
        )));
    }
    let canvas_offset = offsets[CANVAS_INFO_ENTRY] as usize;
    let canvas = (|| -> Option<Value> {
        let values: Vec<f32> = (0..5)
            .map(|index| read_f32le(bytes, canvas_offset + index * 4).ok())
            .collect::<Option<Vec<f32>>>()?;
        let [pixels_per_unit, origin_x, origin_y, width, height] = match values.as_slice() {
            [first, second, third, fourth, fifth] => [*first, *second, *third, *fourth, *fifth],
            _ => return None,
        };
        if !values.iter().all(|value| value.is_finite())
            || pixels_per_unit <= 0.0
            || width <= 0.0
            || height <= 0.0
        {
            return None;
        }
        let centre_tolerance = f32::max(width, height) * 0.01;
        let origin_is_centre = (origin_x - width / 2.0).abs() <= centre_tolerance
            && (origin_y - height / 2.0).abs() <= centre_tolerance;
        Some(json!({
            "canvas_height": height,
            "canvas_width": width,
            "origin_is_canvas_centre": origin_is_centre,
            "origin_x": origin_x,
            "origin_y": origin_y,
            "pixels_per_unit": pixels_per_unit,
        }))
    })();
    let parts_ids = read_id_table(bytes, offsets[PART_IDS_ENTRY], parts, "part")?;
    let drawable_ids = read_id_table(bytes, offsets[DRAWABLE_IDS_ENTRY], drawables, "drawable")?;
    let parameter_ids =
        read_id_table(bytes, offsets[PARAMETER_IDS_ENTRY], parameters, "parameter")?;
    // Parameter ranges (verified 2026-11-02 against all
    // nine ground-truth models: min <= default <= max
    // holds for every parameter, and the values carry the
    // models' own semantics — eye-open [0, 1] default 1,
    // angles ±30 default 0).
    let parameter_ranges = if entry_count > PARAMETER_DEFAULTS_ENTRY {
        let maxima = read_f32_array(bytes, offsets[PARAMETER_MAXIMA_ENTRY], parameters)?;
        let minima = read_f32_array(bytes, offsets[PARAMETER_MINIMA_ENTRY], parameters)?;
        let defaults = read_f32_array(bytes, offsets[PARAMETER_DEFAULTS_ENTRY], parameters)?;
        let ranges: Vec<(f32, f32, f32)> = minima
            .into_iter()
            .zip(maxima)
            .zip(defaults)
            .map(|((min, max), default)| (min, max, default))
            .collect();
        if ranges
            .iter()
            .all(|(min, max, default)| min.is_finite() && max.is_finite() && default.is_finite())
        {
            Some(ranges)
        } else {
            None
        }
    } else {
        None
    };
    // Parent attribution: the format's own entry-39 table
    // first (matrix-3 cure); the historical scan stands
    // only as the fallback for files whose entry-39 table
    // does not validate.
    let parent_indices = if full_layout {
        direct_parent_indices(bytes, &offsets, drawables, parts)
            .or_else(|| find_parent_indices(bytes, &offsets, drawables, parts))
    } else {
        None
    };
    let deformers_table = if full_layout {
        parse_deformers(bytes, &offsets, deformers, warp, rotation, parts)
    } else {
        None
    };
    let rotation_keyforms_total =
        if full_layout && count_info_at + (COUNT_ROTATION_KEYFORMS_FIELD + 1) * 4 <= bytes.len() {
            read_u32le(bytes, count_info_at + COUNT_ROTATION_KEYFORMS_FIELD * 4)
                .map(|value| value as i32 as i64)
                .unwrap_or(-1)
        } else {
            -1
        };
    let deformer_keyforms = if full_layout {
        deformers_table.as_ref().and_then(|rows| {
            parse_deformer_keyforms(
                bytes,
                &offsets,
                rows,
                counts[7] as i64,
                rotation_keyforms_total,
                extended_counts[0],
                extended_counts[1],
                drawables,
            )
        })
    } else {
        None
    };
    let binding_layout = if full_layout {
        let field = |field: usize| -> i64 {
            if count_info_at + (field + 1) * 4 <= bytes.len() {
                read_u32le(bytes, count_info_at + field * 4)
                    .map(|value| value as i32 as i64)
                    .unwrap_or(-1)
            } else {
                -1
            }
        };
        BindingLayout {
            index_len: field(COUNT_KEYFORM_BINDING_INDEX_FIELD),
            keyform_bindings: field(COUNT_KEYFORM_BINDINGS_FIELD),
            keys: field(COUNT_KEYS_FIELD),
            parameter_bindings: field(COUNT_PARAM_BINDINGS_FIELD),
        }
    } else {
        BindingLayout {
            index_len: -1,
            keyform_bindings: -1,
            keys: -1,
            parameter_bindings: -1,
        }
    };
    let (parameter_bindings, keyform_bindings) = if full_layout {
        match parse_parameter_bindings(
            bytes,
            &offsets,
            parameters,
            binding_layout,
            drawables,
            deformers,
            warp,
            rotation,
        ) {
            Some((rows, keyform_rows)) => (Some(rows), Some(keyform_rows)),
            None => (None, None),
        }
    } else {
        (None, None)
    };
    let section_map_rows = section_map(bytes, &offsets);
    let mut geometry = if full_layout {
        parse_geometry(
            bytes,
            &offsets,
            &extended_counts,
            drawables,
            deformers,
            parts,
        )
    } else {
        None
    };
    // Cross-check: the geometry reader's direct entry-39
    // parent table must agree with the scan-attributed
    // parent table wherever both read; a disagreement
    // means one attribution is wrong for this file, so
    // geometry is declined rather than published with a
    // contradiction inside it.
    if let (Some((scan, _)), Some(geometry_rows)) = (&parent_indices, &geometry)
        && geometry_rows
            .iter()
            .enumerate()
            .any(|(index, row)| row.parent_part_index != scan[index])
    {
        geometry = None;
    }
    let draw_order_groups = if full_layout {
        parse_draw_order(bytes, &offsets, &extended_counts, drawables, parts)
    } else {
        None
    };
    Ok(Moc3 {
        canvas,
        counts,
        deformer_split_consistent: deformers == warp + rotation,
        deformer_keyforms,
        deformers_table,
        draw_order_groups,
        drawables: drawable_ids,
        extended_counts,
        geometry,
        id_table_offsets: [
            offsets[PART_IDS_ENTRY],
            offsets[DRAWABLE_IDS_ENTRY],
            offsets[PARAMETER_IDS_ENTRY],
        ],
        keyform_bindings,
        parameter_bindings,
        parameter_ranges,
        parameters: parameter_ids,
        parent_indices,
        section_map: section_map_rows,
        parts: parts_ids,
        version,
    })
}

/// Structural validation of one moc3's bytes, for callers
/// that hold the blob but not a model directory (the Cubism
/// recovery loose path, F2 fix). Reuses `parse_moc3` whole:
/// `Ok(())` only when the header-declared structure parses
/// against the bytes present. Supported versions are exactly
/// `parse_moc3`'s (2-5); callers gate on the version byte
/// first and treat other versions as "check unavailable",
/// never as a failure of this function.
pub(crate) fn check_moc3_structure(bytes: &[u8]) -> Result<(), String> {
    parse_moc3(bytes).map_err(|error| error.to_string())?;
    // The census reader reads only the tables it censuses; a
    // truncated moc3 whose census tables survive can still
    // parse while later sections are gone (F2: the half-size
    // control parsed clean). The header's own offset table is
    // the declared structure: every entry must point inside
    // the bytes present. An entry may point exactly at EOF
    // (empty trailing sections do in shipped files); beyond
    // EOF is truncation or inconsistency.
    let count_info_at =
        read_u32le(bytes, 64 + COUNT_INFO_ENTRY * 4).map_err(|error| error.to_string())? as usize;
    let entry_count = (count_info_at - 64) / 4;
    for index in 0..entry_count {
        let offset = read_u32le(bytes, 64 + index * 4).map_err(|error| error.to_string())?;
        if offset as usize > bytes.len() {
            return Err(format!(
                "moc3 offset table entry {index} points at {offset}, beyond the {} bytes present (truncated or inconsistent)",
                bytes.len()
            ));
        }
    }
    Ok(())
}

fn eye_parameters(parameters: &[String]) -> Vec<Value> {
    parameters
        .iter()
        .enumerate()
        .filter(|(_, id)| {
            let lowered = id.to_lowercase();
            EYE_PARAMETER_KEYS.iter().any(|key| lowered.contains(key))
        })
        .map(|(index, id)| json!({"id": id, "index": index}))
        .collect()
}

fn standard_parameters(parameters: &[String]) -> Vec<String> {
    parameters
        .iter()
        .filter(|id| STANDARD_PARAMETERS.contains(&id.as_str()))
        .cloned()
        .collect()
}

/// Census one Cubism model directory (see the module
/// contract). Arguments: `target` — the model directory.
pub fn census_cubism_model(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let dir = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    if !dir.is_dir() {
        return Err(mismatch(format!(
            "cubism target {} is not a directory",
            dir.display()
        )));
    }
    let listing = list_model_files(&dir)?;
    let model3 = load_model3(&listing)?;
    let cdi3 = load_cdi3(&listing)?;
    let expressions = load_expressions(&listing)?;
    let physics3 = load_physics3(&listing)?;
    let motions_content = load_motions_content(&listing)?;
    let physics3_settings_count = physics3
        .as_ref()
        .and_then(|doc| doc["settings"].as_array().map(|rows| rows.len()))
        .unwrap_or(0);
    let motion_content_files = motions_content.len();
    let physics3_present = physics3.is_some();
    let moc_candidates: Vec<&(String, PathBuf)> = listing
        .iter()
        .filter(|(relative, _)| relative.to_lowercase().ends_with(".moc3"))
        .collect();
    let moc_entry = match (&model3, moc_candidates.len()) {
        (Some(model), _) => {
            let wanted = model
                .moc
                .as_deref()
                .map(|moc| file_name_of(moc).to_string())
                .ok_or_else(|| mismatch("model3.json carries no Moc file reference"))?;
            moc_candidates
                .iter()
                .find(|(relative, _)| file_name_of(relative) == wanted)
                .copied()
                .ok_or_else(|| {
                    mismatch(format!(
                        "model3.json names Moc '{wanted}' but no such file is in the model directory"
                    ))
                })?
        }
        (None, 1) => moc_candidates[0],
        (None, 0) => {
            return Err(unsupported(
                "no .moc3 file in the model directory; there is no model to census",
            ));
        }
        (None, count) => {
            return Err(unsupported(format!(
                "{count} .moc3 files and no .model3.json Moc reference to choose between them"
            )));
        }
    };
    let (moc_relative, moc_path) = moc_entry;
    let subject = subject_for_file_with_bound(moc_path, TARGET_BYTES_MAX)?;
    let subject_sha256 = subject.sha256.clone();
    let moc_bytes = read_bounded(moc_path)?;
    let moc = parse_moc3(&moc_bytes)?;
    let mut unknowns: Vec<(String, String)> = Vec::new();
    // Referenced-file presence (textures, physics, pose).
    let resolve_reference = |reference: &str| -> Option<&(String, PathBuf)> {
        listing
            .iter()
            .find(|(relative, _)| relative == reference)
            .or_else(|| {
                listing
                    .iter()
                    .find(|(relative, _)| file_name_of(relative) == file_name_of(reference))
            })
    };
    let mut texture_rows: Vec<Value> = Vec::new();
    if let Some(model) = &model3 {
        for reference in &model.textures {
            match resolve_reference(reference) {
                Some((relative, path)) => {
                    let resolution = png_size(path);
                    texture_rows.push(json!({
                        "file": reference,
                        "found_as": relative,
                        "resolution": resolution.map(|(w, h)| json!([w, h])),
                    }));
                }
                None => {
                    texture_rows.push(json!({"file": reference, "found_as": Value::Null}));
                    unknowns.push((
                        "referenced texture".to_string(),
                        format!("model3.json references texture '{reference}', which is not in the model directory"),
                    ));
                }
            }
        }
    } else {
        for (relative, path) in find_in_listing(&listing, ".png") {
            let resolution = png_size(path);
            texture_rows.push(json!({
                "file": relative,
                "found_as": relative,
                "resolution": resolution.map(|(w, h)| json!([w, h])),
            }));
        }
        unknowns.push((
            "file references".to_string(),
            "no .model3.json in the model directory; Moc/texture/physics/pose references and EyeBlink/LipSync group bindings are unrecorded — several shipped games drive blink and gaze by parameter name and ship no group record".to_string(),
        ));
    }
    if cdi3.is_none() {
        unknowns.push((
            "parameter display names and groups".to_string(),
            "no .cdi3.json in the model directory; parameter display names and parameter groups are unrecorded (min/max/default ranges come from the moc3 itself)".to_string(),
        ));
    }
    if moc.parameter_ranges.is_none() {
        unknowns.push((
            "moc3 parameter ranges".to_string(),
            "the moc3 offset table does not carry readable finite min/max/default arrays at the verified entries; parameter ranges are unrecorded".to_string(),
        ));
    }
    if moc.canvas.is_none() {
        unknowns.push((
            "canvas info".to_string(),
            "the moc3 canvas record did not validate as five finite floats with positive size; canvas facts are unrecorded".to_string(),
        ));
    }
    if moc.parent_indices.is_none() {
        unknowns.push((
            "drawable parent parts".to_string(),
            "no range-validated parent-index array was found after the drawable ID table; drawable parent parts are unrecorded".to_string(),
        ));
    }
    if moc.geometry.is_none() {
        unknowns.push((
            "drawable geometry".to_string(),
            "the moc3 geometry sections (offset-table entries 35-48, 68-71, 78-80) did not validate against the count table — UV/index totals, per-drawable ranges, or keyform position windows failed to reconcile; drawable geometry is unrecorded".to_string(),
        ));
    }
    if moc.deformers_table.is_none() {
        unknowns.push((
            "moc3 deformer table".to_string(),
            "the moc3 deformer sections (offset-table entries 11, 15-17, 21, 23, 24, 27, 28) did not validate against the count table; the deformer table is unrecorded".to_string(),
        ));
    }
    if moc.deformers_table.is_some() && moc.deformer_keyforms.is_none() {
        unknowns.push((
            "moc3 deformer keyform data".to_string(),
            "the moc3 deformer keyform data sections (offset-table entries 20, 26, 59-67, 71) did not validate against the deformer table and count-info fields 7-10 — keyform-unit begins, entry-60 packing offsets, or the field-8 rotation total failed to reconcile; deformer keyform data is unrecorded".to_string(),
        ));
    }
    if moc.parameter_bindings.is_none() {
        unknowns.push((
            "moc3 parameter bindings".to_string(),
            "the moc3 binding sections (offset-table entries 12, 19, 25, 34, 56, 57, 72-77) did not close against count-info fields 11-14; parameter bindings are unrecorded".to_string(),
        ));
    }
    if moc.draw_order_groups.is_none() {
        unknowns.push((
            "draw order".to_string(),
            "the moc3 draw-order group table (offset-table entries 81-87) did not validate against the count table; draw order is unrecorded".to_string(),
        ));
    }
    let reference_row = |reference: &Option<String>| -> Value {
        match reference {
            Some(reference) => {
                let found = resolve_reference(reference);
                json!({
                    "bytes": found.map(|(_, path)| std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0)),
                    "file": reference,
                    "present": found.is_some(),
                })
            }
            None => Value::Null,
        }
    };
    let pairs = |values: &[f32]| -> Vec<Value> {
        values
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| json!([pair[0], pair[1]]))
            .collect()
    };
    let drawables: Vec<Value> = moc
        .drawables
        .iter()
        .enumerate()
        .map(|(index, id)| {
            json!({
                "geometry": moc.geometry.as_ref().map(|geometry| {
                    let drawable = &geometry[index];
                    json!({
                        "drawable_flag": drawable.drawable_flag,
                        "indices": drawable.indices,
                        "keyforms": drawable
                            .keyforms
                            .iter()
                            .map(|keyform| {
                                json!({
                                    "draw_order": keyform.draw_order,
                                    "opacity": keyform.opacity,
                                    "position_begin": keyform.position_begin,
                                    "positions": pairs(&keyform.positions),
                                })
                            })
                            .collect::<Vec<_>>(),
                        "masks": drawable.masks,
                        "parent_deformer_index": drawable.parent_deformer_index,
                        "parent_part_index": drawable.parent_part_index,
                        "texture_number": drawable.texture_number,
                        "uvs": pairs(&drawable.uvs),
                        "vertex_count": drawable.vertex_count,
                    })
                }),
                "id": id,
                "parent_part_index": moc
                    .parent_indices
                    .as_ref()
                    .map(|(values, _)| values[index]),
            })
        })
        .collect();
    let document = json!({
        "cdi3": cdi3.as_ref().map(|cdi| json!({
            "file": cdi.file,
            "parameter_groups": cdi.parameter_groups,
            "parameters": cdi.parameters,
            "parts": cdi.parts,
        })),
        "expressions": expressions,
        "moc3": {
            "bytes": subject.size_bytes,
            "canvas": moc.canvas,
            "counts": {
                "art_mesh_keyforms": moc.extended_counts[0],
                "deformers": moc.counts[1],
                "deformer_split_consistent": moc.deformer_split_consistent,
                "drawable_masks": moc.extended_counts[4],
                "drawables": moc.counts[4],
                "draw_order_group_objects": moc.extended_counts[6],
                "draw_order_groups": moc.extended_counts[5],
                "keyform_positions": moc.extended_counts[1],
                "parameters": moc.counts[5],
                "parts": moc.counts[0],
                "position_indices": moc.extended_counts[3],
                "raw": moc.counts,
                "rotation_deformers": moc.counts[3],
                "uvs": moc.extended_counts[2],
                "warp_deformers": moc.counts[2],
            },
            "draw_order_groups": moc.draw_order_groups.as_ref().map(|groups| {
                groups
                    .iter()
                    .map(|group| {
                        json!({
                            "maximum": group.maximum,
                            "minimum": group.minimum,
                            "objects": group
                                .objects
                                .iter()
                                .map(|(kind, index)| {
                                    json!({
                                        "index": index,
                                        "type": if *kind == 0 { "art_mesh" } else { "part" },
                                    })
                                })
                                .collect::<Vec<_>>(),
                        })
                    })
                    .collect::<Vec<_>>()
            }),
            "deformers": moc.deformers_table.as_ref().map(|rows| {
                rows.iter()
                    .enumerate()
                    .map(|(index, row)| {
                        json!({
                            "base_angle": row.base_angle,
                            "grid_cols": row.grid_cols,
                            "grid_rows": row.grid_rows,
                            "id": row.id,
                            "index": index,
                            "keyform_count": row.keyform_count,
                            "kind": row.kind,
                            "parent_deformer_index": row.parent_deformer_index,
                            "parent_part_index": row.parent_part_index,
                        })
                    })
                    .collect::<Vec<_>>()
            }),
            "deformer_keyforms": moc.deformer_keyforms.as_ref().map(|data| {
                json!({
                    "extra_keyform_slots": data.extra_keyform_slots,
                    "extra_records": data.extra_records.as_ref().map(|extra| {
                        json!({
                            "count": extra.count,
                            "position_begins": extra.position_begins,
                            "region_begin": extra.region_begin,
                            "region_end": extra.region_end,
                        })
                    }),
                    "rotation": data
                        .rotation
                        .iter()
                        .map(|keyforms| {
                            json!({
                                "keyforms": keyforms
                                    .iter()
                                    .map(|keyform| {
                                        json!({
                                            "angle_degrees": keyform.angle_degrees,
                                            "field_66": keyform.field_66,
                                            "field_67": keyform.field_67,
                                            "keyform_scale": keyform.keyform_scale,
                                            "opacity": keyform.opacity,
                                            "origin": [keyform.origin_x, keyform.origin_y],
                                        })
                                    })
                                    .collect::<Vec<_>>(),
                            })
                        })
                        .collect::<Vec<_>>(),
                    "warp": data
                        .warp
                        .iter()
                        .map(|keyforms| {
                            json!({
                                "keyforms": keyforms
                                    .iter()
                                    .map(|keyform| {
                                        json!({
                                            "grid": pairs(&keyform.grid),
                                            "opacity": keyform.opacity,
                                            "position_begin": keyform.position_begin,
                                        })
                                    })
                                    .collect::<Vec<_>>(),
                            })
                        })
                        .collect::<Vec<_>>(),
                })
            }),
            "drawables": drawables,
            "eye_parameters": eye_parameters(&moc.parameters),
            "file": moc_relative,
            "id_table_offsets": {
                "drawables": moc.id_table_offsets[1],
                "parameters": moc.id_table_offsets[2],
                "parts": moc.id_table_offsets[0],
            },
            "parameters": moc.parameters,
            "parameter_ranges": moc.parameter_ranges.as_ref().map(|ranges| {
                ranges
                    .iter()
                    .enumerate()
                    .map(|(index, (min, max, default))| {
                        json!({
                            "default": default,
                            "id": moc.parameters[index],
                            "index": index,
                            "max": max,
                            "min": min,
                        })
                    })
                    .collect::<Vec<_>>()
            }),
            "parameter_bindings": moc.parameter_bindings,
            "keyform_bindings": moc.keyform_bindings,
            "parent_indices_offset": moc.parent_indices.as_ref().map(|(_, offset)| *offset),
            "section_map": moc.section_map,
            "parts": moc.parts,
            "ranges_consistent": moc.parameter_ranges.as_ref().map(|ranges| {
                ranges
                    .iter()
                    .all(|(min, max, default)| min <= max && min <= default && default <= max)
            }),
            "sha256": subject_sha256,
            "standard_ids_present": standard_parameters(&moc.parameters),
            "version": moc.version,
        },
        "motions_content": motions_content,
        "model": dir
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default(),
        "model3": model3.as_ref().map(|model| json!({
            "expressions": model.expressions,
            "file": model.file,
            "groups": model.groups,
            "moc": model.moc,
            "motions": model.motions,
            "physics": reference_row(&model.physics),
            "pose": reference_row(&model.pose),
            "textures": model.textures,
            "version": model.version,
        })),
        "physics3": physics3,
        "textures": texture_rows,
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &subject_sha256, "cubism_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    let mut evidence = Evidence::new("census_cubism_model", "cubism");
    evidence.subject = Some(subject);
    evidence.add_finding(Finding::new(
        "cubism_census",
        Confidence::Observed,
        document.clone(),
    ));
    evidence.add_finding(Finding::new(
        "cubism_model",
        Confidence::Observed,
        json!({
            "cdi3_present": cdi3.is_some(),
            "draw_order_present": moc.draw_order_groups.is_some(),
            "drawable_count": moc.counts[4],
            "export_digest": digest,
            "geometry_present": moc.geometry.is_some(),
            "group_count": model3.as_ref().map_or(0, |model| model.groups.len()),
            "moc3_file": moc_relative,
            "model3_present": model3.is_some(),
            "parameter_count": moc.counts[5],
            "motion_content_files": motion_content_files,
            "parameter_ranges_present": moc.parameter_ranges.is_some(),
            "parts_count": moc.counts[0],
            "physics3_present": physics3_present,
            "physics3_settings": physics3_settings_count,
        }),
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    for (aspect, reason) in unknowns {
        evidence.add_unknown(aspect, reason);
    }
    evidence.coverage.examined = 1;
    evidence.coverage.total = 1;
    evidence.coverage.exhaustive = evidence.unknowns.is_empty();
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// Offset-table entries in the synthetic fixture (the
    /// shipped files carry 480).
    const ENTRY_COUNT: usize = 480;

    fn write_u32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn write_f32(bytes: &mut [u8], at: usize, value: f32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn id_table(ids: &[&str]) -> Vec<u8> {
        let mut out = Vec::with_capacity(ids.len() * CUBISM_ID_SLOT_BYTES);
        for id in ids {
            let mut slot = [0_u8; CUBISM_ID_SLOT_BYTES];
            slot[..id.len()].copy_from_slice(id.as_bytes());
            out.extend_from_slice(&slot);
        }
        out
    }

    /// Build a version-5 moc3 with the given ID tables and
    /// drawable parent indices, laid out like the shipped
    /// fixtures (count info first, canvas after it, ID
    /// tables at their format entries).
    fn build_moc3_with_ranges(
        parts: &[&str],
        drawables: &[&str],
        parameters: &[&str],
        parents: &[i32],
        ranges: &[(f32, f32, f32)],
    ) -> Vec<u8> {
        assert_eq!(drawables.len(), parents.len());
        assert_eq!(parameters.len(), ranges.len());
        let count_info_at = 64 + ENTRY_COUNT * 4;
        let canvas_at = count_info_at + 256;
        let parts_at = canvas_at + 720;
        let drawables_at = parts_at + parts.len() * CUBISM_ID_SLOT_BYTES;
        let parents_at = drawables_at + drawables.len() * CUBISM_ID_SLOT_BYTES;
        let parameters_at = parents_at + parents.len() * 4;
        let maxima_at = parameters_at + parameters.len() * CUBISM_ID_SLOT_BYTES;
        let minima_at = maxima_at + parameters.len() * 4;
        let defaults_at = minima_at + parameters.len() * 4;
        let total = defaults_at + parameters.len() * 4;
        let mut out = vec![0_u8; total];
        out[..4].copy_from_slice(b"MOC3");
        out[4] = 5;
        for (entry, offset) in [
            (COUNT_INFO_ENTRY, count_info_at),
            (CANVAS_INFO_ENTRY, canvas_at),
            (PART_IDS_ENTRY, parts_at),
            (DRAWABLE_IDS_ENTRY, drawables_at),
            (DRAWABLE_IDS_ENTRY + 1, parents_at),
            (PARAMETER_IDS_ENTRY, parameters_at),
            (PARAMETER_MAXIMA_ENTRY, maxima_at),
            (PARAMETER_MINIMA_ENTRY, minima_at),
            (PARAMETER_DEFAULTS_ENTRY, defaults_at),
        ] {
            write_u32(&mut out, 64 + entry * 4, offset as u32);
        }
        let counts: [u32; 8] = [
            parts.len() as u32,
            3,
            2,
            1,
            drawables.len() as u32,
            parameters.len() as u32,
            parts.len() as u32,
            0,
        ];
        for (index, count) in counts.iter().enumerate() {
            write_u32(&mut out, count_info_at + index * 4, *count);
        }
        for (index, value) in [1000.0_f32, 500.0, 500.0, 1000.0, 1000.0]
            .iter()
            .enumerate()
        {
            write_f32(&mut out, canvas_at + index * 4, *value);
        }
        out[parts_at..parts_at + parts.len() * CUBISM_ID_SLOT_BYTES]
            .copy_from_slice(&id_table(parts));
        out[drawables_at..drawables_at + drawables.len() * CUBISM_ID_SLOT_BYTES]
            .copy_from_slice(&id_table(drawables));
        for (index, parent) in parents.iter().enumerate() {
            write_u32(&mut out, parents_at + index * 4, *parent as u32);
        }
        out[parameters_at..parameters_at + parameters.len() * CUBISM_ID_SLOT_BYTES]
            .copy_from_slice(&id_table(parameters));
        for (index, (min, max, default)) in ranges.iter().enumerate() {
            write_f32(&mut out, maxima_at + index * 4, *max);
            write_f32(&mut out, minima_at + index * 4, *min);
            write_f32(&mut out, defaults_at + index * 4, *default);
        }
        out
    }

    fn png_header(width: u32, height: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        out.extend_from_slice(&13_u32.to_be_bytes());
        out.extend_from_slice(b"IHDR");
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&height.to_be_bytes());
        out
    }

    fn run_model(
        test_name: &str,
        files: &[(&str, Vec<u8>)],
    ) -> (PathBuf, Result<Value, FathomError>) {
        let root = std::env::temp_dir().join(format!(
            "fathom-cubism-test-{}-{test_name}",
            std::process::id()
        ));
        let model = root.join("model");
        fs::create_dir_all(&model).unwrap();
        for (name, bytes) in files {
            let path = model.join(name);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, bytes).unwrap();
        }
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let args = json!({"target": model.display().to_string()});
        let result = census_cubism_model(&Registry::new(), &config, &args);
        (root, result)
    }

    fn census_of(value: &Value) -> &Value {
        value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|finding| finding["kind"] == "cubism_census")
            .map(|finding| &finding["facts"])
            .unwrap()
    }

    fn fixture_moc3() -> Vec<u8> {
        build_moc3_with_ranges(
            &["PartBody", "PartEye"],
            &["ArtMeshEye", "ArtMeshBody"],
            &[
                "ParamAngleX",
                "ParamEyeLOpen",
                "ParamEyeBallX",
                "ParamBreath",
                "BlinkCustom",
            ],
            &[1, 0],
            &[
                (-30.0, 30.0, 0.0),
                (0.0, 1.0, 1.0),
                (-1.0, 1.0, 0.0),
                (0.0, 1.0, 0.0),
                (0.0, 100.0, 50.0),
            ],
        )
    }

    #[test]
    fn validation_content_census_physics_expressions_motions() {
        let physics = json!({
            "Version": 3,
            "Meta": {"PhysicsSettingCount": 1, "TotalInputCount": 1, "TotalOutputCount": 1, "VertexCount": 2},
            "PhysicsSettings": [{
                "Id": "PhysicsSetting1",
                "Input": [{"Source": {"Target": "Parameter", "Id": "ParamAngleX"}, "Weight": 100, "Type": "X", "Reflect": false}],
                "Output": [{"Destination": {"Target": "Parameter", "Id": "ParamHairFront"}, "VertexIndex": 1, "Scale": 30.0, "Type": "Angle"}],
                "Vertices": [
                    {"Position": {"X": 0.0, "Y": 0.0}, "Mobility": 1.0, "Delay": 1.0, "Acceleration": 1.0, "Radius": 0.0},
                    {"Position": {"X": 0.0, "Y": -10.0}, "Mobility": 0.85, "Delay": 0.12, "Acceleration": 1.8, "Radius": 6.0}
                ],
                "Normalization": {
                    "Position": {"Minimum": -30.0, "Default": 0.0, "Maximum": 30.0},
                    "Angle": {"Minimum": -30.0, "Default": 0.0, "Maximum": 30.0}
                }
            }]
        });
        let expression = json!({
            "Type": "Live2D Expression",
            "Parameters": [
                {"Id": "ParamEyeLOpen", "Value": 0.0, "Blend": "Overwrite"},
                {"Id": "ParamMouthForm", "Value": 0.7, "Blend": "Add"}
            ]
        });
        let motion = json!({
            "Version": 3,
            "Meta": {"Duration": 1.5, "Fps": 30.0, "Loop": true, "CurveCount": 2, "TotalSegmentCount": 3, "TotalPointCount": 5, "UserDataCount": 0},
            "Curves": [
                {"Target": "Parameter", "Id": "ParamAngleX", "Segments": [0.0, 0.0, 0, 1.5, 10.0]},
                {"Target": "PartOpacity", "Id": "PartHair", "Segments": [0.0, 1.0, 0, 1.5, 1.0]}
            ]
        });
        let (root, result) = run_model(
            "content",
            &[
                ("model.moc3", fixture_moc3()),
                ("model.physics3.json", serde_json::to_vec(&physics).unwrap()),
                ("smile.exp3.json", serde_json::to_vec(&expression).unwrap()),
                ("idle.motion3.json", serde_json::to_vec(&motion).unwrap()),
            ],
        );
        let value = result.expect("census must succeed");
        let census = census_of(&value);
        // The physics document rides verbatim.
        assert_eq!(census["physics3"]["raw"], physics);
        assert_eq!(census["physics3"]["settings"][0]["vertices"], 2);
        assert_eq!(census["physics3"]["settings"][0]["inputs"], 1);
        assert_eq!(census["physics3"]["settings"][0]["outputs"], 1);
        assert_eq!(
            census["physics3"]["settings"][0]["normalization"]["Angle"]["Maximum"],
            30.0
        );
        // Expression parameter values + blends are content.
        assert_eq!(
            census["expressions"][0]["parameter_values"][1],
            json!({"blend": "Add", "id": "ParamMouthForm", "value": 0.7})
        );
        // Motion curve facts.
        assert_eq!(census["motions_content"][0]["duration"], 1.5);
        assert_eq!(census["motions_content"][0]["curve_count"], 2);
        assert_eq!(census["motions_content"][0]["targets"]["Parameter"], 1);
        assert_eq!(census["motions_content"][0]["targets"]["PartOpacity"], 1);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_moc3_version3_core_census() {
        // The version-3 fill (2026-12-20): a v3 fixture with
        // the shipped layout parses its core census — counts,
        // ID tables, parameter ranges — and records the
        // version-5-only extended sections as unrecorded.
        let mut bytes = fixture_moc3();
        bytes[4] = 3;
        let parsed = parse_moc3(&bytes).expect("version 3 must parse its core census");
        assert_eq!(parsed.version, 3);
        assert_eq!(parsed.parts, ["PartBody", "PartEye"]);
        assert_eq!(parsed.drawables, ["ArtMeshEye", "ArtMeshBody"]);
        assert_eq!(parsed.parameters.len(), 5);
        assert_eq!(parsed.counts[0], 2);
        assert_eq!(parsed.counts[5], 5);
        let ranges = parsed.parameter_ranges.expect("ranges are core layout");
        assert_eq!(ranges[1], (0.0, 1.0, 1.0));
        assert!(parsed.geometry.is_none());
        assert!(parsed.deformers_table.is_none());
        assert!(parsed.parameter_bindings.is_none());
        assert!(parsed.draw_order_groups.is_none());
        assert!(parsed.parent_indices.is_none());
    }

    #[test]
    fn adversarial_moc3_version_out_of_range_refused() {
        for version in [0_u8, 1, 6, 255] {
            let mut bytes = fixture_moc3();
            bytes[4] = version;
            assert!(
                parse_moc3(&bytes).is_err(),
                "version {version} must fail closed"
            );
        }
    }

    #[test]
    fn validation_full_model_census() {
        let model3 = json!({
            "Version": 3,
            "FileReferences": {
                "Moc": "model.moc3",
                "Textures": ["texture_00.png"],
                "Physics": "model.physics3.json",
                "Expressions": [{"Name": "smile", "File": "smile.exp3.json"}],
                "Motions": {"Idle": [{"File": "idle.motion3.json"}]},
            },
            "Groups": [
                {"Target": "Parameter", "Name": "EyeBlink", "Ids": ["ParamEyeLOpen"]},
                {"Target": "Parameter", "Name": "LipSync", "Ids": []},
            ],
        });
        let cdi3 = json!({
            "Version": 3,
            "Parameters": [{
                "Id": "ParamEyeLOpen", "Name": "Eye open", "GroupId": "Eye",
                "Min": 0, "Max": 1, "Default": 1,
            }],
            "ParameterGroups": [{"Id": "Eye", "Name": "Eyes"}],
            "Parts": [{"Id": "PartEye", "Name": "Eye"}],
        });
        let (root, result) = run_model(
            "full",
            &[
                ("model.moc3", fixture_moc3()),
                ("model.model3.json", serde_json::to_vec(&model3).unwrap()),
                ("model.cdi3.json", serde_json::to_vec(&cdi3).unwrap()),
                ("model.physics3.json", b"{}".to_vec()),
                ("texture_00.png", png_header(2048, 1024)),
            ],
        );
        let value = result.unwrap();
        let census = census_of(&value);
        assert_eq!(census["moc3"]["counts"]["parameters"], 5);
        assert_eq!(census["moc3"]["counts"]["drawables"], 2);
        assert_eq!(census["moc3"]["counts"]["parts"], 2);
        assert_eq!(census["moc3"]["ranges_consistent"], true);
        assert_eq!(
            census["moc3"]["parameter_ranges"][0],
            json!({"default": 0.0, "id": "ParamAngleX", "index": 0, "max": 30.0, "min": -30.0})
        );
        assert_eq!(
            census["moc3"]["parameter_ranges"][1],
            json!({"default": 1.0, "id": "ParamEyeLOpen", "index": 1, "max": 1.0, "min": 0.0})
        );
        assert_eq!(census["moc3"]["parameter_ranges"][4]["default"], 50.0);
        assert_eq!(
            census["moc3"]["parameters"],
            json!([
                "ParamAngleX",
                "ParamEyeLOpen",
                "ParamEyeBallX",
                "ParamBreath",
                "BlinkCustom"
            ])
        );
        assert_eq!(
            census["moc3"]["standard_ids_present"],
            json!([
                "ParamAngleX",
                "ParamEyeLOpen",
                "ParamEyeBallX",
                "ParamBreath"
            ])
        );
        let eye_ids: Vec<&str> = census["moc3"]["eye_parameters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap())
            .collect();
        assert_eq!(eye_ids, ["ParamEyeLOpen", "ParamEyeBallX", "BlinkCustom"]);
        assert_eq!(census["moc3"]["drawables"][0]["parent_part_index"], 1);
        assert_eq!(census["moc3"]["drawables"][1]["parent_part_index"], 0);
        assert_eq!(census["moc3"]["canvas"]["origin_is_canvas_centre"], true);
        assert_eq!(
            census["model3"]["groups"][0]["ids"],
            json!(["ParamEyeLOpen"])
        );
        assert_eq!(census["model3"]["groups"][1]["ids"], json!([]));
        assert_eq!(census["model3"]["physics"]["present"], true);
        assert_eq!(census["textures"][0]["resolution"], json!([2048, 1024]));
        assert_eq!(census["cdi3"]["parameters"][0]["Id"], "ParamEyeLOpen");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_moc3_only_census() {
        let (root, result) = run_model("moc3-only", &[("lone.moc3", fixture_moc3())]);
        let value = result.unwrap();
        let census = census_of(&value);
        assert_eq!(census["moc3"]["counts"]["parameters"], 5);
        assert!(census["model3"].is_null());
        let unknowns = value["unknowns"].as_array().unwrap();
        assert!(
            unknowns
                .iter()
                .any(|unknown| unknown["aspect"] == "file references"),
            "the missing model3.json is an unknown: {unknowns:?}"
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_bad_magic_is_refused() {
        let mut bytes = fixture_moc3();
        bytes[..4].copy_from_slice(b"XXXX");
        let (root, result) = run_model("bad-magic", &[("model.moc3", bytes)]);
        let error = result.unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedTarget);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_truncated_id_table_is_refused() {
        let bytes = fixture_moc3();
        let cut = bytes.len() - 100;
        let (root, result) = run_model("truncated", &[("model.moc3", bytes[..cut].to_vec())]);
        let error = result.unwrap_err();
        assert_eq!(error.code, ErrorCode::Truncated);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_unsupported_version_is_refused() {
        // Version byte 6: the nearest version outside the
        // supported range. (This test originally used 4,
        // correct under the pre-2026-12-20 version-5-only
        // contract; the v2-v5 fill made 2, 3 and 4 supported
        // core-census versions - 110 shipped models probed -
        // so 4 is no longer an unsupported version. The
        // refusal premise stands; the exemplar moved.)
        let mut bytes = fixture_moc3();
        bytes[4] = 6;
        let (root, result) = run_model("version", &[("model.moc3", bytes)]);
        let error = result.unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedTarget);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_oversized_parameter_count_is_refused() {
        let mut bytes = fixture_moc3();
        let count_info_at = 64 + ENTRY_COUNT * 4;
        write_u32(&mut bytes, count_info_at + 5 * 4, 200_000);
        let (root, result) = run_model("oversized", &[("model.moc3", bytes)]);
        let error = result.unwrap_err();
        assert_eq!(error.code, ErrorCode::ResourceConstraint);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_overrun_parameter_count_is_refused() {
        let mut bytes = fixture_moc3();
        let count_info_at = 64 + ENTRY_COUNT * 4;
        write_u32(&mut bytes, count_info_at + 5 * 4, 60);
        let (root, result) = run_model("overrun", &[("model.moc3", bytes)]);
        let error = result.unwrap_err();
        assert_eq!(error.code, ErrorCode::Truncated);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_malformed_model3_is_refused() {
        let (root, result) = run_model(
            "bad-model3",
            &[
                ("model.moc3", fixture_moc3()),
                ("model.model3.json", b"{not json".to_vec()),
            ],
        );
        let error = result.unwrap_err();
        assert_eq!(error.code, ErrorCode::ArtifactIntegrityMismatch);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_model3_naming_missing_moc_is_refused() {
        let model3 = json!({
            "Version": 3,
            "FileReferences": {"Moc": "ghost.moc3", "Textures": []},
            "Groups": [],
        });
        let (root, result) = run_model(
            "ghost-moc",
            &[
                ("model.moc3", fixture_moc3()),
                ("model.model3.json", serde_json::to_vec(&model3).unwrap()),
            ],
        );
        let error = result.unwrap_err();
        assert_eq!(error.code, ErrorCode::ArtifactIntegrityMismatch);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_empty_id_slot_is_refused() {
        let mut bytes = fixture_moc3();
        // Zero the first parameter slot: parameters sit at the
        // last table; find its offset from the offset table.
        let parameters_at = read_u32le(&bytes, 64 + PARAMETER_IDS_ENTRY * 4).unwrap() as usize;
        for byte in &mut bytes[parameters_at..parameters_at + CUBISM_ID_SLOT_BYTES] {
            *byte = 0;
        }
        let (root, result) = run_model("empty-slot", &[("model.moc3", bytes)]);
        let error = result.unwrap_err();
        assert_eq!(error.code, ErrorCode::ArtifactIntegrityMismatch);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_range_default_outside_is_flagged_not_fatal() {
        let ranges = vec![(0.0_f32, 1.0_f32, 7.0_f32); 5];
        let bytes = build_moc3_with_ranges(
            &["PartBody", "PartEye"],
            &["ArtMeshEye", "ArtMeshBody"],
            &[
                "ParamAngleX",
                "ParamEyeLOpen",
                "ParamEyeBallX",
                "ParamBreath",
                "BlinkCustom",
            ],
            &[1, 0],
            &ranges,
        );
        let (root, result) = run_model("range-outside", &[("model.moc3", bytes)]);
        let value = result.unwrap();
        let census = census_of(&value);
        assert_eq!(census["moc3"]["ranges_consistent"], false);
        assert_eq!(census["moc3"]["parameter_ranges"][0]["default"], 7.0);
        fs::remove_dir_all(&root).ok();
    }

    /// Build a version-5 moc3 with the full geometry and
    /// draw-order sections at their format entries (the
    /// section map the lumen importer layout-verified):
    /// two drawables — ArtMeshEye (3 vertices, 2 keyforms,
    /// masked by drawable 1) and ArtMeshBody (4 vertices,
    /// 1 keyform) — and one draw-order group ordering
    /// both meshes and part 0.
    fn build_moc3_with_geometry() -> Vec<u8> {
        let parts = ["PartBody", "PartEye"];
        let drawables = ["ArtMeshEye", "ArtMeshBody"];
        let parameters = [
            "ParamAngleX",
            "ParamEyeLOpen",
            "ParamEyeBallX",
            "ParamBreath",
            "BlinkCustom",
        ];
        let ranges = [
            (-30.0, 30.0, 0.0),
            (0.0, 1.0, 1.0),
            (-1.0, 1.0, 0.0),
            (0.0, 1.0, 0.0),
            (0.0, 100.0, 50.0),
        ];
        let count_info_at = 64 + ENTRY_COUNT * 4;
        let canvas_at = count_info_at + 256;
        let parts_at = canvas_at + 720;
        let drawables_at = parts_at + parts.len() * CUBISM_ID_SLOT_BYTES;
        let parents_at = drawables_at + drawables.len() * CUBISM_ID_SLOT_BYTES;
        let mesh_begins_at = parents_at + drawables.len() * 4;
        let mesh_counts_at = mesh_begins_at + drawables.len() * 4;
        let parent_deformers_at = mesh_counts_at + drawables.len() * 4;
        let texture_numbers_at = parent_deformers_at + drawables.len() * 4;
        let flags_at = texture_numbers_at + drawables.len() * 4;
        let vertex_counts_at = flags_at + drawables.len();
        // Align the f32 sections to 4 bytes.
        let vertex_counts_at = vertex_counts_at + (4 - vertex_counts_at % 4) % 4;
        let uv_begins_at = vertex_counts_at + drawables.len() * 4;
        let index_begins_at = uv_begins_at + drawables.len() * 4;
        let index_counts_at = index_begins_at + drawables.len() * 4;
        let mask_begins_at = index_counts_at + drawables.len() * 4;
        let mask_counts_at = mask_begins_at + drawables.len() * 4;
        let keyform_opacities_at = mask_counts_at + drawables.len() * 4;
        let keyform_draw_orders_at = keyform_opacities_at + 3 * 4;
        let keyform_position_begins_at = keyform_draw_orders_at + 3 * 4;
        let keyform_positions_at = keyform_position_begins_at + 3 * 4;
        let uvs_at = keyform_positions_at + 20 * 4;
        let position_indices_at = uvs_at + 14 * 4;
        let masks_at = position_indices_at + 9 * 2;
        let masks_at = masks_at + (4 - masks_at % 4) % 4;
        let group_begins_at = masks_at + 4;
        let group_counts_at = group_begins_at + 4;
        let group_maximums_at = group_counts_at + 4;
        let group_minimums_at = group_maximums_at + 4;
        let object_types_at = group_minimums_at + 4;
        let object_indices_at = object_types_at + 3 * 4;
        let parameters_at = object_indices_at + 3 * 4;
        let maxima_at = parameters_at + parameters.len() * CUBISM_ID_SLOT_BYTES;
        let minima_at = maxima_at + parameters.len() * 4;
        let defaults_at = minima_at + parameters.len() * 4;
        let total = defaults_at + parameters.len() * 4;
        let mut out = vec![0_u8; total];
        out[..4].copy_from_slice(b"MOC3");
        out[4] = 5;
        for (entry, offset) in [
            (COUNT_INFO_ENTRY, count_info_at),
            (CANVAS_INFO_ENTRY, canvas_at),
            (PART_IDS_ENTRY, parts_at),
            (DRAWABLE_IDS_ENTRY, drawables_at),
            (MESH_BEGIN_INDICES_ENTRY, mesh_begins_at),
            (MESH_COUNTS_ENTRY, mesh_counts_at),
            (MESH_PARENT_DEFORMER_INDICES_ENTRY, parent_deformers_at),
            (MESH_PARENT_PART_INDICES_ENTRY, parents_at),
            (MESH_TEXTURE_NUMBERS_ENTRY, texture_numbers_at),
            (DRAWABLE_FLAGS_ENTRY, flags_at),
            (MESH_VERTEX_COUNTS_ENTRY, vertex_counts_at),
            (MESH_UV_BEGIN_INDICES_ENTRY, uv_begins_at),
            (MESH_POSITION_INDEX_BEGIN_INDICES_ENTRY, index_begins_at),
            (MESH_POSITION_INDEX_COUNTS_ENTRY, index_counts_at),
            (MESH_MASK_BEGIN_INDICES_ENTRY, mask_begins_at),
            (MESH_MASK_COUNTS_ENTRY, mask_counts_at),
            (MESH_KEYFORM_OPACITIES_ENTRY, keyform_opacities_at),
            (MESH_KEYFORM_DRAW_ORDERS_ENTRY, keyform_draw_orders_at),
            (
                MESH_KEYFORM_POSITION_BEGINS_ENTRY,
                keyform_position_begins_at,
            ),
            (KEYFORM_POSITIONS_ENTRY, keyform_positions_at),
            (UVS_ENTRY, uvs_at),
            (POSITION_INDICES_ENTRY, position_indices_at),
            (DRAWABLE_MASKS_ENTRY, masks_at),
            (DRAW_ORDER_GROUP_OBJECT_BEGINS_ENTRY, group_begins_at),
            (DRAW_ORDER_GROUP_OBJECT_COUNTS_ENTRY, group_counts_at),
            (DRAW_ORDER_GROUP_MAXIMUMS_ENTRY, group_maximums_at),
            (DRAW_ORDER_GROUP_MINIMUMS_ENTRY, group_minimums_at),
            (DRAW_ORDER_OBJECT_TYPES_ENTRY, object_types_at),
            (DRAW_ORDER_OBJECT_INDICES_ENTRY, object_indices_at),
            (PARAMETER_IDS_ENTRY, parameters_at),
            (PARAMETER_MAXIMA_ENTRY, maxima_at),
            (PARAMETER_MINIMA_ENTRY, minima_at),
            (PARAMETER_DEFAULTS_ENTRY, defaults_at),
        ] {
            write_u32(&mut out, 64 + entry * 4, offset as u32);
        }
        // Count info: the original eight, then the extended
        // fields (9 = art-mesh keyforms, 10 = keyform
        // positions, 15 = UV values, 16 = position indices,
        // 17 = drawable masks, 18 = draw-order groups,
        // 19 = draw-order group objects).
        let counts: [u32; 20] = [2, 1, 1, 0, 2, 5, 0, 0, 0, 3, 20, 0, 0, 0, 0, 14, 9, 1, 1, 3];
        for (index, count) in counts.iter().enumerate() {
            write_u32(&mut out, count_info_at + index * 4, *count);
        }
        for (index, value) in [1000.0_f32, 500.0, 500.0, 1000.0, 1000.0]
            .iter()
            .enumerate()
        {
            write_f32(&mut out, canvas_at + index * 4, *value);
        }
        out[parts_at..parts_at + parts.len() * CUBISM_ID_SLOT_BYTES]
            .copy_from_slice(&id_table(&parts));
        out[drawables_at..drawables_at + drawables.len() * CUBISM_ID_SLOT_BYTES]
            .copy_from_slice(&id_table(&drawables));
        for (index, parent) in [1_i32, 0].iter().enumerate() {
            write_u32(&mut out, parents_at + index * 4, *parent as u32);
        }
        for (index, value) in [0_i32, 2].iter().enumerate() {
            write_u32(&mut out, mesh_begins_at + index * 4, *value as u32);
        }
        for (index, value) in [2_i32, 1].iter().enumerate() {
            write_u32(&mut out, mesh_counts_at + index * 4, *value as u32);
        }
        for (index, value) in [-1_i32, 0].iter().enumerate() {
            write_u32(&mut out, parent_deformers_at + index * 4, *value as u32);
        }
        for index in 0..2 {
            write_u32(&mut out, texture_numbers_at + index * 4, 0);
        }
        out[flags_at] = 0x20;
        out[flags_at + 1] = 0x00;
        for (index, value) in [3_i32, 4].iter().enumerate() {
            write_u32(&mut out, vertex_counts_at + index * 4, *value as u32);
        }
        for (index, value) in [0_i32, 6].iter().enumerate() {
            write_u32(&mut out, uv_begins_at + index * 4, *value as u32);
        }
        for (index, value) in [0_i32, 3].iter().enumerate() {
            write_u32(&mut out, index_begins_at + index * 4, *value as u32);
        }
        for (index, value) in [3_i32, 6].iter().enumerate() {
            write_u32(&mut out, index_counts_at + index * 4, *value as u32);
        }
        for (index, value) in [0_i32, 1].iter().enumerate() {
            write_u32(&mut out, mask_begins_at + index * 4, *value as u32);
        }
        for (index, value) in [1_i32, 0].iter().enumerate() {
            write_u32(&mut out, mask_counts_at + index * 4, *value as u32);
        }
        for (index, value) in [1.0_f32, 0.5, 1.0].iter().enumerate() {
            write_f32(&mut out, keyform_opacities_at + index * 4, *value);
        }
        for (index, value) in [500.0_f32, 510.0, 300.0].iter().enumerate() {
            write_f32(&mut out, keyform_draw_orders_at + index * 4, *value);
        }
        for (index, value) in [0_i32, 6, 12].iter().enumerate() {
            write_u32(
                &mut out,
                keyform_position_begins_at + index * 4,
                *value as u32,
            );
        }
        let positions: [f32; 20] = [
            0.0, 0.0, 1.0, 0.0, 0.0, 1.0, // ArtMeshEye keyform 0
            0.25, 0.0, 1.0, 0.0, 0.0, 1.0, // ArtMeshEye keyform 1
            -1.0, -1.0, 1.0, -1.0, 1.0, 1.0, -1.0, 1.0, // ArtMeshBody
        ];
        for (index, value) in positions.iter().enumerate() {
            write_f32(&mut out, keyform_positions_at + index * 4, *value);
        }
        let uvs: [f32; 14] = [
            0.0, 0.0, 1.0, 0.0, 0.0, 1.0, // ArtMeshEye
            0.25, 0.25, 0.75, 0.25, 0.75, 0.75, 0.25, 0.75, // ArtMeshBody
        ];
        for (index, value) in uvs.iter().enumerate() {
            write_f32(&mut out, uvs_at + index * 4, *value);
        }
        for (index, value) in [0_i16, 1, 2, 0, 1, 2, 0, 2, 3].iter().enumerate() {
            out[position_indices_at + index * 2..position_indices_at + index * 2 + 2]
                .copy_from_slice(&value.to_le_bytes());
        }
        write_u32(&mut out, masks_at, 1);
        write_u32(&mut out, group_begins_at, 0);
        write_u32(&mut out, group_counts_at, 3);
        write_u32(&mut out, group_maximums_at, 510);
        write_u32(&mut out, group_minimums_at, 300);
        for (index, value) in [0_i32, 0, 1].iter().enumerate() {
            write_u32(&mut out, object_types_at + index * 4, *value as u32);
        }
        for (index, value) in [0_i32, 1, 0].iter().enumerate() {
            write_u32(&mut out, object_indices_at + index * 4, *value as u32);
        }
        out[parameters_at..parameters_at + parameters.len() * CUBISM_ID_SLOT_BYTES]
            .copy_from_slice(&id_table(&parameters));
        for (index, (min, max, default)) in ranges.iter().enumerate() {
            write_f32(&mut out, maxima_at + index * 4, *max);
            write_f32(&mut out, minima_at + index * 4, *min);
            write_f32(&mut out, defaults_at + index * 4, *default);
        }
        out
    }

    /// Positive control for the matrix-3 cure: the
    /// fixture's mesh keyform counts are rewritten so all
    /// of them are valid part indices for the 2-part
    /// model, the shape under which the historical scan
    /// attributes entry 36 as the parent table and the G3
    /// cross-check drops geometry. The entry-39 table
    /// must govern, geometry must survive, and the
    /// section map must carry its labelled rows.
    #[test]
    fn validation_entry39_parents_govern_over_scan_collision() {
        let mut bytes = build_moc3_with_geometry();
        let at36 = read_u32le(&bytes, 64 + 36 * 4).expect("offset") as usize;
        let at35 = read_u32le(&bytes, 64 + 35 * 4).expect("offset") as usize;
        // Entry 36 (mesh keyform counts) <- [1, 1]: both in
        // [-1, parts=2), the scan-collision shape.
        write_u32(&mut bytes, at36, 1);
        write_u32(&mut bytes, at36 + 4, 1);
        // Entry 35 (mesh keyform begins) <- [0, 1].
        write_u32(&mut bytes, at35 + 4, 1);
        // Entry 39 already holds the true parents [1, 0],
        // which differ from entry 36's [1, 1] on drawable 1.
        let (_root, result) = run_model("entry39-cure", &[("model.moc3", bytes)]);
        let value = result.expect("census must succeed");
        let census = census_of(&value);
        let moc = &census["moc3"];
        assert_eq!(moc["drawables"][0]["parent_part_index"], json!(1));
        assert_eq!(moc["drawables"][1]["parent_part_index"], json!(0));
        assert!(moc["drawables"][0]["geometry"].is_object());
        let labels: Vec<&str> = moc["section_map"]
            .as_array()
            .expect("section map rows")
            .iter()
            .filter_map(|row| row["label"].as_str())
            .collect();
        assert!(labels.contains(&"keyform_positions"));
        assert!(labels.contains(&"uvs"));
    }

    /// Positive control for the matrix-3 deformer and
    /// binding tables, with planted errors: a binding
    /// total that disagrees with the tables and a zero
    /// warp grid row must each decline the whole table.
    #[test]
    fn validation_deformer_and_binding_tables_with_planted_error() {
        let entries = 80_usize;
        let mut offsets = vec![0_u32; entries];
        let mut cursor = (4 + entries * 4 + 4) as u32;
        let mut chunks: Vec<Vec<u8>> = Vec::new();
        let mut placed: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut place = |entry: usize, values: &[u8]| {
            placed.push((entry, values.to_vec()));
        };
        let ids = |names: &[&str]| -> Vec<u8> {
            let mut out = Vec::new();
            for name in names {
                let mut field = name.as_bytes().to_vec();
                field.resize(64, 0);
                out.extend_from_slice(&field);
            }
            out
        };
        let i32v =
            |values: &[i32]| -> Vec<u8> { values.iter().flat_map(|v| v.to_le_bytes()).collect() };
        let f32v =
            |values: &[f32]| -> Vec<u8> { values.iter().flat_map(|v| v.to_le_bytes()).collect() };
        place(DEFORMER_IDS_ENTRY, &ids(&["DeformerWarp", "DeformerRot"]));
        place(DEFORMER_TYPES_ENTRY, &i32v(&[0, 1]));
        place(DEFORMER_PARENT_PART_ENTRY, &i32v(&[0, -1]));
        place(DEFORMER_PARENT_DEFORMER_ENTRY, &i32v(&[-1, 0]));
        place(WARP_ROWS_ENTRY, &i32v(&[2]));
        place(WARP_COLS_ENTRY, &i32v(&[3]));
        place(WARP_KEYFORM_COUNTS_ENTRY, &i32v(&[2]));
        place(ROTATION_KEYFORM_COUNTS_ENTRY, &i32v(&[2]));
        place(ROTATION_BASE_ANGLES_ENTRY, &f32v(&[1.5]));
        place(PARAM_BINDING_BEGINS_ENTRY, &i32v(&[0, 1]));
        place(PARAM_BINDING_COUNTS_ENTRY, &i32v(&[1, 1]));
        place(PARAMETER_BINDING_INDEX_ENTRY, &i32v(&[0, 1, 0, 1]));
        place(KEYFORM_BINDING_BEGINS_ENTRY, &i32v(&[0, 0, 1, 2]));
        place(KEYFORM_BINDING_COUNTS_ENTRY, &i32v(&[0, 1, 1, 2]));
        place(BINDING_KEY_BEGINS_ENTRY, &i32v(&[0, 2]));
        place(BINDING_KEY_COUNTS_ENTRY, &i32v(&[2, 2]));
        place(KEYS_ENTRY, &f32v(&[-1.0, 1.0, -1.0, 1.0]));
        place(MESH_KEYFORM_BINDING_ENTRY, &i32v(&[3]));
        place(MESH_COUNTS_ENTRY, &i32v(&[4]));
        place(DEFORMER_KEYFORM_BINDING_ENTRY, &i32v(&[1, 2]));
        place(DEFORMER_SPECIFIC_INDICES_ENTRY, &i32v(&[0, 0]));
        place(WARP_KEYFORM_BINDING_ENTRY, &i32v(&[1]));
        place(ROTATION_KEYFORM_BINDING_ENTRY, &i32v(&[2]));
        // Sections are laid out in entry order, as in
        // shipped files, and unplaced entries take the
        // next placed entry's offset — the completion
        // law shipped files and the estate writer both
        // follow, and the form the binding reader's
        // table-presence spans are judged on.
        placed.sort_by_key(|(entry, _)| *entry);
        for (entry, values) in &placed {
            offsets[*entry] = cursor;
            cursor += values.len() as u32;
            chunks.push(values.clone());
        }
        for entry in 0..entries {
            if offsets[entry] == 0 {
                offsets[entry] = placed
                    .iter()
                    .filter(|(placed_entry, _)| *placed_entry > entry)
                    .map(|(placed_entry, _)| offsets[*placed_entry])
                    .min()
                    .unwrap_or(cursor);
            }
        }
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&((64 + entries * 4) as u32).to_le_bytes());
        for value in &offsets {
            bytes.extend_from_slice(&value.to_le_bytes());
        }
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        for chunk in &chunks {
            bytes.extend_from_slice(chunk);
        }
        let deformers =
            parse_deformers(&bytes, &offsets, 2, 1, 1, 1).expect("deformer table validates");
        assert_eq!(deformers.len(), 2);
        assert_eq!(deformers[0].kind, "warp");
        assert_eq!(deformers[0].grid_rows, Some(2));
        assert_eq!(deformers[0].grid_cols, Some(3));
        assert_eq!(deformers[1].kind, "rotation");
        assert_eq!(deformers[1].base_angle, Some(1.5));
        let layout = BindingLayout {
            index_len: 4,
            keyform_bindings: 4,
            keys: 4,
            parameter_bindings: 2,
        };
        let (bindings, keyform_bindings) =
            parse_parameter_bindings(&bytes, &offsets, 2, layout, 1, 2, 1, 1)
                .expect("binding layer validates");
        assert_eq!(bindings[0]["bindings"][0]["key_count"], json!(2));
        assert_eq!(bindings[0]["bindings"][0]["keys"], json!([-1.0, 1.0]));
        assert_eq!(bindings[1]["bindings"][0]["key_count"], json!(2));
        assert_eq!(keyform_bindings.len(), 4);
        assert_eq!(keyform_bindings[0]["axes"].as_array().unwrap().len(), 0);
        assert_eq!(keyform_bindings[3]["axes"].as_array().unwrap().len(), 2);
        assert_eq!(keyform_bindings[3]["drawables"], json!([0]));
        assert_eq!(keyform_bindings[1]["deformers"], json!([0]));
        assert_eq!(keyform_bindings[2]["deformers"], json!([1]));
        // Planted error 1: declared total disagrees.
        assert!(parse_parameter_bindings(
            &bytes,
            &offsets,
            2,
            BindingLayout {
                parameter_bindings: 3,
                ..layout
            },
            1,
            2,
            1,
            1,
        )
        .is_none());
        // Planted error 1b: keys not strictly increasing.
        let keys_at = offsets[KEYS_ENTRY] as usize;
        bytes[keys_at + 4..keys_at + 8].copy_from_slice(&(-2.0_f32).to_le_bytes());
        assert!(parse_parameter_bindings(&bytes, &offsets, 2, layout, 1, 2, 1, 1).is_none());
        // Planted error 2: a zero warp grid row.
        let rows_at = offsets[WARP_ROWS_ENTRY] as usize;
        write_u32(&mut bytes, rows_at, 0);
        assert!(parse_deformers(&bytes, &offsets, 2, 1, 1, 1).is_none());
    }

    #[test]
    fn validation_geometry_and_draw_order_census() {
        let (root, result) = run_model("geometry", &[("model.moc3", build_moc3_with_geometry())]);
        let value = result.expect("census must succeed");
        let census = census_of(&value);
        assert_eq!(census["moc3"]["counts"]["art_mesh_keyforms"], 3);
        assert_eq!(census["moc3"]["counts"]["keyform_positions"], 20);
        assert_eq!(census["moc3"]["counts"]["uvs"], 14);
        assert_eq!(census["moc3"]["counts"]["position_indices"], 9);
        assert_eq!(census["moc3"]["counts"]["draw_order_groups"], 1);
        let eye = &census["moc3"]["drawables"][0]["geometry"];
        assert_eq!(eye["vertex_count"], 3);
        assert_eq!(eye["drawable_flag"], 0x20);
        assert_eq!(eye["texture_number"], 0);
        assert_eq!(eye["parent_deformer_index"], -1);
        assert_eq!(eye["parent_part_index"], 1);
        assert_eq!(eye["masks"], json!([1]));
        assert_eq!(eye["indices"], json!([0, 1, 2]));
        assert_eq!(eye["uvs"], json!([[0.0, 0.0], [1.0, 0.0], [0.0, 1.0]]));
        assert_eq!(eye["keyforms"][0]["draw_order"], 500.0);
        assert_eq!(eye["keyforms"][0]["opacity"], 1.0);
        assert_eq!(
            eye["keyforms"][1]["positions"],
            json!([[0.25, 0.0], [1.0, 0.0], [0.0, 1.0]])
        );
        assert_eq!(eye["keyforms"][1]["draw_order"], 510.0);
        let body = &census["moc3"]["drawables"][1]["geometry"];
        assert_eq!(body["vertex_count"], 4);
        assert_eq!(body["indices"], json!([0, 1, 2, 0, 2, 3]));
        assert_eq!(body["parent_deformer_index"], 0);
        assert_eq!(body["keyforms"][0]["draw_order"], 300.0);
        assert_eq!(
            census["moc3"]["draw_order_groups"],
            json!([{
                "maximum": 510,
                "minimum": 300,
                "objects": [
                    {"index": 0, "type": "art_mesh"},
                    {"index": 1, "type": "art_mesh"},
                    {"index": 0, "type": "part"},
                ],
            }])
        );
        let unknowns = value["unknowns"].as_array().unwrap();
        assert!(
            !unknowns
                .iter()
                .any(|unknown| unknown["aspect"] == "drawable geometry"
                    || unknown["aspect"] == "draw order"),
            "geometry and draw order both validated: {unknowns:?}"
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_geometry_index_out_of_range_drops_geometry() {
        let mut bytes = build_moc3_with_geometry();
        let indices_at = read_u32le(&bytes, 64 + POSITION_INDICES_ENTRY * 4).unwrap() as usize;
        bytes[indices_at..indices_at + 2].copy_from_slice(&7_i16.to_le_bytes());
        let (root, result) = run_model("geometry-bad-index", &[("model.moc3", bytes)]);
        let value = result.expect("census must succeed");
        let census = census_of(&value);
        assert!(census["moc3"]["drawables"][0]["geometry"].is_null());
        assert!(
            value["unknowns"]
                .as_array()
                .unwrap()
                .iter()
                .any(|unknown| unknown["aspect"] == "drawable geometry")
        );
        // The draw-order table is validated separately and
        // still stands.
        assert!(census["moc3"]["draw_order_groups"].is_array());
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_geometry_uv_total_mismatch_drops_geometry() {
        let mut bytes = build_moc3_with_geometry();
        let count_info_at = 64 + ENTRY_COUNT * 4;
        write_u32(&mut bytes, count_info_at + COUNT_UVS_FIELD * 4, 12);
        let (root, result) = run_model("geometry-uv-mismatch", &[("model.moc3", bytes)]);
        let value = result.expect("census must succeed");
        let census = census_of(&value);
        assert!(census["moc3"]["drawables"][0]["geometry"].is_null());
        assert!(
            value["unknowns"]
                .as_array()
                .unwrap()
                .iter()
                .any(|unknown| unknown["aspect"] == "drawable geometry")
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_draw_order_object_out_of_range_drops_draw_order() {
        let mut bytes = build_moc3_with_geometry();
        let indices_at =
            read_u32le(&bytes, 64 + DRAW_ORDER_OBJECT_INDICES_ENTRY * 4).unwrap() as usize;
        write_u32(&mut bytes, indices_at, 99);
        let (root, result) = run_model("draw-order-bad-object", &[("model.moc3", bytes)]);
        let value = result.expect("census must succeed");
        let census = census_of(&value);
        assert!(census["moc3"]["draw_order_groups"].is_null());
        assert!(
            value["unknowns"]
                .as_array()
                .unwrap()
                .iter()
                .any(|unknown| unknown["aspect"] == "draw order")
        );
        // Geometry is validated separately and still stands.
        assert!(census["moc3"]["drawables"][0]["geometry"].is_object());
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_non_finite_range_value_drops_ranges() {
        let mut bytes = fixture_moc3();
        let maxima_at = read_u32le(&bytes, 64 + PARAMETER_MAXIMA_ENTRY * 4).unwrap() as usize;
        bytes[maxima_at..maxima_at + 4].copy_from_slice(&f32::NAN.to_le_bytes());
        let (root, result) = run_model("range-nan", &[("model.moc3", bytes)]);
        let value = result.unwrap();
        let census = census_of(&value);
        assert!(census["moc3"]["parameter_ranges"].is_null());
        assert!(
            value["unknowns"]
                .as_array()
                .unwrap()
                .iter()
                .any(|unknown| unknown["aspect"] == "moc3 parameter ranges")
        );
        fs::remove_dir_all(&root).ok();
    }
}
