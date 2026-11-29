//! Cubism model recovery (game-extract lane; Cubism-recovery
//! rung, Owner ruling N1 2026-11-17).
//!
//! `recover_cubism_models` turns one target — a Unity install
//! (its `*_Data` directory), a loose model directory, or a zip
//! archive — into editor-shaped Live2D model sets: `.moc3`,
//! textures as PNG, `physics3` / `cdi3` / `userdata3` /
//! `motion3` JSON, and a `model3.json` that names them. Pipeline:
//! locate → extract → verify, with every model's gates and every
//! census count in a manifest.
//!
//! Where the payload lives (rung survey, 2026-11-17): in a
//! Unity build the moc3 is the byte-array field of a `CubismMoc`
//! ScriptableObject (82 / 82 objects across four titles), and
//! the model is a prefab — `CubismModel` on a root GameObject,
//! `CubismParameter` / `CubismPart` / `CubismRenderer` components
//! on descendants, controllers on the root, motions as stripped
//! AnimationClips. No model3.json survives import, so it is
//! synthesized and its closure is checked against the graph.
//!
//! Gates (rung SPEC §3.3), per model in the manifest:
//! - G1 moc3 integrity, opaque blob: host script `CubismMoc`,
//!   exact array consumption, magic `MOC3` (corpus-derived, no
//!   primary source publishes it — dossier U1), version byte in
//!   the published `csmMocVersion` range 1..=5. The moc3 is never
//!   parsed (dossier D1). Loose-path exception (F2 fix): a loose
//!   or zipped moc3 has no host array to consume exactly, so a
//!   version the census parser supports (5) is additionally
//!   validated structurally with that parser
//!   (`cubism::check_moc3_structure`); a structural failure
//!   fails G1 by name. Other versions record the check as
//!   unavailable in the model's notes and proceed on the blob
//!   checks alone. A mid-payload byte flip remains undetectable
//!   on the loose path (named limit F1).
//! - G2 closure: (a) every model3 reference resolves inside the
//!   model's file set, confined; (b) no unreferenced file; (c)
//!   every graph reference (renderer texture, physics controller,
//!   attributed clip) is emitted or carries a named REVIEW row.
//! - G3 reconciliation per title: census counts == recovered +
//!   review + declined, nothing unexplained.
//! - G4 determinism: sorted traversal, no timestamps; proved by
//!   running twice (rung report).
//! - G5 schema validity of every emitted JSON companion.
//!
//! Static-only: nothing from the target is executed; Managed
//! DLLs are read as ECMA-335 metadata bytes; `Live2DCubismCore`
//! is never loaded.

mod companions;
mod graph;
mod loose;
pub(crate) mod model3;
mod motion3;
mod physics3;
mod png;

use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::sha256_hex;
use fathom_core::limits::{
    CUBISM_RECOVER_CLIPS_MAX, CUBISM_RECOVER_MODELS_MAX, CUBISM_RECOVER_OUTPUT_BYTES_MAX,
};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

use crate::texture_codec::{ImagePlacement, TextureLayout, parse_texture2d_object};
use crate::unity::CLASS_MONO_BEHAVIOUR;
use crate::unity_expand::{FieldExpander, with_field_expander};
use graph::{
    CLASS_ANIMATION_CLIP, CLASS_RESOURCE_MANAGER, CLASS_TEXT_ASSET, CLASS_TEXTURE_2D, ObjRef, Title,
};
use motion3::Target;

const MOC3_MAGIC: &[u8; 4] = b"MOC3";
const MOC3_VERSION_MAX: u8 = 5;
const NAME_CHARS_MAX: usize = 96;
const CUBISM_NAMESPACE: &str = "Live2D.Cubism";

/// Parse a JSON document, tolerating a UTF-8 byte-order mark.
pub(super) fn parse_json(bytes: &[u8]) -> Result<Value, String> {
    let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    serde_json::from_slice(body).map_err(|error| format!("JSON does not parse: {error}"))
}

/// One safe path component from an untrusted name.
fn safe_component(name: &str, fallback: &str) -> String {
    let out: String = name
        .chars()
        .take(NAME_CHARS_MAX)
        .map(|c| {
            if c.is_control() || "/\\:*?\"<>|".contains(c) {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = out.trim().to_string();
    if trimmed.is_empty() || trimmed.chars().all(|c| c == '.') {
        return fallback.to_string();
    }
    trimmed
}

/// Output writer: one directory per model, staged then renamed,
/// with a call-wide byte budget.
struct Output {
    root: PathBuf,
    written: u64,
}

impl Output {
    fn io(action: &str, path: &Path, error: std::io::Error) -> FathomError {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot {action} {}: {error}", path.display()),
        )
    }

    /// Write one model's files atomically; returns file rows.
    fn write_model(
        &mut self,
        dir_name: &str,
        files: &BTreeMap<String, Vec<u8>>,
    ) -> Result<Vec<Value>, FathomError> {
        let total: u64 = files.values().map(|b| b.len() as u64).sum();
        if self.written + total > CUBISM_RECOVER_OUTPUT_BYTES_MAX {
            return Err(FathomError::new(
                ErrorCode::ResourceConstraint,
                "recovery output budget exhausted",
            ));
        }
        let staging = self.root.join(format!(".staging-{dir_name}"));
        let final_dir = self.root.join(dir_name);
        if final_dir.exists() {
            return Err(FathomError::new(
                ErrorCode::InvalidRequest,
                format!("output {} already exists", final_dir.display()),
            ));
        }
        if staging.exists() {
            std::fs::remove_dir_all(&staging).map_err(|e| Self::io("clear", &staging, e))?;
        }
        let mut rows = Vec::with_capacity(files.len());
        for (rel, bytes) in files {
            let Some(rel_norm) = model3::normalize(rel) else {
                return Err(FathomError::new(
                    ErrorCode::InvalidRequest,
                    format!("unconfined output path {rel}"),
                ));
            };
            let path = staging.join(&rel_norm);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| Self::io("create", parent, e))?;
            }
            std::fs::write(&path, bytes).map_err(|e| Self::io("write", &path, e))?;
            rows.push(json!({"path": rel_norm, "bytes": bytes.len(), "sha256": sha256_hex(bytes)}));
        }
        std::fs::rename(&staging, &final_dir).map_err(|e| Self::io("rename", &staging, e))?;
        self.written += total;
        Ok(rows)
    }
}

/// G1: moc3 integrity as an opaque blob.
fn moc3_gate(bytes: &[u8]) -> Value {
    let magic = bytes.starts_with(MOC3_MAGIC);
    let version = bytes.get(4).copied();
    let version_known = version.is_some_and(|v| (1..=MOC3_VERSION_MAX).contains(&v));
    json!({
        "bytes": bytes.len(),
        "magic": magic,
        "pass": magic && version_known,
        "sha256": sha256_hex(bytes),
        "version_byte": version,
        "version_in_published_enum": version_known,
    })
}

/// Loose-path G1 structural check (F2 fix): validate a staged
/// moc3 with the census parser (`crate::cubism`, D-565) when
/// its version is one that parser supports (5). A parse failure
/// flips the gate to `pass: false` and names the failure in
/// `problems`; an unsupported version is never a failure — it
/// is recorded in `notes` and the blob checks stand. No-op when
/// the blob checks already failed (magic / version range), so
/// the original G1 failure shape is preserved.
fn moc3_structure_check(
    bytes: &[u8],
    gate: &mut Value,
    problems: &mut Vec<String>,
    notes: &mut Vec<String>,
) {
    if gate["pass"] != true {
        return;
    }
    let version = bytes.get(4).copied().unwrap_or(0);
    if version != 5 {
        notes.push(format!(
            "moc3 structural check unavailable for version {version} (census parser supports version 5); G1 proceeded on magic + version byte"
        ));
        return;
    }
    match crate::cubism::check_moc3_structure(bytes) {
        Ok(()) => {
            gate["structure"] = json!({"pass": true, "parser": "cubism census (D-565)"});
        }
        Err(error) => {
            gate["structure"] =
                json!({"pass": false, "parser": "cubism census (D-565)", "error": error});
            gate["pass"] = json!(false);
            problems.push(format!("G1 moc3 structure: {error}"));
        }
    }
}

/// Read a Unity byte array that must be the payload's last field.
fn trailing_byte_array(data: &[u8]) -> Result<&[u8], String> {
    let len = data
        .get(0..4)
        .ok_or("field data shorter than an array length")?;
    let len = i32::from_le_bytes(len.try_into().map_err(|_| "length bytes")?);
    let len = usize::try_from(len).map_err(|_| "negative array length")?;
    let end = 4usize
        .checked_add(len)
        .filter(|end| *end <= data.len())
        .ok_or("array overruns the payload")?;
    let pad = data.len() - end;
    if pad > 3 || data[end..].iter().any(|b| *b != 0) {
        return Err(format!("array leaves {pad} unconsumed byte(s)"));
    }
    Ok(&data[4..end])
}

fn pptr_of(value: &Value, key: &str) -> Option<(i32, i64)> {
    pptr(value.get(key)?)
}

fn pptr(value: &Value) -> Option<(i32, i64)> {
    let pair = value.get("@pptr")?.as_array()?;
    Some((
        i32::try_from(pair.first()?.as_i64()?).ok()?,
        pair.get(1)?.as_i64()?,
    ))
}

fn expression_docs(
    title: &Title,
    expander: &mut FieldExpander<'_>,
    controller: ObjRef,
) -> Result<Vec<Value>, String> {
    let decode = |expander: &mut FieldExpander<'_>, at, class| {
        let (_, identity, data) = title.behaviour(at)?;
        if identity.class != class || !identity.namespace.starts_with(CUBISM_NAMESPACE) {
            return Err(format!("expression reference does not point to {class}"));
        }
        expander.decode(identity, data, title.little(at))
    };
    let decoded = decode(expander, controller, "CubismExpressionController")?;
    let (file, path) =
        pptr_of(&decoded, "ExpressionsList").ok_or("invalid ExpressionsList pointer")?;
    if path == 0 {
        return Ok(Vec::new());
    }
    let list_ref = title
        .resolve(controller.0, file, path)
        .ok_or("unresolved ExpressionsList")?;
    let list = decode(expander, list_ref, "CubismExpressionList")?;
    let entries = list["CubismExpressionObjects"]
        .as_array()
        .ok_or("invalid CubismExpressionObjects")?;
    entries
        .iter()
        .map(|entry| {
            let (file, path) = pptr(entry).ok_or("invalid expression asset pointer")?;
            let at = title
                .resolve(list_ref.0, file, path)
                .ok_or("unresolved expression asset")?;
            companions::exp3(&decode(expander, at, "CubismExpressionData")?)
        })
        .collect()
}

/// Everything recovered for one Unity model before writing.
struct Plan {
    files: BTreeMap<String, Vec<u8>>,
    graph_review: Vec<Value>,
    model3_name: String,
    notes: Vec<String>,
    schema: Vec<Value>,
}

/// Decode one Texture2D to PNG bytes (row 0 = top).
/// A decoded texture: (Texture2D name, larger dimension, PNG
/// bytes), or the named reason it did not decode.
type TexturePng = Result<(String, u32, Vec<u8>), String>;

fn texture_png(title: &Title, tex: ObjRef) -> TexturePng {
    let source = &title.sources[tex.0];
    let version = source.summary.unity_version.clone().unwrap_or_default();
    let layout = TextureLayout::pinned_for_generator_version(&version)
        .ok_or_else(|| format!("no Texture2D layout pinned for Unity {version}"))?;
    let payload = title.payload(tex).ok_or("texture payload out of range")?;
    let object = parse_texture2d_object(payload, source.summary.little, layout)
        .map_err(|e| e.to_string())?;
    let (object, resource) = match &object.placement {
        ImagePlacement::Inline(_) => (object.clone(), None),
        ImagePlacement::Streamed { offset, size, path } => {
            let base = path.rsplit(['/', '\\']).next().unwrap_or(path).to_string();
            let bytes = if let Some(stream) = title.streams.get(&base) {
                let start = usize::try_from(*offset).map_err(|_| "stream offset")?;
                stream
                    .get(start..start + *size as usize)
                    .ok_or("stream range lies outside the bundle stream")?
                    .to_vec()
            } else {
                let dir = source
                    .dir
                    .as_ref()
                    .ok_or_else(|| format!("stream {base} not found"))?;
                let mut file = std::fs::File::open(dir.join(&base))
                    .map_err(|e| format!("cannot open {base}: {e}"))?;
                file.seek(SeekFrom::Start(*offset))
                    .map_err(|e| e.to_string())?;
                let mut out = vec![0u8; *size as usize];
                file.read_exact(&mut out)
                    .map_err(|e| format!("cannot read {base} range: {e}"))?;
                out
            };
            let mut local = object.clone();
            local.placement = ImagePlacement::Streamed {
                offset: 0,
                size: *size,
                path: path.clone(),
            };
            (local, Some(bytes))
        }
    };
    let levels = object
        .decode_rgba(resource.as_deref())
        .map_err(|e| e.to_string())?;
    let base = levels.first().ok_or("texture has no mip levels")?;
    let flipped = png::flip_vertical(&base.rgba, base.width, base.height);
    let encoded = png::encode_rgba(base.width, base.height, &flipped)?;
    Ok((object.name.clone(), base.width.max(base.height), encoded))
}

/// One Cubism-bound clip, parsed.
struct BoundClip {
    at: ObjRef,
    clip: motion3::Clip,
    /// Per binding: the Cubism script class it targets, if any.
    kinds: Vec<Option<String>>,
}

/// A model's path-hash indexes, used to attribute clips.
struct ModelFacts {
    moc: ObjRef,
    param_hashes: BTreeMap<u32, String>,
    physics: Vec<ObjRef>,
    part_hashes: BTreeMap<u32, String>,
}

#[allow(clippy::too_many_lines)]
fn plan_model(
    title: &Title,
    expander: &mut FieldExpander<'_>,
    model_ref: ObjRef,
    name: &str,
    textures_png: &mut BTreeMap<ObjRef, TexturePng>,
) -> Result<(Plan, ModelFacts, Value), String> {
    let mut notes = Vec::new();
    let mut graph_review = Vec::new();
    let (_, identity, data) = title.behaviour(model_ref)?;
    let decoded = expander.decode(identity, data, title.little(model_ref))?;
    let (file_id, path_id) =
        pptr_of(&decoded, "_moc").ok_or("CubismModel has no _moc reference")?;
    if path_id == 0 {
        return Err("CubismModel._moc is null in the serialized prefab (assigned at runtime, or the model is a stub)".to_string());
    }
    let moc_ref = title.resolve(model_ref.0, file_id, path_id).ok_or_else(|| {
        let external = usize::try_from(file_id - 1)
            .ok()
            .and_then(|i| title.sources[model_ref.0].externals.get(i).cloned())
            .unwrap_or_else(|| "this file".to_string());
        format!("CubismModel._moc ({file_id}, {path_id}) does not resolve: no such object in {external}")
    })?;
    if title.script_class(moc_ref) != Some("CubismMoc") {
        return Err("CubismModel._moc is not a CubismMoc".to_string());
    }
    let (_, _, moc_data) = title.behaviour(moc_ref)?;
    let moc = trailing_byte_array(moc_data)?;
    let g1 = moc3_gate(moc);
    let root = title
        .component_owner(model_ref)
        .ok_or("CubismModel has no GameObject")?;
    let tree = graph::walk_hierarchy(title, root);
    notes.extend(tree.problems.iter().cloned());
    let mut params: Vec<(String, String)> = Vec::new();
    let mut parts: Vec<(String, String)> = Vec::new();
    let mut renderers: Vec<ObjRef> = Vec::new();
    let mut physics: Vec<ObjRef> = Vec::new();
    let mut param_display = Vec::new();
    let mut part_display = Vec::new();
    let mut eye_blink = Vec::new();
    let mut lip_sync = Vec::new();
    let mut user_data = Vec::new();
    let mut expressions = Vec::new();
    let mut pose_parts = Vec::new();
    let mut pose_decode_failed = false;
    for node in &tree.nodes {
        let classes: Vec<(ObjRef, String)> = node
            .components
            .iter()
            .filter(|c| title.class_id(**c) == CLASS_MONO_BEHAVIOUR)
            .filter_map(|c| title.behaviour(*c).ok().map(|(_, id, _)| (*c, id)))
            .filter(|(_, id)| id.namespace.starts_with(CUBISM_NAMESPACE))
            .map(|(c, id)| (c, id.class.clone()))
            .collect();
        let has = |class: &str| classes.iter().any(|(_, c)| c == class);
        for (component, class) in &classes {
            match class.as_str() {
                "CubismParameter" => params.push((node.path.clone(), node.name.clone())),
                "CubismPart" => parts.push((node.path.clone(), node.name.clone())),
                "CubismRenderer" => renderers.push(*component),
                "CubismPhysicsController" => physics.push(*component),
                "CubismEyeBlinkParameter" => eye_blink.push(node.name.clone()),
                "CubismMouthParameter" => lip_sync.push(node.name.clone()),
                "CubismDisplayInfoParameterName"
                | "CubismDisplayInfoPartName"
                | "CubismUserDataTag" => {
                    let Ok((_, id, d)) = title.behaviour(*component) else {
                        continue;
                    };
                    match expander.decode(id, d, title.little(*component)) {
                        Ok(value) => {
                            let text = |k: &str| {
                                value
                                    .get(k)
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string()
                            };
                            if class == "CubismUserDataTag" {
                                let body = value.get("_body");
                                let field = |k: &str| {
                                    body.and_then(|b| b.get(k))
                                        .and_then(Value::as_str)
                                        .map(str::to_string)
                                };
                                match (field("Id"), field("Value")) {
                                    (Some(id), Some(v)) => user_data.push((
                                        if id.is_empty() { node.name.clone() } else { id },
                                        v,
                                    )),
                                    _ => notes.push(format!(
                                        "CubismUserDataTag on {} lacks _body.Id/Value",
                                        node.path
                                    )),
                                }
                            } else {
                                let entry = companions::DisplayName {
                                    id: node.name.clone(),
                                    name: text("Name"),
                                    display: text("DisplayName"),
                                };
                                if class == "CubismDisplayInfoParameterName"
                                    && has("CubismParameter")
                                {
                                    param_display.push(entry);
                                } else if class == "CubismDisplayInfoPartName" && has("CubismPart")
                                {
                                    part_display.push(entry);
                                }
                            }
                        }
                        Err(error) => notes.push(format!("{class} on {}: {error}", node.path)),
                    }
                }
                "CubismExpressionController" => {
                    match expression_docs(title, expander, *component) {
                        Ok(docs) => expressions.extend(docs),
                        Err(error) => graph_review
                            .push(json!({"kind": "exp3", "node": node.path, "reason": error})),
                    }
                }
                "CubismPosePart" => {
                    let result = title.behaviour(*component).and_then(|(_, id, data)| {
                        expander.decode(id, data, title.little(*component))
                    });
                    match result {
                        Ok(part) => pose_parts.push((node.name.clone(), part)),
                        Err(error) => {
                            pose_decode_failed = true;
                            graph_review
                                .push(json!({"kind": "pose3", "node": node.path, "reason": error}));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut schema = Vec::new();
    let moc_name = format!("{name}.moc3");
    files.insert(moc_name.clone(), moc.to_vec());
    // Textures: distinct renderer textures, ordered by (name, path id).
    let mut texture_refs: BTreeMap<ObjRef, usize> = BTreeMap::new();
    for renderer in &renderers {
        let Ok((_, id, d)) = title.behaviour(*renderer) else {
            continue;
        };
        match expander.decode(id, d, title.little(*renderer)) {
            Ok(value) => match pptr_of(&value, "_mainTexture").and_then(|(f, p)| title.resolve(renderer.0, f, p)) {
                Some(tex) if title.class_id(tex) == CLASS_TEXTURE_2D => *texture_refs.entry(tex).or_default() += 1,
                _ => graph_review.push(json!({"kind": "renderer_texture", "renderer": title.path_id(*renderer), "reason": "_mainTexture does not resolve to a Texture2D"})),
            },
            Err(error) => graph_review.push(json!({"kind": "renderer", "renderer": title.path_id(*renderer), "reason": error})),
        }
    }
    let mut ordered: Vec<(String, ObjRef)> = Vec::new();
    for tex in texture_refs.keys() {
        let entry = textures_png
            .entry(*tex)
            .or_insert_with(|| texture_png(title, *tex));
        match entry {
            Ok((tex_name, _, _)) => ordered.push((tex_name.clone(), *tex)),
            Err(error) => graph_review.push(
                json!({"kind": "texture", "path_id": title.path_id(*tex), "reason": error.clone()}),
            ),
        }
    }
    ordered.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then(title.path_id(a.1).cmp(&title.path_id(b.1)))
    });
    let max_dim = ordered
        .iter()
        .filter_map(|(_, t)| {
            textures_png
                .get(t)
                .and_then(|r| r.as_ref().ok())
                .map(|r| r.1)
        })
        .max()
        .unwrap_or(0);
    let mut texture_paths = Vec::new();
    for (index, (_, tex)) in ordered.iter().enumerate() {
        if let Some(Ok((_, _, png))) = textures_png.get(tex) {
            let path = format!("{name}.{max_dim}/texture_{index:02}.png");
            files.insert(path.clone(), png.clone());
            texture_paths.push(path);
        }
    }
    if ordered.len() > 1 {
        notes.push("texture order follows Texture2D names; the moc3's own texture indices are not read (opaque blob)".to_string());
    }
    // Physics.
    let mut physics_path = None;
    for (index, controller) in physics.iter().enumerate() {
        if index > 0 {
            graph_review.push(json!({"kind": "physics", "path_id": title.path_id(*controller), "reason": "more than one physics controller; the first is emitted"}));
            continue;
        }
        let result = title
            .behaviour(*controller)
            .and_then(|(_, id, d)| expander.decode(id, d, title.little(*controller)))
            .and_then(|value| physics3::from_controller(&value));
        match result {
            Ok(doc) => {
                schema.push(json!({"file": format!("{name}.physics3.json"), "check": model3::schema_check("physics3", &doc)}));
                let path = format!("{name}.physics3.json");
                files.insert(path.clone(), pretty(&doc));
                physics_path = Some(path);
            }
            Err(error) => graph_review.push(
                json!({"kind": "physics", "path_id": title.path_id(*controller), "reason": error}),
            ),
        }
    }
    let mut display_path = None;
    if !param_display.is_empty() || !part_display.is_empty() {
        let doc = companions::cdi3(&param_display, &part_display);
        let path = format!("{name}.cdi3.json");
        schema.push(json!({"file": path, "check": model3::schema_check("cdi3", &doc)}));
        files.insert(path.clone(), pretty(&doc));
        display_path = Some(path);
        notes.push(
            "cdi3 GroupId and ParameterGroups do not survive import; emitted empty".to_string(),
        );
    }
    let mut expression_paths = Vec::new();
    for (index, doc) in expressions.iter().enumerate() {
        let path = format!("expressions/expression_{index:03}.exp3.json");
        schema.push(json!({"file": path, "check": model3::schema_check("exp3", doc)}));
        files.insert(path.clone(), pretty(doc));
        expression_paths.push(path);
    }
    let mut pose_path = None;
    if !pose_decode_failed && !pose_parts.is_empty() {
        match companions::pose3(&pose_parts) {
            Ok(doc) => {
                let path = format!("{name}.pose3.json");
                schema.push(json!({"file": path, "check": model3::schema_check("pose3", &doc)}));
                files.insert(path.clone(), pretty(&doc));
                pose_path = Some(path);
                notes.push("pose3 FadeInTime is unavailable in the pose components".into());
            }
            Err(error) => graph_review.push(json!({"kind": "pose3", "reason": error})),
        }
    }
    let mut user_path = None;
    if !user_data.is_empty() {
        let doc = companions::userdata3(&user_data);
        let path = format!("{name}.userdata3.json");
        schema.push(json!({"file": path, "check": model3::schema_check("userdata3", &doc)}));
        files.insert(path.clone(), pretty(&doc));
        user_path = Some(path);
        notes.push(
            "userdata3 TotalUserDataSize = sum of UTF-8 value lengths (definition unverified)"
                .to_string(),
        );
    }
    let facts = ModelFacts {
        moc: moc_ref,
        physics: physics.clone(),
        param_hashes: motion3::hash_index(params.iter().map(|(p, n)| (p.as_str(), n.as_str()))),
        part_hashes: motion3::hash_index(parts.iter().map(|(p, n)| (p.as_str(), n.as_str()))),
    };
    let model3_name = format!("{name}.model3.json");
    let parts3 = model3::Model3Parts {
        display_info: display_path,
        expressions: expression_paths,
        eye_blink_ids: eye_blink,
        lip_sync_ids: lip_sync,
        moc: moc_name,
        motions: Vec::new(),
        physics: physics_path,
        pose: pose_path,
        textures: texture_paths,
        user_data: user_path,
    };
    let source = json!({
        "cubism_model_path_id": title.path_id(model_ref),
        "cubism_moc_path_id": title.path_id(moc_ref),
        "file": title.sources[model_ref.0].display,
        "hierarchy_nodes": tree.nodes.len(),
        "parameters": params.len(),
        "parts": parts.len(),
        "physics_controllers": physics.len(),
        "renderers": renderers.len(),
        "renderer_textures_distinct": texture_refs.len(),
        "g1": g1,
    });
    let plan = Plan {
        files,
        graph_review,
        model3_name,
        notes,
        schema,
    };
    Ok((
        plan,
        facts,
        json!({"source": source, "model3_parts": serialize_parts(&parts3)}),
    ))
}

fn serialize_parts(parts: &model3::Model3Parts) -> Value {
    json!({
        "display_info": parts.display_info,
        "expressions": parts.expressions,
        "eye_blink_ids": parts.eye_blink_ids,
        "lip_sync_ids": parts.lip_sync_ids,
        "moc": parts.moc,
        "physics": parts.physics,
        "pose": parts.pose,
        "textures": parts.textures,
        "user_data": parts.user_data,
    })
}

fn deserialize_parts(value: &Value, motions: Vec<String>) -> model3::Model3Parts {
    let opt = |k: &str| value.get(k).and_then(Value::as_str).map(str::to_string);
    let list = |k: &str| -> Vec<String> {
        value
            .get(k)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    model3::Model3Parts {
        display_info: opt("display_info"),
        expressions: list("expressions"),
        eye_blink_ids: list("eye_blink_ids"),
        lip_sync_ids: list("lip_sync_ids"),
        moc: opt("moc").unwrap_or_default(),
        motions,
        physics: opt("physics"),
        pose: opt("pose"),
        textures: list("textures"),
        user_data: opt("user_data"),
    }
}

fn pretty(doc: &Value) -> Vec<u8> {
    let mut out = serde_json::to_vec_pretty(doc).unwrap_or_default();
    out.push(b'\n');
    out
}

/// Byte check for a clip the parser declined: does any 4-aligned
/// 12-byte PPtr in it resolve to a MonoScript in a Cubism
/// namespace? A declined clip that does is a Cubism motion the
/// rung failed to recover, and the reconciliation says so.
fn references_cubism_script(title: &Title, at: ObjRef, payload: &[u8]) -> bool {
    let mut offset = 0usize;
    while offset + 12 <= payload.len() {
        let file_id =
            i32::from_le_bytes(payload[offset..offset + 4].try_into().unwrap_or([0xFF; 4]));
        let path_id = i64::from_le_bytes(
            payload[offset + 4..offset + 12]
                .try_into()
                .unwrap_or([0; 8]),
        );
        if file_id >= 0
            && path_id != 0
            && let Some(script) = title.resolve(at.0, file_id, path_id)
            && title
                .monoscript_identity(script)
                .is_some_and(|id| id.namespace.starts_with(CUBISM_NAMESPACE))
        {
            return true;
        }
        offset += 4;
    }
    false
}

/// Census and parse every AnimationClip; keep the Cubism-bound.
fn bound_clips(title: &Title) -> (Vec<BoundClip>, Value) {
    let clips = title.objects_of(CLASS_ANIMATION_CLIP);
    let mut bound = Vec::new();
    let (mut parse_failed, mut not_cubism, mut over_bound) = (Vec::new(), 0usize, 0usize);
    let mut failed_cubism = 0usize;
    for at in clips.iter().copied() {
        if bound.len() >= CUBISM_RECOVER_CLIPS_MAX {
            over_bound += 1;
            continue;
        }
        let Some(payload) = title.payload(at) else {
            continue;
        };
        match motion3::parse_clip(payload, title.little(at)) {
            Ok(clip) => {
                let kinds: Vec<Option<String>> = clip
                    .bindings
                    .iter()
                    .map(|b| {
                        let script = title.resolve(at.0, b.script.0, b.script.1)?;
                        title
                            .monoscript_identity(script)
                            .filter(|id| id.namespace.starts_with(CUBISM_NAMESPACE))
                            .map(|id| id.class.clone())
                    })
                    .collect();
                if kinds.iter().any(Option::is_some) {
                    bound.push(BoundClip { at, clip, kinds });
                } else {
                    not_cubism += 1;
                }
            }
            Err(error) => {
                let cubism = references_cubism_script(title, at, payload);
                failed_cubism += usize::from(cubism);
                if parse_failed.len() < 200 {
                    parse_failed.push(json!({"path_id": title.path_id(at), "file": title.sources[at.0].display, "reason": error, "references_cubism_script": cubism}));
                }
            }
        }
    }
    let census = json!({
        "animation_clips": clips.len(),
        "cubism_bound": bound.len(),
        "not_cubism_bound": not_cubism,
        "over_bound": over_bound,
        "parse_failed": clips.len() - bound.len() - not_cubism - over_bound,
        "parse_failed_listed": parse_failed,
        "parse_failed_referencing_cubism_script": failed_cubism,
    });
    (bound, census)
}

/// Resolve a clip's bindings against one model.
fn targets_for(clip: &BoundClip, facts: &ModelFacts) -> (Vec<Target>, bool) {
    let mut all_resolved = true;
    let mut any_cubism = false;
    let targets = clip
        .clip
        .bindings
        .iter()
        .zip(&clip.kinds)
        .map(|(binding, kind)| match kind.as_deref() {
            Some("CubismParameter") => {
                any_cubism = true;
                match facts.param_hashes.get(&binding.path) {
                    Some(id) if binding.attribute == motion3::crc32("Value") => {
                        Target::Parameter(id.clone())
                    }
                    Some(_) => Target::Dropped(
                        "CubismParameter binding to a property other than Value".to_string(),
                    ),
                    None => {
                        all_resolved = false;
                        Target::Dropped("path hash unresolved".to_string())
                    }
                }
            }
            Some("CubismPart") => {
                any_cubism = true;
                match facts.part_hashes.get(&binding.path) {
                    Some(id) => Target::PartOpacity(id.clone()),
                    None => {
                        all_resolved = false;
                        Target::Dropped("path hash unresolved".to_string())
                    }
                }
            }
            Some(other) => {
                Target::Dropped(format!("binding to {other} is not a motion3 curve target"))
            }
            None => Target::Dropped("binding to a non-Cubism type".to_string()),
        })
        .collect();
    (targets, all_resolved && any_cubism)
}

#[allow(clippy::too_many_lines)]
fn recover_unity(data_dir: &Path, out: &mut Output) -> Result<Value, FathomError> {
    let title = Title::load(data_dir);
    let (result, dll_notes) = with_field_expander(
        data_dir,
        |expander| -> Result<Value, FathomError> {
            let behaviours = title.objects_of(CLASS_MONO_BEHAVIOUR);
            let is = |at: ObjRef, class: &str| {
                title.behaviour(at).is_ok_and(|(_, id, _)| {
                    id.class == class && id.namespace.starts_with(CUBISM_NAMESPACE)
                })
            };
            let models: Vec<ObjRef> = behaviours
                .iter()
                .copied()
                .filter(|b| is(*b, "CubismModel"))
                .collect();
            let mocs: Vec<ObjRef> = behaviours
                .iter()
                .copied()
                .filter(|b| is(*b, "CubismMoc"))
                .collect();
            let controllers = behaviours
                .iter()
                .copied()
                .filter(|b| is(*b, "CubismPhysicsController"))
                .collect::<BTreeSet<_>>();
            let (clips, clip_census) = bound_clips(&title);
            // Names: root GameObject, else moc name, else path id; deduplicated.
            let mut names: Vec<String> = Vec::new();
            for model in &models {
                let root_name = title
                    .component_owner(*model)
                    .and_then(|go| {
                        title
                            .payload(go)
                            .and_then(|b| graph::read_game_object(b, title.little(go)).ok())
                    })
                    .map(|g| g.name)
                    .unwrap_or_default();
                let fallback = format!("model_{}", title.path_id(*model));
                names.push(safe_component(&root_name, &fallback));
            }
            let mut counts: BTreeMap<String, usize> = BTreeMap::new();
            for name in &names {
                *counts.entry(name.clone()).or_default() += 1;
            }
            for (name, model) in names.iter_mut().zip(&models) {
                if counts[name.as_str()] > 1 {
                    *name = format!("{name}__p{}", title.path_id(*model));
                }
            }
            // Phase 1: plan every model.
            let mut textures_png = BTreeMap::new();
            let mut planned: Vec<Result<(Plan, ModelFacts, Value), String>> = Vec::new();
            for (model, name) in models.iter().zip(&names).take(CUBISM_RECOVER_MODELS_MAX) {
                planned.push(plan_model(
                    &title,
                    expander,
                    *model,
                    name,
                    &mut textures_png,
                ));
            }
            // Phase 2: attribute clips by binding coverage.
            let mut clip_models: Vec<Vec<usize>> = vec![Vec::new(); clips.len()];
            for (c, clip) in clips.iter().enumerate() {
                for (m, plan) in planned.iter().enumerate() {
                    if let Ok((_, facts, _)) = plan
                        && targets_for(clip, facts).1
                    {
                        clip_models[c].push(m);
                    }
                }
            }
            let attributed = clip_models.iter().filter(|m| !m.is_empty()).count();
            let mut unattributed = Vec::new();
            for (c, models_of) in clip_models.iter().enumerate() {
                if models_of.is_empty() && unattributed.len() < 200 {
                    let clip = &clips[c];
                    let bindings: Vec<_> = clip
                        .clip
                        .bindings
                        .iter()
                        .zip(&clip.kinds)
                        .filter_map(|(binding, kind)| {
                            Some(json!({
                                "script": kind.as_deref()?,
                                "path_hash": binding.path,
                                "attribute_hash": binding.attribute,
                            }))
                        })
                        .collect();
                    unattributed.push(json!({
                        "clip": clip.clip.name, "path_id": title.path_id(clip.at),
                        "source_file": title.sources[clip.at.0].display,
                        "reason": "no recovered model resolves every Cubism binding",
                        "cubism_bindings": bindings,
                    }));
                }
            }
            // Phase 3: motions, model3, gates, write.
            let mut rows = Vec::new();
            let (mut recovered, mut review, mut declined) = (0usize, 0usize, 0usize);
            let mut referenced_mocs = BTreeSet::new();
            let mut reached_controllers = BTreeSet::new();
            let mut emitted_physics = 0usize;
            let mut reached_physics = 0usize;
            let mut review_physics = 0usize;
            for (m, plan) in planned.into_iter().enumerate() {
                let name = &names[m];
                let (mut plan, facts, info) = match plan {
                    Ok(p) => p,
                    Err(reason) => {
                        declined += 1;
                        rows.push(json!({"name": name, "status": "declined", "reason": reason, "cubism_model_path_id": title.path_id(models[m])}));
                        continue;
                    }
                };
                referenced_mocs.insert(facts.moc);
                reached_controllers.extend(facts.physics.iter().copied());
                let mut motion_paths = Vec::new();
                let mut motion_rows = Vec::new();
                let mut used: BTreeSet<String> = BTreeSet::new();
                for (c, clip) in clips.iter().enumerate() {
                    if !clip_models[c].contains(&m) {
                        continue;
                    }
                    let (targets, _) = targets_for(clip, &facts);
                    let (doc, dropped) = motion3::to_motion3(&clip.clip, &targets);
                    let stem = clip
                        .clip
                        .name
                        .strip_suffix(".anim")
                        .unwrap_or(&clip.clip.name);
                    let mut file_stem =
                        safe_component(stem, &format!("clip_{}", title.path_id(clip.at)));
                    if !used.insert(file_stem.clone()) {
                        file_stem = format!("{file_stem}__p{}", title.path_id(clip.at));
                        used.insert(file_stem.clone());
                    }
                    let path = format!("motions/{file_stem}.motion3.json");
                    plan.schema.push(
                        json!({"file": path, "check": model3::schema_check("motion3", &doc)}),
                    );
                    plan.files.insert(path.clone(), pretty(&doc));
                    motion_rows.push(json!({
                    "clip": clip.clip.name, "path_id": title.path_id(clip.at), "file": path,
                    "source_file": title.sources[clip.at.0].display,
                    "shared_with_models": clip_models[c].len(), "curves": doc["Meta"]["CurveCount"],
                    "dropped_curves": dropped, "streamed_offset": clip.clip.streamed_offset,
                }));
                    motion_paths.push(path);
                }
                let parts3 = deserialize_parts(&info["model3_parts"], motion_paths);
                let doc = model3::synthesize(&parts3);
                plan.schema.push(json!({"file": plan.model3_name, "check": model3::schema_check("model3", &doc)}));
                plan.files.insert(plan.model3_name.clone(), pretty(&doc));
                let present: BTreeSet<String> = plan.files.keys().cloned().collect();
                let g2 = model3::closure(&doc, &plan.model3_name, &present);
                let g5_pass = plan.schema.iter().all(|s| s["check"]["pass"] == true);
                let g1_pass = info["source"]["g1"]["pass"] == true;
                let g2_pass = g2["pass"] == true;
                let complete = plan.graph_review.is_empty();
                let status = if g1_pass && g2_pass && complete && g5_pass {
                    "recovered"
                } else {
                    "review"
                };
                if status == "recovered" {
                    recovered += 1;
                } else {
                    review += 1;
                }
                emitted_physics += usize::from(parts3.physics.is_some());
                reached_physics +=
                    info["source"]["physics_controllers"].as_u64().unwrap_or(0) as usize;
                review_physics += plan
                    .graph_review
                    .iter()
                    .filter(|r| r["kind"] == "physics")
                    .count();
                let files = out.write_model(name, &plan.files)?;
                rows.push(json!({
                    "name": name,
                    "status": status,
                    "source": info["source"],
                    "gates": {
                        "g1_moc3": info["source"]["g1"],
                        "g2_closure": g2,
                        "g2c_graph_review": plan.graph_review,
                        "g2c_complete": complete,
                        "g5_schema": plan.schema,
                        "g5_pass": g5_pass,
                    },
                    "motions": motion_rows,
                    "notes": plan.notes,
                    "files": files,
                }));
            }
            let texture_total = textures_png.len();
            let texture_ok = textures_png.values().filter(|r| r.is_ok()).count();
            let describe = |at: ObjRef| {
                json!({
                    "file": title.sources[at.0].display, "path_id": title.path_id(at),
                })
            };
            let orphan_mocs: Vec<_> = mocs
                .iter()
                .copied()
                .filter(|at| !referenced_mocs.contains(at))
                .map(describe)
                .collect();
            let outside_controllers: Vec<_> = controllers
                .difference(&reached_controllers)
                .map(|&at| {
                    let owner = title.component_owner(at);
                    let models_on_owner: Vec<_> = models
                        .iter()
                        .copied()
                        .filter(|&model| owner.is_some() && title.component_owner(model) == owner)
                        .map(describe)
                        .collect();
                    json!({"controller": describe(at), "owner": owner.map(describe),
                       "models_on_owner": models_on_owner,
                       "reason": "not reached from any recovered model hierarchy"})
                })
                .collect();
            let shipped = shipped_json(&title, out)?;
            let shipped_sets = shipped_sets(&title, out, &mut textures_png)?;
            let g3_models = recovered + review + declined == models.len();
            let reconciliation = json!({
                "models": {"census": models.len(), "recovered": recovered, "review": review, "declined": declined, "pass": g3_models},
                "mocs": {"census": mocs.len(), "referenced_by_models": referenced_mocs.len(), "orphan_objects": orphan_mocs,
                         "pass": referenced_mocs.len() + orphan_mocs.len() == mocs.len()},
                "textures": {"census_distinct_renderer_textures": texture_total, "decoded": texture_ok, "review": texture_total - texture_ok},
                "physics_controllers": {"census": controllers.len(), "reached_from_models": reached_controllers.len(),
                                        "reached_instances": reached_physics,
                                        "emitted": emitted_physics, "review": review_physics,
                                        "outside_recovered_models": outside_controllers.len(),
                                        "outside_objects": outside_controllers,
                                        "pass": emitted_physics + review_physics == reached_physics &&
                                            reached_controllers.len() + outside_controllers.len() == controllers.len()},
                "clips": {"census": clip_census, "attributed": attributed, "unattributed": clips.len() - attributed, "unattributed_listed": unattributed},
            });
            Ok(json!({
                "kind": "unity",
                "data_dir": data_dir.display().to_string(),
                "sources": {"serialized_files": title.sources.len(), "stream_nodes": title.streams.len(), "failed": title.failed},
                "reconciliation_g3": reconciliation,
                "shipped_cubism_json": shipped,
                "shipped_model_sets": shipped_sets,
                "models": rows,
            }))
        },
    );
    let mut value = result?;
    value["managed_dll_notes"] = json!(dll_notes);
    Ok(value)
}

fn text_asset(payload: &[u8], little: bool) -> Option<(&str, &[u8])> {
    if !little {
        return None;
    }
    let len = usize::try_from(i32::from_le_bytes(payload.get(..4)?.try_into().ok()?)).ok()?;
    let name = std::str::from_utf8(payload.get(4..4 + len)?).ok()?;
    let at = 4 + len.div_ceil(4) * 4;
    Some((name, trailing_byte_array(payload.get(at..)?).ok()?))
}

/// Match AnimationClips with shipped motion3 assets by identical
/// Resources paths, before looking at any of the curve values.
fn resource_motion_pairs(
    title: &Title,
    resources: &BTreeMap<&str, BTreeSet<ObjRef>>,
) -> Vec<Value> {
    resources
        .iter()
        .filter_map(|(&key, clips)| {
            let json_key = format!("{key}.motion3");
            let assets = resources.get(json_key.as_str())?;
            let mut clips = clips
                .iter()
                .copied()
                .filter(|&at| title.class_id(at) == CLASS_ANIMATION_CLIP);
            let clip = clips.next()?;
            if clips.next().is_some() {
                return None;
            }
            let mut assets = assets
                .iter()
                .copied()
                .filter(|&at| title.class_id(at) == CLASS_TEXT_ASSET);
            let asset = assets.next()?;
            if assets.next().is_some() {
                return None;
            }
            let (name, _) = text_asset(title.payload(asset)?, title.little(asset))?;
            Some(json!({
                "key": key, "clip_source_file": title.sources[clip.0].display,
                "clip_path_id": title.path_id(clip),
                "oracle_file": shipped_json_path(title, asset, name, "motion3"),
            }))
        })
        .collect()
}

/// Resolve each verbatim model3 against the Unity Resources path map.
/// A directory and exact resource key distinguish same-named variants.
fn shipped_sets(
    title: &Title,
    out: &mut Output,
    textures: &mut BTreeMap<ObjRef, TexturePng>,
) -> Result<Value, FathomError> {
    let mut resources = BTreeMap::<&str, BTreeSet<ObjRef>>::new();
    let mut model_keys = BTreeMap::<ObjRef, BTreeSet<&str>>::new();
    let mut issues = Vec::new();
    for manager in title.objects_of(CLASS_RESOURCE_MANAGER) {
        let result = title
            .payload(manager)
            .ok_or_else(|| "missing ResourceManager payload".to_string())
            .and_then(|bytes| graph::read_resource_keys(bytes, title.little(manager)));
        match result {
            Ok(keys) => {
                for (key, file, path) in keys {
                    if let Some(target) = title.resolve(manager.0, file, path) {
                        resources.entry(key).or_default().insert(target);
                        if key.ends_with(".model3") && title.class_id(target) == CLASS_TEXT_ASSET {
                            model_keys.entry(target).or_default().insert(key);
                        }
                    }
                }
            }
            Err(reason) => {
                issues.push(json!({"file": title.sources[manager.0].display, "reason": reason}))
            }
        }
    }
    let mut sets = Vec::new();
    for at in title.objects_of(CLASS_TEXT_ASSET) {
        let Some((name, raw)) = title
            .payload(at)
            .and_then(|b| text_asset(b, title.little(at)))
        else {
            continue;
        };
        if !name.ends_with(".model3") {
            continue;
        }
        let Some(keys) = model_keys.get(&at) else {
            sets.push(
                json!({"name": name, "path_id": title.path_id(at), "status": "review",
                             "reason": "model3 TextAsset has no Resources key"}),
            );
            continue;
        };
        for (index, key) in keys.iter().enumerate() {
            let dir = format!(
                "_shipped_model_{}__s{}_p{}_{}",
                safe_component(name, "model3"),
                at.0,
                title.path_id(at),
                index
            );
            let result = plan_shipped_set(title, &resources, textures, key, name, raw);
            match result {
                Ok((files, gates)) => {
                    let pass = gates["g1"]["pass"] == true
                        && gates["g2"]["pass"] == true
                        && gates["g5_pass"] == true;
                    sets.push(json!({"dir": dir, "resource_key": key,
                        "status": if pass { "recovered" } else { "review" },
                        "gates": gates, "files": out.write_model(&dir, &files)?}));
                }
                Err(reason) => {
                    sets.push(json!({"resource_key": key, "status": "review", "reason": reason}))
                }
            }
        }
    }
    Ok(json!({"sets": sets, "resource_manager_issues": issues,
              "motion_oracle_pairs": resource_motion_pairs(title, &resources)}))
}

fn plan_shipped_set(
    title: &Title,
    resources: &BTreeMap<&str, BTreeSet<ObjRef>>,
    textures: &mut BTreeMap<ObjRef, TexturePng>,
    key: &str,
    name: &str,
    raw: &[u8],
) -> Result<(BTreeMap<String, Vec<u8>>, Value), String> {
    let name = format!("{}.json", safe_component(name, "model3"));
    let doc = parse_json(raw)?;
    let parent = key.rsplit_once('/').map_or("", |(dir, _)| dir);
    let mut files = BTreeMap::from([(name.clone(), raw.to_vec())]);
    let mut schema = vec![json!({"file": name, "check": model3::schema_check("model3", &doc)})];
    let mut g1 = Value::Null;
    let mut resolved = Vec::new();
    for reference in model3::references(&doc)? {
        let path = model3::normalize(&reference.path).ok_or("unconfined shipped reference")?;
        if reference.role == "Sound" {
            return Err(format!("audio extraction unimplemented for {path}"));
        }
        let (stem, _) = path
            .rsplit_once('.')
            .ok_or("shipped reference lacks an extension")?;
        let resource = if parent.is_empty() {
            stem.to_lowercase()
        } else {
            format!("{parent}/{}", stem.to_lowercase())
        };
        let candidates = resources
            .get(resource.as_str())
            .ok_or_else(|| format!("Resources key missing for {path}"))?;
        let mut matching = candidates
            .iter()
            .copied()
            .filter(|&at| match reference.role {
                "Moc" => title.script_class(at) == Some("CubismMoc"),
                "Texture" => title.class_id(at) == CLASS_TEXTURE_2D,
                _ => title.class_id(at) == CLASS_TEXT_ASSET,
            });
        let at = matching
            .next()
            .ok_or_else(|| format!("no object of expected class for {path}"))?;
        if matching.next().is_some() {
            return Err(format!("ambiguous Resources key for {path}"));
        }
        let bytes = match reference.role {
            "Moc" => {
                let moc = trailing_byte_array(title.behaviour(at)?.2)?;
                g1 = moc3_gate(moc);
                moc.to_vec()
            }
            "Texture" => textures
                .entry(at)
                .or_insert_with(|| texture_png(title, at))
                .as_ref()
                .map_err(Clone::clone)?
                .2
                .clone(),
            _ => {
                let raw = title
                    .payload(at)
                    .and_then(|b| text_asset(b, title.little(at)))
                    .ok_or_else(|| format!("invalid TextAsset for {path}"))?
                    .1;
                if let Some(kind) = model3::companion_kind(&path) {
                    schema.push(json!({"file": path, "check": model3::schema_check(kind, &parse_json(raw)?)}));
                }
                raw.to_vec()
            }
        };
        resolved.push(
            json!({"path": path, "resource_key": resource, "file": title.sources[at.0].display,
            "path_id": title.path_id(at)}),
        );
        files.insert(path, bytes);
    }
    let g2 = model3::closure(&doc, &name, &files.keys().cloned().collect());
    let g5_pass = schema.iter().all(|check| check["check"]["pass"] == true);
    Ok((
        files,
        json!({"g1": g1, "g2": g2, "g5_pass": g5_pass, "g5": schema, "resolved": resolved}),
    ))
}

fn shipped_json_path(title: &Title, at: ObjRef, name: &str, kind: &str) -> String {
    format!(
        "{kind}/{}__p{}.json",
        safe_component(name, "asset"),
        title.path_id(at)
    )
}

/// Cubism JSON shipped as TextAssets (NTRaholic's runtime-load
/// pattern): written verbatim under `_shipped_json/` as data and
/// as the paired oracle for the physics3 / motion3 mapping; the
/// model sets themselves are always built from the prefab graph.
fn shipped_json(title: &Title, out: &mut Output) -> Result<Value, FathomError> {
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for at in title.objects_of(CLASS_TEXT_ASSET) {
        let Some(payload) = title.payload(at) else {
            continue;
        };
        let Some((name, script)) = text_asset(payload, title.little(at)) else {
            continue;
        };
        let Some(kind) = model3::companion_kind(&format!("{name}.json")) else {
            continue;
        };
        let file = shipped_json_path(title, at, name, kind);
        files.insert(file, script.to_vec());
    }
    if files.is_empty() {
        return Ok(json!({"count": 0}));
    }
    let rows = out.write_model("_shipped_json", &files)?;
    Ok(json!({"count": rows.len(), "dir": "_shipped_json"}))
}

/// Loose directory or zip: copy each model3's referenced set.
fn recover_loose(
    set: &mut dyn loose::FileSet,
    kind: &str,
    problems: Vec<String>,
    out: &mut Output,
) -> Result<Value, FathomError> {
    let models = loose::read_models(set);
    let mut names: BTreeMap<String, usize> = BTreeMap::new();
    let mut rows = Vec::new();
    let (mut recovered, mut review) = (0usize, 0usize);
    for model in models.iter().take(CUBISM_RECOVER_MODELS_MAX) {
        let mut name = safe_component(&model.stem, "model");
        let n = names.entry(name.clone()).or_default();
        *n += 1;
        if *n > 1 {
            name = format!("{name}__{n}");
        }
        let mut files: BTreeMap<String, Vec<u8>> = model.files.iter().cloned().collect();
        files.insert(model.model3_name.clone(), model.model3.clone());
        let mut problems: Vec<String> = model.problems.clone();
        let mut notes: Vec<String> = Vec::new();
        let present: BTreeSet<String> = files.keys().cloned().collect();
        let doc = parse_json(&model.model3);
        let (g2, moc_gate) = match &doc {
            Ok(doc) => {
                let moc = model3::references(doc)
                    .ok()
                    .and_then(|refs| refs.into_iter().find(|r| r.role == "Moc"))
                    .and_then(|r| model3::normalize(&r.path))
                    .and_then(|p| files.get(&p));
                (
                    model3::closure(doc, &model.model3_name, &present),
                    moc.map_or(json!({"pass": false, "error": "moc3 absent"}), |b| {
                        let mut gate = moc3_gate(b);
                        moc3_structure_check(b, &mut gate, &mut problems, &mut notes);
                        gate
                    }),
                )
            }
            Err(error) => (
                json!({"pass": false, "error": error}),
                json!({"pass": false}),
            ),
        };
        let mut schema = Vec::new();
        for (path, bytes) in &files {
            if let Some(kind) = model3::companion_kind(path) {
                let check = parse_json(bytes).map_or_else(
                    |e| json!({"pass": false, "errors": [e]}),
                    |d| model3::schema_check(kind, &d),
                );
                schema.push(json!({"file": path, "check": check}));
            }
        }
        let g5_pass = schema.iter().all(|s| s["check"]["pass"] == true);
        let pass = moc_gate["pass"] == true && g2["pass"] == true;
        if pass {
            recovered += 1;
        } else {
            review += 1;
        }
        let written = out.write_model(&name, &files)?;
        let motions = files
            .keys()
            .filter(|p| p.ends_with(".motion3.json"))
            .count();
        rows.push(json!({
            "name": name, "status": if pass { "recovered" } else { "review" },
            "source_model3": model.source_path, "motions": motions,
            "gates": {"g1_moc3": moc_gate, "g2_closure": g2, "g5_schema": schema, "g5_pass": g5_pass},
            "problems": problems, "notes": notes, "files": written,
        }));
    }
    Ok(json!({
        "kind": kind,
        "set_problems": problems,
        "reconciliation_g3": {"models": {"census": models.len(), "recovered": recovered, "review": review, "pass": recovered + review == models.len()}},
        "models": rows,
    }))
}

/// Find the Unity data directory under (or at) the target.
fn unity_data_dir(target: &Path) -> Result<Option<PathBuf>, FathomError> {
    let marks =
        |dir: &Path| dir.join("globalgamemanagers").is_file() || dir.join("data.unity3d").is_file();
    if marks(target) {
        return Ok(Some(target.to_path_buf()));
    }
    let mut found = Vec::new();
    let mut stack = vec![(target.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                if marks(&path) {
                    found.push(path);
                } else if depth < 3 {
                    stack.push((path, depth + 1));
                }
            }
        }
    }
    found.sort();
    match found.len() {
        0 => Ok(None),
        1 => Ok(found.pop()),
        n => Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!("{n} Unity data directories under the target; name one"),
        )),
    }
}

/// Recover Cubism model sets from one target (tool entry).
pub fn recover_cubism_models(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let out_dir = paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    std::fs::create_dir_all(&out_dir).map_err(|e| Output::io("create", &out_dir, e))?;
    if std::fs::read_dir(&out_dir)
        .map_err(|e| Output::io("list", &out_dir, e))?
        .next()
        .is_some()
    {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            "output_dir must be empty (recovery is atomic per call)",
        ));
    }
    let mut out = Output {
        root: out_dir.clone(),
        written: 0,
    };
    let mut report = if target.is_file() {
        if !target
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(".zip")
        {
            return Err(FathomError::new(
                ErrorCode::UnsupportedTarget,
                "file targets must be .zip archives (7z / rar are not implemented)",
            ));
        }
        let (mut set, problems) = loose::ZipSet::open(&target)
            .map_err(|e| FathomError::new(ErrorCode::UnsupportedTarget, e))?;
        recover_loose(&mut set, "zip", problems, &mut out)?
    } else if let Some(data_dir) = unity_data_dir(&target)? {
        recover_unity(&data_dir, &mut out)?
    } else {
        let (mut set, problems) = loose::DirSet::open(&target);
        recover_loose(&mut set, "loose_dir", problems, &mut out)?
    };
    report["tool"] = json!("recover_cubism_models");
    report["target"] = json!(target.display().to_string());
    report["bytes_written"] = json!(out.written);
    let manifest = out_dir.join("manifest.json");
    std::fs::write(&manifest, pretty(&report)).map_err(|e| Output::io("write", &manifest, e))?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_moc3_gate_accepts_published_versions() {
        let gate = moc3_gate(b"MOC3\x03\x00\x00\x00rest");
        assert_eq!(gate["pass"], true);
        assert_eq!(gate["version_byte"], 3);
    }

    #[test]
    fn adversarial_moc3_gate_rejects_bad_magic_and_versions() {
        assert_eq!(moc3_gate(b"MOC4\x03")["pass"], false);
        assert_eq!(moc3_gate(b"MOC3\x00")["pass"], false);
        assert_eq!(moc3_gate(b"MOC3\x06")["pass"], false);
        assert_eq!(moc3_gate(b"MOC")["pass"], false);
    }

    #[test]
    fn validation_trailing_byte_array_exact() {
        let mut data = 5i32.to_le_bytes().to_vec();
        data.extend_from_slice(b"MOC3\x05\x00\x00\x00");
        assert_eq!(trailing_byte_array(&data).unwrap(), b"MOC3\x05");
    }

    #[test]
    fn adversarial_trailing_byte_array_overrun_and_trailing_refused() {
        let mut data = 100i32.to_le_bytes().to_vec();
        data.extend_from_slice(b"MOC3");
        assert!(trailing_byte_array(&data).is_err());
        let mut data = 4i32.to_le_bytes().to_vec();
        data.extend_from_slice(b"MOC3\x01\x02\x03\x04");
        assert!(trailing_byte_array(&data).is_err());
        assert!(trailing_byte_array(&(-1i32).to_le_bytes()).is_err());
    }

    #[test]
    fn adversarial_safe_component_neutralizes_paths() {
        assert_eq!(safe_component("../../etc", "f"), ".._.._etc");
        assert_eq!(safe_component("..", "f"), "f");
        assert_eq!(safe_component("a/b\\c:d", "f"), "a_b_c_d");
        assert_eq!(safe_component("", "f"), "f");
        assert_eq!(safe_component("アリア", "f"), "アリア");
    }

    /// Version-5 moc3 builder mirroring the census parser's
    /// own fixture layout (cubism.rs tests): count info first,
    /// canvas after it, ID tables at their format entries.
    fn build_moc3_v5() -> Vec<u8> {
        const ENTRY_COUNT: usize = 480;
        const SLOT: usize = 64;
        fn write_u32(bytes: &mut [u8], at: usize, value: u32) {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        fn write_f32(bytes: &mut [u8], at: usize, value: f32) {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        fn id_table(ids: &[&str]) -> Vec<u8> {
            let mut out = Vec::new();
            for id in ids {
                let mut slot = [0_u8; SLOT];
                slot[..id.len()].copy_from_slice(id.as_bytes());
                out.extend_from_slice(&slot);
            }
            out
        }
        let parts = ["PartBody", "PartEye"];
        let drawables = ["ArtMeshEye", "ArtMeshBody"];
        let parameters = ["ParamAngleX", "ParamEyeLOpen"];
        let parents = [0_i32, -1];
        let count_info_at = 64 + ENTRY_COUNT * 4;
        let canvas_at = count_info_at + 256;
        let parts_at = canvas_at + 720;
        let drawables_at = parts_at + parts.len() * SLOT;
        let parents_at = drawables_at + drawables.len() * SLOT;
        let parameters_at = parents_at + parents.len() * 4;
        let maxima_at = parameters_at + parameters.len() * SLOT;
        let minima_at = maxima_at + parameters.len() * 4;
        let defaults_at = minima_at + parameters.len() * 4;
        let total = defaults_at + parameters.len() * 4;
        let mut out = vec![0_u8; total];
        out[..4].copy_from_slice(b"MOC3");
        out[4] = 5;
        for (entry, offset) in [
            (0_usize, count_info_at),
            (1, canvas_at),
            (3, parts_at),
            (33, drawables_at),
            (34, parents_at),
            (50, parameters_at),
            (51, maxima_at),
            (52, minima_at),
            (53, defaults_at),
        ] {
            write_u32(&mut out, 64 + entry * 4, offset as u32);
        }
        let counts: [u32; 8] = [2, 3, 2, 1, 2, 2, 2, 0];
        for (index, count) in counts.iter().enumerate() {
            write_u32(&mut out, count_info_at + index * 4, *count);
        }
        for (index, value) in [1000.0_f32, 500.0, 500.0, 1000.0, 1000.0]
            .iter()
            .enumerate()
        {
            write_f32(&mut out, canvas_at + index * 4, *value);
        }
        out[parts_at..parts_at + parts.len() * SLOT].copy_from_slice(&id_table(&parts));
        out[drawables_at..drawables_at + drawables.len() * SLOT]
            .copy_from_slice(&id_table(&drawables));
        for (index, parent) in parents.iter().enumerate() {
            write_u32(&mut out, parents_at + index * 4, *parent as u32);
        }
        out[parameters_at..parameters_at + parameters.len() * SLOT]
            .copy_from_slice(&id_table(&parameters));
        for index in 0..parameters.len() {
            write_f32(&mut out, maxima_at + index * 4, 1.0);
            write_f32(&mut out, minima_at + index * 4, 0.0);
            write_f32(&mut out, defaults_at + index * 4, 0.0);
        }
        out
    }

    /// Run the loose path over a one-model directory holding
    /// `moc` as its moc3; returns the manifest model row.
    fn run_loose_model(test_name: &str, moc: &[u8]) -> Value {
        let root = std::env::temp_dir().join(format!(
            "fathom-cubism-recover-{test_name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let src = root.join("src");
        std::fs::create_dir_all(src.join("m.1024")).unwrap();
        std::fs::write(
            src.join("m.model3.json"),
            br#"{"Version":3,"FileReferences":{"Moc":"m.moc3","Textures":["m.1024/texture_00.png"]}}"#,
        )
        .unwrap();
        std::fs::write(src.join("m.moc3"), moc).unwrap();
        std::fs::write(src.join("m.1024/texture_00.png"), b"png").unwrap();
        let out_root = root.join("out");
        std::fs::create_dir_all(&out_root).unwrap();
        let (mut set, problems) = loose::DirSet::open(&src);
        let mut out = Output {
            root: out_root,
            written: 0,
        };
        let report = recover_loose(&mut set, "loose_dir", problems, &mut out).unwrap();
        report["models"][0].clone()
    }

    #[test]
    fn validation_loose_v5_model_recovers_fully() {
        let row = run_loose_model("v5-ok", &build_moc3_v5());
        assert_eq!(row["status"], "recovered");
        assert_eq!(row["gates"]["g1_moc3"]["pass"], true);
        assert_eq!(row["gates"]["g1_moc3"]["structure"]["pass"], true);
        assert_eq!(row["problems"], json!([]));
    }

    #[test]
    fn validation_v3_moc3_noted_not_declined() {
        let row = run_loose_model("v3-note", b"MOC3\x03\x00\x00\x00rest");
        assert_eq!(row["status"], "recovered");
        assert_eq!(row["gates"]["g1_moc3"]["pass"], true);
        let notes = row["notes"].as_array().unwrap();
        assert!(
            notes.iter().any(|n| n
                .as_str()
                .is_some_and(|t| t.contains("structural check unavailable for version 3"))),
            "notes: {notes:?}"
        );
    }

    #[test]
    fn adversarial_truncated_v5_moc3_caught_by_g1() {
        let full = build_moc3_v5();
        let row = run_loose_model("v5-trunc", &full[..full.len() / 2]);
        assert_eq!(row["status"], "review");
        assert_eq!(row["gates"]["g1_moc3"]["pass"], false);
        assert_eq!(row["gates"]["g1_moc3"]["structure"]["pass"], false);
        assert!(
            row["problems"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p.as_str().is_some_and(|t| t.contains("G1 moc3 structure"))),
            "problems: {}",
            row["problems"]
        );
    }

    #[test]
    fn adversarial_overstated_header_counts_caught() {
        let mut moc = build_moc3_v5();
        // Parameter count (count-info entry 5) far beyond what
        // the file's ID table can hold.
        let count_info_at = 64 + 480 * 4;
        moc[count_info_at + 5 * 4..count_info_at + 5 * 4 + 4]
            .copy_from_slice(&4_000_u32.to_le_bytes());
        let row = run_loose_model("v5-overstate", &moc);
        assert_eq!(row["status"], "review");
        assert_eq!(row["gates"]["g1_moc3"]["pass"], false);
        assert_eq!(row["gates"]["g1_moc3"]["structure"]["pass"], false);
    }

    #[test]
    fn adversarial_dangling_offset_entry_caught() {
        // An unused offset-table entry pointing past EOF: the
        // census parse alone does not read it, so this pins the
        // offset-table bound in check_moc3_structure.
        let mut moc = build_moc3_v5();
        let at = 64 + 100 * 4;
        let beyond = (moc.len() + 64) as u32;
        moc[at..at + 4].copy_from_slice(&beyond.to_le_bytes());
        let mut gate = moc3_gate(&moc);
        let (mut problems, mut notes) = (Vec::new(), Vec::new());
        moc3_structure_check(&moc, &mut gate, &mut problems, &mut notes);
        assert_eq!(gate["pass"], false);
        assert!(
            problems[0].contains("beyond the"),
            "problem: {}",
            problems[0]
        );
    }

    #[test]
    fn adversarial_garbage_after_header_fails_closed_without_panic() {
        let mut moc = b"MOC3\x05\x00\x00\x00".to_vec();
        moc.extend((0..512_u32).map(|i| (i * 37 % 251) as u8));
        let mut gate = moc3_gate(&moc);
        assert_eq!(gate["pass"], true); // blob checks alone pass
        let (mut problems, mut notes) = (Vec::new(), Vec::new());
        moc3_structure_check(&moc, &mut gate, &mut problems, &mut notes);
        assert_eq!(gate["pass"], false);
        assert_eq!(gate["structure"]["pass"], false);
        assert_eq!(problems.len(), 1);
        assert!(notes.is_empty());
        // Empty and one-byte inputs also fail closed.
        assert!(crate::cubism::check_moc3_structure(b"").is_err());
        assert!(crate::cubism::check_moc3_structure(b"M").is_err());
    }

    #[test]
    fn validation_parse_json_tolerates_bom() {
        assert_eq!(parse_json(b"\xEF\xBB\xBF{\"a\":1}").unwrap()["a"], 1);
        assert!(parse_json(b"{").is_err());
    }
}
