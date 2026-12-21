//! Unity AnimatorController state-grain census (HM-T2, the
//! G4 cure).
//!
//! The YAML topology census (`census_animator_graph`)
//! counts controllers in extracted text artefacts, and the
//! payload rung can enumerate controller objects in binary
//! SerializedFiles — but a built title's controllers carry
//! their state machines in the packed constant form
//! (`m_Controller`: layer array, state-machine array, value
//! array), and until this rung nothing in fathom read that
//! form at state grain. `census_animator_states` walks a
//! target's bundles and loose SerializedFiles, decodes every
//! AnimatorController (class 91) and AnimatorOverride-
//! Controller (class 221) through its own type tree, and
//! emits a versioned evidence document per controller:
//! parameters (with defaults), layers, state machines with
//! their states, every transition with its conditions, and
//! clip bindings resolved through the controller's clip
//! table to named AnimationClips in the censused set.
//!
//! Names inside the packed form are string-table hashes:
//! the controller's `m_TOS` table resolves state names,
//! full paths, parameter names, condition events and layer
//! names. Clip bindings are indices into the controller's
//! `m_AnimationClips` pointer table; each pointer is
//! resolved against the target-wide object index (same
//! file, or the external file the pointer names), and the
//! referenced clip's own name is decoded from its home
//! file. A controller whose payload does not decode, or
//! whose packed form is structurally absent, is refused
//! BY NAME in `refused_controllers` — never silently
//! emptied — and every clip pointer that cannot be resolved
//! to a censused AnimationClip is named in
//! `clips_unresolved`. Raw packed values (destination
//! indices, condition modes, sentinel values) are carried
//! verbatim beside their resolutions, so the document
//! never presents an interpretation the artefact did not
//! state.
//!
//! HM-T3 follow-on: a file that ships with type trees
//! disabled (typetree-stripped) carries no tree for any of
//! its types, so every controller in it refused by name.
//! When the caller names an external typetree source
//! (`typetree_source`: a non-stripped sibling build, a
//! recovered typetree artefact, or any target carrying
//! trees for the same types), a tree-less type borrows
//! the source's tree under its (class_id, type_hash) key
//! — the same keying the payload rung's sibling cache
//! uses. A borrowed decode is marked
//! `typetree_source: "external"` on the controller's
//! entry and counted in the document's
//! `typetree_source` block; a type the source carries no
//! matching tree for still refuses by name, never
//! silently empty.
//!
//! BLOCH: origin_lane=ntranch (Hypnosis Master fold-back
//! commission HM-T2), content_label=sfw for the mechanism —
//! a public-format state-graph census; reports carry state
//! names, transition conditions and clip names only.

use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::{ARCHIVE_TARGET_BYTES_MAX, UNITY_PAYLOAD_OBJECTS_MAX};
use fathom_core::paths;
use fathom_core::registry::{Registry, optional_str, require_str};

use crate::unity::{
    SfPayload, SfSummary, TypeTreeData, bundle_all_nodes, parse_serialized_file_capped,
    parse_serialized_file_with_trees, parse_sf_externals, payload_slice, walk_mb_candidates,
};
use crate::unity_payload::{RefTreeMap, build_tree, decode_typetree_field, decode_typetree_value};

const CLASS_ANIMATION_CLIP: i64 = 74;
const CLASS_ANIMATOR_CONTROLLER: i64 = 91;
const CLASS_ASSET_BUNDLE: i64 = 142;
const CLASS_ANIMATOR_OVERRIDE_CONTROLLER: i64 = 221;

/// The written document's name when `output_dir` is given.
const DOCUMENT_FILE_NAME: &str = "animator-state-census.json";

fn class_name(class_id: i64) -> Option<&'static str> {
    match class_id {
        CLASS_ANIMATION_CLIP => Some("AnimationClip"),
        CLASS_ANIMATOR_CONTROLLER => Some("AnimatorController"),
        CLASS_ASSET_BUNDLE => Some("AssetBundle"),
        CLASS_ANIMATOR_OVERRIDE_CONTROLLER => Some("AnimatorOverrideController"),
        114 => Some("MonoBehaviour"),
        _ => None,
    }
}

// ---------------------------------------------------------------------
// Source index (pass A)
// ---------------------------------------------------------------------

/// How one SerializedFile's bytes are reloaded on demand:
/// a loose file, or one serialized node of a bundle.
enum SourceKind {
    Loose(PathBuf),
    BundleNode { bundle: PathBuf, node_path: String },
}

/// One censused SerializedFile: identity, object table,
/// externals — everything pass A retains. Bytes are NOT
/// held; decode passes reload through `kind`.
struct SourceMeta {
    display: String,
    /// Final path component (node path base or file name):
    /// the key externals resolve against.
    final_component: String,
    /// Display prefix shared by sources of one container
    /// (the bundle path, or the loose file's directory):
    /// the same-container preference in external resolution.
    container_key: String,
    kind: SourceKind,
    objects: HashMap<i64, i64>,
    externals: Vec<String>,
    unity_version: Option<String>,
}

impl SourceMeta {
    fn load_bytes(&self) -> Result<Vec<u8>, String> {
        match &self.kind {
            SourceKind::Loose(path) => {
                let metadata = std::fs::metadata(path)
                    .map_err(|error| format!("cannot stat {}: {error}", path.display()))?;
                if metadata.len() > ARCHIVE_TARGET_BYTES_MAX {
                    return Err(format!(
                        "{} declares {} bytes, over the materialising bound ARCHIVE_TARGET_BYTES_MAX ({ARCHIVE_TARGET_BYTES_MAX})",
                        path.display(),
                        metadata.len()
                    ));
                }
                std::fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))
            }
            SourceKind::BundleNode { bundle, node_path } => {
                let nodes = bundle_all_nodes(bundle)?;
                nodes
                    .into_iter()
                    .find(|(path, _, _)| path == node_path)
                    .map(|(_, bytes, _)| bytes)
                    .ok_or_else(|| {
                        format!(
                            "bundle {} no longer carries node {node_path}",
                            bundle.display()
                        )
                    })
            }
        }
    }
}

fn is_unityfs_file(path: &Path) -> bool {
    use std::io::Read;
    std::fs::File::open(path)
        .and_then(|mut file| {
            let mut sig = [0_u8; 8];
            file.read_exact(&mut sig).map(|()| sig)
        })
        .map(|sig| &sig == b"UnityFS\0")
        .unwrap_or(false)
}

fn final_component(path: &str) -> String {
    path.rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
        .to_string()
}

/// Pass A: index every SerializedFile under the target.
/// Returns the sources, the named parse failures (files
/// that presented as bundles or serialized files and did
/// not parse), and the count of walked files skipped as
/// not serialized content.
fn index_sources(
    target: &Path,
) -> Result<(Vec<SourceMeta>, Vec<Value>, usize, bool), FathomError> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    let mut walk_capped = false;
    if target.is_file() {
        candidates.push(target.to_path_buf());
    } else {
        let (walked, capped, _unreadable) = walk_mb_candidates(target);
        candidates = walked;
        walk_capped = capped;
    }
    candidates.sort();
    let mut sources: Vec<SourceMeta> = Vec::new();
    let mut failures: Vec<Value> = Vec::new();
    let mut skipped: usize = 0;
    for candidate in &candidates {
        let rel = candidate
            .strip_prefix(target)
            .unwrap_or(candidate)
            .display()
            .to_string()
            .replace('\\', "/");
        if is_unityfs_file(candidate) {
            let nodes = match bundle_all_nodes(candidate) {
                Ok(nodes) => nodes,
                Err(reason) => {
                    failures.push(json!({"source": rel, "reason": reason}));
                    continue;
                }
            };
            for (node_path, bytes, is_serialized) in nodes {
                if !is_serialized {
                    continue;
                }
                let display = format!("{rel}!{node_path}");
                match index_one(
                    display,
                    final_component(&node_path),
                    rel.clone(),
                    SourceKind::BundleNode {
                        bundle: candidate.clone(),
                        node_path: node_path.clone(),
                    },
                    &bytes,
                ) {
                    Ok(meta) => sources.push(meta),
                    Err(reason) => failures.push(json!({"source": format!("{rel}!{node_path}"), "reason": reason})),
                }
            }
        } else {
            let bytes = match std::fs::read(candidate) {
                Ok(bytes) => bytes,
                Err(_) => {
                    skipped += 1;
                    continue;
                }
            };
            match index_one(
                rel.clone(),
                final_component(&rel),
                candidate
                    .parent()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
                SourceKind::Loose(candidate.clone()),
                &bytes,
            ) {
                Ok(meta) => sources.push(meta),
                // A walked file that is not a SerializedFile
                // at all (an export, a resource stream) is
                // skipped, not failed: it never presented as
                // census content.
                Err(_) => skipped += 1,
            }
        }
    }
    Ok((sources, failures, skipped, walk_capped))
}

/// Parse one SerializedFile's summary into a source index
/// entry. Object rows past the retained window are a named
/// failure: a census that cannot see every object cannot
/// promise its controllers are all here.
fn index_one(
    display: String,
    final_component: String,
    container_key: String,
    kind: SourceKind,
    bytes: &[u8],
) -> Result<SourceMeta, String> {
    let summary = parse_serialized_file_capped(bytes, UNITY_PAYLOAD_OBJECTS_MAX)
        .map_err(|error| error.message.clone())?;
    if summary.objects_truncated {
        return Err(format!(
            "object rows past the retained window UNITY_PAYLOAD_OBJECTS_MAX ({UNITY_PAYLOAD_OBJECTS_MAX}) were not retained"
        ));
    }
    let externals = parse_sf_externals(bytes).map_err(|error| error.message.clone())?;
    let mut objects = HashMap::with_capacity(summary.payloads.len());
    for payload in &summary.payloads {
        objects.insert(payload.path_id, payload.class_id);
    }
    Ok(SourceMeta {
        display,
        final_component,
        container_key,
        kind,
        objects,
        externals,
        unity_version: summary.unity_version.clone(),
    })
}

// ---------------------------------------------------------------------
// External typetree source (HM-T3)
// ---------------------------------------------------------------------

/// Type trees harvested from an operator-named external
/// source, keyed by (class_id, type_hash) — the payload
/// rung's sibling-cache keying. The first tree under a
/// key stands; a later tree under the same key whose node
/// table differs is a collision: counted, never silently
/// resolved (the census document names the count).
struct ExternalTrees {
    display: String,
    trees: HashMap<(i64, String), TypeTreeData>,
    duplicate_keys: usize,
}

impl ExternalTrees {
    fn new(display: String) -> Self {
        ExternalTrees {
            display,
            trees: HashMap::new(),
            duplicate_keys: 0,
        }
    }

    /// Harvest every tree one SerializedFile's bytes carry.
    /// A file that does not parse contributes nothing; the
    /// caller's source-level failure accounting owns that.
    fn add_file(&mut self, bytes: &[u8]) {
        let Ok((summary, trees, _enable, _refs, _refs_error)) =
            parse_serialized_file_with_trees(bytes, UNITY_PAYLOAD_OBJECTS_MAX)
        else {
            return;
        };
        for (row, tree) in summary.types.iter().zip(trees.iter()) {
            let Some(tree) = tree else { continue };
            let Some(class_id) = row["class_id"].as_i64() else {
                continue;
            };
            let type_hash = row["type_hash"].as_str().unwrap_or("").to_string();
            let key = (class_id, type_hash);
            match self.trees.get(&key) {
                None => {
                    self.trees.insert(key, tree.clone());
                }
                Some(existing) => {
                    if existing.nodes.len() != tree.nodes.len()
                        || existing.buffer != tree.buffer
                    {
                        self.duplicate_keys += 1;
                    }
                }
            }
        }
    }

    /// The tree for one type row: the exact
    /// (class_id, type_hash) key first; where the row
    /// carries no hash, a class key that is unique across
    /// the whole source. Ambiguity borrows nothing.
    fn lookup(&self, class_id: i64, type_hash: Option<&str>) -> Option<&TypeTreeData> {
        if let Some(hash) = type_hash
            && !hash.is_empty()
        {
            return self.trees.get(&(class_id, hash.to_string()));
        }
        let mut found: Option<&TypeTreeData> = None;
        for ((class, _), tree) in &self.trees {
            if *class == class_id {
                if found.is_some() {
                    return None;
                }
                found = Some(tree);
            }
        }
        found
    }
}

/// Build the external tree set from a source target (a
/// file, a bundle, or a directory of them), reusing the
/// census's own source index so bundles and loose files
/// are walked the same way the census walks its target.
fn external_trees(source: &Path) -> Result<ExternalTrees, FathomError> {
    let (sources, _failures, _skipped, _capped) = index_sources(source)?;
    if sources.is_empty() {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "typetree source {} carries no readable SerializedFiles",
                source.display()
            ),
        ));
    }
    let mut external = ExternalTrees::new(source.display().to_string());
    for meta in &sources {
        if let Ok(bytes) = meta.load_bytes() {
            external.add_file(&bytes);
        }
    }
    if external.trees.is_empty() {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "typetree source {} carries no type trees (a stripped source cures nothing)",
                source.display()
            ),
        ));
    }
    Ok(external)
}

/// The type hash a payload's type row declares, where the
/// row carries one.
fn type_hash_of(summary: &SfSummary, payload: &SfPayload) -> Option<String> {
    summary
        .types
        .get(payload.type_index as usize)
        .and_then(|row| row["type_hash"].as_str())
        .map(str::to_string)
}

// ---------------------------------------------------------------------
// Pointer resolution
// ---------------------------------------------------------------------

/// A raw pointer as the packed form states it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct PPtr {
    file_id: i64,
    path_id: i64,
}

/// The resolution of one pointer against the target-wide
/// index: where it landed, what class lives there, and the
/// decoded name where the census decodes names.
#[derive(Clone)]
struct Resolved {
    source_index: Option<usize>,
    source: Option<String>,
    class_id: Option<i64>,
    name: Option<String>,
    asset_path: Option<String>,
}

impl Resolved {
    fn unresolved() -> Self {
        Resolved {
            source_index: None,
            source: None,
            class_id: None,
            name: None,
            asset_path: None,
        }
    }
    fn to_json(&self, raw: PPtr) -> Value {
        json!({
            "file_id": raw.file_id,
            "path_id": raw.path_id,
            "resolved": self.source_index.is_some(),
            "source": self.source,
            "class_id": self.class_id,
            "class": self.class_id.and_then(class_name),
            "name": self.name,
            "asset_path": self.asset_path,
        })
    }
}

/// Resolve the source a pointer names: file 0 is the
/// pointer's own file; file n names the (n-1)th external,
/// whose final component is matched against the source
/// index — same container first, then a unique global
/// match. Ambiguity refuses to resolve rather than
/// guessing between namesakes.
fn resolve_source(
    sources: &[SourceMeta],
    by_final: &HashMap<String, Vec<usize>>,
    from: usize,
    file_id: i64,
) -> Option<usize> {
    if file_id == 0 {
        return Some(from);
    }
    let external = sources[from].externals.get((file_id - 1) as usize)?;
    let key = final_component(external);
    let matches = by_final.get(&key)?;
    if matches.len() == 1 {
        return Some(matches[0]);
    }
    let same_container: Vec<usize> = matches
        .iter()
        .copied()
        .filter(|index| sources[*index].container_key == sources[from].container_key)
        .collect();
    if same_container.len() == 1 {
        return Some(same_container[0]);
    }
    None
}

// ---------------------------------------------------------------------
// Decoded-value helpers
// ---------------------------------------------------------------------

fn get<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value.as_object().and_then(|object| object.get(key))
}

/// The packed constant structs ride under a single `data`
/// field in the type tree; descend when `data` is the
/// value's only key, else take the value as-is.
fn data(value: &Value) -> &Value {
    if let Some(object) = value.as_object()
        && object.len() == 1
        && let Some(inner) = object.get("data")
    {
        return inner;
    }
    value
}

fn arr<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    get(value, key)
        .and_then(|v| v.as_array())
        .map(|a| a.as_slice())
        .unwrap_or(&[])
}

fn i64_of(value: Option<&Value>) -> Option<i64> {
    value.and_then(|v| v.as_i64().or_else(|| v.as_u64().map(|n| n as i64)))
}

fn u32_of(value: Option<&Value>) -> Option<u32> {
    value.and_then(|v| {
        v.as_u64()
            .map(|n| n as u32)
            .or_else(|| v.as_i64().map(|n| n as u32))
    })
}

fn f64_of(value: Option<&Value>) -> Option<f64> {
    value.and_then(|v| v.as_f64())
}

fn bool_of(value: Option<&Value>) -> Option<bool> {
    value.and_then(|v| v.as_bool())
}

fn pptr_of(value: &Value) -> Option<PPtr> {
    Some(PPtr {
        file_id: i64_of(get(value, "m_FileID"))?,
        path_id: i64_of(get(value, "m_PathID"))?,
    })
}

/// A pair as the decoder renders it: a two-element array,
/// or an object with `first` / `second`.
fn pair_of(value: &Value) -> Option<(&Value, &Value)> {
    if let Some(array) = value.as_array()
        && array.len() == 2
    {
        return Some((&array[0], &array[1]));
    }
    let object = value.as_object()?;
    Some((object.get("first")?, object.get("second")?))
}

/// The controller's string table: hash -> string.
fn tos_map(controller: &Value) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    for entry in arr(controller, "m_TOS") {
        if let Some((key, text)) = pair_of(entry)
            && let (Some(hash), Some(text)) = (u32_of(Some(key)), text.as_str())
        {
            map.insert(hash, text.to_string());
        }
    }
    map
}

fn tos_name(tos: &HashMap<u32, String>, id: Option<u32>) -> Option<String> {
    id.and_then(|hash| tos.get(&hash).cloned())
}

// ---------------------------------------------------------------------
// Pass B: decode controllers, overrides, container tables
// ---------------------------------------------------------------------

struct Decoded {
    source_index: usize,
    path_id: i64,
    value: Value,
    /// True where the decode rode a borrowed external
    /// tree (HM-T3): the entry records the provenance.
    typetree_borrowed: bool,
}

/// Decode every object of `class_id` in one source through
/// its type tree. Decode failures come back by path id —
/// the caller names them as refusals.
fn decode_class(
    source_index: usize,
    meta: &SourceMeta,
    class_id: i64,
    out: &mut Vec<Decoded>,
    refused: &mut Vec<(usize, i64, String)>,
    external: Option<&ExternalTrees>,
) -> Result<(), String> {
    let bytes = meta.load_bytes()?;
    let (summary, trees, _enable, _refs, _refs_error) =
        parse_serialized_file_with_trees(&bytes, UNITY_PAYLOAD_OBJECTS_MAX)
            .map_err(|error| error.message.clone())?;
    let refs: RefTreeMap = HashMap::new();
    for payload in &summary.payloads {
        if payload.class_id != class_id {
            continue;
        }
        match decode_payload(&summary, &trees, payload, &bytes, meta, &refs, external) {
            Ok((value, borrowed)) => out.push(Decoded {
                source_index,
                path_id: payload.path_id,
                value,
                typetree_borrowed: borrowed,
            }),
            Err(reason) => refused.push((source_index, payload.path_id, reason)),
        }
    }
    Ok(())
}

fn decode_payload(
    summary: &SfSummary,
    trees: &[Option<TypeTreeData>],
    payload: &SfPayload,
    bytes: &[u8],
    meta: &SourceMeta,
    refs: &RefTreeMap,
    external: Option<&ExternalTrees>,
) -> Result<(Value, bool), String> {
    let own = trees
        .get(payload.type_index as usize)
        .and_then(|tree| tree.as_ref());
    let (tree_data, borrowed) = match own {
        Some(tree) => (tree, false),
        None => {
            let borrowed = external
                .and_then(|source| {
                    source.lookup(payload.class_id, type_hash_of(summary, payload).as_deref())
                })
                .ok_or_else(|| {
                    format!(
                        "{}: object {} carries no type tree",
                        meta.display, payload.path_id
                    )
                })?;
            (borrowed, true)
        }
    };
    let tree = build_tree(tree_data)?;
    let slice = payload_slice(bytes, summary, payload).ok_or_else(|| {
        format!(
            "{}: object {} payload range outside the file",
            meta.display, payload.path_id
        )
    })?;
    let value = decode_typetree_value(&tree, slice, summary.little, refs).map_err(|error| {
        if borrowed {
            format!(
                "borrowed typetree decode failed for {} object {}: {error}",
                meta.display, payload.path_id
            )
        } else {
            error
        }
    })?;
    Ok((value, borrowed))
}

/// Decode only an object's `m_Name` (the name-resolution
/// route for referenced clips and base controllers — the
/// whole value of a clip is its curves, which this census
/// does not materialise).
fn decode_object_name(
    meta: &SourceMeta,
    path_id: i64,
    external: Option<&ExternalTrees>,
) -> Result<Option<String>, String> {
    let bytes = meta.load_bytes()?;
    let (summary, trees, _enable, _refs, _refs_error) =
        parse_serialized_file_with_trees(&bytes, UNITY_PAYLOAD_OBJECTS_MAX)
            .map_err(|error| error.message.clone())?;
    let payload = summary
        .payloads
        .iter()
        .find(|payload| payload.path_id == path_id)
        .ok_or_else(|| format!("{}: object {path_id} not in the object table", meta.display))?;
    let own = trees
        .get(payload.type_index as usize)
        .and_then(|tree| tree.as_ref());
    let tree_data = match own {
        Some(tree) => tree,
        None => external
            .and_then(|source| {
                source.lookup(payload.class_id, type_hash_of(&summary, payload).as_deref())
            })
            .ok_or_else(|| format!("{}: object {path_id} carries no type tree", meta.display))?,
    };
    let tree = build_tree(tree_data)?;
    let slice = payload_slice(&bytes, &summary, payload)
        .ok_or_else(|| format!("{}: object {path_id} payload range outside the file", meta.display))?;
    let refs: RefTreeMap = HashMap::new();
    let name = decode_typetree_field(&tree, slice, summary.little, &refs, "m_Name")?;
    Ok(name.and_then(|value| value.as_str().map(str::to_string)))
}

// ---------------------------------------------------------------------
// Shaping: decoded controller -> census entry
// ---------------------------------------------------------------------

struct Shaper<'a> {
    sources: &'a [SourceMeta],
    by_final: &'a HashMap<String, Vec<usize>>,
    names: &'a HashMap<(usize, i64), Option<String>>,
    asset_paths: &'a HashMap<(usize, i64), String>,
}

impl Shaper<'_> {
    fn resolve(&self, from: usize, raw: PPtr) -> Resolved {
        let Some(source_index) = resolve_source(self.sources, self.by_final, from, raw.file_id)
        else {
            return Resolved::unresolved();
        };
        let meta = &self.sources[source_index];
        let class_id = meta.objects.get(&raw.path_id).copied();
        if class_id.is_none() {
            return Resolved {
                source_index: None,
                source: Some(meta.display.clone()),
                class_id: None,
                name: None,
                asset_path: None,
            };
        }
        Resolved {
            source_index: Some(source_index),
            source: Some(meta.display.clone()),
            class_id,
            name: self
                .names
                .get(&(source_index, raw.path_id))
                .cloned()
                .flatten(),
            asset_path: self
                .asset_paths
                .get(&(source_index, raw.path_id))
                .cloned(),
        }
    }
}

fn condition_json(condition: &Value, tos: &HashMap<u32, String>) -> Value {
    let condition = data(condition);
    let mode = i64_of(get(condition, "m_ConditionMode"));
    let mode_name = match mode {
        Some(1) => Some("If"),
        Some(2) => Some("IfNot"),
        Some(3) => Some("Greater"),
        Some(4) => Some("Less"),
        Some(6) => Some("Equals"),
        Some(7) => Some("NotEqual"),
        _ => None,
    };
    let event_id = u32_of(get(condition, "m_EventID"));
    json!({
        "mode": mode,
        "mode_name": mode_name,
        "event_id": event_id,
        "event": tos_name(tos, event_id),
        "threshold": f64_of(get(condition, "m_EventThreshold")),
        "exit_time": f64_of(get(condition, "m_ExitTime")),
    })
}

fn transition_json(transition: &Value, tos: &HashMap<u32, String>, states: &[Value]) -> Value {
    let transition = data(transition);
    let destination = i64_of(get(transition, "m_DestinationState"));
    let destination_state = destination
        .and_then(|index| usize::try_from(index).ok())
        .and_then(|index| states.get(index))
        .and_then(|state| state["name"].as_str().map(str::to_string));
    json!({
        "destination_state_index": destination,
        "destination_state": destination_state,
        "destination_full_path": tos_name(tos, u32_of(get(transition, "m_FullPathID"))),
        "conditions": arr(transition, "m_ConditionConstantArray")
            .iter()
            .map(|condition| condition_json(condition, tos))
            .collect::<Vec<_>>(),
        "duration": f64_of(get(transition, "m_TransitionDuration")),
        "offset": f64_of(get(transition, "m_TransitionOffset")),
        "exit_time": f64_of(get(transition, "m_ExitTime")),
        "has_exit_time": bool_of(get(transition, "m_HasExitTime")),
        "has_fixed_duration": bool_of(get(transition, "m_HasFixedDuration")),
        "interruption_source": i64_of(get(transition, "m_InterruptionSource")),
        "ordered_interruption": bool_of(get(transition, "m_OrderedInterruption")),
        "can_transition_to_self": bool_of(get(transition, "m_CanTransitionToSelf")),
        "id": u32_of(get(transition, "m_ID")),
        "user_id": i64_of(get(transition, "m_UserID")),
    })
}

fn blend_tree_json(
    tree: &Value,
    tos: &HashMap<u32, String>,
    clip_refs: &[Value],
) -> Value {
    let tree = data(tree);
    let nodes: Vec<Value> = arr(tree, "m_NodeArray")
        .iter()
        .enumerate()
        .map(|(index, node)| {
            let node = data(node);
            let children: Vec<i64> = arr(node, "m_ChildIndices")
                .iter()
                .filter_map(|child| i64_of(Some(child)))
                .collect();
            let is_leaf = children.is_empty();
            let clip_index = i64_of(get(node, "m_ClipID"));
            let clip = if is_leaf {
                clip_index
                    .and_then(|index| usize::try_from(index).ok())
                    .and_then(|index| clip_refs.get(index).cloned())
            } else {
                None
            };
            let blend_type = i64_of(get(node, "m_BlendType"));
            let blend_type_name = match blend_type {
                Some(0) => Some("Simple1D"),
                Some(1) => Some("SimpleDirectional2D"),
                Some(2) => Some("FreeformStreet2D"),
                Some(3) => Some("FreeformCartesian2D"),
                Some(4) => Some("Direct"),
                _ => None,
            };
            let direct = get(node, "m_BlendDirectData").map(data);
            json!({
                "index": index,
                "is_leaf": is_leaf,
                "clip_index": clip_index,
                "clip": clip,
                "blend_type": blend_type,
                "blend_type_name": blend_type_name,
                "blend_param": tos_name(tos, u32_of(get(node, "m_BlendEventID"))),
                "blend_param_y": tos_name(tos, u32_of(get(node, "m_BlendEventYID"))),
                "children": children,
                "child_thresholds": get(node, "m_Blend1dData")
                    .map(data)
                    .map(|d| arr(d, "m_ChildThresholdArray").to_vec())
                    .unwrap_or_default(),
                "child_positions": get(node, "m_Blend2dData")
                    .map(data)
                    .map(|d| arr(d, "m_ChildPositionArray").to_vec())
                    .unwrap_or_default(),
                "direct_blend_params": direct
                    .map(|d| arr(d, "m_ChildBlendEventIDArray")
                        .iter()
                        .map(|id| tos_name(tos, u32_of(Some(id))))
                        .collect::<Vec<_>>())
                    .unwrap_or_default(),
                "duration": f64_of(get(node, "m_Duration")),
                "cycle_offset": f64_of(get(node, "m_CycleOffset")),
                "mirror": bool_of(get(node, "m_Mirror")),
            })
        })
        .collect();
    json!({ "nodes": nodes })
}

fn state_json(
    state: &Value,
    index: usize,
    tos: &HashMap<u32, String>,
    clip_refs: &[Value],
    states: &[Value],
) -> Value {
    let state = data(state);
    let trees: Vec<Value> = arr(state, "m_BlendTreeConstantArray")
        .iter()
        .map(|tree| blend_tree_json(tree, tos, clip_refs))
        .collect();
    json!({
        "index": index,
        "name": tos_name(tos, u32_of(get(state, "m_NameID"))),
        "full_path": tos_name(tos, u32_of(get(state, "m_FullPathID"))),
        "tag": tos_name(tos, u32_of(get(state, "m_TagID"))),
        "speed": f64_of(get(state, "m_Speed")),
        "cycle_offset": f64_of(get(state, "m_CycleOffset")),
        "loop": bool_of(get(state, "m_Loop")),
        "mirror": bool_of(get(state, "m_Mirror")),
        "ik_on_feet": bool_of(get(state, "m_IKOnFeet")),
        "write_default_values": bool_of(get(state, "m_WriteDefaultValues")),
        "speed_param": tos_name(tos, u32_of(get(state, "m_SpeedParamID"))),
        "cycle_offset_param": tos_name(tos, u32_of(get(state, "m_CycleOffsetParamID"))),
        "mirror_param": tos_name(tos, u32_of(get(state, "m_MirrorParamID"))),
        "time_param": tos_name(tos, u32_of(get(state, "m_TimeParamID"))),
        "blend_tree_constant_indices": arr(state, "m_BlendTreeConstantIndexArray").to_vec(),
        "motion": if trees.is_empty() { Value::Null } else { json!({ "blend_trees": trees }) },
        "transitions": arr(state, "m_TransitionConstantArray")
            .iter()
            .map(|transition| transition_json(transition, tos, states))
            .collect::<Vec<_>>(),
    })
}

fn machine_json(
    machine: &Value,
    index: usize,
    tos: &HashMap<u32, String>,
    clip_refs: &[Value],
) -> Value {
    let machine = data(machine);
    // States are shaped twice by construction order: a
    // first pass collects names so transitions in the
    // second pass resolve their destinations against the
    // finished state list.
    let raw_states = arr(machine, "m_StateConstantArray");
    let mut states: Vec<Value> = raw_states
        .iter()
        .enumerate()
        .map(|(state_index, state)| {
            let state_data = data(state);
            json!({
                "index": state_index,
                "name": tos_name(tos, u32_of(get(state_data, "m_NameID"))),
            })
        })
        .collect();
    let names_only = states.clone();
    for (state_index, state) in raw_states.iter().enumerate() {
        states[state_index] = state_json(state, state_index, tos, clip_refs, &names_only);
    }
    let default_state = i64_of(get(machine, "m_DefaultState"));
    let selectors: Vec<Value> = arr(machine, "m_SelectorStateConstantArray")
        .iter()
        .map(|selector| {
            let selector = data(selector);
            json!({
                "is_entry": bool_of(get(selector, "m_IsEntry")),
                "full_path": tos_name(tos, u32_of(get(selector, "m_FullPathID"))),
                "transitions": arr(selector, "m_TransitionConstantArray")
                    .iter()
                    .map(|transition| {
                        let transition = data(transition);
                        let destination = i64_of(get(transition, "m_Destination"));
                        let destination_state = destination
                            .and_then(|index| usize::try_from(index).ok())
                            .and_then(|index| names_only.get(index))
                            .and_then(|state| state["name"].as_str().map(str::to_string));
                        json!({
                            "destination_index": destination,
                            "destination_state": destination_state,
                            "conditions": arr(transition, "m_ConditionConstantArray")
                                .iter()
                                .map(|condition| condition_json(condition, tos))
                                .collect::<Vec<_>>(),
                        })
                    })
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({
        "index": index,
        "default_state_index": default_state,
        "default_state": default_state
            .and_then(|index| usize::try_from(index).ok())
            .and_then(|index| names_only.get(index))
            .and_then(|state| state["name"].as_str().map(str::to_string)),
        "states": states,
        "any_state_transitions": arr(machine, "m_AnyStateTransitionConstantArray")
            .iter()
            .map(|transition| transition_json(transition, tos, &names_only))
            .collect::<Vec<_>>(),
        "selector_transitions": selectors,
    })
}

fn parameter_json(
    value_entry: &Value,
    tos: &HashMap<u32, String>,
    defaults: &Value,
) -> Value {
    let entry = data(value_entry);
    let param_type = i64_of(get(entry, "m_Type"));
    let type_name = match param_type {
        Some(1) => Some("Float"),
        Some(3) => Some("Int"),
        Some(4) => Some("Bool"),
        Some(9) => Some("Trigger"),
        _ => None,
    };
    let index = i64_of(get(entry, "m_Index"));
    let defaults = data(defaults);
    let default = match (param_type, index) {
        (Some(1), Some(i)) => arr(defaults, "m_FloatValues")
            .get(usize::try_from(i).unwrap_or(usize::MAX))
            .cloned()
            .unwrap_or(Value::Null),
        (Some(3), Some(i)) => arr(defaults, "m_IntValues")
            .get(usize::try_from(i).unwrap_or(usize::MAX))
            .cloned()
            .unwrap_or(Value::Null),
        (Some(4), Some(i)) => arr(defaults, "m_BoolValues")
            .get(usize::try_from(i).unwrap_or(usize::MAX))
            .cloned()
            .unwrap_or(Value::Null),
        _ => Value::Null,
    };
    let id = u32_of(get(entry, "m_ID"));
    json!({
        "id": id,
        "name": tos_name(tos, id),
        "type": param_type,
        "type_name": type_name,
        "index": index,
        "default": default,
    })
}

/// Shape one decoded AnimatorController. `Err` names the
/// structural absence that refuses the controller.
fn controller_json(
    decoded: &Decoded,
    shaper: &Shaper,
) -> Result<Value, String> {
    let value = &decoded.value;
    let from = decoded.source_index;
    let name = get(value, "m_Name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let packed = get(value, "m_Controller")
        .ok_or_else(|| format!("controller {name} carries no m_Controller packed form"))?;
    let packed = data(packed);
    let tos = tos_map(value);

    // The controller's clip table, resolved first: state
    // motions bind into it by index.
    let clip_refs: Vec<Value> = arr(value, "m_AnimationClips")
        .iter()
        .enumerate()
        .map(|(index, raw)| {
            let raw = pptr_of(raw).unwrap_or(PPtr { file_id: 0, path_id: 0 });
            let resolved = shaper.resolve(from, raw);
            let mut entry = resolved.to_json(raw);
            if let Some(object) = entry.as_object_mut() {
                object.insert("index".to_string(), json!(index));
            }
            entry
        })
        .collect();

    let values = get(packed, "m_Values").map(data);
    let defaults = get(packed, "m_DefaultValues")
        .cloned()
        .unwrap_or(Value::Null);
    let parameters: Vec<Value> = values
        .map(|values| {
            arr(values, "m_ValueArray")
                .iter()
                .map(|entry| parameter_json(entry, &tos, &defaults))
                .collect()
        })
        .unwrap_or_default();

    let machines: Vec<Value> = arr(packed, "m_StateMachineArray")
        .iter()
        .enumerate()
        .map(|(index, machine)| machine_json(machine, index, &tos, &clip_refs))
        .collect();
    let layers: Vec<Value> = arr(packed, "m_LayerArray")
        .iter()
        .enumerate()
        .map(|(index, layer)| {
            let layer = data(layer);
            let blending = i64_of(get(layer, "(int&)m_LayerBlendingMode"));
            json!({
                "index": index,
                "name": tos_name(&tos, u32_of(get(layer, "m_Binding"))),
                "state_machine_index": i64_of(get(layer, "m_StateMachineIndex")),
                "default_weight": f64_of(get(layer, "m_DefaultWeight")),
                "ik_pass": bool_of(get(layer, "m_IKPass")),
                "blending_mode": blending,
                "blending_mode_name": match blending {
                    Some(0) => Some("Override"),
                    Some(1) => Some("Additive"),
                    _ => None,
                },
                "synced_layer_affects_timing": bool_of(get(layer, "m_SyncedLayerAffectsTiming")),
            })
        })
        .collect();

    let behaviours: Vec<Value> = arr(value, "m_StateMachineBehaviours")
        .iter()
        .map(|raw| {
            let raw = pptr_of(raw).unwrap_or(PPtr { file_id: 0, path_id: 0 });
            shaper.resolve(from, raw).to_json(raw)
        })
        .collect();

    let mut states_total = 0usize;
    let mut transitions_total = 0usize;
    let mut conditions_total = 0usize;
    let mut clip_bindings_total = 0usize;
    for machine in &machines {
        for state in arr(machine, "states") {
            states_total += 1;
            for transition in arr(state, "transitions") {
                transitions_total += 1;
                conditions_total += arr(transition, "conditions").len();
            }
            if let Some(motion) = get(state, "motion")
                && !motion.is_null()
            {
                for tree in arr(motion, "blend_trees") {
                    for node in arr(tree, "nodes") {
                        if bool_of(get(node, "is_leaf")) == Some(true)
                            && get(node, "clip").is_some_and(|clip| !clip.is_null())
                        {
                            clip_bindings_total += 1;
                        }
                    }
                }
            }
        }
        for transition in arr(machine, "any_state_transitions") {
            transitions_total += 1;
            conditions_total += arr(transition, "conditions").len();
        }
        for selector in arr(machine, "selector_transitions") {
            for transition in arr(selector, "transitions") {
                transitions_total += 1;
                conditions_total += arr(transition, "conditions").len();
            }
        }
    }

    let mut entry = json!({
        "name": name,
        "source": shaper.sources[from].display,
        "path_id": decoded.path_id,
        "asset_path": shaper.asset_paths.get(&(from, decoded.path_id)),
        "unity_version": shaper.sources[from].unity_version,
        "tos_entries": tos.len(),
        "parameters": parameters,
        "layers": layers,
        "state_machines": machines,
        "animation_clips": clip_refs,
        "state_machine_behaviours": behaviours,
        "totals": {
            "states": states_total,
            "transitions": transitions_total,
            "conditions": conditions_total,
            "clip_bindings": clip_bindings_total,
        },
    });
    if decoded.typetree_borrowed {
        entry["typetree_source"] = json!("external");
    }
    Ok(entry)
}

fn override_json(decoded: &Decoded, shaper: &Shaper) -> Result<Value, String> {
    let value = &decoded.value;
    let from = decoded.source_index;
    let name = get(value, "m_Name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let base = get(value, "m_Controller")
        .and_then(pptr_of)
        .ok_or_else(|| format!("override controller {name} carries no m_Controller pointer"))?;
    let pairs: Vec<Value> = arr(value, "m_Clips")
        .iter()
        .map(|pair| {
            let original = get(pair, "m_OriginalClip").and_then(pptr_of);
            let replacement = get(pair, "m_OverrideClip").and_then(pptr_of);
            json!({
                "original": original.map(|raw| shaper.resolve(from, raw).to_json(raw)),
                "override": replacement.map(|raw| shaper.resolve(from, raw).to_json(raw)),
            })
        })
        .collect();
    let mut entry = json!({
        "name": name,
        "source": shaper.sources[from].display,
        "path_id": decoded.path_id,
        "asset_path": shaper.asset_paths.get(&(from, decoded.path_id)),
        "base_controller": shaper.resolve(from, base).to_json(base),
        "clip_overrides": pairs,
    });
    if decoded.typetree_borrowed {
        entry["typetree_source"] = json!("external");
    }
    Ok(entry)
}

// ---------------------------------------------------------------------
// The census run
// ---------------------------------------------------------------------

fn run_census(target: &Path, external: Option<&ExternalTrees>) -> Result<Value, FathomError> {
    let (sources, mut failures, skipped, walk_capped) = index_sources(target)?;
    if sources.is_empty() {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "no readable SerializedFiles at {}",
                target.display()
            ),
        ));
    }
    let mut by_final: HashMap<String, Vec<usize>> = HashMap::new();
    for (index, meta) in sources.iter().enumerate() {
        by_final
            .entry(meta.final_component.clone())
            .or_default()
            .push(index);
    }

    // Pass B: decode controllers, overrides, and the
    // AssetBundle container tables of controller-bearing
    // sources.
    let mut controllers: Vec<Decoded> = Vec::new();
    let mut overrides: Vec<Decoded> = Vec::new();
    let mut containers: Vec<Decoded> = Vec::new();
    let mut refused: Vec<(usize, i64, String)> = Vec::new();
    for (index, meta) in sources.iter().enumerate() {
        let has_controller = meta
            .objects
            .values()
            .any(|class| *class == CLASS_ANIMATOR_CONTROLLER);
        let has_override = meta
            .objects
            .values()
            .any(|class| *class == CLASS_ANIMATOR_OVERRIDE_CONTROLLER);
        if !has_controller && !has_override {
            continue;
        }
        if let Err(reason) = decode_class(index, meta, CLASS_ANIMATOR_CONTROLLER, &mut controllers, &mut refused, external) {
            failures.push(json!({"source": meta.display, "reason": reason}));
        }
        if let Err(reason) = decode_class(index, meta, CLASS_ANIMATOR_OVERRIDE_CONTROLLER, &mut overrides, &mut refused, external) {
            failures.push(json!({"source": meta.display, "reason": reason}));
        }
        if meta.objects.values().any(|class| *class == CLASS_ASSET_BUNDLE) {
            let mut container_refusals: Vec<(usize, i64, String)> = Vec::new();
            match decode_class(index, meta, CLASS_ASSET_BUNDLE, &mut containers, &mut container_refusals, external) {
                Err(reason) => failures.push(json!({"source": meta.display, "reason": format!("container table: {reason}")})),
                Ok(()) => {
                    for (_, path_id, reason) in container_refusals {
                        failures.push(json!({
                            "source": meta.display,
                            "path_id": path_id,
                            "reason": format!("container table object does not decode: {reason}"),
                        }));
                    }
                }
            }
        }
    }

    // Pass C: names for every object the shaped document
    // will reference (controller clip tables, override
    // pairs and bases, state-machine behaviours), decoded
    // from the referenced objects' home files.
    let mut wanted: Vec<(usize, PPtr)> = Vec::new();
    for decoded in controllers.iter().chain(overrides.iter()) {
        for raw in arr(&decoded.value, "m_AnimationClips") {
            if let Some(raw) = pptr_of(raw) {
                wanted.push((decoded.source_index, raw));
            }
        }
        for raw in arr(&decoded.value, "m_StateMachineBehaviours") {
            if let Some(raw) = pptr_of(raw) {
                wanted.push((decoded.source_index, raw));
            }
        }
        if let Some(raw) = get(&decoded.value, "m_Controller").and_then(pptr_of) {
            wanted.push((decoded.source_index, raw));
        }
        for pair in arr(&decoded.value, "m_Clips") {
            for key in ["m_OriginalClip", "m_OverrideClip"] {
                if let Some(raw) = get(pair, key).and_then(pptr_of) {
                    wanted.push((decoded.source_index, raw));
                }
            }
        }
    }
    let mut names: HashMap<(usize, i64), Option<String>> = HashMap::new();
    {
        // Resolve pointers to home sources first; name
        // decodes then group by home source.
        let mut by_home: BTreeMap<usize, Vec<i64>> = BTreeMap::new();
        for (from, raw) in &wanted {
            if let Some(home) = resolve_source(&sources, &by_final, *from, raw.file_id)
                && sources[home].objects.contains_key(&raw.path_id)
            {
                by_home.entry(home).or_default().push(raw.path_id);
            }
        }
        for (home, path_ids) in by_home {
            let meta = &sources[home];
            for path_id in path_ids {
                if names.contains_key(&(home, path_id)) {
                    continue;
                }
                // Only the classes this census names are
                // decoded for a name; other classes report
                // their class without a name claim.
                let class_id = meta.objects.get(&path_id).copied().unwrap_or(0);
                let name = if matches!(
                    class_id,
                    CLASS_ANIMATION_CLIP | CLASS_ANIMATOR_CONTROLLER | CLASS_ANIMATOR_OVERRIDE_CONTROLLER
                ) {
                    decode_object_name(meta, path_id, external).ok().flatten()
                } else {
                    None
                };
                names.insert((home, path_id), name);
            }
        }
    }

    // Asset paths from the container tables, resolved
    // through the same pointer machinery (source + object
    // table only — no name or path claims are needed to
    // place a container entry).
    let mut asset_paths: HashMap<(usize, i64), String> = HashMap::new();
    for container in &containers {
        for entry in arr(&container.value, "m_Container") {
            let Some((path, asset)) = pair_of(entry) else {
                continue;
            };
            let (Some(path), Some(raw)) = (path.as_str(), get(asset, "asset").and_then(pptr_of))
            else {
                continue;
            };
            if let Some(home) = resolve_source(&sources, &by_final, container.source_index, raw.file_id)
                && sources[home].objects.contains_key(&raw.path_id)
            {
                asset_paths
                    .entry((home, raw.path_id))
                    .or_insert_with(|| path.to_string());
            }
        }
    }

    let shaper = Shaper {
        sources: &sources,
        by_final: &by_final,
        names: &names,
        asset_paths: &asset_paths,
    };
    let mut controller_entries: Vec<Value> = Vec::new();
    for decoded in &controllers {
        match controller_json(decoded, &shaper) {
            Ok(entry) => controller_entries.push(entry),
            Err(reason) => refused.push((decoded.source_index, decoded.path_id, reason)),
        }
    }
    let mut override_entries: Vec<Value> = Vec::new();
    for decoded in &overrides {
        match override_json(decoded, &shaper) {
            Ok(entry) => override_entries.push(entry),
            Err(reason) => refused.push((decoded.source_index, decoded.path_id, reason)),
        }
    }
    let sort_key = |entry: &Value| {
        (
            entry["name"].as_str().unwrap_or("").to_string(),
            entry["source"].as_str().unwrap_or("").to_string(),
            entry["path_id"].as_i64().unwrap_or(0),
        )
    };
    controller_entries.sort_by_key(sort_key);
    override_entries.sort_by_key(sort_key);

    // Reconciliation: the clip population of the whole
    // target against the pointers the controllers state.
    let clips_total: usize = sources
        .iter()
        .flat_map(|meta| meta.objects.values())
        .filter(|class| **class == CLASS_ANIMATION_CLIP)
        .count();
    // Distinct referenced clips, keyed by (source display,
    // path id) — the display is unique per source.
    let mut referenced_set: Vec<(String, i64)> = Vec::new();
    let mut clips_unresolved: Vec<Value> = Vec::new();
    for entry in controller_entries.iter().chain(override_entries.iter()) {
        let owner = entry["name"].as_str().unwrap_or("").to_string();
        let mut note = |clip: &Value, role: &str| {
            let resolved = clip["resolved"].as_bool().unwrap_or(false);
            let class_ok = clip["class_id"].as_i64() == Some(CLASS_ANIMATION_CLIP);
            if resolved && class_ok {
                referenced_set.push((
                    clip["source"].as_str().unwrap_or("").to_string(),
                    clip["path_id"].as_i64().unwrap_or(0),
                ));
            } else {
                clips_unresolved.push(json!({
                    "controller": owner,
                    "role": role,
                    "file_id": clip["file_id"],
                    "path_id": clip["path_id"],
                    "resolved_class": clip["class"],
                }));
            }
        };
        for clip in arr(entry, "animation_clips") {
            note(clip, "controller_clip_table");
        }
        for pair in arr(entry, "clip_overrides") {
            if let Some(original) = get(pair, "original") {
                note(original, "override_original");
            }
            if let Some(replacement) = get(pair, "override") {
                note(replacement, "override_replacement");
            }
        }
    }
    referenced_set.sort();
    referenced_set.dedup();
    let clips_referenced_count = referenced_set.len();

    let mut states_total = 0usize;
    let mut transitions_total = 0usize;
    let mut conditions_total = 0usize;
    for entry in &controller_entries {
        states_total += entry["totals"]["states"].as_u64().unwrap_or(0) as usize;
        transitions_total += entry["totals"]["transitions"].as_u64().unwrap_or(0) as usize;
        conditions_total += entry["totals"]["conditions"].as_u64().unwrap_or(0) as usize;
    }

    let refused_json: Vec<Value> = refused
        .iter()
        .map(|(source, path_id, reason)| {
            json!({
                "source": sources[*source].display,
                "path_id": path_id,
                "reason": reason,
            })
        })
        .collect();
    failures.sort_by_key(|failure| failure.to_string());

    let borrowed_decodes = controllers
        .iter()
        .chain(overrides.iter())
        .chain(containers.iter())
        .filter(|decoded| decoded.typetree_borrowed)
        .count();
    let mut document = json!({
        "document": "animator-state-census/1",
        "target": target.display().to_string(),
        "sources": {
            "serialized_files": sources.len(),
            "skipped_non_serialized": skipped,
            "walk_capped": walk_capped,
            "parse_failures": failures,
        },
        "controllers": controller_entries,
        "override_controllers": override_entries,
        "refused_controllers": refused_json,
        "reconciliation": {
            "controllers_found": controller_entries.len(),
            "override_controllers_found": override_entries.len(),
            "controllers_refused": refused.len(),
            "states": states_total,
            "transitions": transitions_total,
            "conditions": conditions_total,
            "clips_total": clips_total,
            "clips_referenced": clips_referenced_count,
            "clips_unresolved": clips_unresolved,
        },
    });
    if let Some(external) = external {
        document["typetree_source"] = json!({
            "source": external.display,
            "trees_indexed": external.trees.len(),
            "duplicate_keys": external.duplicate_keys,
            "borrowed_decodes": borrowed_decodes,
        });
    }
    Ok(document)
}

/// Census Unity AnimatorControllers at state grain over a
/// target of bundles / SerializedFiles: states,
/// transitions with conditions, parameters, and clip
/// bindings per controller, in a versioned evidence
/// document. With `output_dir`, the document is written
/// there and the finding carries its summary; without, the
/// finding carries the document itself.
pub fn census_animator_states(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    if !target.is_dir() && !target.is_file() {
        return Err(FathomError::new(
            ErrorCode::TargetUnavailable,
            format!(
                "animator state census target {} is neither a file nor a directory",
                target.display()
            ),
        ));
    }
    let output_dir = match optional_str(args, "output_dir") {
        Some(raw) => Some(paths::validate_output_dir(config, Path::new(raw))?),
        None => None,
    };
    let external = match optional_str(args, "typetree_source") {
        Some(raw) => {
            let source = paths::validate_target(config, Path::new(raw))?;
            if !source.is_dir() && !source.is_file() {
                return Err(FathomError::new(
                    ErrorCode::TargetUnavailable,
                    format!(
                        "typetree source {} is neither a file nor a directory",
                        source.display()
                    ),
                ));
            }
            Some(external_trees(&source)?)
        }
        None => None,
    };
    let document = run_census(&target, external.as_ref())?;
    let mut evidence_record = Evidence::new("census_animator_states", "game");
    if let Ok(subject) = subject_for_file_with_bound(&target, ARCHIVE_TARGET_BYTES_MAX) {
        evidence_record.subject = Some(subject);
    }
    if let Some(dir) = output_dir {
        let bytes = serde_json::to_vec_pretty(&document).map_err(|error| {
            FathomError::new(
                ErrorCode::InvalidRequest,
                format!("animator state census document does not serialise: {error}"),
            )
        })?;
        let path = dir.join(DOCUMENT_FILE_NAME);
        std::fs::write(&path, &bytes).map_err(|error| {
            FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("cannot write {}: {error}", path.display()),
            )
        })?;
        let summary = json!({
            "document": path.display().to_string(),
            "document_bytes": bytes.len(),
            "document_sha256": fathom_core::evidence::sha256_hex(&bytes),
            "reconciliation": document["reconciliation"].clone(),
        });
        evidence_record.add_finding(Finding::new(
            "animator_state_census",
            Confidence::Observed,
            summary,
        ));
    } else {
        evidence_record.add_finding(Finding::new(
            "animator_state_census",
            Confidence::Observed,
            document,
        ));
    }
    Ok(evidence_record.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One small controller in decoded-typetree shape:
    /// one layer, one machine, two states (Idle with a
    /// clip, Move with a conditioned transition back), one
    /// trigger parameter.
    fn controller_value() -> Value {
        // The fixture rides as parsed text: the nested
        // json! form of this shape crosses the macro
        // recursion limit.
        serde_json::from_str(r#"{
            "m_Name": "Probe",
            "m_TOS": [[10, "Base Layer"], [11, "Base Layer.Idle"], [12, "Base Layer.Move"], [13, "Idle"], [14, "Move"], [15, "Go"]],
            "m_AnimationClips": [{"m_FileID": 0, "m_PathID": 4242}],
            "m_StateMachineBehaviours": [],
            "m_Controller": {"data": {
                "m_LayerArray": [{"data": {
                    "m_StateMachineIndex": 0, "m_Binding": 10, "m_DefaultWeight": 1.0,
                    "m_IKPass": false, "(int&)m_LayerBlendingMode": 0, "m_SyncedLayerAffectsTiming": false
                }}],
                "m_StateMachineArray": [{"data": {
                    "m_DefaultState": 0,
                    "m_StateConstantArray": [
                        {"data": {
                            "m_NameID": 13, "m_PathID": 11, "m_FullPathID": 11, "m_TagID": 0,
                            "m_Speed": 1.0, "m_CycleOffset": 0.0, "m_Loop": true, "m_Mirror": false,
                            "m_IKOnFeet": false, "m_WriteDefaultValues": true,
                            "m_SpeedParamID": 0, "m_CycleOffsetParamID": 0, "m_MirrorParamID": 0, "m_TimeParamID": 0,
                            "m_BlendTreeConstantIndexArray": [0],
                            "m_BlendTreeConstantArray": [{"data": {"m_NodeArray": [
                                {"data": {
                                    "m_BlendType": 0, "m_BlendEventID": 4294967295, "m_BlendEventYID": 4294967295,
                                    "m_ChildIndices": [],
                                    "m_Blend1dData": {"data": {"m_ChildThresholdArray": []}},
                                    "m_Blend2dData": {"data": {"m_ChildPositionArray": []}},
                                    "m_BlendDirectData": {"data": {"m_ChildBlendEventIDArray": [], "m_NormalizedBlendValues": false}},
                                    "m_ClipID": 0, "m_Duration": 1.0, "m_CycleOffset": 0.0, "m_Mirror": false
                                }}
                            ]}}],
                            "m_TransitionConstantArray": []
                        }},
                        {"data": {
                            "m_NameID": 14, "m_PathID": 12, "m_FullPathID": 12, "m_TagID": 0,
                            "m_Speed": 1.0, "m_CycleOffset": 0.0, "m_Loop": true, "m_Mirror": false,
                            "m_IKOnFeet": false, "m_WriteDefaultValues": true,
                            "m_SpeedParamID": 0, "m_CycleOffsetParamID": 0, "m_MirrorParamID": 0, "m_TimeParamID": 0,
                            "m_BlendTreeConstantIndexArray": [-1],
                            "m_BlendTreeConstantArray": [],
                            "m_TransitionConstantArray": [{"data": {
                                "m_ConditionConstantArray": [{"data": {
                                    "m_ConditionMode": 1, "m_EventID": 15, "m_EventThreshold": 0.0, "m_ExitTime": 0.0
                                }}],
                                "m_DestinationState": 0, "m_FullPathID": 11, "m_ID": 77, "m_UserID": 0,
                                "m_TransitionDuration": 0.25, "m_TransitionOffset": 0.0, "m_ExitTime": 0.9,
                                "m_HasExitTime": true, "m_HasFixedDuration": true, "m_InterruptionSource": 0,
                                "m_OrderedInterruption": true, "m_CanTransitionToSelf": true
                            }}]
                        }}
                    ],
                    "m_AnyStateTransitionConstantArray": [],
                    "m_SelectorStateConstantArray": [
                        {"data": {"m_IsEntry": true, "m_FullPathID": 10, "m_TransitionConstantArray": [
                            {"data": {"m_Destination": 0, "m_ConditionConstantArray": []}}
                        ]}}
                    ]
                }}],
                "m_Values": {"data": {"m_ValueArray": [{"m_ID": 15, "m_Type": 9, "m_Index": 0}]}},
                "m_DefaultValues": {"data": {"m_FloatValues": [], "m_IntValues": [], "m_BoolValues": []}}
            }}
        }"#).expect("fixture parses")
    }

    fn meta(display: &str, objects: &[(i64, i64)]) -> SourceMeta {
        SourceMeta {
            display: display.to_string(),
            final_component: display.to_string(),
            container_key: display.to_string(),
            kind: SourceKind::Loose(PathBuf::from(display)),
            objects: objects.iter().copied().collect(),
            externals: Vec::new(),
            unity_version: Some("2022.3.9f1".to_string()),
        }
    }

    #[test]
    fn shapes_states_transitions_conditions_and_clips() {
        let sources = vec![meta("probe.assets", &[(4242, CLASS_ANIMATION_CLIP)])];
        let mut by_final = HashMap::new();
        by_final.insert("probe.assets".to_string(), vec![0]);
        let mut names = HashMap::new();
        names.insert((0, 4242), Some("idle_clip".to_string()));
        let asset_paths = HashMap::new();
        let shaper = Shaper {
            sources: &sources,
            by_final: &by_final,
            names: &names,
            asset_paths: &asset_paths,
        };
        let decoded = Decoded {
            source_index: 0,
            path_id: 9100,
            value: controller_value(),
            typetree_borrowed: false,
        };
        let entry = controller_json(&decoded, &shaper).expect("controller shapes");
        assert_eq!(entry["name"], "Probe");
        assert_eq!(entry["parameters"][0]["name"], "Go");
        assert_eq!(entry["parameters"][0]["type_name"], "Trigger");
        assert_eq!(entry["layers"][0]["name"], "Base Layer");
        let machine = &entry["state_machines"][0];
        assert_eq!(machine["default_state"], "Idle");
        assert_eq!(machine["states"][0]["name"], "Idle");
        assert_eq!(machine["states"][0]["full_path"], "Base Layer.Idle");
        assert_eq!(
            machine["states"][0]["motion"]["blend_trees"][0]["nodes"][0]["clip"]["name"],
            "idle_clip"
        );
        assert_eq!(machine["states"][1]["motion"], Value::Null);
        let transition = &machine["states"][1]["transitions"][0];
        assert_eq!(transition["destination_state"], "Idle");
        assert_eq!(transition["conditions"][0]["mode_name"], "If");
        assert_eq!(transition["conditions"][0]["event"], "Go");
        assert_eq!(transition["exit_time"], 0.9);
        assert_eq!(
            machine["selector_transitions"][0]["transitions"][0]["destination_state"],
            "Idle"
        );
        assert_eq!(entry["totals"]["states"], 2);
        assert_eq!(entry["totals"]["transitions"], 2);
        assert_eq!(entry["totals"]["conditions"], 1);
        assert_eq!(entry["totals"]["clip_bindings"], 1);
    }

    /// A version-22 SerializedFile carrying one
    /// AnimatorController type (a two-field tree:
    /// m_Name string, m_Value int) and one object whose
    /// payload encodes "Probe" / 7. `with_trees` toggles
    /// enableTypeTree and the tree blob — the stripped
    /// form is the HM-T3 refusal case.
    fn build_controller_sf(with_trees: bool, type_hash: u8) -> Vec<u8> {
        let buffer: &[u8] = b"AnimatorController\0m_Name\0string\0m_Value\0int\0";
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(b"2022.3.9f1\0"); // unity version
        body.extend_from_slice(&0_u32.to_le_bytes()); // script compat
        body.push(u8::from(with_trees)); // enableTypeTree
        body.extend_from_slice(&1_u32.to_le_bytes()); // type count
        body.extend_from_slice(&91_i32.to_le_bytes()); // AnimatorController
        body.push(0); // is_stripped
        body.extend_from_slice(&(-1_i16).to_le_bytes()); // script index
        body.extend_from_slice(&[type_hash; 16]); // type hash
        if with_trees {
            body.extend_from_slice(&3_u32.to_le_bytes()); // node count
            body.extend_from_slice(&(buffer.len() as u32).to_le_bytes());
            for (level, type_offset, name_offset) in
                [(0_u8, 0_u32, 0_u32), (1, 26, 19), (1, 41, 33)]
            {
                body.extend_from_slice(&1_u16.to_le_bytes()); // node version
                body.push(level);
                body.push(0); // is_array
                body.extend_from_slice(&type_offset.to_le_bytes());
                body.extend_from_slice(&name_offset.to_le_bytes());
                body.extend_from_slice(&(-1_i32).to_le_bytes()); // byte size
                body.extend_from_slice(&0_i32.to_le_bytes()); // index
                body.extend_from_slice(&0_i32.to_le_bytes()); // meta flags
                body.extend_from_slice(&0_u64.to_le_bytes()); // ref hash
            }
            body.extend_from_slice(buffer);
            body.extend_from_slice(&0_i32.to_le_bytes()); // dependencies
        }
        // Object payload: string "Probe" (aligned), int 7.
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&5_i32.to_le_bytes());
        payload.extend_from_slice(b"Probe");
        while !payload.len().is_multiple_of(4) {
            payload.push(0);
        }
        payload.extend_from_slice(&7_i32.to_le_bytes());
        body.extend_from_slice(&1_u32.to_le_bytes()); // object count
        while !body.len().is_multiple_of(4) {
            body.push(0);
        }
        body.extend_from_slice(&9100_i64.to_le_bytes()); // path_id
        body.extend_from_slice(&0_u64.to_le_bytes()); // byte_start
        body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        body.extend_from_slice(&0_i32.to_le_bytes()); // type_index
        body.extend_from_slice(&0_i32.to_le_bytes()); // script types
        body.extend_from_slice(&0_i32.to_le_bytes()); // externals
        body.extend_from_slice(&0_i32.to_le_bytes()); // referenced types
        let total = 48 + body.len() + payload.len();
        let data_offset = (48 + body.len()) as i64;
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&0_u32.to_be_bytes());
        out.extend_from_slice(&0_u32.to_be_bytes());
        out.extend_from_slice(&22_u32.to_be_bytes()); // version
        out.extend_from_slice(&0_u32.to_be_bytes());
        out.push(0); // little-endian
        out.extend_from_slice(&[0; 3]);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&(total as i64).to_be_bytes());
        out.extend_from_slice(&data_offset.to_be_bytes());
        out.extend_from_slice(&0_i64.to_be_bytes());
        out.extend_from_slice(&body);
        out.extend_from_slice(&payload);
        assert_eq!(out.len(), total);
        out
    }

    #[test]
    fn stripped_controller_borrows_external_typetree() {
        let root =
            std::env::temp_dir().join(format!("fathom-animator-hmt3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let stripped_path = root.join("stripped.assets");
        let stripped_bytes = build_controller_sf(false, 0x22);
        std::fs::write(&stripped_path, &stripped_bytes).unwrap();
        let meta = index_one(
            "stripped.assets".to_string(),
            "stripped.assets".to_string(),
            root.display().to_string(),
            SourceKind::Loose(stripped_path.clone()),
            &stripped_bytes,
        )
        .expect("stripped file indexes");

        // No source: refusal by name, nothing decoded.
        let mut out: Vec<Decoded> = Vec::new();
        let mut refused: Vec<(usize, i64, String)> = Vec::new();
        decode_class(
            0,
            &meta,
            CLASS_ANIMATOR_CONTROLLER,
            &mut out,
            &mut refused,
            None,
        )
        .expect("decode run");
        assert!(out.is_empty());
        assert_eq!(refused.len(), 1);
        assert!(
            refused[0].2.contains("carries no type tree"),
            "reason: {}",
            refused[0].2
        );

        // Hash-matching donor: the decode lands, marked
        // borrowed, with the payload's own values.
        let mut external = ExternalTrees::new("donor.assets".to_string());
        external.add_file(&build_controller_sf(true, 0x22));
        assert_eq!(external.trees.len(), 1);
        let mut out: Vec<Decoded> = Vec::new();
        let mut refused: Vec<(usize, i64, String)> = Vec::new();
        decode_class(
            0,
            &meta,
            CLASS_ANIMATOR_CONTROLLER,
            &mut out,
            &mut refused,
            Some(&external),
        )
        .expect("decode run");
        assert!(refused.is_empty(), "refused: {refused:?}");
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].value["m_Name"], "Probe");
        assert_eq!(out[0].value["m_Value"], 7);
        assert!(out[0].typetree_borrowed);

        // Hash-mismatched donor: no borrow, refusal stands.
        let mut wrong = ExternalTrees::new("wrong.assets".to_string());
        wrong.add_file(&build_controller_sf(true, 0x33));
        let mut out: Vec<Decoded> = Vec::new();
        let mut refused: Vec<(usize, i64, String)> = Vec::new();
        decode_class(
            0,
            &meta,
            CLASS_ANIMATOR_CONTROLLER,
            &mut out,
            &mut refused,
            Some(&wrong),
        )
        .expect("decode run");
        assert!(out.is_empty());
        assert_eq!(refused.len(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn controller_without_packed_form_refuses() {
        let sources = vec![meta("probe.assets", &[])];
        let by_final = HashMap::new();
        let names = HashMap::new();
        let asset_paths = HashMap::new();
        let shaper = Shaper {
            sources: &sources,
            by_final: &by_final,
            names: &names,
            asset_paths: &asset_paths,
        };
        let decoded = Decoded {
            source_index: 0,
            path_id: 1,
            value: json!({"m_Name": "Empty"}),
            typetree_borrowed: false,
        };
        let error = controller_json(&decoded, &shaper).expect_err("must refuse");
        assert!(error.contains("no m_Controller"), "{error}");
    }
}
