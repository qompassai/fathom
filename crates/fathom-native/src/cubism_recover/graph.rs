//! Title loading and the Cubism model graph (Unity path).
//!
//! A title is every SerializedFile under its data directory —
//! loose files and UnityFS bundle members — plus the bundle
//! stream nodes (`.resS`) that streamed textures address. The
//! model graph of one `CubismModel` is its root GameObject, the
//! root's components, and every descendant GameObject with its
//! root-relative path, name, and components.
//!
//! Native layouts read here (stripped player builds carry no
//! type trees), each measured on held titles' bytes and
//! enforced by exact consumption — a payload that does not
//! consume exactly is an error, never a partial read:
//! - GameObject (class 1): i32 component count, one 12-byte
//!   PPtr per component, u32 layer, aligned m_Name, u16 tag,
//!   u8 active — no trailing alignment (aria-succubism
//!   2021.3.16f1: 6,446 / 6,446 exact, 2026-11-22).
//! - Transform (class 4): m_GameObject PPtr, rotation (16),
//!   position (12), scale (12), i32 child count + PPtrs,
//!   m_Father PPtr (aria: 4,514 / 4,514 exact). RectTransform
//!   (class 224) is the Transform layout followed by exactly
//!   five Vector2 (40 bytes).

use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use fathom_core::limits::{
    ARCHIVE_TARGET_BYTES_MAX, CUBISM_RECOVER_TREE_DEPTH_MAX, CUBISM_RECOVER_TREE_NODES_MAX,
    UNITY_MB_OBJECTS_MAX,
};

use crate::unity::{
    CLASS_MONO_BEHAVIOUR, CLASS_MONO_SCRIPT, MbHeader, ScriptIdentity, SfSummary,
    bundle_all_nodes,
    parse_mb_header, parse_mono_script, parse_serialized_file_capped, parse_sf_externals,
    payload_slice, walk_mb_candidates,
};

pub(super) const CLASS_ANIMATION_CLIP: i64 = 74;
pub(super) const CLASS_RECT_TRANSFORM: i64 = 224;
pub(super) const CLASS_RESOURCE_MANAGER: i64 = 147;
pub(super) const CLASS_TEXTURE_2D: i64 = 28;
pub(super) const CLASS_TEXT_ASSET: i64 = 49;
pub(super) const CLASS_TRANSFORM: i64 = 4;
const RECT_TRANSFORM_TAIL_BYTES: usize = 40;

/// An object in the title: (source index, payload index).
pub(super) type ObjRef = (usize, usize);

/// One parsed SerializedFile.
pub(super) struct Source {
    pub(super) bytes: Vec<u8>,
    pub(super) dir: Option<PathBuf>,
    pub(super) display: String,
    pub(super) externals: Vec<String>,
    by_path_id: HashMap<i64, usize>,
    pub(super) key: String,
    pub(super) summary: SfSummary,
}

/// Every SerializedFile and stream node of one title.
pub(super) struct Title {
    by_key: BTreeMap<String, usize>,
    pub(super) failed: Vec<Value>,
    scripts: BTreeMap<(String, i64), ScriptIdentity>,
    pub(super) sources: Vec<Source>,
    /// Bundle stream nodes by base name (`foo.assets.resS`).
    pub(super) streams: BTreeMap<String, Vec<u8>>,
}

fn base_name(path: &str) -> String {
    path.rsplit(['/', '\\']).next().unwrap_or(path).to_string()
}

impl Title {
    /// Load a title's data directory. Unreadable or unparseable
    /// candidates are recorded in `failed`, never dropped.
    pub(super) fn load(data_dir: &Path) -> Title {
        let (candidates, capped, unreadable) = walk_mb_candidates(data_dir);
        let mut failed: Vec<Value> = Vec::new();
        if capped {
            failed.push(json!({"source": data_dir.display().to_string(), "error": "candidate file cap reached"}));
        }
        if unreadable > 0 {
            failed.push(json!({"source": data_dir.display().to_string(), "error": format!("{unreadable} unreadable directory entries")}));
        }
        let mut raw: Vec<(String, String, Vec<u8>, Option<PathBuf>)> = Vec::new();
        let mut streams = BTreeMap::new();
        for candidate in &candidates {
            let rel = candidate
                .strip_prefix(data_dir)
                .unwrap_or(candidate)
                .display()
                .to_string();
            let is_bundle = std::fs::File::open(candidate)
                .and_then(|mut f| {
                    use std::io::Read as _;
                    let mut sig = [0u8; 8];
                    f.read_exact(&mut sig).map(|()| sig)
                })
                .map(|sig| &sig == b"UnityFS\0")
                .unwrap_or(false);
            if is_bundle {
                match bundle_all_nodes(candidate) {
                    Ok(nodes) => {
                        for (node_path, bytes, serialized) in nodes {
                            if serialized {
                                raw.push((
                                    base_name(&node_path),
                                    format!("{rel}!{node_path}"),
                                    bytes,
                                    None,
                                ));
                            } else {
                                streams.entry(base_name(&node_path)).or_insert(bytes);
                            }
                        }
                    }
                    Err(error) => failed.push(json!({"source": rel, "error": error})),
                }
                continue;
            }
            let size = std::fs::metadata(candidate)
                .map(|m| m.len())
                .unwrap_or(u64::MAX);
            if size > ARCHIVE_TARGET_BYTES_MAX {
                failed.push(json!({"source": rel, "error": "file over ARCHIVE_TARGET_BYTES_MAX"}));
                continue;
            }
            match std::fs::read(candidate) {
                Ok(bytes) => raw.push((
                    base_name(&rel),
                    rel,
                    bytes,
                    candidate.parent().map(Path::to_path_buf),
                )),
                Err(error) => failed.push(json!({"source": rel, "error": error.to_string()})),
            }
        }
        let mut sources = Vec::new();
        let mut by_key = BTreeMap::new();
        let mut scripts = BTreeMap::new();
        for (key, display, bytes, dir) in raw {
            let summary = match parse_serialized_file_capped(&bytes, UNITY_MB_OBJECTS_MAX) {
                Ok(summary) => summary,
                Err(error) => {
                    failed.push(json!({"source": display, "error": error.message}));
                    continue;
                }
            };
            let externals = match parse_sf_externals(&bytes) {
                Ok(externals) => externals,
                Err(error) => {
                    failed.push(json!({"source": display, "error": error.message}));
                    continue;
                }
            };
            if summary.objects_truncated {
                failed.push(json!({"source": display, "error": "object table truncated at UNITY_MB_OBJECTS_MAX"}));
            }
            let mut by_path_id = HashMap::with_capacity(summary.payloads.len());
            for (index, payload) in summary.payloads.iter().enumerate() {
                by_path_id.entry(payload.path_id).or_insert(index);
                if payload.class_id == CLASS_MONO_SCRIPT
                    && let Some(slice) = payload_slice(&bytes, &summary, payload)
                    && let Ok(identity) = parse_mono_script(slice, summary.little)
                {
                    scripts
                        .entry((key.clone(), payload.path_id))
                        .or_insert(identity);
                }
            }
            by_key.entry(key.clone()).or_insert(sources.len());
            sources.push(Source {
                bytes,
                dir,
                display,
                externals,
                by_path_id,
                key,
                summary,
            });
        }
        Title {
            by_key,
            failed,
            scripts,
            sources,
            streams,
        }
    }

    pub(super) fn class_id(&self, at: ObjRef) -> i64 {
        self.sources[at.0].summary.payloads[at.1].class_id
    }

    pub(super) fn path_id(&self, at: ObjRef) -> i64 {
        self.sources[at.0].summary.payloads[at.1].path_id
    }

    pub(super) fn little(&self, at: ObjRef) -> bool {
        self.sources[at.0].summary.little
    }

    pub(super) fn payload(&self, at: ObjRef) -> Option<&[u8]> {
        let source = &self.sources[at.0];
        payload_slice(
            &source.bytes,
            &source.summary,
            &source.summary.payloads[at.1],
        )
    }

    /// Every object of one class, in source then table order.
    pub(super) fn objects_of(&self, class_id: i64) -> Vec<ObjRef> {
        let mut out = Vec::new();
        for (s, source) in self.sources.iter().enumerate() {
            for (p, payload) in source.summary.payloads.iter().enumerate() {
                if payload.class_id == class_id {
                    out.push((s, p));
                }
            }
        }
        out
    }

    /// Resolve a PPtr read from an object in source `from`.
    pub(super) fn resolve(&self, from: usize, file_id: i32, path_id: i64) -> Option<ObjRef> {
        if path_id == 0 {
            return None;
        }
        let source_index = if file_id == 0 {
            from
        } else {
            let external = self.sources[from]
                .externals
                .get(usize::try_from(file_id.checked_sub(1)?).ok()?)?;
            *self.by_key.get(&base_name(external))?
        };
        let payload = *self.sources[source_index].by_path_id.get(&path_id)?;
        Some((source_index, payload))
    }

    /// A MonoBehaviour's header, script identity, and field data.
    pub(super) fn behaviour(
        &self,
        at: ObjRef,
    ) -> Result<(MbHeader, &ScriptIdentity, &[u8]), String> {
        if self.class_id(at) != CLASS_MONO_BEHAVIOUR {
            return Err("object is not a MonoBehaviour".to_string());
        }
        let slice = self
            .payload(at)
            .ok_or("payload lies outside the file bytes")?;
        let header = parse_mb_header(slice, self.little(at))?;
        let source = &self.sources[at.0];
        let key = if header.script_file == 0 {
            source.key.clone()
        } else {
            let index = usize::try_from(header.script_file - 1)
                .map_err(|_| "negative script file index")?;
            base_name(
                source
                    .externals
                    .get(index)
                    .ok_or("script file index outside externals")?,
            )
        };
        let identity = self
            .scripts
            .get(&(key, header.script_path))
            .ok_or("script reference unresolved")?;
        let data = &slice[slice.len() - header.payload_bytes..];
        Ok((header, identity, data))
    }

    /// The identity of a MonoScript object.
    pub(super) fn monoscript_identity(&self, at: ObjRef) -> Option<&ScriptIdentity> {
        if self.class_id(at) != CLASS_MONO_SCRIPT {
            return None;
        }
        self.scripts
            .get(&(self.sources[at.0].key.clone(), self.path_id(at)))
    }

    /// The script class name of a MonoBehaviour, when it resolves.
    pub(super) fn script_class(&self, at: ObjRef) -> Option<&str> {
        self.behaviour(at)
            .ok()
            .map(|(_, identity, _)| identity.class.as_str())
    }

    /// The (file, path) of a MonoBehaviour's m_GameObject.
    pub(super) fn component_owner(&self, at: ObjRef) -> Option<ObjRef> {
        let slice = self.payload(at)?;
        let (file_id, path_id) = read_pptr(slice, 0)?;
        self.resolve(at.0, file_id, path_id)
    }
}

fn read_i32(bytes: &[u8], at: usize) -> Option<i32> {
    Some(i32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn read_pptr(bytes: &[u8], at: usize) -> Option<(i32, i64)> {
    let file_id = read_i32(bytes, at)?;
    let path_id = i64::from_le_bytes(bytes.get(at + 4..at + 12)?.try_into().ok()?);
    Some((file_id, path_id))
}

/// A decoded native GameObject.
pub(super) struct GameObject {
    pub(super) components: Vec<(i32, i64)>,
    pub(super) name: String,
}

/// Read a GameObject payload by the measured layout.
pub(super) fn read_game_object(bytes: &[u8], little: bool) -> Result<GameObject, String> {
    if !little {
        return Err("big-endian GameObject layout is not implemented".to_string());
    }
    let count = read_i32(bytes, 0).ok_or("GameObject truncated at component count")?;
    let count = usize::try_from(count).map_err(|_| "negative component count")?;
    let mut at = 4usize;
    let end_components = count
        .checked_mul(12)
        .and_then(|n| n.checked_add(4))
        .filter(|end| *end <= bytes.len())
        .ok_or("component list overruns the payload")?;
    let mut components = Vec::with_capacity(count);
    while at < end_components {
        components.push(read_pptr(bytes, at).ok_or("component PPtr truncated")?);
        at += 12;
    }
    at += 4; // m_Layer
    let len = read_i32(bytes, at).ok_or("GameObject truncated at name")?;
    let len = usize::try_from(len).map_err(|_| "negative name length")?;
    let raw = bytes
        .get(at + 4..at + 4 + len)
        .ok_or("GameObject name overruns the payload")?;
    let name = String::from_utf8(raw.to_vec()).map_err(|_| "GameObject name is not UTF-8")?;
    at = (at + 4 + len).div_ceil(4) * 4;
    at += 3; // m_Tag u16 + m_IsActive u8
    if at != bytes.len() {
        return Err(format!("GameObject consumed {at} of {} bytes", bytes.len()));
    }
    Ok(GameObject { components, name })
}

/// Read the ResourceManager's aligned resource keys and PPtrs. The
/// dependency table is consumed for validation; dependencies are not keys.
pub(super) fn read_resource_keys(
    bytes: &[u8],
    little: bool,
) -> Result<Vec<(&str, i32, i64)>, String> {
    if !little {
        return Err("big-endian ResourceManager layout is not implemented".into());
    }
    let count_at = |at| read_i32(bytes, at).and_then(|n| usize::try_from(n).ok());
    let count = count_at(0)
        .filter(|&n| n <= bytes.len() / 16)
        .ok_or("invalid resource key count")?;
    let mut at = 4;
    let mut keys = Vec::with_capacity(count);
    for _ in 0..count {
        let len = count_at(at).ok_or("invalid resource key length")?;
        at += 4;
        let key = bytes.get(at..at + len).ok_or("truncated resource key")?;
        let key = std::str::from_utf8(key).map_err(|_| "resource key is not UTF-8")?;
        at += len.div_ceil(4) * 4;
        let (file, path) = read_pptr(bytes, at).ok_or("truncated resource pointer")?;
        at += 12;
        keys.push((key, file, path));
    }
    let count = count_at(at)
        .filter(|&n| n <= bytes.len().saturating_sub(at) / 16)
        .ok_or("invalid resource dependency count")?;
    at += 4;
    for _ in 0..count {
        let pointers = count_at(at + 12).ok_or("invalid resource dependency list")?;
        at += 16;
        at = at
            .checked_add(
                pointers
                    .checked_mul(12)
                    .ok_or("resource dependency overflow")?,
            )
            .filter(|&end| end <= bytes.len())
            .ok_or("truncated resource dependency list")?;
    }
    if at != bytes.len() {
        return Err("trailing bytes in ResourceManager".into());
    }
    Ok(keys)
}

/// A decoded native Transform / RectTransform.
pub(super) struct Transform {
    pub(super) children: Vec<(i32, i64)>,
}

/// Read a Transform or RectTransform payload by the measured layout.
pub(super) fn read_transform(
    bytes: &[u8],
    little: bool,
    class_id: i64,
) -> Result<Transform, String> {
    if !little {
        return Err("big-endian Transform layout is not implemented".to_string());
    }
    let mut at = 12 + 16 + 12 + 12;
    let count = read_i32(bytes, at).ok_or("Transform truncated at child count")?;
    let count = usize::try_from(count).map_err(|_| "negative child count")?;
    at += 4;
    let end = count
        .checked_mul(12)
        .and_then(|n| n.checked_add(at))
        .filter(|end| *end <= bytes.len())
        .ok_or("child list overruns the payload")?;
    let mut children = Vec::with_capacity(count);
    while at < end {
        children.push(read_pptr(bytes, at).ok_or("child PPtr truncated")?);
        at += 12;
    }
    at += 12; // m_Father
    if class_id == CLASS_RECT_TRANSFORM {
        at += RECT_TRANSFORM_TAIL_BYTES;
    }
    if at != bytes.len() {
        return Err(format!("Transform consumed {at} of {} bytes", bytes.len()));
    }
    Ok(Transform { children })
}

/// One GameObject in a model's hierarchy.
pub(super) struct Node {
    pub(super) components: Vec<ObjRef>,
    pub(super) name: String,
    /// Root-relative path ("Parameters/ParamAngleX"); "" for the root.
    pub(super) path: String,
}

/// The hierarchy under a model's root GameObject.
pub(super) struct Hierarchy {
    pub(super) nodes: Vec<Node>,
    pub(super) problems: Vec<String>,
}

/// Walk the GameObject hierarchy under `root_go`, breadth
/// first, bounded by depth and node count; cycles are refused.
pub(super) fn walk_hierarchy(title: &Title, root_go: ObjRef) -> Hierarchy {
    let mut nodes = Vec::new();
    let mut problems = Vec::new();
    let mut visited: BTreeSet<ObjRef> = BTreeSet::new();
    let mut queue: std::collections::VecDeque<(ObjRef, String, usize)> =
        std::collections::VecDeque::from([(root_go, String::new(), 0usize)]);
    while let Some((go_ref, path, depth)) = queue.pop_front() {
        if nodes.len() >= CUBISM_RECOVER_TREE_NODES_MAX {
            problems.push("hierarchy node bound reached".to_string());
            break;
        }
        if !visited.insert(go_ref) {
            problems.push(format!(
                "GameObject {} reached twice (cycle)",
                title.path_id(go_ref)
            ));
            continue;
        }
        let Some(bytes) = title.payload(go_ref) else {
            problems.push(format!(
                "GameObject {} payload out of range",
                title.path_id(go_ref)
            ));
            continue;
        };
        let go = match read_game_object(bytes, title.little(go_ref)) {
            Ok(go) => go,
            Err(error) => {
                problems.push(format!("GameObject {}: {error}", title.path_id(go_ref)));
                continue;
            }
        };
        let mut components = Vec::new();
        let mut transform = None;
        for (file_id, path_id) in &go.components {
            match title.resolve(go_ref.0, *file_id, *path_id) {
                Some(component) => {
                    let class_id = title.class_id(component);
                    if class_id == CLASS_TRANSFORM || class_id == CLASS_RECT_TRANSFORM {
                        transform = Some(component);
                    }
                    components.push(component);
                }
                None => problems.push(format!(
                    "GameObject {} component ({file_id}, {path_id}) unresolved",
                    title.path_id(go_ref)
                )),
            }
        }
        if let Some(t_ref) = transform {
            if depth >= CUBISM_RECOVER_TREE_DEPTH_MAX {
                problems.push("hierarchy depth bound reached".to_string());
            } else if let Some(t_bytes) = title.payload(t_ref) {
                match read_transform(t_bytes, title.little(t_ref), title.class_id(t_ref)) {
                    Ok(t) => {
                        for (file_id, path_id) in t.children {
                            let Some(child_t) = title.resolve(t_ref.0, file_id, path_id) else {
                                problems.push(format!(
                                    "child transform ({file_id}, {path_id}) unresolved"
                                ));
                                continue;
                            };
                            let Some(child_go) = title
                                .payload(child_t)
                                .and_then(|b| read_pptr(b, 0))
                                .and_then(|(f, p)| title.resolve(child_t.0, f, p))
                            else {
                                problems.push(format!(
                                    "child transform {} has no GameObject",
                                    title.path_id(child_t)
                                ));
                                continue;
                            };
                            let child_name = title
                                .payload(child_go)
                                .and_then(|b| read_game_object(b, title.little(child_go)).ok())
                                .map(|g| g.name)
                                .unwrap_or_default();
                            let child_path = if path.is_empty() {
                                child_name
                            } else {
                                format!("{path}/{child_name}")
                            };
                            queue.push_back((child_go, child_path, depth + 1));
                        }
                    }
                    Err(error) => {
                        problems.push(format!("Transform {}: {error}", title.path_id(t_ref)))
                    }
                }
            }
        }
        nodes.push(Node {
            components,
            name: go.name,
            path,
        });
    }
    problems.truncate(64);
    Hierarchy { nodes, problems }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adversarial_resource_key_count_and_dependency_tail() {
        assert!(read_resource_keys(&i32::MAX.to_le_bytes(), true).is_err());
        let mut bytes = Vec::from(0_i32.to_le_bytes());
        bytes.extend_from_slice(&1_i32.to_le_bytes());
        pptr(&mut bytes, 0, 9);
        bytes.extend_from_slice(&1_i32.to_le_bytes());
        assert!(read_resource_keys(&bytes, true).is_err());
    }

    #[test]
    fn validation_resource_key_keeps_both_objects_at_one_path() {
        let mut bytes = Vec::from(2_i32.to_le_bytes());
        for path in [9, 10] {
            bytes.extend_from_slice(&3_i32.to_le_bytes());
            bytes.extend_from_slice(b"moc\0");
            pptr(&mut bytes, 1, path);
        }
        bytes.extend_from_slice(&0_i32.to_le_bytes());
        assert_eq!(
            read_resource_keys(&bytes, true).unwrap(),
            [("moc", 1, 9), ("moc", 1, 10)]
        );
    }

    fn pptr(out: &mut Vec<u8>, file: i32, path: i64) {
        out.extend_from_slice(&file.to_le_bytes());
        out.extend_from_slice(&path.to_le_bytes());
    }

    fn game_object(name: &str, components: &[(i32, i64)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(components.len() as i32).to_le_bytes());
        for (f, p) in components {
            pptr(&mut out, *f, *p);
        }
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(name.len() as i32).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(&[0, 0, 1]);
        out
    }

    fn transform(children: &[(i32, i64)], rect: bool) -> Vec<u8> {
        let mut out = Vec::new();
        pptr(&mut out, 0, 1);
        out.extend_from_slice(&[0u8; 40]);
        out.extend_from_slice(&(children.len() as i32).to_le_bytes());
        for (f, p) in children {
            pptr(&mut out, *f, *p);
        }
        pptr(&mut out, 0, 0);
        if rect {
            out.extend_from_slice(&[0u8; 40]);
        }
        out
    }

    #[test]
    fn validation_game_object_exact() {
        let go = read_game_object(&game_object("Parameters", &[(0, 5), (0, 6)]), true).unwrap();
        assert_eq!(go.name, "Parameters");
        assert_eq!(go.components, vec![(0, 5), (0, 6)]);
    }

    #[test]
    fn validation_transform_and_rect_transform_exact() {
        let t = read_transform(&transform(&[(0, 9)], false), true, CLASS_TRANSFORM).unwrap();
        assert_eq!(t.children, vec![(0, 9)]);
        let r = read_transform(&transform(&[], true), true, CLASS_RECT_TRANSFORM).unwrap();
        assert!(r.children.is_empty());
    }

    #[test]
    fn adversarial_game_object_trailing_byte_refused() {
        let mut bytes = game_object("x", &[]);
        bytes.push(0);
        assert!(read_game_object(&bytes, true).is_err());
    }

    #[test]
    fn adversarial_game_object_count_overrun_refused() {
        let mut bytes = game_object("x", &[]);
        bytes[0..4].copy_from_slice(&1_000_000i32.to_le_bytes());
        assert!(read_game_object(&bytes, true).is_err());
        bytes[0..4].copy_from_slice(&(-1i32).to_le_bytes());
        assert!(read_game_object(&bytes, true).is_err());
    }

    #[test]
    fn adversarial_transform_wrong_class_tail_refused() {
        // A RectTransform payload read as a Transform does not consume exactly.
        assert!(read_transform(&transform(&[], true), true, CLASS_TRANSFORM).is_err());
        assert!(read_transform(&transform(&[], false), false, CLASS_TRANSFORM).is_err());
    }
}
