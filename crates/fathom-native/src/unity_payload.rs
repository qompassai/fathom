//! Unity payload extraction (payload rung, 2026-12-07):
//! object-level payloads out of UnityFS bundles and
//! standalone SerializedFiles, for the four classes the
//! parts-assembly pipeline consumes.
//!
//! - Texture2D (28) → PNG: the object is parsed and
//!   decoded by the texture codec (`texture_codec`), the
//!   rung adds the PNG encode of the base level. Formats
//!   the codec declines are refused with the codec's own
//!   naming; layouts are pinned per Unity era by the
//!   codec, never raced.
//! - Mesh (43) → OBJ + skin sidecar: a pinned
//!   serialized-layout parser in this module (the media
//!   rung's discipline: exact-consumption or a named
//!   refusal), emitting the position channel and
//!   triangle submeshes as a deterministic Wavefront OBJ
//!   plus a facts record. The TexCoord0 channel rides
//!   the OBJ as `vt` rows referenced by the faces where
//!   the mesh carries one (FR-01 cure, 2026-12-19: the
//!   OBJ previously carried no UVs at all — verified
//!   against the export code and a real seat export;
//!   the compressed-mesh path still counts its packed
//!   UV vector in the facts without emitting it). Streamed meshes whose resource
//!   does not resolve, non-triangle topologies, and
//!   position channels in formats other than
//!   float32/float16 are refused by name. The
//!   native-class arm (2026-12-07) adds the skin values:
//!   `m_BindPose` matrices and the per-vertex blend
//!   weight / blend index channels (the serialized form
//!   of `m_BoneWeights`) land in a
//!   `fathom-unity-skin/1` sidecar beside the OBJ — the
//!   sidecar also carries the blend-shape table
//!   (`m_Shapes`: channel names, frame spans, per-vertex
//!   delta vertices, full-frame weights) where the mesh
//!   has one — and
//!   compressed meshes (`m_MeshCompression != 0`) are
//!   decoded from their `m_CompressedMesh` packed bit
//!   vectors (positions, triangle indices, and the
//!   packed skin weights) instead of refused.
//! - GameObject (1) / Transform (4) / RectTransform
//!   (224) / SkinnedMeshRenderer (137) → per-object JSON
//!   documents (native-class arm, 2026-12-07): pinned
//!   serialized-layout parsers, era-raced like the mesh
//!   tail, exact-consumption or a named refusal. The
//!   SMR document carries the bone-binding table
//!   (`m_Bones`, `m_RootBone`) with bone names resolved
//!   through the same file's Transform → GameObject
//!   chain; a layout variant is accepted only when the
//!   bone table cross-validates against the file's own
//!   object table (bones resolve to Transform objects,
//!   the mesh pointer resolves to a Mesh object).
//! - MeshRenderer (23) / MeshFilter (33) / Material
//!   (21) → per-object JSON documents (FR-01 arm,
//!   2026-12-19): pinned serialized-layout parsers in
//!   this module, era-raced and cross-validated against
//!   the file's own object table like the SMR arm. The
//!   MeshRenderer document carries the GameObject and
//!   material pointers; the MeshFilter document the
//!   GameObject and mesh pointers (with the mesh's
//!   name / vertex facts resolved in-file); the
//!   Material document carries the name, the shader
//!   pointer, and the saved properties — the texture
//!   environment table (`_MainTex` and friends: texture
//!   pointer + scale + offset per key) above all, since
//!   that table is the material→texture leg of the
//!   part→mesh→material→texture binding chain this arm
//!   exists to close. A Material whose
//!   `m_BuildTextureStacks` table is non-empty refuses
//!   by name (that table's layout is not pinned here).
//! - Sprite (213) / SpriteRenderer (212) → per-object
//!   JSON documents (sprite arm, 2026-12-08): pinned
//!   serialized-layout parsers fitted byte-exact against
//!   Unity 2020.3 / 2022.3 player files, plus the Sprite
//!   6000-era m_ScriptableObjects tail variant fitted on
//!   the Maji_Iki seat (5,201 sprites, 2026-12-18). The Sprite
//!   document carries the render-data vertex block
//!   decoded to position / TexCoord0 rows plus the
//!   blend weight / blend index channels, bind-pose
//!   matrices, the SpriteBone table and physics shapes
//!   (the sprite-internal skinning data); the
//!   SpriteRenderer document carries the sprite pointer
//!   (the part<->sprite pairing key) cross-validated
//!   against the file's own object table.
//! - AnimationClip (74) → `fathom-animation-clip/1`
//!   JSON: the media rung's pinned clip parse retains the
//!   packed data on this path (streamed word stream,
//!   dense samples, constant values, generic bindings);
//!   the rung decodes the streamed frame format and
//!   reconstructs per-binding curves, classified
//!   position / rotation / euler / scale / float, beside
//!   the legacy editor curves.
//! - TextAsset (49) → the script bytes verbatim under
//!   the asset's own name (the bundle reader's parse,
//!   shared with `extract_unity_bundle`) — HM-T4: a
//!   payload classified binary whose name carries no
//!   extension is written under a `.bin` name, and no
//!   payload is ever written through a text decode —
//!   plus a content classification read from the bytes
//!   themselves:
//!   `spine_json` (a JSON document whose `skeleton`
//!   object carries the Spine version string — the
//!   version is recorded), `moc3`, `json`, `text`, or
//!   `binary`. An unparseable header falls back to the
//!   raw object payload, recorded as such. This is the
//!   leg that makes Spine skeleton/atlas data shipped
//!   as TextAssets reachable by the Spine census tools,
//!   which accept loose files only.
//! - MonoBehaviour (114) → raw payload bytes always;
//!   plus a type-tree-decoded JSON document where the
//!   object's type carries a tree. Managed references
//!   (`[SerializeReference]` registries) decode through
//!   the file's own referenced-type table: the inline
//!   identity (class / namespace / assembly) selects the
//!   referenced type's tree, and a target the table does
//!   not carry refuses by name. Files shipped with type
//!   trees disabled refuse the decoded leg by name
//!   (`typetree_absent`) — unless the caller names a
//!   sibling type-tree cache (`typetree_cache_dir`), in
//!   which case a tree-less object borrows the tree a
//!   sibling file of the same title carries under the
//!   same (class, type-hash) key, marked
//!   `typetree_source: sibling_cache` on the entry; a
//!   borrowed decode that does not consume the payload
//!   exactly refuses by name (`typetree_borrowed_inexact`).
//!   Any decode that does not consume the payload
//!   exactly refuses by name with the counts.
//!
//! The type-tree value decoder follows the reference
//! reader's semantics (UnityPy 1.25.2 `TypeTreeHelper`,
//! the estate's ground-truth reader for serialized
//! values): primitive widths by type name (char is one
//! byte), strings as length + bytes + align-after,
//! arrays via the `Array` child, and the align-after
//! rule from the 0x4000 meta flag on the node or its
//! Array child. Byte-carrying values (TypelessData,
//! byte arrays) are summarised as length + sha256 in
//! the JSON; the raw payload file beside it carries
//! the bytes themselves.
//!
//! Honesty contract: every object of the four classes
//! lands as a manifest entry — extracted, or
//! not_extracted with the refusal named. Outputs obey
//! the extraction confinement law (validated output
//! dir, atomic writes, the shared byte budget).

use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read as _, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{
    Confidence, Evidence, Finding, sha256_hex, subject_for_file_with_bound,
};
use fathom_core::limits::{
    ARCHIVE_TARGET_BYTES_MAX, UNITY_ARM_EXTRACT_BYTES_MAX, UNITY_BUNDLE_TARGET_BYTES_MAX,
    UNITY_PAYLOAD_OBJECTS_MAX,
};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};

use crate::texture_codec::{ImagePlacement, TextureLayout, parse_texture2d_object};
use crate::unity::{
    ClipRaw, ExtractState, GenericBindingRow, MediaCursor, MuscleClipRaw, SfSummary, TypeTreeData,
    bundle_all_nodes, bundle_node_rows, bundle_read_node_range, bundle_serialized_nodes_streaming,
    io_error, parse_animation_clip, parse_serialized_file_with_trees, parse_text_asset,
    payload_slice, safe_file_name, walk_mb_candidates, write_budgeted, write_extracted,
};

const CLASS_GAME_OBJECT: i64 = 1;
const CLASS_TRANSFORM: i64 = 4;
const CLASS_MATERIAL: i64 = 21;
const CLASS_MESH_RENDERER: i64 = 23;
const CLASS_TEXTURE_2D: i64 = 28;
const CLASS_MESH_FILTER: i64 = 33;
const CLASS_MESH: i64 = 43;
const CLASS_SHADER: i64 = 48;
const CLASS_TEXT_ASSET: i64 = 49;
const CLASS_ANIMATION_CLIP: i64 = 74;
const CLASS_MONO_BEHAVIOUR: i64 = 114;
const CLASS_SKINNED_MESH_RENDERER: i64 = 137;
const CLASS_SPRITE_RENDERER: i64 = 212;
const CLASS_SPRITE: i64 = 213;
const CLASS_RECT_TRANSFORM: i64 = 224;

/// SerializedFiles descended into per run (mirrors the
/// texture codec's TOOL_FILES_MAX).
const PAYLOAD_SOURCES_MAX: usize = 512;

/// The payload walk's retained-row window, validated by
/// name (exhibitionist follow-on rung, 2026-12-08): a
/// requested window of zero, or past
/// UNITY_PAYLOAD_OBJECTS_MAX, is refused by name rather
/// than silently clamped — the bound idiom of this
/// codebase (census rows past a bound are reported via a
/// truncation flag; a walk parameter that cannot be
/// honoured is a refusal, not a quiet downgrade).
fn checked_payload_row_window(requested: usize) -> Result<usize, String> {
    if requested == 0 || requested > UNITY_PAYLOAD_OBJECTS_MAX {
        return Err(format!(
            "payload row window {requested} is outside the named bound              UNITY_PAYLOAD_OBJECTS_MAX ({UNITY_PAYLOAD_OBJECTS_MAX})"
        ));
    }
    Ok(requested)
}

/// Emission rank of one payload class in the payload walk
/// (exhibitionist follow-on rung, 2026-12-08): the arm
/// classes (GameObject / Transform / RectTransform /
/// SkinnedMeshRenderer, and the FR-01 binding classes
/// MeshRenderer / MeshFilter / Material) emit first,
/// under their own byte
/// budget (UNITY_ARM_EXTRACT_BYTES_MAX); Mesh follows —
/// its skin sidecar is an arm document, written before
/// the OBJ under the arm budget; AnimationClip and
/// MonoBehaviour follow; Texture2D, the bulkiest leg per
/// byte of rig value, emits last under the shared
/// UNITY_EXTRACT_BYTES_MAX. The sort over this rank is
/// stable, so classes of equal rank keep file order.
fn payload_class_rank(class_id: i64) -> u8 {
    match class_id {
        CLASS_GAME_OBJECT
        | CLASS_MATERIAL
        | CLASS_MESH_FILTER
        | CLASS_MESH_RENDERER
        | CLASS_TRANSFORM
        | CLASS_RECT_TRANSFORM
        | CLASS_SKINNED_MESH_RENDERER => 0,
        CLASS_MESH => 1,
        CLASS_ANIMATION_CLIP | CLASS_MONO_BEHAVIOUR => 2,
        CLASS_TEXTURE_2D => 3,
        _ => 4,
    }
}

/// Whether one arm-class write of `len` bytes fits the
/// arm budget given `written` bytes already spent against
/// the named `max` bound.
fn arm_budget_admits(written: u64, max: u64, len: u64) -> bool {
    written.saturating_add(len) <= max
}

/// Write one arm-class document through the arm budget
/// (UNITY_ARM_EXTRACT_BYTES_MAX, separate from the shared
/// UNITY_EXTRACT_BYTES_MAX the texture/mesh/anim/MB legs
/// spend); Ok(None) means the arm budget refused it (the
/// caller records the skip by class), Err is an I/O
/// failure. Mirrors `write_budgeted`'s contract.
fn write_arm_budgeted(
    arm_written: &mut u64,
    dir: &Path,
    file_name: &str,
    bytes: &[u8],
) -> Result<Option<String>, FathomError> {
    write_arm_budgeted_with_max(
        arm_written,
        UNITY_ARM_EXTRACT_BYTES_MAX,
        dir,
        file_name,
        bytes,
    )
}

/// `write_arm_budgeted` against an explicit bound (the
/// test surface: a deliberately tiny bound must refuse an
/// arm write whole, spend nothing, and write no file).
fn write_arm_budgeted_with_max(
    arm_written: &mut u64,
    max: u64,
    dir: &Path,
    file_name: &str,
    bytes: &[u8],
) -> Result<Option<String>, FathomError> {
    if !arm_budget_admits(*arm_written, max, bytes.len() as u64) {
        return Ok(None);
    }
    let digest = write_extracted(dir, file_name, bytes)?;
    *arm_written += bytes.len() as u64;
    Ok(Some(digest))
}
/// Array element bound inside one decoded value.
const TREE_ARRAY_ELEMENTS_MAX: i32 = 1_000_000;
/// Type-tree decode recursion bound.
const TREE_DEPTH_MAX: usize = 64;
/// Total node visits bound inside one decoded value.
const TREE_VISITS_MAX: usize = 4_000_000;
/// Serialized string / byte-block bound inside one
/// decoded value.
const TREE_STRING_BYTES_MAX: i32 = 16 * 1024 * 1024;

// ---------------------------------------------------------------------
// Type-tree strings
// ---------------------------------------------------------------------

/// Unity's shared common-string table for type-tree
/// string offsets with the high bit set (offset minus
/// 0x80000000 indexes this table by byte offset). The
/// table is fixed data of the format, reproduced from
/// the reference reader's type package.
const COMMON_STRINGS: &[(u32, &str)] = &[
    (0, "AABB"),
    (5, "AnimationClip"),
    (19, "AnimationCurve"),
    (34, "AnimationState"),
    (49, "Array"),
    (55, "Base"),
    (60, "BitField"),
    (69, "bitset"),
    (76, "bool"),
    (81, "char"),
    (86, "ColorRGBA"),
    (96, "Component"),
    (106, "data"),
    (111, "deque"),
    (117, "double"),
    (124, "dynamic_array"),
    (138, "FastPropertyName"),
    (155, "first"),
    (161, "float"),
    (167, "Font"),
    (172, "GameObject"),
    (183, "Generic Mono"),
    (196, "GradientNEW"),
    (208, "GUID"),
    (213, "GUIStyle"),
    (222, "int"),
    (226, "list"),
    (231, "long long"),
    (241, "map"),
    (245, "Matrix4x4f"),
    (256, "MdFour"),
    (263, "MonoBehaviour"),
    (277, "MonoScript"),
    (288, "m_ByteSize"),
    (299, "m_Curve"),
    (307, "m_EditorClassIdentifier"),
    (331, "m_EditorHideFlags"),
    (349, "m_Enabled"),
    (359, "m_ExtensionPtr"),
    (374, "m_GameObject"),
    (387, "m_Index"),
    (395, "m_IsArray"),
    (405, "m_IsStatic"),
    (416, "m_MetaFlag"),
    (427, "m_Name"),
    (434, "m_ObjectHideFlags"),
    (452, "m_PrefabInternal"),
    (469, "m_PrefabParentObject"),
    (490, "m_Script"),
    (499, "m_StaticEditorFlags"),
    (519, "m_Type"),
    (526, "m_Version"),
    (536, "Object"),
    (543, "pair"),
    (548, "PPtr<Component>"),
    (564, "PPtr<GameObject>"),
    (581, "PPtr<Material>"),
    (596, "PPtr<MonoBehaviour>"),
    (616, "PPtr<MonoScript>"),
    (633, "PPtr<Object>"),
    (646, "PPtr<Prefab>"),
    (659, "PPtr<Sprite>"),
    (672, "PPtr<TextAsset>"),
    (688, "PPtr<Texture>"),
    (702, "PPtr<Texture2D>"),
    (718, "PPtr<Transform>"),
    (734, "Prefab"),
    (741, "Quaternionf"),
    (753, "Rectf"),
    (759, "RectInt"),
    (767, "RectOffset"),
    (778, "second"),
    (785, "set"),
    (789, "short"),
    (795, "size"),
    (800, "SInt16"),
    (807, "SInt32"),
    (814, "SInt64"),
    (821, "SInt8"),
    (827, "staticvector"),
    (840, "string"),
    (847, "TextAsset"),
    (857, "TextMesh"),
    (866, "Texture"),
    (874, "Texture2D"),
    (884, "Transform"),
    (894, "TypelessData"),
    (907, "UInt16"),
    (914, "UInt32"),
    (921, "UInt64"),
    (928, "UInt8"),
    (934, "unsigned int"),
    (947, "unsigned long long"),
    (966, "unsigned short"),
    (981, "vector"),
    (988, "Vector2f"),
    (997, "Vector3f"),
    (1006, "Vector4f"),
    (1015, "m_ScriptingClassIdentifier"),
    (1042, "Gradient"),
    (1051, "Type*"),
    (1057, "int2_storage"),
    (1070, "int3_storage"),
    (1083, "BoundsInt"),
    (1093, "m_CorrespondingSourceObject"),
    (1121, "m_PrefabInstance"),
    (1138, "m_PrefabAsset"),
    (1152, "FileSize"),
    (1161, "Hash128"),
    (1169, "RenderingLayerMask"),
    (1188, "fixed_array"),
    (1200, "EntityId"),
];

/// Resolve one type-tree string offset: the high bit
/// selects the common-string table, anything else
/// indexes the tree's own NUL-terminated string buffer.
fn tree_string(data: &TypeTreeData, offset: u32) -> Option<String> {
    if offset & 0x8000_0000 != 0 {
        let key = offset & 0x7FFF_FFFF;
        return COMMON_STRINGS
            .iter()
            .find(|(at, _)| *at == key)
            .map(|(_, text)| (*text).to_string());
    }
    let start = offset as usize;
    let slice = data.buffer.get(start..)?;
    let end = slice.iter().position(|byte| *byte == 0)?;
    Some(String::from_utf8_lossy(&slice[..end]).into_owned())
}

// ---------------------------------------------------------------------
// Type-tree build + generic value decode
// ---------------------------------------------------------------------

/// A byte cursor for typetree value decoding. Unlike
/// the media rung's cursor, string and array reads do
/// NOT align before the length prefix: the reference
/// reader does not, and typetree streams rely on it
/// (a string field can follow a bool at an unaligned
/// offset). Alignment happens after a value, per the
/// node's align meta flag.
struct TtCursor<'a> {
    bytes: &'a [u8],
    little: bool,
    position: usize,
}

impl<'a> TtCursor<'a> {
    fn new(bytes: &'a [u8], little: bool) -> Self {
        TtCursor {
            bytes,
            little,
            position: 0,
        }
    }

    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.position.checked_add(count)?;
        let slice = self.bytes.get(self.position..end)?;
        self.position = end;
        Some(slice)
    }

    fn align(&mut self) {
        self.position = self.position.div_ceil(4) * 4;
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u16(&mut self) -> Option<u16> {
        let raw = self.take(2)?;
        Some(if self.little {
            u16::from_le_bytes(raw.try_into().ok()?)
        } else {
            u16::from_be_bytes(raw.try_into().ok()?)
        })
    }

    fn i32(&mut self) -> Option<i32> {
        let raw = self.take(4)?;
        Some(if self.little {
            i32::from_le_bytes(raw.try_into().ok()?)
        } else {
            i32::from_be_bytes(raw.try_into().ok()?)
        })
    }

    fn u32(&mut self) -> Option<u32> {
        Some(self.i32()? as u32)
    }

    fn i64(&mut self) -> Option<i64> {
        let raw = self.take(8)?;
        Some(if self.little {
            i64::from_le_bytes(raw.try_into().ok()?)
        } else {
            i64::from_be_bytes(raw.try_into().ok()?)
        })
    }

    fn u64(&mut self) -> Option<u64> {
        Some(self.i64()? as u64)
    }

    fn f32(&mut self) -> Option<f32> {
        Some(f32::from_bits(self.u32()?))
    }

    fn f64(&mut self) -> Option<f64> {
        Some(f64::from_bits(self.u64()?))
    }

    /// The raw bytes of one serialized string value:
    /// i32 length + bytes, then align. No align before
    /// the length (see the cursor's note). The decoder
    /// reads string fields through this, never through
    /// a lossy text decode (HM-T4: a payload that is not
    /// provably text is never written through a
    /// UTF-8-replacement decode).
    fn string_bytes(&mut self) -> Option<Vec<u8>> {
        let length = self.i32()?;
        if !(0..=TREE_STRING_BYTES_MAX).contains(&length) {
            return None;
        }
        let bytes = self.take(length as usize)?.to_vec();
        self.align();
        Some(bytes)
    }
}

/// A type tree rebuilt from the flat node table: nodes
/// keep their table order; `children` indexes into the
/// same vector.
#[derive(Clone)]
pub(crate) struct TtTree {
    nodes: Vec<TtNode>,
}

#[derive(Clone)]
struct TtNode {
    type_name: String,
    name: String,
    meta_flags: i32,
    children: Vec<usize>,
}

/// Build the node hierarchy from the flat depth-first
/// table (levels are relative depths; the root is the
/// level-0 node). A table whose levels do not form one
/// rooted tree is a named refusal.
pub(crate) fn build_tree(data: &TypeTreeData) -> Result<TtTree, String> {
    if data.nodes.is_empty() {
        return Err("type tree carries no nodes".to_string());
    }
    let mut nodes: Vec<TtNode> = Vec::with_capacity(data.nodes.len());
    for raw in &data.nodes {
        nodes.push(TtNode {
            type_name: tree_string(data, raw.type_offset).ok_or_else(|| {
                format!("type string offset {} does not resolve", raw.type_offset)
            })?,
            name: tree_string(data, raw.name_offset).ok_or_else(|| {
                format!("name string offset {} does not resolve", raw.name_offset)
            })?,
            meta_flags: raw.meta_flags,
            children: Vec::new(),
        });
    }
    let levels: Vec<usize> = data.nodes.iter().map(|raw| raw.level as usize).collect();
    link_tree_nodes(&mut nodes, &levels)?;
    Ok(TtTree { nodes })
}

fn align_flagged(flags: i32) -> bool {
    flags & 0x4000 != 0
}

/// Decode one object's payload through its type tree
/// to a JSON document. The decode must consume the
/// payload exactly; any structural surprise is a named
/// refusal (the caller records it; the raw bytes still
/// land).
/// The file's referenced-type table as the decoder
/// consumes it: (class, namespace, assembly) -> the
/// referenced type's built tree, or the reason its tree
/// could not be built. A target absent from the map is
/// absent from the file's table — both refuse by name.
pub(crate) type RefTreeMap =
    std::collections::HashMap<(String, String, String), Result<TtTree, String>>;

pub(crate) fn decode_typetree_value(
    tree: &TtTree,
    payload: &[u8],
    little: bool,
    refs: &RefTreeMap,
) -> Result<Value, String> {
    let mut cursor = TtCursor::new(payload, little);
    let mut visits = 0_usize;
    let mut registry_seen = false;
    let value = decode_node(
        tree,
        0,
        &mut cursor,
        0,
        &mut visits,
        refs,
        &mut registry_seen,
    )?;
    if cursor.position != payload.len() {
        return Err(format!(
            "type-tree decode consumed {} of {} payload bytes",
            cursor.position,
            payload.len()
        ));
    }
    Ok(value)
}

/// Decode only the named top-level field of one object's
/// payload through its type tree, walking the root's
/// children in order and stopping at the named field —
/// the name-resolution route for census rungs that need
/// an object's `m_Name` without materialising its whole
/// value (an AnimationClip's value is its curves). A
/// field the tree does not carry is `Ok(None)`; a payload
/// that ends before the field, or a child that does not
/// decode, is a named refusal.
pub(crate) fn decode_typetree_field(
    tree: &TtTree,
    payload: &[u8],
    little: bool,
    refs: &RefTreeMap,
    field: &str,
) -> Result<Option<Value>, String> {
    let mut cursor = TtCursor::new(payload, little);
    let mut visits = 0_usize;
    let mut registry_seen = false;
    let children = tree
        .nodes
        .first()
        .map(|root| root.children.clone())
        .unwrap_or_default();
    for child_index in children {
        let is_target = tree.nodes[child_index].name == field;
        let value = decode_node(
            tree,
            child_index,
            &mut cursor,
            1,
            &mut visits,
            refs,
            &mut registry_seen,
        )?;
        if is_target {
            return Ok(Some(value));
        }
    }
    Ok(None)
}

fn decode_node(
    tree: &TtTree,
    index: usize,
    cursor: &mut TtCursor,
    depth: usize,
    visits: &mut usize,
    refs: &RefTreeMap,
    registry_seen: &mut bool,
) -> Result<Value, String> {
    *visits += 1;
    if *visits > TREE_VISITS_MAX {
        return Err("type-tree decode exceeds the node-visit bound".to_string());
    }
    if depth > TREE_DEPTH_MAX {
        return Err("type-tree decode exceeds the depth bound".to_string());
    }
    let node = &tree.nodes[index];
    let value = decode_node_value(tree, node, cursor, depth, visits, refs, registry_seen)?;
    if align_flagged(node.meta_flags) {
        cursor.align();
    }
    Ok(value)
}

fn decode_node_value(
    tree: &TtTree,
    node: &TtNode,
    cursor: &mut TtCursor,
    depth: usize,
    visits: &mut usize,
    refs: &RefTreeMap,
    registry_seen: &mut bool,
) -> Result<Value, String> {
    let fail = |what: &str| format!("type-tree decode ran out of payload at {what}");
    match node.type_name.as_str() {
        "bool" => {
            let v = cursor.u8().ok_or_else(|| fail("bool"))?;
            Ok(json!(v != 0))
        }
        "SInt8" => {
            let v = cursor.u8().ok_or_else(|| fail("SInt8"))?;
            Ok(json!(i64::from(v as i8)))
        }
        "UInt8" | "char" => {
            let v = cursor.u8().ok_or_else(|| fail("UInt8"))?;
            Ok(json!(v))
        }
        "SInt16" | "short" => {
            let v = cursor.u16().ok_or_else(|| fail("SInt16"))?;
            Ok(json!(i64::from(v as i16)))
        }
        "UInt16" | "unsigned short" => {
            let v = cursor.u16().ok_or_else(|| fail("UInt16"))?;
            Ok(json!(v))
        }
        "SInt32" | "int" => {
            let v = cursor.i32().ok_or_else(|| fail("SInt32"))?;
            Ok(json!(v))
        }
        "UInt32" | "unsigned int" | "Type*" => {
            let v = cursor.u32().ok_or_else(|| fail("UInt32"))?;
            Ok(json!(v))
        }
        "SInt64" | "long long" => {
            let v = cursor.i64().ok_or_else(|| fail("SInt64"))?;
            Ok(json!(v))
        }
        "UInt64" | "unsigned long long" | "FileSize" => {
            let v = cursor.u64().ok_or_else(|| fail("UInt64"))?;
            Ok(json!(v))
        }
        "float" => {
            let v = cursor.f32().ok_or_else(|| fail("float"))?;
            Ok(json!(f64::from(v)))
        }
        "double" => {
            let v = cursor.f64().ok_or_else(|| fail("double"))?;
            Ok(json!(v))
        }
        "string" => {
            // HM-T4: a string field whose bytes are not
            // valid UTF-8 (a binary m_Script is the proven
            // case) is never lossy-decoded into the
            // document. It lands as a byte summary in the
            // TypelessData shape — length + SHA-256 of the
            // exact bytes — so the document identifies the
            // payload without corrupting it; the verbatim
            // bytes themselves are the extraction rungs'
            // surface.
            let bytes = cursor.string_bytes().ok_or_else(|| fail("string"))?;
            match String::from_utf8(bytes) {
                Ok(text) => Ok(json!(text)),
                Err(error) => {
                    let raw = error.into_bytes();
                    Ok(json!({
                        "byte_len": raw.len(),
                        "bytes_sha256": sha256_hex(&raw),
                        "kind": "binary_string",
                    }))
                }
            }
        }
        "TypelessData" => {
            let bytes = read_byte_block(cursor)?;
            Ok(byte_summary(&bytes))
        }
        "ReferencedObject" => {
            decode_referenced_object(tree, node, cursor, depth, visits, refs, registry_seen)
        }
        _ => {
            // Array field: the first child is the Array
            // node (size + data children).
            if let Some(array_index) = node.children.first().copied()
                && tree.nodes[array_index].type_name == "Array"
            {
                return decode_array(
                    tree,
                    node,
                    array_index,
                    cursor,
                    depth,
                    visits,
                    refs,
                    registry_seen,
                );
            }
            if node.type_name == "pair" {
                if node.children.len() != 2 {
                    return Err("pair node does not carry two children".to_string());
                }
                let first = decode_node(
                    tree,
                    node.children[0],
                    cursor,
                    depth + 1,
                    visits,
                    refs,
                    registry_seen,
                )?;
                let second = decode_node(
                    tree,
                    node.children[1],
                    cursor,
                    depth + 1,
                    visits,
                    refs,
                    registry_seen,
                )?;
                return Ok(json!([first, second]));
            }
            // Class: children in tree order. A
            // ManagedReferencesRegistry node lands here
            // too: it is class-shaped (a version word and
            // the referenced-object vector), and its
            // ReferencedObject children take the special
            // case above. Only the FIRST registry in one
            // object graph carries data — the registry is
            // written once, at the root; the registry
            // nodes nested classes declare are structural
            // placeholders with no bytes in the stream
            // (the reference reader's has_registry rule,
            // measured on the Kotama dialogue-trigger
            // population). A later registry is skipped
            // whole: no bytes consumed, no key emitted.
            let mut object = Map::new();
            for child_index in &node.children {
                let child = &tree.nodes[*child_index];
                if child.type_name == "ManagedReferencesRegistry" {
                    if *registry_seen {
                        continue;
                    }
                    *registry_seen = true;
                }
                let child_value = decode_node(
                    tree,
                    *child_index,
                    cursor,
                    depth + 1,
                    visits,
                    refs,
                    registry_seen,
                )?;
                object.insert(child.name.clone(), child_value);
            }
            Ok(Value::Object(object))
        }
    }
}

/// Decode one `ReferencedObject` value (a managed
/// reference, `[SerializeReference]`): the inline `rid`
/// and the `type` identity (class / namespace /
/// assembly strings) decode as ordinary children; the
/// `data` child is a placeholder whose layout is the
/// referenced type's own tree, resolved through the
/// file's referenced-type table. An empty class string
/// is a null reference — no data bytes follow, and the
/// value is JSON null. A target the table does not
/// carry, or whose tree could not be built, refuses by
/// name; the caller's exact-consumption gate still
/// decides the object as a whole.
fn decode_referenced_object(
    tree: &TtTree,
    node: &TtNode,
    cursor: &mut TtCursor,
    depth: usize,
    visits: &mut usize,
    refs: &RefTreeMap,
    registry_seen: &mut bool,
) -> Result<Value, String> {
    let mut object = Map::new();
    let mut type_key: Option<(String, String, String)> = None;
    for child_index in &node.children {
        let child = &tree.nodes[*child_index];
        if child.type_name == "ReferencedObjectData" {
            let Some(key) = &type_key else {
                return Err("referenced object data precedes its type identity".to_string());
            };
            if key.0.is_empty() {
                object.insert(child.name.clone(), Value::Null);
                continue;
            }
            let Some(target) = refs.get(key) else {
                return Err(format!(
                    "managed reference target {} (namespace {}, assembly {}) is not in the file's referenced-type table",
                    key.0, key.1, key.2
                ));
            };
            let target = target
                .as_ref()
                .map_err(|error| format!("managed reference target {}: {error}", key.0))?;
            let value = decode_node(target, 0, cursor, depth + 1, visits, refs, registry_seen)?;
            object.insert(child.name.clone(), value);
        } else {
            let value = decode_node(
                tree,
                *child_index,
                cursor,
                depth + 1,
                visits,
                refs,
                registry_seen,
            )?;
            if child.type_name == "ReferencedManagedType" {
                let field = |name: &str| {
                    value
                        .get(name)
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string()
                };
                type_key = Some((field("class"), field("ns"), field("asm")));
            }
            object.insert(child.name.clone(), value);
        }
    }
    Ok(Value::Object(object))
}

/// Read one length-prefixed byte block (i32 count +
/// bytes) under the string bound. No alignment here:
/// the owning node's align flag (applied by the
/// caller) covers the padding after the block.
fn read_byte_block(cursor: &mut TtCursor) -> Result<Vec<u8>, String> {
    let length = cursor
        .i32()
        .ok_or("type-tree decode ran out of payload at byte block length")?;
    if !(0..=TREE_STRING_BYTES_MAX).contains(&length) {
        return Err(format!(
            "byte block declares {length} bytes, outside the bound"
        ));
    }
    let bytes = cursor
        .take(length as usize)
        .ok_or("type-tree decode ran out of payload at byte block data")?
        .to_vec();
    Ok(bytes)
}

/// The JSON summary a byte-carrying value gets: the
/// bytes themselves ride in the raw payload file.
fn byte_summary(bytes: &[u8]) -> Value {
    json!({
        "byte_len": bytes.len(),
        "bytes_sha256": sha256_hex(bytes),
        "kind": "bytes",
    })
}

#[allow(clippy::too_many_arguments)]
fn decode_array(
    tree: &TtTree,
    node: &TtNode,
    array_index: usize,
    cursor: &mut TtCursor,
    depth: usize,
    visits: &mut usize,
    refs: &RefTreeMap,
    registry_seen: &mut bool,
) -> Result<Value, String> {
    let array_node = &tree.nodes[array_index];
    if array_node.children.len() != 2 {
        return Err("array node does not carry size + data children".to_string());
    }
    let elem_index = array_node.children[1];
    let elem = &tree.nodes[elem_index];
    let count = cursor
        .i32()
        .ok_or("type-tree decode ran out of payload at array size")?;
    if !(0..=TREE_ARRAY_ELEMENTS_MAX).contains(&count) {
        return Err(format!(
            "array at {} declares {count} elements, outside the bound",
            node.name
        ));
    }
    let count = count as usize;
    // Byte-carrying element types ride as one block:
    // packed bytes, summarised like TypelessData.
    if matches!(elem.type_name.as_str(), "UInt8" | "SInt8" | "char") {
        let bytes = cursor
            .take(count)
            .ok_or("type-tree decode ran out of payload at byte array data")?
            .to_vec();
        if align_flagged(array_node.meta_flags) || align_flagged(elem.meta_flags) {
            cursor.align();
        }
        return Ok(byte_summary(&bytes));
    }
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        values.push(decode_node(
            tree,
            elem_index,
            cursor,
            depth + 1,
            visits,
            refs,
            registry_seen,
        )?);
    }
    if align_flagged(array_node.meta_flags) {
        cursor.align();
    }
    Ok(Value::Array(values))
}

// ---------------------------------------------------------------------
// PNG encode (deterministic, minimal)
// ---------------------------------------------------------------------

const fn build_crc_table() -> [u32; 256] {
    let mut table = [0_u32; 256];
    let mut i = 0_usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

const CRC_TABLE: [u32; 256] = build_crc_table();

fn crc32(bytes: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFF_u32;
    for byte in bytes {
        c = CRC_TABLE[((c ^ u32::from(*byte)) & 0xFF) as usize] ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_input = Vec::with_capacity(4 + data.len());
    crc_input.extend_from_slice(kind);
    crc_input.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
}

/// Encode one RGBA8 image as a deterministic PNG
/// (filter-none rows, one zlib stream). The pixel rows
/// are written in decode order; orientation against
/// the differential oracle is recorded in the rung's
/// record, not corrected here.
fn png_encode_rgba(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, String> {
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or("png dimensions overflow")?;
    if rgba.len() != expected {
        return Err(format!(
            "png encode got {} bytes for a {width}x{height} RGBA image ({expected} expected)",
            rgba.len()
        ));
    }
    let row_bytes = width as usize * 4;
    let mut raw = Vec::with_capacity((row_bytes + 1) * height as usize);
    for row in rgba.chunks_exact(row_bytes) {
        raw.push(0_u8);
        raw.extend_from_slice(row);
    }
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut encoder, &raw)
        .map_err(|error| format!("png deflate failed: {error}"))?;
    let idat = encoder
        .finish()
        .map_err(|error| format!("png deflate finish failed: {error}"))?;
    let mut out = Vec::with_capacity(idat.len() + 64);
    out.extend_from_slice(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA, deflate, no interlace
    png_chunk(&mut out, b"IHDR", &ihdr);
    png_chunk(&mut out, b"IDAT", &idat);
    png_chunk(&mut out, b"IEND", &[]);
    Ok(out)
}

// ---------------------------------------------------------------------
// Mesh (43): pinned layout parse + OBJ emit
// ---------------------------------------------------------------------

/// Element bound for mesh array fields (submeshes,
/// channels, shapes): generous, and every element is
/// fixed-size or length-checked against the payload.
const MESH_ELEMENTS_MAX: i32 = 1_000_000;

#[derive(Clone, Debug)]
struct SubMeshRow {
    first_byte: u32,
    index_count: u32,
    topology: i32,
    base_vertex: u32,
    first_vertex: u32,
    vertex_count: u32,
}

/// One PackedBitVector from a CompressedMesh section:
/// the float variant carries a range + start the values
/// dequantise against; both variants carry a bit-packed
/// data block at `bit_size` bits per item.
#[derive(Clone, Debug)]
struct PackedBitVector {
    num_items: u32,
    range: f32,
    start: f32,
    data: Vec<u8>,
    bit_size: u8,
}

/// The ten PackedBitVectors of `m_CompressedMesh`, in
/// serialized order.
#[derive(Clone, Debug)]
struct CompressedMeshData {
    vertices: PackedBitVector,
    uv: PackedBitVector,
    normals: PackedBitVector,
    tangents: PackedBitVector,
    weights: PackedBitVector,
    normal_signs: PackedBitVector,
    tangent_signs: PackedBitVector,
    float_colors: PackedBitVector,
    bone_indices: PackedBitVector,
    triangles: PackedBitVector,
    uv_info: u32,
}

/// One blend-shape vertex delta (m_Shapes.vertices):
/// delta position / normal / tangent plus the index of
/// the base vertex it deforms.
#[derive(Clone, Debug)]
struct BlendVertex {
    delta_position: [f32; 3],
    delta_normal: [f32; 3],
    delta_tangent: [f32; 3],
    index: u32,
}

/// One blend-shape frame span (m_Shapes.shapes).
#[derive(Clone, Debug)]
struct BlendShapeSpan {
    first_vertex: u32,
    vertex_count: u32,
    has_normals: bool,
    has_tangents: bool,
}

/// One named blend-shape channel (m_Shapes.channels):
/// the channel name is the face vocabulary of record.
#[derive(Clone, Debug)]
struct BlendChannel {
    name: String,
    name_hash: u32,
    frame_index: i32,
    frame_count: i32,
}

/// The blend-shape values of one mesh, captured as
/// values by the arm (names, frame spans, per-vertex
/// deltas, full-frame weights).
#[derive(Clone, Debug, Default)]
struct BlendData {
    vertices: Vec<BlendVertex>,
    shapes: Vec<BlendShapeSpan>,
    channels: Vec<BlendChannel>,
    full_weights: Vec<f32>,
}

#[derive(Clone, Debug)]
struct MeshData {
    name: String,
    submeshes: Vec<SubMeshRow>,
    vertex_count: u32,
    channels: Vec<[u8; 4]>, // stream, offset, format, dimension
    index_format: i32,
    index_buffer: Vec<u8>,
    vertex_data: Vec<u8>,
    stream: Option<(String, u64, u32)>, // path, offset, size
    local_aabb_center: [f32; 3],
    local_aabb_extent: [f32; 3],
    mesh_compression: u8,
    blend_shape_channels: usize,
    blend: BlendData,
    bind_pose_count: usize,
    bind_poses: Vec<[f32; 16]>,
    bone_name_hashes: Vec<u32>,
    root_bone_name_hash: u32,
    compressed: Option<CompressedMeshData>,
}

/// Read one PackedBitVector (compressed-mesh section):
/// item count, the float variant's range + start, the
/// data byte array, the bit size byte, align.
fn read_packed_bit_vector(
    cursor: &mut MediaCursor,
    float_variant: bool,
) -> Option<PackedBitVector> {
    let num_items = cursor.u32()?;
    let (range, start) = if float_variant {
        (cursor.f32()?, cursor.f32()?)
    } else {
        (0.0, 0.0)
    };
    let data = cursor.byte_array()?.to_vec();
    let bit_size = cursor.u8()?;
    cursor.align();
    Some(PackedBitVector {
        num_items,
        range,
        start,
        data,
        bit_size,
    })
}

/// Unpack `count` integers of `bit_size` bits each from
/// a packed data block, starting at item `start`
/// (the reference reader's bit order: little-endian bit
/// stream, each item's bits accumulated low-first).
/// A bit size above 32 or a block too short for the
/// requested items is a named refusal.
fn unpack_packed_ints(
    vector: &PackedBitVector,
    start: usize,
    count: usize,
) -> Result<Vec<u32>, String> {
    if vector.bit_size > 32 {
        return Err(format!(
            "packed bit vector bit size {} exceeds 32",
            vector.bit_size
        ));
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    if vector.bit_size == 0 {
        return Ok(vec![0; count]);
    }
    let bit_size = vector.bit_size as usize;
    let mut out = Vec::with_capacity(count);
    let mut index_pos = (bit_size * start) / 8;
    let mut bit_pos = (bit_size * start) % 8;
    let mask = if bit_size == 32 {
        u32::MAX
    } else {
        (1_u32 << bit_size) - 1
    };
    for _ in 0..count {
        let mut bits = 0_usize;
        let mut value = 0_u32;
        while bits < bit_size {
            let byte = *vector.data.get(index_pos).ok_or_else(|| {
                "packed bit vector data ends inside the requested items".to_string()
            })?;
            value |= (u32::from(byte) >> bit_pos) << bits;
            let take = (bit_size - bits).min(8 - bit_pos);
            bit_pos += take;
            bits += take;
            if bit_pos == 8 {
                index_pos += 1;
                bit_pos = 0;
            }
        }
        out.push(value & mask);
    }
    Ok(out)
}

/// Unpack a float PackedBitVector: each item is
/// `start + packed * (range / (2^bit_size - 1))`; a
/// zero bit size yields the constant `start`.
fn unpack_packed_floats(
    vector: &PackedBitVector,
    start: usize,
    count: usize,
) -> Result<Vec<f32>, String> {
    if vector.bit_size == 0 {
        return Ok(vec![vector.start; count]);
    }
    let ints = unpack_packed_ints(vector, start, count)?;
    // The reference reader dequantises in double
    // precision and casts the result to f32 ("cast up
    // to double to prevent loss of precision"); f32
    // arithmetic here lands one ulp off on a large
    // share of values (measured against the CF-3
    // ground-truth fixture, 2026-12-07).
    let scale = f64::from(vector.range) / ((1_u64 << vector.bit_size) - 1) as f64;
    Ok(ints
        .iter()
        .map(|value| (f64::from(*value) * scale + f64::from(vector.start)) as f32)
        .collect())
}

/// Parse the mesh tail variants after m_MeshUsageFlags
/// from `saved` position: optional cooking options,
/// the two baked-collision byte arrays, the metrics
/// pair, the stream-data locator, and (Unity 6000)
/// the LOD info block. Returns the stream locator.
fn parse_mesh_tail(
    bytes: &[u8],
    little: bool,
    saved: usize,
    cooking: bool,
    stream_u64: bool,
    lod: bool,
) -> Option<Option<(String, u64, u32)>> {
    let mut cursor = MediaCursor {
        bytes,
        little,
        position: saved,
    };
    if cooking {
        cursor.i32()?;
    }
    let _convex = cursor.byte_array()?;
    let _triangle = cursor.byte_array()?;
    cursor.f32()?;
    cursor.f32()?;
    let offset = if stream_u64 {
        cursor.u64()?
    } else {
        u64::from(cursor.u32()?)
    };
    let size = cursor.u32()?;
    let path = cursor.string()?;
    if lod {
        // MeshLodInfo (Unity 6000, type-tree verified on
        // 6000.3 payloads): LodSelectionCurve (lodSlope,
        // lodBias), then m_NumLevels, then the
        // m_SubMeshes array — one entry per submesh, each
        // carrying its own m_Levels array of
        // (m_IndexStart, m_IndexCount) ranges. The
        // pre-cure reader conflated m_NumLevels with the
        // submesh count and the submesh count with the
        // per-submesh level count, under-consuming
        // 4 bytes per submesh (20 on a 5-submesh mesh),
        // so no variant closed on multi-submesh payloads.
        cursor.f32()?; // lodSlope
        cursor.f32()?; // lodBias
        let _num_levels = cursor.count(MESH_ELEMENTS_MAX)?;
        let lod_submeshes = cursor.count(MESH_ELEMENTS_MAX)?;
        for _ in 0..lod_submeshes {
            let ranges = cursor.count(MESH_ELEMENTS_MAX)?;
            for _ in 0..ranges {
                cursor.u32()?; // m_IndexStart
                cursor.u32()?; // m_IndexCount
            }
        }
    }
    if !cursor.at_end() {
        return None;
    }
    Some(if path.is_empty() && size == 0 {
        None
    } else {
        Some((path, offset, size))
    })
}

/// Parse a Mesh payload under the pinned layout
/// (type-tree verified 2019.4 → 6000.6; the tail is
/// raced over its era variants and must close exactly).
/// `unity_version` is the file's version string, used
/// only to order the tail race.
fn parse_mesh(
    payload: &[u8],
    little: bool,
    unity_version: Option<&str>,
) -> Result<MeshData, String> {
    let fail = |what: &str| format!("mesh parse ran out of payload at {what}");
    let mut cursor = MediaCursor::new(payload, little);
    let name = cursor.string().ok_or_else(|| fail("m_Name"))?;
    let submesh_count = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("m_SubMeshes count"))?;
    let mut submeshes = Vec::with_capacity(submesh_count);
    for _ in 0..submesh_count {
        let first_byte = cursor.u32().ok_or_else(|| fail("submesh firstByte"))?;
        let index_count = cursor.u32().ok_or_else(|| fail("submesh indexCount"))?;
        let topology = cursor.i32().ok_or_else(|| fail("submesh topology"))?;
        let base_vertex = cursor.u32().ok_or_else(|| fail("submesh baseVertex"))?;
        let first_vertex = cursor.u32().ok_or_else(|| fail("submesh firstVertex"))?;
        let vertex_count = cursor.u32().ok_or_else(|| fail("submesh vertexCount"))?;
        cursor.take(24).ok_or_else(|| fail("submesh localAABB"))?;
        submeshes.push(SubMeshRow {
            first_byte,
            index_count,
            topology,
            base_vertex,
            first_vertex,
            vertex_count,
        });
    }
    // m_Shapes. The arm captures the blend-shape values
    // (delta vertices, frame spans, channel NAMES, full
    // weights) where the pre-arm rung skipped them: the
    // channel names are the 3D face vocabulary and the
    // deltas are the per-channel deformation table.
    let shape_vertices = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("blend shape vertices count"))?;
    let mut blend_vertices = Vec::with_capacity(shape_vertices);
    for _ in 0..shape_vertices {
        let mut delta_position = [0.0_f32; 3];
        for slot in &mut delta_position {
            *slot = cursor
                .f32()
                .ok_or_else(|| fail("blend shape vertex position"))?;
        }
        let mut delta_normal = [0.0_f32; 3];
        for slot in &mut delta_normal {
            *slot = cursor
                .f32()
                .ok_or_else(|| fail("blend shape vertex normal"))?;
        }
        let mut delta_tangent = [0.0_f32; 3];
        for slot in &mut delta_tangent {
            *slot = cursor
                .f32()
                .ok_or_else(|| fail("blend shape vertex tangent"))?;
        }
        let index = cursor
            .u32()
            .ok_or_else(|| fail("blend shape vertex index"))?;
        blend_vertices.push(BlendVertex {
            delta_position,
            delta_normal,
            delta_tangent,
            index,
        });
    }
    let shape_count = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("blend shapes count"))?;
    let mut blend_shapes = Vec::with_capacity(shape_count);
    for _ in 0..shape_count {
        let first_vertex = cursor
            .u32()
            .ok_or_else(|| fail("blend shape firstVertex"))?;
        let vertex_count = cursor
            .u32()
            .ok_or_else(|| fail("blend shape vertexCount"))?;
        let has_normals = cursor
            .boolean()
            .ok_or_else(|| fail("blend shape hasNormals"))?;
        let has_tangents = cursor
            .boolean()
            .ok_or_else(|| fail("blend shape hasTangents"))?;
        cursor.align(); // per-element align (hasTangents meta)
        blend_shapes.push(BlendShapeSpan {
            first_vertex,
            vertex_count,
            has_normals,
            has_tangents,
        });
    }
    let channel_count = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("blend shape channels count"))?;
    let mut blend_channels = Vec::with_capacity(channel_count);
    for _ in 0..channel_count {
        let name = cursor.string().ok_or_else(|| fail("blend channel name"))?;
        let name_hash = cursor.u32().ok_or_else(|| fail("blend channel nameHash"))?;
        let frame_index = cursor
            .i32()
            .ok_or_else(|| fail("blend channel frameIndex"))?;
        let frame_count = cursor
            .i32()
            .ok_or_else(|| fail("blend channel frameCount"))?;
        blend_channels.push(BlendChannel {
            name,
            name_hash,
            frame_index,
            frame_count,
        });
    }
    let full_weights_count = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("blend fullWeights count"))?;
    let mut blend_full_weights = Vec::with_capacity(full_weights_count);
    for _ in 0..full_weights_count {
        blend_full_weights.push(cursor.f32().ok_or_else(|| fail("blend fullWeights"))?);
    }
    let blend = BlendData {
        vertices: blend_vertices,
        shapes: blend_shapes,
        channels: blend_channels,
        full_weights: blend_full_weights,
    };
    // m_BindPose / bone facts. The arm captures the
    // bind-pose matrices as VALUES (16 f32 each, the
    // serialized Matrix4x4 order), where the pre-arm
    // rung recorded only the count.
    let bind_pose_count = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("m_BindPose count"))?;
    let mut bind_poses = Vec::with_capacity(bind_pose_count);
    for _ in 0..bind_pose_count {
        let mut matrix = [0.0_f32; 16];
        for slot in &mut matrix {
            *slot = cursor.f32().ok_or_else(|| fail("m_BindPose"))?;
        }
        bind_poses.push(matrix);
    }
    let bone_hashes = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("m_BoneNameHashes count"))?;
    let mut bone_name_hashes = Vec::with_capacity(bone_hashes);
    for _ in 0..bone_hashes {
        bone_name_hashes.push(cursor.u32().ok_or_else(|| fail("m_BoneNameHashes"))?);
    }
    let root_bone_name_hash = cursor.u32().ok_or_else(|| fail("m_RootBoneNameHash"))?;
    let bones_aabb = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("m_BonesAABB count"))?;
    cursor
        .take(bones_aabb.checked_mul(24).ok_or("bones aabb overflow")?)
        .ok_or_else(|| fail("m_BonesAABB"))?;
    let variable_weights = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("variable bone weights count"))?;
    cursor
        .take(
            variable_weights
                .checked_mul(4)
                .ok_or("variable weights overflow")?,
        )
        .ok_or_else(|| fail("variable bone weights"))?;
    let mesh_compression = cursor.u8().ok_or_else(|| fail("m_MeshCompression"))?;
    cursor.boolean().ok_or_else(|| fail("m_IsReadable"))?;
    cursor.boolean().ok_or_else(|| fail("m_KeepVertices"))?;
    cursor.boolean().ok_or_else(|| fail("m_KeepIndices"))?;
    cursor.align(); // m_KeepIndices carries the align meta
    let index_format = cursor.i32().ok_or_else(|| fail("m_IndexFormat"))?;
    let index_buffer = cursor
        .byte_array()
        .ok_or_else(|| fail("m_IndexBuffer"))?
        .to_vec();
    // m_VertexData.
    let vertex_count = cursor.u32().ok_or_else(|| fail("m_VertexCount"))?;
    let channel_rows = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("m_Channels count"))?;
    let mut channels = Vec::with_capacity(channel_rows);
    for _ in 0..channel_rows {
        let row = cursor.take(4).ok_or_else(|| fail("channel row"))?;
        channels.push([row[0], row[1], row[2], row[3]]);
    }
    let vertex_data = cursor
        .byte_array()
        .ok_or_else(|| fail("m_DataSize"))?
        .to_vec();
    // m_CompressedMesh: ten packed bit vectors in tree
    // order (float, float, float, float, int, int, int,
    // float, int, int), then m_UVInfo. The arm captures
    // them as values; the pre-arm rung skipped them.
    let mut packed = Vec::with_capacity(10);
    for float_variant in [
        true, true, true, true, false, false, false, true, false, false,
    ] {
        packed.push(
            read_packed_bit_vector(&mut cursor, float_variant)
                .ok_or_else(|| fail("m_CompressedMesh"))?,
        );
    }
    let uv_info = cursor.u32().ok_or_else(|| fail("m_UVInfo"))?;
    let mut packed_iter = packed.into_iter();
    let compressed = CompressedMeshData {
        vertices: packed_iter.next().unwrap(),
        uv: packed_iter.next().unwrap(),
        normals: packed_iter.next().unwrap(),
        tangents: packed_iter.next().unwrap(),
        weights: packed_iter.next().unwrap(),
        normal_signs: packed_iter.next().unwrap(),
        tangent_signs: packed_iter.next().unwrap(),
        float_colors: packed_iter.next().unwrap(),
        bone_indices: packed_iter.next().unwrap(),
        triangles: packed_iter.next().unwrap(),
        uv_info,
    };
    let mut local_aabb_center = [0.0_f32; 3];
    let mut local_aabb_extent = [0.0_f32; 3];
    for slot in &mut local_aabb_center {
        *slot = cursor.f32().ok_or_else(|| fail("m_LocalAABB center"))?;
    }
    for slot in &mut local_aabb_extent {
        *slot = cursor.f32().ok_or_else(|| fail("m_LocalAABB extent"))?;
    }
    cursor.i32().ok_or_else(|| fail("m_MeshUsageFlags"))?;
    // Tail race: cooking options (2022.1+), stream
    // offset width (u32 before 2020.3, u64 from), LOD
    // info (6000.6). Hint order first, then the rest;
    // a variant wins only by closing the payload
    // exactly.
    let saved = cursor.position;
    let (hint_major, hint_minor) = parse_unity_version_hint(unity_version);
    let cooking_hint = (hint_major, hint_minor) >= (2022, 1);
    let stream64_hint = (hint_major, hint_minor) >= (2020, 3);
    let lod_hint = hint_major >= 6000 && hint_minor >= 6;
    let mut variants: Vec<(bool, bool, bool)> = Vec::with_capacity(8);
    for cooking in [cooking_hint, !cooking_hint] {
        for stream64 in [stream64_hint, !stream64_hint] {
            for lod in [lod_hint, !lod_hint] {
                let variant = (cooking, stream64, lod);
                if !variants.contains(&variant) {
                    variants.push(variant);
                }
            }
        }
    }
    let mut stream = None;
    let mut tail_matched = false;
    for (cooking, stream64, lod) in variants {
        if let Some(locator) = parse_mesh_tail(payload, little, saved, cooking, stream64, lod) {
            stream = locator;
            tail_matched = true;
            break;
        }
    }
    if !tail_matched {
        return Err(
            "mesh tail matches no known era variant (cooking options / stream offset width / LOD info)"
                .to_string(),
        );
    }
    Ok(MeshData {
        name,
        submeshes,
        vertex_count,
        channels,
        index_format,
        index_buffer,
        vertex_data,
        stream,
        local_aabb_center,
        local_aabb_extent,
        mesh_compression,
        blend_shape_channels: channel_count,
        blend,
        bind_pose_count,
        bind_poses,
        bone_name_hashes,
        root_bone_name_hash,
        compressed: Some(compressed),
    })
}

/// (major, minor) from a Unity version string like
/// "2022.1.23f1"; (0, 0) when unparseable.
fn parse_unity_version_hint(version: Option<&str>) -> (u32, u32) {
    let Some(version) = version else {
        return (0, 0);
    };
    let mut parts = version.split('.');
    let major = parts
        .next()
        .and_then(|part| part.parse::<u32>().ok())
        .unwrap_or(0);
    let minor = parts
        .next()
        .and_then(|part| {
            part.chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse::<u32>()
                .ok()
        })
        .unwrap_or(0);
    (major, minor)
}

/// Byte size of one vertex-channel element format.
fn channel_format_size(format: u8) -> Option<usize> {
    Some(match format {
        0 => 4,  // float32
        1 => 2,  // float16
        2 => 1,  // UNorm8
        3 => 1,  // SNorm8
        4 => 2,  // UNorm16
        5 => 2,  // SNorm16
        6 => 1,  // UInt8
        7 => 1,  // SInt8
        8 => 2,  // UInt16
        9 => 2,  // SInt16
        10 => 4, // UInt32
        11 => 4, // SInt32
        _ => return None,
    })
}

/// IEEE 754 half-precision to f32.
fn half_to_f32(bits: u16) -> f32 {
    let sign = u32::from(bits & 0x8000) << 16;
    let exponent = (bits >> 10) & 0x1F;
    let fraction = u32::from(bits & 0x03FF);
    let out = if exponent == 0 {
        if fraction == 0 {
            sign
        } else {
            // Subnormal: normalise.
            let mut e = 0_i32;
            let mut f = fraction;
            while f & 0x0400 == 0 {
                f <<= 1;
                e -= 1;
            }
            f &= 0x03FF;
            sign | (((127 - 15 + 1 + e) as u32) << 23) | (f << 13)
        }
    } else if exponent == 0x1F {
        sign | 0x7F80_0000 | (fraction << 13)
    } else {
        sign | ((u32::from(exponent) + (127 - 15)) << 23) | (fraction << 13)
    };
    f32::from_bits(out)
}

/// The outcome of one mesh geometry emit: the OBJ text
/// plus the facts record (which also names any
/// submesh-level refusals).
#[derive(Debug)]
struct MeshEmit {
    obj: String,
    facts: Value,
    skin: Option<SkinData>,
    blend: BlendData,
}

/// The skin values of one mesh (the native-class arm's
/// payload): bind-pose matrices as values, plus the
/// per-vertex bone weights and bone indices — the
/// serialized form of `m_BoneWeights`, read from the
/// blend weight / blend index vertex channels of an
/// uncompressed mesh, or from the packed bit vectors
/// of a compressed one.
#[derive(Debug)]
struct SkinData {
    bind_poses: Vec<[f32; 16]>,
    bone_name_hashes: Vec<u32>,
    root_bone_name_hash: u32,
    bone_weights: Vec<[f32; 4]>,
    bone_indices: Vec<[u32; 4]>,
    source: &'static str,
}

/// Read one vertex-channel component as f32 under any
/// channel format (float, half, normalised and integer
/// formats; normalised formats scale into 0..1 / -1..1
/// like the reference reader).
fn read_channel_f32(bytes: &[u8], at: usize, format: u8, little: bool) -> Option<f32> {
    Some(match format {
        0 => {
            let raw: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
            if little {
                f32::from_le_bytes(raw)
            } else {
                f32::from_be_bytes(raw)
            }
        }
        1 => {
            let raw: [u8; 2] = bytes.get(at..at + 2)?.try_into().ok()?;
            half_to_f32(if little {
                u16::from_le_bytes(raw)
            } else {
                u16::from_be_bytes(raw)
            })
        }
        2 => *bytes.get(at)? as f32 / 255.0,
        3 => (*bytes.get(at)? as i8 as f32 / 127.0).max(-1.0),
        4 => {
            let raw: [u8; 2] = bytes.get(at..at + 2)?.try_into().ok()?;
            (if little {
                u16::from_le_bytes(raw)
            } else {
                u16::from_be_bytes(raw)
            }) as f32
                / 65535.0
        }
        5 => {
            let raw: [u8; 2] = bytes.get(at..at + 2)?.try_into().ok()?;
            ((if little {
                i16::from_le_bytes(raw)
            } else {
                i16::from_be_bytes(raw)
            }) as f32
                / 32767.0)
                .max(-1.0)
        }
        // Integer formats 6..11 are the reference
        // reader's VertexFormat enum (Unity >= 2019):
        // UInt8, SInt8, UInt16, SInt16, UInt32, SInt32.
        // (An earlier draft of this arm read them under
        // a shifted table — format 10 taken as SInt16 —
        // which corrupted every blend-index row and the
        // skin stream's stride; caught against B8's
        // Basebody data-size closure, 2026-12-07.)
        6 => *bytes.get(at)? as f32,
        7 => *bytes.get(at)? as i8 as f32,
        8 => {
            let raw: [u8; 2] = bytes.get(at..at + 2)?.try_into().ok()?;
            (if little {
                u16::from_le_bytes(raw)
            } else {
                u16::from_be_bytes(raw)
            }) as f32
        }
        9 => {
            let raw: [u8; 2] = bytes.get(at..at + 2)?.try_into().ok()?;
            (if little {
                i16::from_le_bytes(raw)
            } else {
                i16::from_be_bytes(raw)
            }) as f32
        }
        10 => {
            let raw: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
            (if little {
                u32::from_le_bytes(raw)
            } else {
                u32::from_be_bytes(raw)
            }) as f32
        }
        11 => {
            let raw: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
            (if little {
                i32::from_le_bytes(raw)
            } else {
                i32::from_be_bytes(raw)
            }) as f32
        }
        _ => return None,
    })
}

/// Decode one semantic channel (by its index in the
/// channel table) into per-vertex f32 rows of the
/// channel's dimension, padded to 4. `strides` /
/// `block_starts` come from the caller's stream layout
/// computation. Returns None when the channel is
/// absent or carries no dimension.
fn decode_channel_rows(
    mesh: &MeshData,
    vertex_bytes: &[u8],
    strides: &BTreeMap<u8, usize>,
    block_starts: &BTreeMap<u8, usize>,
    semantic: usize,
    little: bool,
) -> Option<Vec<[f32; 4]>> {
    let channel = mesh.channels.get(semantic)?;
    let dimension = (channel[3] & 0x0F) as usize;
    if dimension == 0 || dimension > 4 {
        return None;
    }
    let (stream, offset, format) = (channel[0], channel[1] as usize, channel[2]);
    let stride = strides.get(&stream).copied()?;
    let block_start = block_starts.get(&stream).copied()?;
    let component_size = channel_format_size(format)?;
    let mut rows = Vec::with_capacity(mesh.vertex_count as usize);
    for vertex in 0..mesh.vertex_count as usize {
        let base = block_start + vertex * stride + offset;
        let mut row = [0.0_f32; 4];
        for (axis, slot) in row.iter_mut().take(dimension).enumerate() {
            *slot = read_channel_f32(vertex_bytes, base + axis * component_size, format, little)?;
        }
        rows.push(row);
    }
    Some(rows)
}

/// Decode the packed skin of a compressed mesh: the
/// reference reader's quantised scheme — weight values
/// are integers summing to 31 per vertex; vertices
/// consume one bone index per stored weight, and a
/// vertex whose three stored weights do not reach 31
/// takes its fourth weight as the remainder and
/// consumes one further bone index.
/// Per-vertex bone weight rows + bone index rows.
type SkinRows = (Vec<[f32; 4]>, Vec<[u32; 4]>);

fn decode_compressed_skin(
    compressed: &CompressedMeshData,
    vertex_count: usize,
) -> Result<SkinRows, String> {
    let weights_data = unpack_packed_ints(
        &compressed.weights,
        0,
        compressed.weights.num_items as usize,
    )?;
    let bone_data = unpack_packed_ints(
        &compressed.bone_indices,
        0,
        compressed.bone_indices.num_items as usize,
    )?;
    let mut bone_weights = vec![[0.0_f32; 4]; vertex_count];
    let mut bone_indices = vec![[0_u32; 4]; vertex_count];
    // One shared bone-index cursor, exactly as the
    // reference reader's single iterator: each stored
    // weight consumes one index, and a vertex closed
    // by the remainder rule consumes one further index
    // for its fourth slot, skipping it for the next
    // weight.
    let mut bone_cursor = 0_usize;
    let mut vertex = 0_usize;
    let mut slot = 0_usize;
    let mut sum = 0_u32;
    for weight in &weights_data {
        if vertex >= vertex_count {
            break;
        }
        let bone_index = bone_data.get(bone_cursor).copied().unwrap_or(0);
        bone_cursor += 1;
        bone_weights[vertex][slot] = *weight as f32 / 31.0;
        bone_indices[vertex][slot] = bone_index;
        slot += 1;
        sum += weight;
        if sum >= 31 {
            vertex += 1;
            slot = 0;
            sum = 0;
        } else if slot == 3 {
            bone_weights[vertex][3] = 1.0 - sum as f32 / 31.0;
            bone_indices[vertex][3] = bone_data.get(bone_cursor).copied().unwrap_or(0);
            bone_cursor += 1;
            vertex += 1;
            slot = 0;
            sum = 0;
        }
    }
    Ok((bone_weights, bone_indices))
}

/// Emit a compressed mesh from its packed bit vectors
/// (the compressed-mesh cure): positions and triangle
/// indices dequantised from `m_CompressedMesh`, plus
/// the packed skin where present. A compressed mesh
/// whose packed vertex vector is empty carries no
/// geometry this rung can write — that subclass is
/// refused by name.
fn emit_compressed_mesh_obj(mesh: &MeshData) -> Result<MeshEmit, String> {
    let compressed = mesh.compressed.as_ref().ok_or_else(|| {
        format!(
            "mesh_compression_{} but the payload carries no compressed-mesh section",
            mesh.mesh_compression
        )
    })?;
    if compressed.vertices.num_items == 0 {
        return Err(format!(
            "mesh_compression_{}_no_packed_vertices (compressed mesh carries an empty packed vertex vector; subclass refused by name)",
            mesh.mesh_compression
        ));
    }
    if !compressed.vertices.num_items.is_multiple_of(3) {
        return Err(format!(
            "mesh_compression_{}: packed vertex item count {} is not a multiple of 3",
            mesh.mesh_compression, compressed.vertices.num_items
        ));
    }
    let vertex_count = (compressed.vertices.num_items / 3) as usize;
    let flat = unpack_packed_floats(
        &compressed.vertices,
        0,
        compressed.vertices.num_items as usize,
    )?;
    let mut positions: Vec<[f32; 3]> = Vec::with_capacity(vertex_count);
    let mut min = [f32::INFINITY; 3];
    let mut max = [f32::NEG_INFINITY; 3];
    for point in flat.as_chunks::<3>().0 {
        for axis in 0..3 {
            if !point[axis].is_finite() {
                return Err(
                    "compressed mesh position data carries a non-finite coordinate".to_string(),
                );
            }
            min[axis] = min[axis].min(point[axis]);
            max[axis] = max[axis].max(point[axis]);
        }
        positions.push(*point);
    }
    let indices = unpack_packed_ints(
        &compressed.triangles,
        0,
        compressed.triangles.num_items as usize,
    )?;
    let skin = if compressed.weights.num_items > 0 {
        let (bone_weights, bone_indices) = decode_compressed_skin(compressed, vertex_count)?;
        Some(SkinData {
            bind_poses: mesh.bind_poses.clone(),
            bone_name_hashes: mesh.bone_name_hashes.clone(),
            root_bone_name_hash: mesh.root_bone_name_hash,
            bone_weights,
            bone_indices,
            source: "compressed_mesh",
        })
    } else if !mesh.bind_poses.is_empty() {
        Some(SkinData {
            bind_poses: mesh.bind_poses.clone(),
            bone_name_hashes: mesh.bone_name_hashes.clone(),
            root_bone_name_hash: mesh.root_bone_name_hash,
            bone_weights: Vec::new(),
            bone_indices: Vec::new(),
            source: "compressed_mesh",
        })
    } else {
        None
    };
    let mut emit = finish_obj(mesh, &positions, None, &indices, min, max, skin, true)?;
    // The remaining packed vectors are captured for
    // layout closure; their item counts are the facts
    // record of what the payload carries (on the
    // compressed path normals / tangents / UVs are not
    // emitted as OBJ channels; the vertex-stream path
    // emits TexCoord0 as `vt` rows — FR-01 cure).
    emit.facts["compressed_vectors"] = json!({
        "bone_indices_items": compressed.bone_indices.num_items,
        "float_colors_items": compressed.float_colors.num_items,
        "normal_signs_items": compressed.normal_signs.num_items,
        "normals_items": compressed.normals.num_items,
        "tangent_signs_items": compressed.tangent_signs.num_items,
        "tangents_items": compressed.tangents.num_items,
        "triangles_items": compressed.triangles.num_items,
        "uv_info": compressed.uv_info,
        "uv_items": compressed.uv.num_items,
        "vertices_items": compressed.vertices.num_items,
        "weights_items": compressed.weights.num_items,
    });
    Ok(emit)
}

/// Shared OBJ + facts construction for both geometry
/// paths (vertex-stream and compressed-mesh decode).
#[allow(clippy::too_many_arguments)]
fn finish_obj(
    mesh: &MeshData,
    positions: &[[f32; 3]],
    uvs: Option<&[[f32; 2]]>,
    indices: &[u32],
    min: [f32; 3],
    max: [f32; 3],
    skin: Option<SkinData>,
    compressed_source: bool,
) -> Result<MeshEmit, String> {
    // UV rows ride only when they align 1:1 with the
    // position rows (Unity's shared vertex indexing):
    // a mismatched UV span is dropped from the OBJ and
    // named in the facts, never silently misaligned.
    let uvs = uvs.filter(|rows| rows.len() == positions.len());
    let mut obj = String::new();
    obj.push_str("# fathom-unity-mesh/1\n");
    obj.push_str(&format!("o {}\n", mesh.name.replace(['\n', '\r'], " ")));
    for point in positions {
        obj.push_str(&format!("v {} {} {}\n", point[0], point[1], point[2]));
    }
    if let Some(rows) = uvs {
        for uv in rows {
            obj.push_str(&format!("vt {} {}\n", uv[0], uv[1]));
        }
    }
    let mut submesh_facts = Vec::new();
    for (index, submesh) in mesh.submeshes.iter().enumerate() {
        let mut fact = json!({
            "base_vertex": submesh.base_vertex,
            "first_byte": submesh.first_byte,
            "first_vertex": submesh.first_vertex,
            "index_count": submesh.index_count,
            "topology": submesh.topology,
            "vertex_count": submesh.vertex_count,
        });
        if submesh.topology != 0 {
            fact["emit"] = json!(format!(
                "refused: topology {} is not triangles (only topology 0 is emitted)",
                submesh.topology
            ));
            submesh_facts.push(fact);
            continue;
        }
        let start = (submesh.first_byte as usize) / if mesh.index_format == 0 { 2 } else { 4 };
        let count = submesh.index_count as usize;
        let slice = indices
            .get(start..start + count)
            .ok_or_else(|| format!("submesh {index} index span lies outside the index buffer"))?;
        if !count.is_multiple_of(3) {
            fact["emit"] = json!("refused: triangle index count is not a multiple of 3");
            submesh_facts.push(fact);
            continue;
        }
        for triangle in slice.as_chunks::<3>().0 {
            let a = triangle[0] + submesh.base_vertex + 1;
            let b = triangle[1] + submesh.base_vertex + 1;
            let c = triangle[2] + submesh.base_vertex + 1;
            if a as usize > positions.len()
                || b as usize > positions.len()
                || c as usize > positions.len()
            {
                return Err(format!(
                    "submesh {index} references a vertex outside the position span"
                ));
            }
            if uvs.is_some() {
                obj.push_str(&format!("f {a}/{a} {b}/{b} {c}/{c}\n"));
            } else {
                obj.push_str(&format!("f {a} {b} {c}\n"));
            }
        }
        fact["emit"] = json!("triangles");
        submesh_facts.push(fact);
    }
    let skin_facts = skin.as_ref().map(|skin| {
        let mut max_deviation = 0.0_f32;
        let mut skinned_vertices = 0_usize;
        for weights in &skin.bone_weights {
            let sum: f32 = weights.iter().sum();
            if sum > 0.0 {
                skinned_vertices += 1;
                max_deviation = max_deviation.max((sum - 1.0).abs());
            }
        }
        json!({
            "bind_pose_count": skin.bind_poses.len(),
            "bone_index_rows": skin.bone_indices.len(),
            "bone_weight_rows": skin.bone_weights.len(),
            "skinned_vertices": skinned_vertices,
            "source": skin.source,
            "weight_sum_max_deviation": max_deviation,
        })
    });
    let facts = json!({
        "bind_pose_count": mesh.bind_pose_count,
        "blend_shape_channels": mesh.blend_shape_channels,
        "blend_shape_names": mesh.blend.channels.iter().map(|channel| channel.name.clone()).collect::<Vec<_>>(),
        "blend_shape_vertices": mesh.blend.vertices.len(),
        "bounds_computed": {
            "max": [max[0], max[1], max[2]],
            "min": [min[0], min[1], min[2]],
        },
        "channels": mesh.channels.iter().map(|channel| json!({
            "dimension": channel[3] & 0x0F,
            "dimension_byte": channel[3],
            "format": channel[2],
            "offset": channel[1],
            "stream": channel[0],
        })).collect::<Vec<_>>(),
        "index_count_total": indices.len(),
        "index_format": mesh.index_format,
        "local_aabb": {
            "center": mesh.local_aabb_center,
            "extent": mesh.local_aabb_extent,
        },
        "mesh_compression": mesh.mesh_compression,
        "name": mesh.name,
        "skin": skin_facts,
        "streamed": mesh.vertex_data.is_empty() && !compressed_source,
        "uv_count": uvs.map_or(0, |rows| rows.len()),
        "uv_source": if uvs.is_some() { "texcoord0_channel" } else { "none" },
        "submeshes": submesh_facts,
        "vertex_count": positions.len(),
    });
    Ok(MeshEmit {
        obj,
        facts,
        skin,
        blend: mesh.blend.clone(),
    })
}

/// Decode a parsed mesh's geometry into OBJ text.
/// `resource` resolves the streamed-data resource (the
/// caller looks the stream path up among the source's
/// bundle nodes / siblings).
fn emit_mesh_obj(
    mesh: &MeshData,
    resource: Option<&[u8]>,
    little: bool,
) -> Result<MeshEmit, String> {
    if mesh.mesh_compression != 0 {
        return emit_compressed_mesh_obj(mesh);
    }
    // Stream strides from the channel table. The
    // dimension byte carries the dimension in its low
    // nibble only (the high nibble is flags — measured
    // on the Nisekaiju CABs, where a normal channel
    // reads 0x34 = dimension 4; the reference reader
    // masks with 0xF). A stream's stride is the SUM of
    // its channels' sizes, and each stream's block in
    // the data is aligned up to 16 bytes (the reference
    // reader's get_streams, both halves).
    let mut strides: BTreeMap<u8, usize> = BTreeMap::new();
    for channel in &mesh.channels {
        let (stream, format, dimension) = (channel[0], channel[2], channel[3] & 0x0F);
        if channel[3] == 0 {
            continue;
        }
        let size = channel_format_size(format)
            .ok_or_else(|| format!("vertex channel format {format} is not a known format"))?;
        *strides.entry(stream).or_insert(0) += size * dimension as usize;
    }
    let vertex_total: usize = strides
        .values()
        .map(|stride| stride * mesh.vertex_count as usize)
        .sum();
    // Resolve the vertex bytes and the index bytes.
    let (vertex_bytes, index_bytes): (&[u8], &[u8]) = if !mesh.vertex_data.is_empty() {
        (&mesh.vertex_data, &mesh.index_buffer)
    } else if let Some((path, offset, size)) = &mesh.stream {
        let resource = resource.ok_or_else(|| {
            format!(
                "streamed mesh resource {path} does not resolve in the source (streamed geometry refused)"
            )
        })?;
        // The caller resolves the stream's exact declared
        // range (see `resolve_resource_range`), so the
        // supplied resource IS the span: its length must
        // equal the declared size, and the recorded
        // offset has already been applied by the read.
        let _ = offset;
        if resource.len() != *size as usize {
            return Err(format!(
                "streamed mesh span carries {} bytes, not the {} its stream record declares",
                resource.len(),
                size
            ));
        }
        let span = resource;
        if span.len() < vertex_total {
            return Err(format!(
                "streamed mesh span carries {} bytes, less than the {vertex_total} the channel table requires",
                span.len()
            ));
        }
        // The stream carries the vertex data. Indices
        // ride inline in m_IndexBuffer (the reference
        // reader's model, measured on the Nisekaiju
        // CABs: stream size == vertex bytes exactly,
        // index buffer populated); only when the inline
        // buffer is empty does the stream's tail carry
        // them.
        if mesh.index_buffer.is_empty() && span.len() > vertex_total {
            (&span[..vertex_total], &span[vertex_total..])
        } else {
            (&span[..vertex_total], &mesh.index_buffer)
        }
    } else {
        return Err("mesh carries no vertex data (not streamed, no inline data)".to_string());
    };
    // Position channel (semantic 0).
    let position = mesh
        .channels
        .first()
        .ok_or("mesh carries no channel table")?;
    if position[3] & 0x0F == 0 {
        return Err("mesh carries no position channel".to_string());
    }
    if position[3] & 0x0F != 3 {
        return Err(format!(
            "position channel dimension {} is not 3",
            position[3] & 0x0F
        ));
    }
    if position[2] != 0 && position[2] != 1 {
        return Err(format!(
            "position channel format {} is not float32/float16 (refused by name)",
            position[2]
        ));
    }
    let pos_stream = position[0];
    let pos_offset = position[1] as usize;
    let pos_stride = strides.get(&pos_stream).copied().unwrap_or(0);
    let mut block_start = 0_usize;
    for (stream, stride) in &strides {
        if *stream < pos_stream {
            block_start += (stride * mesh.vertex_count as usize).div_ceil(16) * 16;
        }
    }
    let read_f32 = |bytes: &[u8], at: usize| -> Option<f32> {
        let raw: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
        Some(if little {
            f32::from_le_bytes(raw)
        } else {
            f32::from_be_bytes(raw)
        })
    };
    let read_f16 = |bytes: &[u8], at: usize| -> Option<f32> {
        let raw: [u8; 2] = bytes.get(at..at + 2)?.try_into().ok()?;
        Some(half_to_f32(if little {
            u16::from_le_bytes(raw)
        } else {
            u16::from_be_bytes(raw)
        }))
    };
    let mut positions: Vec<[f32; 3]> = Vec::with_capacity(mesh.vertex_count as usize);
    let mut min = [f32::INFINITY; 3];
    let mut max = [f32::NEG_INFINITY; 3];
    for vertex in 0..mesh.vertex_count as usize {
        let base = block_start + vertex * pos_stride + pos_offset;
        let mut point = [0.0_f32; 3];
        for (axis, slot) in point.iter_mut().enumerate() {
            let at = base + axis * if position[2] == 0 { 4 } else { 2 };
            *slot = if position[2] == 0 {
                read_f32(vertex_bytes, at)
            } else {
                read_f16(vertex_bytes, at)
            }
            .ok_or("position data ends inside the vertex span")?;
            if !slot.is_finite() {
                return Err("position data carries a non-finite coordinate".to_string());
            }
            min[axis] = min[axis].min(*slot);
            max[axis] = max[axis].max(*slot);
        }
        positions.push(point);
    }
    // Skin values (the arm): per-stream block starts,
    // then the blend weight (semantic 12) and blend
    // index (semantic 13) channels as per-vertex rows.
    let mut block_starts: BTreeMap<u8, usize> = BTreeMap::new();
    {
        let mut acc = 0_usize;
        for (stream, stride) in &strides {
            block_starts.insert(*stream, acc);
            acc += (stride * mesh.vertex_count as usize).div_ceil(16) * 16;
        }
    }
    let weight_rows = decode_channel_rows(mesh, vertex_bytes, &strides, &block_starts, 12, little);
    let index_rows = decode_channel_rows(mesh, vertex_bytes, &strides, &block_starts, 13, little);
    let skin = if !mesh.bind_poses.is_empty() || weight_rows.is_some() {
        Some(SkinData {
            bind_poses: mesh.bind_poses.clone(),
            bone_name_hashes: mesh.bone_name_hashes.clone(),
            root_bone_name_hash: mesh.root_bone_name_hash,
            bone_weights: weight_rows.unwrap_or_default(),
            bone_indices: index_rows
                .unwrap_or_default()
                .iter()
                .map(|row| row.map(|value| value as u32))
                .collect(),
            source: "vertex_channels",
        })
    } else {
        None
    };
    // Indices.
    let indices: Vec<u32> = match mesh.index_format {
        0 => {
            if index_bytes.len() % 2 != 0 {
                return Err("index buffer has an odd byte count for u16 indices".to_string());
            }
            index_bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|raw| {
                    u32::from(if little {
                        u16::from_le_bytes(*raw)
                    } else {
                        u16::from_be_bytes(*raw)
                    })
                })
                .collect()
        }
        1 => {
            if index_bytes.len() % 4 != 0 {
                return Err("index buffer byte count is not a u32 multiple".to_string());
            }
            index_bytes
                .as_chunks::<4>()
                .0
                .iter()
                .map(|raw| {
                    if little {
                        u32::from_le_bytes(*raw)
                    } else {
                        u32::from_be_bytes(*raw)
                    }
                })
                .collect()
        }
        other => {
            return Err(format!("index format {other} is not 0 (u16) or 1 (u32)"));
        }
    };
    // TexCoord0 (semantic 4) as the OBJ `vt` rows
    // (FR-01 cure, 2026-12-19): decoded through the same
    // channel-row reader as the skin channels. A channel
    // of dimension under 2 carries no UV pair and emits
    // none; the facts record names the outcome either
    // way in `finish_obj`.
    let uvs: Option<Vec<[f32; 2]>> = match mesh.channels.get(4) {
        Some(channel) if (channel[3] & 0x0F) >= 2 => {
            decode_channel_rows(mesh, vertex_bytes, &strides, &block_starts, 4, little)
                .map(|rows| rows.iter().map(|row| [row[0], row[1]]).collect())
        }
        _ => None,
    };
    finish_obj(
        mesh,
        &positions,
        uvs.as_deref(),
        &indices,
        min,
        max,
        skin,
        false,
    )
}

// ---------------------------------------------------------------------
// Native classes (arm): GameObject (1), Transform (4),
// RectTransform (224), SkinnedMeshRenderer (137)
// ---------------------------------------------------------------------

/// One serialized PPtr: i32 file id + i64 path id.
pub(crate) type PPtr = (i32, i64);

fn read_pptr(cursor: &mut MediaCursor) -> Option<PPtr> {
    Some((cursor.i32()?, cursor.i64()?))
}

fn pptr_json(pptr: PPtr) -> Value {
    json!({ "file_id": pptr.0, "path_id": pptr.1 })
}

#[derive(Clone, Debug)]
struct GameObjectData {
    name: String,
    layer: u32,
    is_active: bool,
    components: Vec<PPtr>,
}

/// Parse a GameObject payload under the pinned layout
/// (component PPtr array, layer, name, tag u16, active
/// flag; verified byte-exact against Unity 2022.3 and
/// 6000.3 player files).
fn parse_game_object(payload: &[u8], little: bool) -> Result<GameObjectData, String> {
    let fail = |what: &str| format!("game object parse ran out of payload at {what}");
    let mut cursor = MediaCursor::new(payload, little);
    let count = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("m_Component count"))?;
    let mut components = Vec::with_capacity(count);
    for _ in 0..count {
        components.push(read_pptr(&mut cursor).ok_or_else(|| fail("m_Component"))?);
    }
    let layer = cursor.u32().ok_or_else(|| fail("m_Layer"))?;
    let name = cursor.string().ok_or_else(|| fail("m_Name"))?;
    cursor.take(2).ok_or_else(|| fail("m_Tag"))?;
    let is_active = cursor.boolean().ok_or_else(|| fail("m_IsActive"))?;
    if !cursor.at_end() {
        return Err(format!(
            "game object payload carries {} trailing bytes under the pinned layout",
            payload.len() - cursor.position
        ));
    }
    Ok(GameObjectData {
        name,
        layer,
        is_active,
        components,
    })
}

#[derive(Clone, Debug)]
struct TransformData {
    game_object: PPtr,
    local_rotation: [f32; 4],
    local_position: [f32; 3],
    local_scale: [f32; 3],
    children: Vec<PPtr>,
    father: PPtr,
    root_order: Option<i32>,
    anchors: Option<[[f32; 2]; 5]>,
}

/// Parse a Transform (or RectTransform) payload. The
/// common prefix (GameObject PPtr, local rotation /
/// position / scale, child PPtr array, father PPtr) is
/// era-stable in player files; the tail is raced over
/// the root-order variant and, for RectTransform, the
/// five anchor vectors. A variant wins only by
/// closing the payload exactly.
fn parse_transform(payload: &[u8], little: bool, rect: bool) -> Result<TransformData, String> {
    let fail = |what: &str| format!("transform parse ran out of payload at {what}");
    let mut cursor = MediaCursor::new(payload, little);
    let game_object = read_pptr(&mut cursor).ok_or_else(|| fail("m_GameObject"))?;
    let mut local_rotation = [0.0_f32; 4];
    for slot in &mut local_rotation {
        *slot = cursor.f32().ok_or_else(|| fail("m_LocalRotation"))?;
    }
    let mut local_position = [0.0_f32; 3];
    for slot in &mut local_position {
        *slot = cursor.f32().ok_or_else(|| fail("m_LocalPosition"))?;
    }
    let mut local_scale = [0.0_f32; 3];
    for slot in &mut local_scale {
        *slot = cursor.f32().ok_or_else(|| fail("m_LocalScale"))?;
    }
    let child_count = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("m_Children count"))?;
    let mut children = Vec::with_capacity(child_count);
    for _ in 0..child_count {
        children.push(read_pptr(&mut cursor).ok_or_else(|| fail("m_Children"))?);
    }
    let father = read_pptr(&mut cursor).ok_or_else(|| fail("m_Father"))?;
    let saved = cursor.position;
    for with_root_order in [false, true] {
        if let Some((root_order, anchors)) =
            parse_transform_tail(payload, little, saved, rect, with_root_order)
        {
            return Ok(TransformData {
                game_object,
                local_rotation,
                local_position,
                local_scale,
                children,
                father,
                root_order,
                anchors,
            });
        }
    }
    Err("transform tail matches no known variant (root order / RectTransform anchors)".to_string())
}

/// The transform tail race's prize: the optional root
/// order plus the RectTransform anchor quintuple.
type TransformTail = (Option<i32>, Option<[[f32; 2]; 5]>);

fn parse_transform_tail(
    bytes: &[u8],
    little: bool,
    saved: usize,
    rect: bool,
    with_root_order: bool,
) -> Option<TransformTail> {
    let mut cursor = MediaCursor {
        bytes,
        little,
        position: saved,
    };
    let root_order = if with_root_order {
        Some(cursor.i32()?)
    } else {
        None
    };
    let anchors = if rect {
        let mut anchors = [[0.0_f32; 2]; 5];
        for pair in &mut anchors {
            for slot in pair.iter_mut() {
                *slot = cursor.f32()?;
            }
        }
        Some(anchors)
    } else {
        None
    };
    if !cursor.at_end() {
        return None;
    }
    Some((root_order, anchors))
}

#[derive(Clone, Debug)]
struct SmrData {
    game_object: PPtr,
    mesh: PPtr,
    bones: Vec<PPtr>,
    root_bone: PPtr,
    quality: i32,
    blend_shape_weights: Vec<f32>,
    aabb_center: [f32; 3],
    aabb_extent: [f32; 3],
    materials: Vec<PPtr>,
    layout: &'static str,
}

/// Try one SkinnedMeshRenderer layout variant. The
/// Renderer base is a sequence of flag bytes and
/// era-differing middle fields whose widths differ
/// between the Unity 2022 and Unity 6000 generations
/// (both fitted byte-exact against player files of
/// record); the SMR tail (quality, mesh, bones, blend
/// weights, root bone, AABB) is shared. Returns None
/// on any structural surprise — the caller races the
/// next variant and validates the winner.
fn try_parse_smr(
    payload: &[u8],
    little: bool,
    generation_6000: bool,
    quality_extra_word: bool,
) -> Option<SmrData> {
    let mut cursor = MediaCursor::new(payload, little);
    let game_object = read_pptr(&mut cursor)?;
    cursor.take(12)?; // renderer flag bytes (enabled / shadows / probes / ray tracing)
    cursor.u32()?; // m_RenderingLayerMask
    if generation_6000 {
        cursor.take(4)?; // lightmap index pair (6000 placement)
        cursor.i32()?; // m_RendererPriority
        cursor.take(12)?; // small-culling / mesh-LOD block
    } else {
        cursor.i32()?; // m_RendererPriority
        cursor.take(4)?; // lightmap index pair (2022 placement)
    }
    cursor.take(32)?; // lightmap tiling offsets (2 x Vector4)
    let material_count = cursor.count(MESH_ELEMENTS_MAX)?;
    let mut materials = Vec::with_capacity(material_count);
    for _ in 0..material_count {
        materials.push(read_pptr(&mut cursor)?);
    }
    cursor.take(4)?; // m_StaticBatchInfo
    read_pptr(&mut cursor)?; // m_StaticBatchRoot
    read_pptr(&mut cursor)?; // m_ProbeAnchor
    read_pptr(&mut cursor)?; // m_LightProbeVolumeOverride
    cursor.i32()?; // m_SortingLayerID
    cursor.take(4)?; // m_SortingLayer + m_SortingOrder
    let quality = cursor.i32()?;
    if quality_extra_word {
        cursor.take(4)?;
    }
    cursor.boolean()?; // m_UpdateWhenOffscreen
    cursor.boolean()?; // per-render motion / matrix flag
    cursor.align();
    let mesh = read_pptr(&mut cursor)?;
    let bone_count = cursor.count(8192)?;
    let mut bones = Vec::with_capacity(bone_count);
    for _ in 0..bone_count {
        bones.push(read_pptr(&mut cursor)?);
    }
    let weight_count = cursor.count(MESH_ELEMENTS_MAX)?;
    let mut blend_shape_weights = Vec::with_capacity(weight_count);
    for _ in 0..weight_count {
        blend_shape_weights.push(cursor.f32()?);
    }
    let root_bone = read_pptr(&mut cursor)?;
    let mut aabb_center = [0.0_f32; 3];
    for slot in &mut aabb_center {
        *slot = cursor.f32()?;
    }
    let mut aabb_extent = [0.0_f32; 3];
    for slot in &mut aabb_extent {
        *slot = cursor.f32()?;
    }
    cursor.boolean()?; // m_DirtyAABB
    cursor.align();
    if !cursor.at_end() {
        return None;
    }
    Some(SmrData {
        game_object,
        mesh,
        bones,
        root_bone,
        quality,
        blend_shape_weights,
        aabb_center,
        aabb_extent,
        materials,
        layout: if generation_6000 {
            "unity6000"
        } else {
            "unity2022"
        },
    })
}

/// Parse a SkinnedMeshRenderer payload: race the
/// layout variants, then cross-validate the winner
/// against the file's own object table — an in-file
/// mesh pointer must resolve to a Mesh object, and
/// every in-file bone pointer must resolve to a
/// Transform / RectTransform object. A variant that
/// consumes the payload but fails validation is not
/// believed.
fn parse_smr(
    payload: &[u8],
    little: bool,
    class_of: &std::collections::HashMap<i64, i64>,
) -> Result<SmrData, String> {
    for generation_6000 in [false, true] {
        for quality_extra_word in [false, true] {
            let Some(smr) = try_parse_smr(payload, little, generation_6000, quality_extra_word)
            else {
                continue;
            };
            // A (0, 0) pointer is Unity's null PPtr: a
            // null mesh, or a null bone slot in the
            // binding table (stripped transforms ride as
            // null slots in shipped tables — measured on
            // the Kotama population, where 34 refused
            // tables carried them). Null resolves
            // trivially; every non-null in-file pointer
            // must still resolve to the right class.
            if smr.mesh != (0, 0)
                && smr.mesh.0 == 0
                && class_of.get(&smr.mesh.1) != Some(&CLASS_MESH)
            {
                continue;
            }
            if smr.mesh.0 < 0 || smr.mesh.0 > 4096 {
                continue;
            }
            let bones_resolve = smr.bones.iter().all(|bone| {
                *bone == (0, 0)
                    || bone.0 != 0
                    || matches!(
                        class_of.get(&bone.1),
                        Some(&CLASS_TRANSFORM) | Some(&CLASS_RECT_TRANSFORM)
                    )
            });
            if !bones_resolve {
                continue;
            }
            return Ok(smr);
        }
    }
    Err(
        "skinned mesh renderer payload matches no validated layout variant \
         (unity2022 / unity6000 x quality-word race, cross-validated against the file object table)"
            .to_string(),
    )
}

// ---------------------------------------------------------------------
// Binding arm (FR-01, 2026-12-19): MeshRenderer (23),
// MeshFilter (33), Material (21) — the classes the
// part→mesh→material→texture chain walks. Layouts are
// pinned like the SMR arm's: era-raced, exact
// consumption, cross-validated against the file's own
// object table. The Renderer base layout is the SMR
// arm's (fitted byte-exact against Unity 2022.3 and
// 6000-era player files); the Material layout is
// fitted byte-exact against the Maji_Iki 6000.2
// sharedassets0 population (30 materials, every one
// exact-consumed under the reference reader's values)
// plus the legacy single-keyword-string variant.
// ---------------------------------------------------------------------

#[derive(Clone, Debug)]
struct MeshRendererData {
    game_object: PPtr,
    enabled: bool,
    cast_shadows: bool,
    receive_shadows: bool,
    materials: Vec<PPtr>,
    sorting_layer_id: i32,
    sorting_layer: i16,
    sorting_order: i16,
    additional_vertex_streams: PPtr,
    enlighten_vertex_stream: PPtr,
    layout: &'static str,
}

/// Try one MeshRenderer layout variant: the Renderer
/// base the SMR arm pins (flag bytes, rendering layer
/// mask, the era-differing lightmap / priority /
/// mesh-LOD block, lightmap tiling offsets, the
/// material pointer array, static batch fields, probe
/// pointers, sorting fields), then the MeshRenderer
/// tail — the additional-vertex-streams and
/// enlighten-vertex-stream mesh pointers. Returns None
/// on any structural surprise.
fn try_parse_mesh_renderer(
    payload: &[u8],
    little: bool,
    generation_6000: bool,
) -> Option<MeshRendererData> {
    let mut cursor = MediaCursor::new(payload, little);
    let game_object = read_pptr(&mut cursor)?;
    let enabled = cursor.boolean()?;
    let cast_shadows = cursor.boolean()?;
    let receive_shadows = cursor.boolean()?;
    cursor.take(9)?; // remaining renderer flag bytes
    cursor.u32()?; // m_RenderingLayerMask
    if generation_6000 {
        cursor.take(4)?; // lightmap index pair (6000 placement)
        cursor.i32()?; // m_RendererPriority
        cursor.take(12)?; // small-culling / mesh-LOD block
    } else {
        cursor.i32()?; // m_RendererPriority
        cursor.take(4)?; // lightmap index pair (2022 placement)
    }
    cursor.take(32)?; // lightmap tiling offsets (2 x Vector4)
    let material_count = cursor.count(MESH_ELEMENTS_MAX)?;
    let mut materials = Vec::with_capacity(material_count);
    for _ in 0..material_count {
        materials.push(read_pptr(&mut cursor)?);
    }
    cursor.take(4)?; // m_StaticBatchInfo
    read_pptr(&mut cursor)?; // m_StaticBatchRoot
    read_pptr(&mut cursor)?; // m_ProbeAnchor
    read_pptr(&mut cursor)?; // m_LightProbeVolumeOverride
    let sorting_layer_id = cursor.i32()?;
    let sorting_layer = {
        let raw = cursor.take(2)?;
        if little {
            i16::from_le_bytes(raw.try_into().ok()?)
        } else {
            i16::from_be_bytes(raw.try_into().ok()?)
        }
    };
    let sorting_order = {
        let raw = cursor.take(2)?;
        if little {
            i16::from_le_bytes(raw.try_into().ok()?)
        } else {
            i16::from_be_bytes(raw.try_into().ok()?)
        }
    };
    let additional_vertex_streams = read_pptr(&mut cursor)?;
    let enlighten_vertex_stream = read_pptr(&mut cursor)?;
    if !cursor.at_end() {
        return None;
    }
    Some(MeshRendererData {
        game_object,
        enabled,
        cast_shadows,
        receive_shadows,
        materials,
        sorting_layer_id,
        sorting_layer,
        sorting_order,
        additional_vertex_streams,
        enlighten_vertex_stream,
        layout: if generation_6000 {
            "unity6000"
        } else {
            "unity2022"
        },
    })
}

/// Parse a MeshRenderer payload: race the era variants,
/// then cross-validate the winner against the file's
/// own object table — the GameObject pointer must
/// resolve to a GameObject, every non-null in-file
/// material pointer to a Material, and the vertex
/// stream pointers to Meshes. A variant that consumes
/// the payload but fails validation is not believed
/// (the SMR arm's rule).
fn parse_mesh_renderer(
    payload: &[u8],
    little: bool,
    class_of: &std::collections::HashMap<i64, i64>,
) -> Result<MeshRendererData, String> {
    let resolves = |pptr: PPtr, class_id: i64| -> bool {
        pptr == (0, 0) || pptr.0 != 0 || class_of.get(&pptr.1) == Some(&class_id)
    };
    for generation_6000 in [true, false] {
        let Some(renderer) = try_parse_mesh_renderer(payload, little, generation_6000) else {
            continue;
        };
        if !resolves(renderer.game_object, CLASS_GAME_OBJECT) {
            continue;
        }
        if !renderer
            .materials
            .iter()
            .all(|material| resolves(*material, CLASS_MATERIAL))
        {
            continue;
        }
        if !resolves(renderer.additional_vertex_streams, CLASS_MESH)
            || !resolves(renderer.enlighten_vertex_stream, CLASS_MESH)
        {
            continue;
        }
        return Ok(renderer);
    }
    Err("mesh renderer payload matches no validated layout variant \
         (unity2022 / unity6000 race, cross-validated against the file object table)"
        .to_string())
}

#[derive(Clone, Debug)]
struct MeshFilterData {
    game_object: PPtr,
    mesh: PPtr,
}

/// Parse a MeshFilter payload: the GameObject pointer
/// and the mesh pointer, exact consumption, the two
/// pointers cross-validated against the file's object
/// table (a null mesh is a legitimate stripped filter
/// and resolves trivially).
fn parse_mesh_filter(
    payload: &[u8],
    little: bool,
    class_of: &std::collections::HashMap<i64, i64>,
) -> Result<MeshFilterData, String> {
    let fail = |what: &str| format!("mesh filter parse ran out of payload at {what}");
    let mut cursor = MediaCursor::new(payload, little);
    let game_object = read_pptr(&mut cursor).ok_or_else(|| fail("m_GameObject"))?;
    let mesh = read_pptr(&mut cursor).ok_or_else(|| fail("m_Mesh"))?;
    if !cursor.at_end() {
        return Err(format!(
            "mesh filter payload carries {} trailing bytes under the pinned layout",
            payload.len() - cursor.position
        ));
    }
    if game_object != (0, 0)
        && game_object.0 == 0
        && class_of.get(&game_object.1) != Some(&CLASS_GAME_OBJECT)
    {
        return Err(
            "mesh filter game object pointer does not resolve to a GameObject in the file's object table"
                .to_string(),
        );
    }
    if mesh != (0, 0) && mesh.0 == 0 && class_of.get(&mesh.1) != Some(&CLASS_MESH) {
        return Err(
            "mesh filter mesh pointer does not resolve to a Mesh in the file's object table"
                .to_string(),
        );
    }
    Ok(MeshFilterData { game_object, mesh })
}

/// One saved texture environment of a Material: the
/// texture pointer plus its scale / offset pair — the
/// material→texture leg of the binding chain.
#[derive(Clone, Debug)]
struct TexEnvData {
    name: String,
    texture: PPtr,
    scale: [f32; 2],
    offset: [f32; 2],
}

#[derive(Clone, Debug)]
pub(crate) struct MaterialData {
    pub(crate) name: String,
    pub(crate) shader: PPtr,
    pub(crate) valid_keywords: Vec<String>,
    pub(crate) invalid_keywords: Vec<String>,
    pub(crate) shader_keywords: Option<String>,
    pub(crate) lightmap_flags: u32,
    pub(crate) enable_instancing_variants: bool,
    pub(crate) double_sided_gi: bool,
    pub(crate) custom_render_queue: i32,
    pub(crate) string_tag_map: Vec<(String, String)>,
    pub(crate) disabled_shader_passes: Vec<String>,
    pub(crate) tex_envs: Vec<TexEnvData>,
    pub(crate) ints: Vec<(String, i32)>,
    pub(crate) floats: Vec<(String, f32)>,
    pub(crate) colors: Vec<(String, [f32; 4])>,
    pub(crate) layout: &'static str,
}

/// One serialized string array (count + strings).
fn read_string_array(cursor: &mut MediaCursor) -> Option<Vec<String>> {
    let count = cursor.count(MESH_ELEMENTS_MAX)?;
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        values.push(cursor.string()?);
    }
    Some(values)
}

/// The Material saved-properties block, shared by both
/// era variants: texture environments, then the int /
/// float / color property tables, each a (key, value)
/// array.
/// The four saved-property tables of one Material.
struct SavedProperties {
    tex_envs: Vec<TexEnvData>,
    ints: Vec<(String, i32)>,
    floats: Vec<(String, f32)>,
    colors: Vec<(String, [f32; 4])>,
}

fn read_saved_properties(cursor: &mut MediaCursor) -> Option<SavedProperties> {
    let tex_count = cursor.count(MESH_ELEMENTS_MAX)?;
    let mut tex_envs = Vec::with_capacity(tex_count);
    for _ in 0..tex_count {
        let name = cursor.string()?;
        let texture = read_pptr(cursor)?;
        let mut scale = [0.0_f32; 2];
        for slot in &mut scale {
            *slot = cursor.f32()?;
        }
        let mut offset = [0.0_f32; 2];
        for slot in &mut offset {
            *slot = cursor.f32()?;
        }
        tex_envs.push(TexEnvData {
            name,
            texture,
            scale,
            offset,
        });
    }
    let int_count = cursor.count(MESH_ELEMENTS_MAX)?;
    let mut ints = Vec::with_capacity(int_count);
    for _ in 0..int_count {
        let name = cursor.string()?;
        let value = cursor.i32()?;
        ints.push((name, value));
    }
    let float_count = cursor.count(MESH_ELEMENTS_MAX)?;
    let mut floats = Vec::with_capacity(float_count);
    for _ in 0..float_count {
        let name = cursor.string()?;
        let value = cursor.f32()?;
        floats.push((name, value));
    }
    let color_count = cursor.count(MESH_ELEMENTS_MAX)?;
    let mut colors = Vec::with_capacity(color_count);
    for _ in 0..color_count {
        let name = cursor.string()?;
        let mut value = [0.0_f32; 4];
        for slot in &mut value {
            *slot = cursor.f32()?;
        }
        colors.push((name, value));
    }
    Some(SavedProperties {
        tex_envs,
        ints,
        floats,
        colors,
    })
}

/// Try one Material layout variant. The head (name,
/// shader pointer) and the middle (lightmap flags, the
/// instancing / double-sided flags, custom render
/// queue, string tag map, disabled shader passes) are
/// shared; the keyword block differs by era — the
/// 6000-era form carries valid / invalid keyword
/// string arrays and closes with the build texture
/// stacks table, the legacy form carries one shader
/// keywords string and no stacks table. A non-empty
/// build texture stacks table refuses the 6000 variant
/// (its entry layout is not pinned here), so such a
/// material lands as a named refusal, never a guess.
fn try_parse_material(payload: &[u8], little: bool, generation_6000: bool) -> Option<MaterialData> {
    let mut cursor = MediaCursor::new(payload, little);
    let name = cursor.string()?;
    let shader = read_pptr(&mut cursor)?;
    let (valid_keywords, invalid_keywords, shader_keywords) = if generation_6000 {
        (
            read_string_array(&mut cursor)?,
            read_string_array(&mut cursor)?,
            None,
        )
    } else {
        (Vec::new(), Vec::new(), Some(cursor.string()?))
    };
    let lightmap_flags = cursor.u32()?;
    let enable_instancing_variants = cursor.boolean()?;
    let double_sided_gi = cursor.boolean()?;
    cursor.align();
    let custom_render_queue = cursor.i32()?;
    let tag_count = cursor.count(MESH_ELEMENTS_MAX)?;
    let mut string_tag_map = Vec::with_capacity(tag_count);
    for _ in 0..tag_count {
        let key = cursor.string()?;
        let value = cursor.string()?;
        string_tag_map.push((key, value));
    }
    let disabled_shader_passes = read_string_array(&mut cursor)?;
    let SavedProperties {
        tex_envs,
        ints,
        floats,
        colors,
    } = read_saved_properties(&mut cursor)?;
    if generation_6000 {
        let stacks = cursor.count(MESH_ELEMENTS_MAX)?;
        if stacks != 0 {
            return None;
        }
    }
    if !cursor.at_end() {
        return None;
    }
    Some(MaterialData {
        name,
        shader,
        valid_keywords,
        invalid_keywords,
        shader_keywords,
        lightmap_flags,
        enable_instancing_variants,
        double_sided_gi,
        custom_render_queue,
        string_tag_map,
        disabled_shader_passes,
        tex_envs,
        ints,
        floats,
        colors,
        layout: if generation_6000 {
            "unity6000"
        } else {
            "legacy"
        },
    })
}

/// Parse a Material payload: race the era variants,
/// then cross-validate the winner — a pointer whose
/// target is present in the file's object table must
/// resolve to the right class (Shader for the shader
/// pointer, Texture2D for texture environments). A
/// target ABSENT from the table does not refuse: in
/// split `.assets` sets a same-file pointer can name
/// an object another file of the set carries (the
/// Maji_Iki materials' shader, path 475 in
/// sharedassets0, lives outside that file's table —
/// measured 2026-12-19, FR-01 proof run: the strict
/// form refused 20 of 30 genuine materials).
pub(crate) fn parse_material(
    payload: &[u8],
    little: bool,
    class_of: &std::collections::HashMap<i64, i64>,
) -> Result<MaterialData, String> {
    let resolves = |pptr: PPtr, class_id: i64| -> bool {
        pptr == (0, 0)
            || pptr.0 != 0
            || class_of.get(&pptr.1).is_none_or(|found| *found == class_id)
    };
    for generation_6000 in [true, false] {
        let Some(material) = try_parse_material(payload, little, generation_6000) else {
            continue;
        };
        if !resolves(material.shader, CLASS_SHADER) {
            continue;
        }
        if !material
            .tex_envs
            .iter()
            .all(|env| resolves(env.texture, CLASS_TEXTURE_2D))
        {
            continue;
        }
        return Ok(material);
    }
    Err("material payload matches no validated layout variant \
         (unity6000 / legacy race, cross-validated against the file object table; \
         a non-empty m_BuildTextureStacks table is refused by this arm)"
        .to_string())
}

// ---------------------------------------------------------------------
// Sprite arm (matrix build #8, 2026-12-08): Sprite (213)
// and SpriteRenderer (212) native-class documents.
// ---------------------------------------------------------------------

#[derive(Clone, Debug)]
struct SpriteBone {
    name: String,
    guid: String,
    position: [f32; 3],
    rotation: [f32; 4],
    length: f32,
    parent_id: i32,
    color: u32,
}

#[derive(Clone, Debug)]
struct SpriteSubMesh {
    first_byte: u32,
    index_count: u32,
    topology: i32,
    base_vertex: u32,
    first_vertex: u32,
    vertex_count: u32,
    aabb_center: [f32; 3],
    aabb_extent: [f32; 3],
}

/// One vertex channel of a Sprite render-data vertex
/// block: (stream, offset, format, dimension). The
/// channel's position in the serialized array is its
/// VertexAttribute index (0 = position, 4 = TexCoord0,
/// 12 = blend weight, 13 = blend indices).
type SpriteChannel = (u8, u8, u8, u8);

#[derive(Clone, Debug)]
struct SpriteData {
    name: String,
    rect: [f32; 4],
    offset: [f32; 2],
    border: [f32; 4],
    pixels_to_units: f32,
    pivot: [f32; 2],
    extrude: u32,
    is_polygon: bool,
    texture: PPtr,
    alpha_texture: PPtr,
    secondary_textures: Vec<(PPtr, String)>,
    submeshes: Vec<SpriteSubMesh>,
    index_buffer: Vec<u8>,
    vertex_count: u32,
    channels: Vec<SpriteChannel>,
    vertex_data: Vec<u8>,
    bind_poses: Vec<[f32; 16]>,
    texture_rect: [f32; 4],
    texture_rect_offset: [f32; 2],
    atlas_rect_offset: [f32; 2],
    settings_raw: u32,
    uv_transform: [f32; 4],
    downscale_multiplier: f32,
    physics_shapes: Vec<Vec<[f32; 2]>>,
    bones: Vec<SpriteBone>,
    scriptable_objects: Vec<PPtr>,
    sprite_atlas: PPtr,
}

/// Parse a Sprite payload under the pinned layout,
/// fitted byte-exact against Unity 2020.3.25 and
/// 2022.3.22 player files (Colony City + NTRaholic
/// seats: 1,784 + 3,211 sprites exact-consumed, values
/// cross-checked against the reference reader), plus
/// the Unity 6000-era tail variant fitted on the
/// Maji_Iki seat (6000.2.8f1: 5,201 sprites, each
/// carrying the 4-byte empty m_ScriptableObjects count
/// the classic layout refused on). `unity_version`
/// only orders the tail race, as in the mesh arm.
/// Any structural surprise or trailing byte refuses.
fn parse_sprite(
    payload: &[u8],
    little: bool,
    unity_version: Option<&str>,
) -> Result<SpriteData, String> {
    let fail = |what: &str| format!("sprite parse ran out of payload at {what}");
    let mut cursor = MediaCursor::new(payload, little);
    let name = cursor.string().ok_or_else(|| fail("m_Name"))?;
    let mut rect = [0.0_f32; 4];
    for slot in &mut rect {
        *slot = cursor.f32().ok_or_else(|| fail("m_Rect"))?;
    }
    let mut offset = [0.0_f32; 2];
    for slot in &mut offset {
        *slot = cursor.f32().ok_or_else(|| fail("m_Offset"))?;
    }
    let mut border = [0.0_f32; 4];
    for slot in &mut border {
        *slot = cursor.f32().ok_or_else(|| fail("m_Border"))?;
    }
    let pixels_to_units = cursor.f32().ok_or_else(|| fail("m_PixelsToUnits"))?;
    let mut pivot = [0.0_f32; 2];
    for slot in &mut pivot {
        *slot = cursor.f32().ok_or_else(|| fail("m_Pivot"))?;
    }
    let extrude = cursor.u32().ok_or_else(|| fail("m_Extrude"))?;
    let is_polygon = cursor.boolean().ok_or_else(|| fail("m_IsPolygon"))?;
    cursor.align();
    cursor.take(24).ok_or_else(|| fail("m_RenderDataKey"))?;
    let tag_count = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("m_AtlasTags count"))?;
    for _ in 0..tag_count {
        cursor.string().ok_or_else(|| fail("m_AtlasTags"))?;
    }
    let sprite_atlas = read_pptr(&mut cursor).ok_or_else(|| fail("m_SpriteAtlas"))?;
    // m_RD (SpriteRenderData)
    let texture = read_pptr(&mut cursor).ok_or_else(|| fail("m_RD.texture"))?;
    let alpha_texture = read_pptr(&mut cursor).ok_or_else(|| fail("m_RD.alphaTexture"))?;
    let secondary_count = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("m_RD secondaryTextures count"))?;
    let mut secondary_textures = Vec::with_capacity(secondary_count);
    for _ in 0..secondary_count {
        let pptr = read_pptr(&mut cursor).ok_or_else(|| fail("m_RD secondaryTextures"))?;
        let sec_name = cursor
            .string()
            .ok_or_else(|| fail("m_RD secondaryTextures name"))?;
        secondary_textures.push((pptr, sec_name));
    }
    let submesh_count = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("m_RD m_SubMeshes count"))?;
    let mut submeshes = Vec::with_capacity(submesh_count);
    for _ in 0..submesh_count {
        let first_byte = cursor.u32().ok_or_else(|| fail("submesh firstByte"))?;
        let index_count = cursor.u32().ok_or_else(|| fail("submesh indexCount"))?;
        let topology = cursor.i32().ok_or_else(|| fail("submesh topology"))?;
        let base_vertex = cursor.u32().ok_or_else(|| fail("submesh baseVertex"))?;
        let first_vertex = cursor.u32().ok_or_else(|| fail("submesh firstVertex"))?;
        let vertex_count = cursor.u32().ok_or_else(|| fail("submesh vertexCount"))?;
        let mut aabb_center = [0.0_f32; 3];
        for slot in &mut aabb_center {
            *slot = cursor.f32().ok_or_else(|| fail("submesh localAABB"))?;
        }
        let mut aabb_extent = [0.0_f32; 3];
        for slot in &mut aabb_extent {
            *slot = cursor.f32().ok_or_else(|| fail("submesh localAABB"))?;
        }
        submeshes.push(SpriteSubMesh {
            first_byte,
            index_count,
            topology,
            base_vertex,
            first_vertex,
            vertex_count,
            aabb_center,
            aabb_extent,
        });
    }
    let index_buffer = cursor
        .byte_array()
        .ok_or_else(|| fail("m_RD m_IndexBuffer"))?
        .to_vec();
    let vertex_count = cursor
        .u32()
        .ok_or_else(|| fail("m_RD m_VertexData m_VertexCount"))?;
    if vertex_count > MESH_ELEMENTS_MAX as u32 {
        return Err(format!(
            "sprite vertex count {vertex_count} exceeds the element bound"
        ));
    }
    let channel_count = cursor
        .count(64)
        .ok_or_else(|| fail("m_RD m_VertexData m_Channels count"))?;
    let mut channels = Vec::with_capacity(channel_count);
    for _ in 0..channel_count {
        channels.push((
            cursor.u8().ok_or_else(|| fail("channel stream"))?,
            cursor.u8().ok_or_else(|| fail("channel offset"))?,
            cursor.u8().ok_or_else(|| fail("channel format"))?,
            cursor.u8().ok_or_else(|| fail("channel dimension"))?,
        ));
    }
    cursor.align();
    let vertex_data = cursor
        .byte_array()
        .ok_or_else(|| fail("m_RD m_VertexData m_Data"))?
        .to_vec();
    let bind_count = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("m_RD m_Bindpose count"))?;
    let mut bind_poses = Vec::with_capacity(bind_count);
    for _ in 0..bind_count {
        let mut matrix = [0.0_f32; 16];
        for slot in &mut matrix {
            *slot = cursor.f32().ok_or_else(|| fail("m_RD m_Bindpose"))?;
        }
        bind_poses.push(matrix);
    }
    let mut texture_rect = [0.0_f32; 4];
    for slot in &mut texture_rect {
        *slot = cursor.f32().ok_or_else(|| fail("m_RD textureRect"))?;
    }
    let mut texture_rect_offset = [0.0_f32; 2];
    for slot in &mut texture_rect_offset {
        *slot = cursor.f32().ok_or_else(|| fail("m_RD textureRectOffset"))?;
    }
    let mut atlas_rect_offset = [0.0_f32; 2];
    for slot in &mut atlas_rect_offset {
        *slot = cursor.f32().ok_or_else(|| fail("m_RD atlasRectOffset"))?;
    }
    let settings_raw = cursor.u32().ok_or_else(|| fail("m_RD settingsRaw"))?;
    let mut uv_transform = [0.0_f32; 4];
    for slot in &mut uv_transform {
        *slot = cursor.f32().ok_or_else(|| fail("m_RD uvTransform"))?;
    }
    let downscale_multiplier = cursor
        .f32()
        .ok_or_else(|| fail("m_RD downscaleMultiplier"))?;
    let shape_count = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("m_PhysicsShape count"))?;
    let mut physics_shapes = Vec::with_capacity(shape_count);
    for _ in 0..shape_count {
        let point_count = cursor
            .count(MESH_ELEMENTS_MAX)
            .ok_or_else(|| fail("m_PhysicsShape points count"))?;
        let mut points = Vec::with_capacity(point_count);
        for _ in 0..point_count {
            points.push([
                cursor.f32().ok_or_else(|| fail("m_PhysicsShape point"))?,
                cursor.f32().ok_or_else(|| fail("m_PhysicsShape point"))?,
            ]);
        }
        physics_shapes.push(points);
    }
    let bone_count = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("m_Bones count"))?;
    let mut bones = Vec::with_capacity(bone_count);
    for _ in 0..bone_count {
        let bone_name = cursor.string().ok_or_else(|| fail("m_Bones name"))?;
        let guid = cursor.string().ok_or_else(|| fail("m_Bones guid"))?;
        let mut position = [0.0_f32; 3];
        for slot in &mut position {
            *slot = cursor.f32().ok_or_else(|| fail("m_Bones position"))?;
        }
        let mut rotation = [0.0_f32; 4];
        for slot in &mut rotation {
            *slot = cursor.f32().ok_or_else(|| fail("m_Bones rotation"))?;
        }
        let length = cursor.f32().ok_or_else(|| fail("m_Bones length"))?;
        let parent_id = cursor.i32().ok_or_else(|| fail("m_Bones parentId"))?;
        let color = cursor.u32().ok_or_else(|| fail("m_Bones color"))?;
        bones.push(SpriteBone {
            name: bone_name,
            guid,
            position,
            rotation,
            length,
            parent_id,
            color,
        });
    }
    // Tail race: the classic layout closes at
    // m_Bones; the Unity 6000-era layout appends
    // m_ScriptableObjects (a counted PPtr array)
    // after it. The version hint orders the race;
    // a variant wins only by closing the payload
    // exactly, and any other trailing bytes refuse.
    let saved = cursor.position;
    let (hint_major, _) = parse_unity_version_hint(unity_version);
    let tail_first = hint_major >= 6000;
    let mut scriptable_objects: Vec<PPtr> = Vec::new();
    let mut tail_matched = false;
    for use_tail in if tail_first {
        [true, false]
    } else {
        [false, true]
    } {
        if use_tail {
            if let Some(objects) = parse_sprite_scriptable_tail(payload, little, saved) {
                scriptable_objects = objects;
                tail_matched = true;
                break;
            }
        } else if saved == payload.len() {
            tail_matched = true;
            break;
        }
    }
    if !tail_matched {
        return Err(format!(
            "sprite payload carries {} trailing bytes under the pinned layout",
            payload.len() - saved
        ));
    }
    Ok(SpriteData {
        name,
        rect,
        offset,
        border,
        pixels_to_units,
        pivot,
        extrude,
        is_polygon,
        texture,
        alpha_texture,
        secondary_textures,
        submeshes,
        index_buffer,
        vertex_count,
        channels,
        vertex_data,
        bind_poses,
        texture_rect,
        texture_rect_offset,
        atlas_rect_offset,
        settings_raw,
        uv_transform,
        downscale_multiplier,
        physics_shapes,
        bones,
        scriptable_objects,
        sprite_atlas,
    })
}

/// The Unity 6000-era Sprite tail: m_ScriptableObjects,
/// a counted array of PPtrs serialized after m_Bones.
/// Returns the entries only when the tail closes the
/// payload exactly.
fn parse_sprite_scriptable_tail(payload: &[u8], little: bool, saved: usize) -> Option<Vec<PPtr>> {
    let mut cursor = MediaCursor {
        bytes: payload,
        little,
        position: saved,
    };
    let count = cursor.count(MESH_ELEMENTS_MAX)?;
    let mut objects = Vec::with_capacity(count);
    for _ in 0..count {
        objects.push(read_pptr(&mut cursor)?);
    }
    if !cursor.at_end() {
        return None;
    }
    Some(objects)
}

/// The media-census record for one Sprite payload:
/// the identity and geometry facts the census surface
/// carries (name, rect, pivot, pixels-to-units, the
/// texture and atlas pointers, tessellation and
/// skinning counts), without the payload route's full
/// vertex decode. `None` when the payload does not
/// parse under the pinned layout (either era variant).
pub(crate) fn sprite_media_record(
    payload: &[u8],
    little: bool,
    unity_version: Option<&str>,
) -> Option<Value> {
    let sprite = parse_sprite(payload, little, unity_version).ok()?;
    Some(json!({
        "bind_pose_count": sprite.bind_poses.len(),
        "bone_count": sprite.bones.len(),
        "is_polygon": sprite.is_polygon,
        "name": sprite.name,
        "physics_shape_count": sprite.physics_shapes.len(),
        "pixels_to_units": sprite.pixels_to_units,
        "pivot": sprite.pivot,
        "rect": sprite.rect,
        "scriptable_object_count": sprite.scriptable_objects.len(),
        "sprite_atlas": pptr_json(sprite.sprite_atlas),
        "submesh_count": sprite.submeshes.len(),
        "texture": pptr_json(sprite.texture),
        "vertex_count": sprite.vertex_count,
    }))
}

/// Byte width of one vertex-channel component under
/// the Unity >= 2019 VertexFormat table (the table the
/// CF-1 arm corrected for the mesh skin stream).
fn sprite_format_size(format: u8) -> Option<usize> {
    Some(match format {
        0 | 10 | 11 => 4,
        1 | 4 | 5 | 8 | 9 => 2,
        2 | 3 | 6 | 7 => 1,
        _ => return None,
    })
}

/// The decoded per-vertex rows of one sprite: the
/// position and TexCoord0 channels plus, where the
/// sprite is skinned, the blend weight / blend index
/// channels (VertexAttribute 12 / 13).
struct SpriteVertices {
    positions: Vec<[f32; 3]>,
    uvs: Option<Vec<[f32; 2]>>,
    bone_weights: Option<Vec<[f32; 4]>>,
    bone_indices: Option<Vec<[u32; 4]>>,
    weight_sum_max_deviation: Option<f32>,
}

/// Decode the vertex rows from a sprite's serialized
/// VertexData. Streams are laid out sequentially in
/// the data blob, each stream's stride the maximum
/// channel end inside it. A channel whose format or
/// geometry does not fit the blob refuses by name.
fn decode_sprite_vertices(sprite: &SpriteData, little: bool) -> Result<SpriteVertices, String> {
    let attribute = |index: usize| -> Option<SpriteChannel> { sprite.channels.get(index).copied() };
    let stream_stride = |stream: u8| -> Option<usize> {
        let mut stride = 0_usize;
        for &(ch_stream, ch_offset, ch_format, ch_dim) in &sprite.channels {
            if ch_stream == stream && ch_dim > 0 {
                let end = ch_offset as usize + ch_dim as usize * sprite_format_size(ch_format)?;
                stride = stride.max(end);
            }
        }
        Some(stride)
    };
    let stream_base = |stream: u8| -> Option<usize> {
        let mut base = 0_usize;
        for lower in 0..stream {
            base += stream_stride(lower)? * sprite.vertex_count as usize;
        }
        Some(base)
    };
    let read_row = |index: usize, components: usize| -> Result<Option<Vec<Vec<f32>>>, String> {
        let Some((stream, offset, format, dimension)) = attribute(index) else {
            return Ok(None);
        };
        if dimension == 0 {
            return Ok(None);
        }
        if dimension as usize != components {
            return Err(format!(
                "sprite vertex attribute {index} carries dimension {dimension}, expected {components}"
            ));
        }
        let base = stream_base(stream)
            .ok_or_else(|| format!("sprite vertex attribute {index} has an unknown format"))?;
        let stride = stream_stride(stream)
            .ok_or_else(|| format!("sprite vertex attribute {index} has an unknown format"))?;
        let mut rows = Vec::with_capacity(sprite.vertex_count as usize);
        for vertex in 0..sprite.vertex_count as usize {
            let at = base + vertex * stride + offset as usize;
            let mut row = Vec::with_capacity(components);
            for component in 0..components {
                let size = sprite_format_size(format).ok_or_else(|| {
                    format!("sprite vertex attribute {index} format {format} is unknown")
                })?;
                row.push(
                    read_channel_f32(&sprite.vertex_data, at + component * size, format, little)
                        .ok_or_else(|| {
                            format!("sprite vertex attribute {index} overruns the vertex data blob")
                        })?,
                );
            }
            rows.push(row);
        }
        Ok(Some(rows))
    };
    let positions = read_row(0, 3)?
        .ok_or_else(|| "sprite carries no position channel".to_string())?
        .iter()
        .map(|row| [row[0], row[1], row[2]])
        .collect::<Vec<_>>();
    let uvs =
        read_row(4, 2)?.map(|rows| rows.iter().map(|row| [row[0], row[1]]).collect::<Vec<_>>());
    let bone_weights = read_row(12, 4)?.map(|rows| {
        rows.iter()
            .map(|row| [row[0], row[1], row[2], row[3]])
            .collect::<Vec<_>>()
    });
    let bone_indices = read_row(13, 4)?.map(|rows| {
        rows.iter()
            .map(|row| [row[0] as u32, row[1] as u32, row[2] as u32, row[3] as u32])
            .collect::<Vec<_>>()
    });
    let weight_sum_max_deviation = bone_weights.as_ref().map(|rows| {
        rows.iter()
            .map(|row| (row.iter().sum::<f32>() - 1.0).abs())
            .fold(0.0_f32, f32::max)
    });
    Ok(SpriteVertices {
        positions,
        uvs,
        bone_weights,
        bone_indices,
        weight_sum_max_deviation,
    })
}

#[derive(Clone, Debug)]
struct SpriteRendererData {
    game_object: PPtr,
    enabled: bool,
    materials: Vec<PPtr>,
    sprite: PPtr,
    color: [f32; 4],
    flip_x: bool,
    flip_y: bool,
    draw_mode: i32,
    size: [f32; 2],
    adaptive_mode_threshold: f32,
    sprite_tile_mode: i32,
    was_sprite_assigned: bool,
    mask_interaction: i32,
    sprite_sort_point: i32,
    sorting_layer_id: i32,
    sorting_layer: i16,
    sorting_order: i16,
}

/// Parse a SpriteRenderer payload under the pinned
/// layout (fitted byte-exact against Unity 2020.3.25
/// and 2022.3.22 player files: 354 + 3,280 renderers
/// exact-consumed), then cross-validate against the
/// file's own object table — an in-file sprite pointer
/// must resolve to a Sprite object and the GameObject
/// pointer to a GameObject. A payload that consumes
/// exactly but fails validation is not believed.
fn parse_sprite_renderer(
    payload: &[u8],
    little: bool,
    class_of: &std::collections::HashMap<i64, i64>,
) -> Result<SpriteRendererData, String> {
    let fail = |what: &str| format!("sprite renderer parse ran out of payload at {what}");
    let mut cursor = MediaCursor::new(payload, little);
    let game_object = read_pptr(&mut cursor).ok_or_else(|| fail("m_GameObject"))?;
    let enabled = cursor.boolean().ok_or_else(|| fail("m_Enabled"))?;
    cursor.take(9).ok_or_else(|| fail("renderer flag bytes"))?;
    cursor.align();
    cursor.u32().ok_or_else(|| fail("m_RenderingLayerMask"))?;
    cursor.i32().ok_or_else(|| fail("m_RendererPriority"))?;
    cursor.take(4).ok_or_else(|| fail("lightmap index pair"))?;
    cursor
        .take(32)
        .ok_or_else(|| fail("lightmap tiling offsets"))?;
    let material_count = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("m_Materials count"))?;
    let mut materials = Vec::with_capacity(material_count);
    for _ in 0..material_count {
        materials.push(read_pptr(&mut cursor).ok_or_else(|| fail("m_Materials"))?);
    }
    cursor.take(4).ok_or_else(|| fail("m_StaticBatchInfo"))?;
    read_pptr(&mut cursor).ok_or_else(|| fail("m_StaticBatchRoot"))?;
    read_pptr(&mut cursor).ok_or_else(|| fail("m_ProbeAnchor"))?;
    read_pptr(&mut cursor).ok_or_else(|| fail("m_LightProbeVolumeOverride"))?;
    let sorting_layer_id = cursor.i32().ok_or_else(|| fail("m_SortingLayerID"))?;
    let sorting_layer = {
        let raw = cursor.take(2).ok_or_else(|| fail("m_SortingLayer"))?;
        if little {
            i16::from_le_bytes(raw.try_into().unwrap())
        } else {
            i16::from_be_bytes(raw.try_into().unwrap())
        }
    };
    let sorting_order = {
        let raw = cursor.take(2).ok_or_else(|| fail("m_SortingOrder"))?;
        if little {
            i16::from_le_bytes(raw.try_into().unwrap())
        } else {
            i16::from_be_bytes(raw.try_into().unwrap())
        }
    };
    let sprite = read_pptr(&mut cursor).ok_or_else(|| fail("m_Sprite"))?;
    let mut color = [0.0_f32; 4];
    for slot in &mut color {
        *slot = cursor.f32().ok_or_else(|| fail("m_Color"))?;
    }
    let flip_x = cursor.boolean().ok_or_else(|| fail("m_FlipX"))?;
    let flip_y = cursor.boolean().ok_or_else(|| fail("m_FlipY"))?;
    cursor.align();
    let draw_mode = cursor.i32().ok_or_else(|| fail("m_DrawMode"))?;
    let mut size = [0.0_f32; 2];
    for slot in &mut size {
        *slot = cursor.f32().ok_or_else(|| fail("m_Size"))?;
    }
    let adaptive_mode_threshold = cursor
        .f32()
        .ok_or_else(|| fail("m_AdaptiveModeThreshold"))?;
    let sprite_tile_mode = cursor.i32().ok_or_else(|| fail("m_SpriteTileMode"))?;
    let was_sprite_assigned = cursor
        .boolean()
        .ok_or_else(|| fail("m_WasSpriteAssigned"))?;
    cursor.align();
    let mask_interaction = cursor.i32().ok_or_else(|| fail("m_MaskInteraction"))?;
    let sprite_sort_point = cursor.i32().ok_or_else(|| fail("m_SpriteSortPoint"))?;
    if !cursor.at_end() {
        return Err(format!(
            "sprite renderer payload carries {} trailing bytes under the pinned layout",
            payload.len() - cursor.position
        ));
    }
    if sprite.0 == 0 && sprite.1 != 0 && class_of.get(&sprite.1) != Some(&CLASS_SPRITE) {
        return Err(
            "sprite renderer sprite pointer does not resolve to a Sprite object in the file's object table"
                .to_string(),
        );
    }
    if game_object.0 == 0 && class_of.get(&game_object.1) != Some(&CLASS_GAME_OBJECT) {
        return Err(
            "sprite renderer game object pointer does not resolve to a GameObject in the file's object table"
                .to_string(),
        );
    }
    Ok(SpriteRendererData {
        game_object,
        enabled,
        materials,
        sprite,
        color,
        flip_x,
        flip_y,
        draw_mode,
        size,
        adaptive_mode_threshold,
        sprite_tile_mode,
        was_sprite_assigned,
        mask_interaction,
        sprite_sort_point,
        sorting_layer_id,
        sorting_layer,
        sorting_order,
    })
}

/// A display name for a class id in component lists:
/// the arm's own classes plus the common component
/// classes; anything else is reported by number only.
fn component_class_name(class_id: i64) -> Option<&'static str> {
    match class_id {
        CLASS_GAME_OBJECT => Some("GameObject"),
        CLASS_TRANSFORM => Some("Transform"),
        20 => Some("Camera"),
        23 => Some("MeshRenderer"),
        33 => Some("MeshFilter"),
        82 => Some("AudioSource"),
        95 => Some("Animator"),
        108 => Some("Light"),
        CLASS_MONO_BEHAVIOUR => Some("MonoBehaviour"),
        CLASS_SKINNED_MESH_RENDERER => Some("SkinnedMeshRenderer"),
        198 => Some("ParticleSystem"),
        199 => Some("ParticleSystemRenderer"),
        CLASS_SPRITE_RENDERER => Some("SpriteRenderer"),
        CLASS_RECT_TRANSFORM => Some("RectTransform"),
        _ => None,
    }
}

// ---------------------------------------------------------------------
// AnimationClip (74): streamed frame decode + clip document
// ---------------------------------------------------------------------

/// One key inside one streamed frame (five words:
/// curve index, in-slope, out-slope, weight, value).
#[derive(Clone, Copy)]
struct StreamKey {
    curve: u32,
    in_slope: f32,
    out_slope: f32,
    weight: f32,
    value: f32,
}

/// The decoded streamed clip: its frames plus the
/// sentinel/closing shape flags.
struct StreamedFrames {
    frames: Vec<(f32, Vec<StreamKey>)>,
    opens_with_sentinel: bool,
    closes_empty: bool,
}

/// Decode the streamed clip word stream into frames:
/// (time, keys). The stream opens with a sentinel
/// frame at -FLT_MAX holding every streamed curve's
/// initial key and closes with an empty frame at
/// +infinity (bundle-native DESIGN, proven on the
/// aria-succubism title). Structural overruns refuse;
/// the sentinel/closing shape is reported, not
/// enforced, so era drift surfaces in the facts.
fn decode_streamed_frames(words: &[u32]) -> Result<StreamedFrames, String> {
    if words.is_empty() {
        return Err("streamed clip carries no data words".to_string());
    }
    let mut frames = Vec::new();
    let mut position = 0_usize;
    while position < words.len() {
        if words.len() - position < 2 {
            return Err("streamed clip ends inside a frame header".to_string());
        }
        let time = f32::from_bits(words[position]);
        let count = words[position + 1] as usize;
        position += 2;
        let key_words = count
            .checked_mul(5)
            .ok_or("streamed frame key count overflows")?;
        if words.len() - position < key_words {
            return Err("streamed clip ends inside a frame's keys".to_string());
        }
        let mut keys = Vec::with_capacity(count);
        for _ in 0..count {
            keys.push(StreamKey {
                curve: words[position],
                in_slope: f32::from_bits(words[position + 1]),
                out_slope: f32::from_bits(words[position + 2]),
                // words[position + 3] is the weight field;
                // which side's weight it is, the evidence
                // does not assign — it is emitted verbatim
                // as `weight`, never interpreted.
                weight: f32::from_bits(words[position + 3]),
                value: f32::from_bits(words[position + 4]),
            });
            position += 5;
        }
        frames.push((time, keys));
    }
    let opens_with_sentinel = frames
        .first()
        .map(|(time, _)| *time == -f32::MAX)
        .unwrap_or(false);
    let closes_empty = frames
        .last()
        .map(|(time, keys)| *time == f32::INFINITY && keys.is_empty())
        .unwrap_or(false);
    Ok(StreamedFrames {
        frames,
        opens_with_sentinel,
        closes_empty,
    })
}

/// Lane count + kind for one generic binding under the
/// rung's classification: Transform (type 4) attribute
/// 1/2/3/4 → position(3) / rotation(4) / scale(3) /
/// euler(3); PPtr bindings consume no packed lanes;
/// everything else is a single float lane.
fn binding_lanes(binding: &GenericBindingRow) -> (usize, &'static str) {
    if binding.is_pptr_curve {
        return (0, "pptr");
    }
    if binding.type_id == 4 {
        match binding.attribute {
            1 => (3, "position"),
            2 => (4, "rotation"),
            3 => (3, "scale"),
            4 => (3, "euler"),
            _ => (1, "float"),
        }
    } else {
        (1, "float")
    }
}

/// CRC-32 (IEEE 802.3, reflected, polynomial 0xEDB88320)
/// — the hash Unity's AnimationClip binding constant
/// stores for both a binding's target path and, for
/// script (MonoBehaviour) bindings, its attribute
/// (property) name. Proven against ground truth on the
/// Hypnotic Eyes title: CRC32("Value") == 3702945584
/// (the attribute hash on all 143 of its bindings) and
/// CRC32("Parameters/ParamAngleX") == 397467875 (a
/// binding path hash), 16/16 distinct path hashes
/// resolving to Cubism parameter paths.
pub(crate) fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Resolve a script binding's attribute hash against a
/// dictionary of candidate property names. Only
/// hash-shaped attributes (> 255) are attempted: small
/// attributes are numeric codes (Transform position /
/// rotation / scale / euler), not hashes. A hit is a
/// CRC32 preimage from the dictionary — recorded as a
/// resolution, never a guess: no hit, no name.
fn resolve_attribute_name(attribute: u32) -> Option<&'static str> {
    if attribute <= 255 {
        return None;
    }
    const CANDIDATES: &[&str] = &[
        "Value",
        "Weight",
        "Opacity",
        "BlendShape",
        "FillAmount",
        "Alpha",
        "Color",
        "Text",
        "Amount",
        "Progress",
        "Threshold",
        "Intensity",
        "Volume",
        "Pitch",
        "Speed",
        "Range",
        "Power",
        "Strength",
        "Size",
        "Angle",
        "Offset",
        "Level",
        "Form",
        "State",
        "Time",
        "Duration",
        "Rate",
        "Count",
        "Open",
        "Close",
        "Enabled",
        "Visibility",
        "Emission",
        "Height",
        "Width",
        "Position",
        "Rotation",
        "Scale",
        "EyeOpen",
        "MouthOpen",
        "Brow",
        "Cheek",
        "Blush",
        "Tear",
        "m_IsActive",
        "m_Enabled",
        "m_Value",
    ];
    CANDIDATES
        .iter()
        .find(|name| crc32_ieee(name.as_bytes()) == attribute)
        .copied()
}

/// Binding-path resolver for one SerializedFile: the
/// Transform hierarchy's full paths, indexed by the
/// CRC32 of every Animator-relative suffix (a binding
/// path is relative to its Animator's root, so the
/// full path "PERS X/Parameters/ParamA" also indexes
/// "Parameters/ParamA" and "ParamA"). A hash resolving
/// to exactly one distinct suffix is resolved; several
/// distinct suffixes under one hash (a CRC collision or
/// genuinely repeated relative paths with different
/// tails) stay unresolved, with every candidate full
/// path carried for the record.
#[derive(Default)]
struct BindingPathResolver {
    full_paths_by_hash: std::collections::BTreeMap<u32, Vec<String>>,
    suffixes_by_hash: std::collections::BTreeMap<u32, Vec<String>>,
}

impl BindingPathResolver {
    fn from_full_paths(paths: &[String]) -> Self {
        let mut resolver = Self::default();
        for full in paths {
            let components: Vec<&str> = full.split('/').collect();
            for start in 0..components.len() {
                let suffix = components[start..].join("/");
                let hash = crc32_ieee(suffix.as_bytes());
                let fulls = resolver.full_paths_by_hash.entry(hash).or_default();
                if !fulls.contains(full) {
                    fulls.push(full.clone());
                }
                let suffixes = resolver.suffixes_by_hash.entry(hash).or_default();
                if !suffixes.contains(&suffix) {
                    suffixes.push(suffix);
                }
            }
        }
        for fulls in resolver.full_paths_by_hash.values_mut() {
            fulls.sort();
        }
        for suffixes in resolver.suffixes_by_hash.values_mut() {
            suffixes.sort();
        }
        resolver
    }

    /// (unique suffix, candidate full paths) for a hash.
    fn resolve(&self, hash: u32) -> (Option<&str>, &[String]) {
        let suffix = match self.suffixes_by_hash.get(&hash) {
            Some(suffixes) if suffixes.len() == 1 => Some(suffixes[0].as_str()),
            _ => None,
        };
        let fulls = self
            .full_paths_by_hash
            .get(&hash)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        (suffix, fulls)
    }
}

fn read_i32_le(bytes: &[u8], offset: usize, little: bool) -> Option<i32> {
    let raw = bytes.get(offset..offset + 4)?;
    Some(if little {
        i32::from_le_bytes(raw.try_into().ok()?)
    } else {
        i32::from_be_bytes(raw.try_into().ok()?)
    })
}

fn read_i64_le(bytes: &[u8], offset: usize, little: bool) -> Option<i64> {
    let raw = bytes.get(offset..offset + 8)?;
    Some(if little {
        i64::from_le_bytes(raw.try_into().ok()?)
    } else {
        i64::from_be_bytes(raw.try_into().ok()?)
    })
}

/// GameObject (1) name from its payload: the component
/// array (count + one 12-byte PPtr per component), the
/// layer word, then the length-prefixed name.
fn game_object_name(payload: &[u8], little: bool) -> Option<String> {
    let components = read_i32_le(payload, 0, little)?;
    if !(0..=4096).contains(&components) {
        return None;
    }
    let name_offset = 4 + (components as usize) * 12 + 4;
    let length = read_i32_le(payload, name_offset, little)?;
    if !(0..=8192).contains(&length) {
        return None;
    }
    let bytes = payload.get(name_offset + 4..name_offset + 4 + length as usize)?;
    Some(String::from_utf8_lossy(bytes).into_owned())
}

/// Transform (4) / RectTransform (224) links from a
/// payload: (GameObject path id, father Transform path
/// id). Layout prefix: m_GameObject PPtr (12 bytes),
/// local rotation/position/scale (40 bytes), the
/// children array (count + 12-byte PPtrs), then
/// m_Father.
fn transform_links(payload: &[u8], little: bool) -> Option<(i64, i64)> {
    let game_object = read_i64_le(payload, 4, little)?;
    let children = read_i32_le(payload, 52, little)?;
    if !(0..=65536).contains(&children) {
        return None;
    }
    let father_offset = 52 + 4 + (children as usize) * 12;
    let father = read_i64_le(payload, father_offset + 4, little)?;
    Some((game_object, father))
}

/// Build the binding-path resolver for one
/// SerializedFile from its GameObject + Transform
/// payloads. Objects whose fixed-layout prefix does not
/// parse are skipped (counted in the resolver's absence,
/// never guessed); the resolver is evidence for the
/// clip documents of this file only.
fn build_path_resolver(summary: &SfSummary, bytes: &[u8]) -> BindingPathResolver {
    let mut go_names: std::collections::BTreeMap<i64, String> = std::collections::BTreeMap::new();
    let mut transforms: std::collections::BTreeMap<i64, (i64, i64)> =
        std::collections::BTreeMap::new();
    for payload in &summary.payloads {
        let Some(slice) = payload_slice(bytes, summary, payload) else {
            continue;
        };
        match payload.class_id {
            1 => {
                if let Some(name) = game_object_name(slice, summary.little) {
                    go_names.insert(payload.path_id, name);
                }
            }
            4 | 224 => {
                if let Some(links) = transform_links(slice, summary.little) {
                    transforms.insert(payload.path_id, links);
                }
            }
            _ => {}
        }
    }
    let mut full_paths = Vec::new();
    for (transform_id, (go_id, _)) in &transforms {
        let mut components = Vec::new();
        let mut current = Some(*transform_id);
        let mut guard = 0_usize;
        while let Some(id) = current {
            guard += 1;
            if guard > 256 {
                components.clear();
                break;
            }
            let Some((go, father)) = transforms.get(&id) else {
                components.clear();
                break;
            };
            let _ = go_id;
            match go_names.get(go) {
                Some(name) => components.push(name.clone()),
                None => {
                    components.clear();
                    break;
                }
            }
            current = if *father == 0 { None } else { Some(*father) };
        }
        if !components.is_empty() {
            components.reverse();
            full_paths.push(components.join("/"));
        }
    }
    let mut resolver = BindingPathResolver::from_full_paths(&full_paths);
    // A binding path hash of 0 is CRC32(""): the
    // Animator root itself. Register single-component
    // (root) paths under it, with the empty suffix.
    for full in &full_paths {
        if !full.contains('/') {
            resolver
                .full_paths_by_hash
                .entry(0)
                .or_default()
                .push(full.clone());
            resolver
                .suffixes_by_hash
                .entry(0)
                .or_default()
                .push(String::new());
        }
    }
    resolver
}

/// Reconstruct the packed (streamed / dense / constant)
/// curves of one clip from its retained raw data.
/// Returns (curves, per-kind counts, notes): a segment
/// that does not reconstruct refuses by name in the
/// notes while the rest of the document still lands.
fn build_packed_curves(
    raw: &ClipRaw,
    start_time: f32,
    resolver: Option<&BindingPathResolver>,
) -> (
    Vec<Value>,
    BTreeMap<&'static str, usize>,
    Vec<String>,
    Option<f32>,
) {
    let mut curves = Vec::new();
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut notes = Vec::new();
    let muscle: &MuscleClipRaw = match &raw.muscle {
        Some(muscle) => muscle,
        None => {
            notes.push(
                "muscle clip did not parse under the pinned layout; packed curves unavailable"
                    .to_string(),
            );
            return (curves, counts, notes, None);
        }
    };
    let streamed_end = muscle.streamed_curve_count as usize;
    let dense_end = streamed_end + muscle.dense_curve_count as usize;
    let const_end = dense_end + muscle.constant_values.len();
    // Streamed frames, decoded once for all bindings.
    let frames = if streamed_end > 0 {
        match decode_streamed_frames(&muscle.streamed_words) {
            Ok(decoded) => {
                let StreamedFrames {
                    frames,
                    opens_with_sentinel: sentinel,
                    closes_empty: closing,
                } = decoded;
                if !sentinel {
                    notes.push(
                        "streamed clip does not open with the -FLT_MAX sentinel frame".to_string(),
                    );
                }
                if !closing {
                    notes.push(
                        "streamed clip does not close with the empty +infinity frame".to_string(),
                    );
                }
                Some(frames)
            }
            Err(error) => {
                notes.push(format!("streamed curves refused: {error}"));
                None
            }
        }
    } else {
        None
    };
    // Data extent: the last real streamed frame time
    // (the sentinel and closing frames are not data),
    // and the dense span's last frame time. The
    // differential oracle's clip length follows the
    // data extent, not the muscle settings window —
    // the two differ by a frame or two on real clips,
    // so the document carries both.
    let mut extent: Option<f32> = None;
    if let Some(frames) = &frames {
        for (time, _) in frames {
            if *time != -f32::MAX && *time != f32::INFINITY {
                extent = Some(extent.map_or(*time, |e: f32| e.max(*time)));
            }
        }
    }
    if muscle.dense_frame_count > 0 && muscle.dense_sample_rate > 0.0 {
        let dense_last = muscle.dense_begin_time
            + (muscle.dense_frame_count - 1) as f32 / muscle.dense_sample_rate;
        extent = Some(extent.map_or(dense_last, |e: f32| e.max(dense_last)));
    }
    let dense_ok = muscle.dense_curve_count == 0
        || muscle.dense_samples.len()
            == (muscle.dense_frame_count.max(0) as usize) * muscle.dense_curve_count as usize;
    if !dense_ok {
        notes.push(format!(
            "dense curves refused: {} samples for {} frames x {} curves",
            muscle.dense_samples.len(),
            muscle.dense_frame_count,
            muscle.dense_curve_count
        ));
    }
    let mut lane_cursor = 0_usize;
    let mut consumed_lanes = vec![false; streamed_end];
    for binding in &raw.bindings {
        let (lanes, kind) = binding_lanes(binding);
        if lanes == 0 {
            continue;
        }
        let range_start = lane_cursor;
        let range_end = lane_cursor + lanes;
        lane_cursor = range_end;
        let take = range_end.min(streamed_end).saturating_sub(range_start);
        for consumed in consumed_lanes.iter_mut().skip(range_start).take(take) {
            *consumed = true;
        }
        let (resolved_suffix, candidate_fulls) = resolver
            .map(|resolver| resolver.resolve(binding.path))
            .unwrap_or((None, &[]));
        let base = json!({
            "attribute": binding.attribute,
            "attribute_resolved": resolve_attribute_name(binding.attribute),
            "custom_type": binding.custom_type,
            "kind": kind,
            "path": binding.path,
            "path_candidates": candidate_fulls,
            "path_resolved": resolved_suffix,
            "script_file": binding.script_file,
            "script_path": binding.script_path,
            "tail_flags": binding.tail_flags,
            "type_id": binding.type_id,
        });
        if range_end <= streamed_end {
            let Some(frames) = &frames else {
                continue;
            };
            // Per-lane key lists, merged on the union of
            // key times with step-hold fill (a lane
            // without a key at a union time holds its
            // previous value; lanes of one binding share
            // frames in practice).
            type LaneKeys = Vec<(f32, f32, f32, f32, f32)>;
            let mut per_lane: Vec<LaneKeys> = vec![Vec::new(); lanes];
            for (time, keys) in frames {
                let time = if *time == -f32::MAX {
                    start_time
                } else {
                    *time
                };
                for key in keys {
                    let curve_index = key.curve as usize;
                    if (range_start..range_end).contains(&curve_index) {
                        per_lane[curve_index - range_start].push((
                            time,
                            key.value,
                            key.in_slope,
                            key.out_slope,
                            key.weight,
                        ));
                    }
                }
            }
            if per_lane.iter().any(|lane| lane.is_empty()) {
                notes.push(format!(
                    "streamed binding at lane {range_start} has a lane with no keys; curve refused"
                ));
                continue;
            }
            let mut times: Vec<f32> = per_lane
                .iter()
                .flat_map(|lane| lane.iter().map(|key| key.0))
                .collect();
            times.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            times.dedup();
            let mut keyframes = Vec::with_capacity(times.len());
            for time in times {
                let mut value = Vec::with_capacity(lanes);
                let mut in_slope = Vec::with_capacity(lanes);
                let mut out_slope = Vec::with_capacity(lanes);
                let mut weight = Vec::with_capacity(lanes);
                for lane in &per_lane {
                    let held = lane
                        .iter()
                        .rev()
                        .find(|key| key.0 <= time)
                        .unwrap_or(&lane[0]);
                    value.push(held.1);
                    in_slope.push(held.2);
                    out_slope.push(held.3);
                    weight.push(held.4);
                }
                keyframes.push(json!({
                    "in_slope": in_slope,
                    "out_slope": out_slope,
                    "time": time,
                    "value": value,
                    "weight": weight,
                }));
            }
            let mut curve = base;
            curve["source"] = json!("streamed");
            curve["keyframes"] = json!(keyframes);
            curves.push(curve);
            *counts.entry(kind).or_insert(0) += 1;
        } else if range_start >= streamed_end && range_end <= dense_end && dense_ok {
            if muscle.dense_sample_rate == 0.0 {
                notes.push("dense curves refused: dense sample rate is zero".to_string());
                continue;
            }
            let local = range_start - streamed_end;
            let frame_count = muscle.dense_frame_count.max(0) as usize;
            let curve_count = muscle.dense_curve_count as usize;
            let mut keyframes = Vec::with_capacity(frame_count);
            for frame in 0..frame_count {
                let mut value = Vec::with_capacity(lanes);
                for lane in 0..lanes {
                    value.push(muscle.dense_samples[frame * curve_count + local + lane]);
                }
                keyframes.push(json!({
                    "in_slope": vec![0.0; lanes],
                    "out_slope": vec![0.0; lanes],
                    "time": muscle.dense_begin_time + frame as f32 / muscle.dense_sample_rate,
                    "value": value,
                }));
            }
            let mut curve = base;
            curve["source"] = json!("dense");
            curve["keyframes"] = json!(keyframes);
            curves.push(curve);
            *counts.entry(kind).or_insert(0) += 1;
        } else if range_start >= dense_end && range_end <= const_end {
            let local = range_start - dense_end;
            let value: Vec<f32> = (0..lanes)
                .map(|lane| muscle.constant_values[local + lane])
                .collect();
            let mut curve = base;
            curve["source"] = json!("constant");
            curve["keyframes"] = json!([{
                "in_slope": vec![0.0; lanes],
                "out_slope": vec![0.0; lanes],
                "time": start_time,
                "value": value,
            }]);
            curves.push(curve);
            *counts.entry(kind).or_insert(0) += 1;
        } else {
            notes.push(format!(
                "binding at lane {range_start} ({lanes} lanes) straddles a clip segment boundary; curve refused"
            ));
        }
    }
    // Streamed curves no binding consumes: emit them at
    // lane grain rather than dropping their keys (the
    // data extent already counted them; the document
    // now carries them).
    if let Some(frames) = &frames {
        for (curve_index, consumed) in consumed_lanes.iter().enumerate().take(streamed_end) {
            if *consumed {
                continue;
            }
            let mut keyframes = Vec::new();
            for (time, keys) in frames {
                if *time == f32::INFINITY {
                    continue;
                }
                let time = if *time == -f32::MAX {
                    start_time
                } else {
                    *time
                };
                for key in keys {
                    if key.curve as usize == curve_index {
                        keyframes.push(json!({
                            "in_slope": key.in_slope,
                            "out_slope": key.out_slope,
                            "time": time,
                            "value": key.value,
                            "weight": key.weight,
                        }));
                    }
                }
            }
            if keyframes.is_empty() {
                notes.push(format!(
                    "streamed curve {curve_index} has no keys and no binding; recorded, not emitted"
                ));
                continue;
            }
            curves.push(json!({
                "curve_index": curve_index,
                "keyframes": keyframes,
                "kind": "float",
                "source": "streamed_unbound",
            }));
            *counts.entry("streamed_unbound").or_insert(0) += 1;
        }
    }
    if lane_cursor != const_end {
        notes.push(format!(
            "bindings account for {lane_cursor} packed lanes; the clip segments carry {const_end} (streamed {streamed_end}, dense {}, constant {})",
            muscle.dense_curve_count,
            muscle.constant_values.len()
        ));
    }
    (curves, counts, notes, extent)
}

/// Build the `fathom-animation-clip/1` document for one
/// clip from the media rung's record + keyframe
/// document and the retained packed data.
fn build_clip_document(
    record: &Value,
    curves_doc: &Value,
    raw: Option<&ClipRaw>,
    path_id: i64,
    resolver: Option<&BindingPathResolver>,
) -> Value {
    let mut curves = Vec::new();
    let mut notes = Vec::new();
    // Legacy editor curves, keyframes verbatim.
    for field in ["rotation", "euler", "position", "scale"] {
        if let Some(rows) = curves_doc.get(field).and_then(Value::as_array) {
            for row in rows {
                curves.push(json!({
                    "keyframes": row.get("keyframes").cloned().unwrap_or(json!([])),
                    "kind": field,
                    "path": row.get("path").cloned().unwrap_or(Value::Null),
                    "source": "legacy",
                }));
            }
        }
    }
    if let Some(rows) = curves_doc.get("float").and_then(Value::as_array) {
        for row in rows {
            curves.push(json!({
                "attribute": row.get("attribute").cloned().unwrap_or(Value::Null),
                "keyframes": row.get("keyframes").cloned().unwrap_or(json!([])),
                "kind": "float",
                "path": row.get("path").cloned().unwrap_or(Value::Null),
                "source": "legacy",
            }));
        }
    }
    // Packed curves.
    let start_time = record
        .get("muscle_clip")
        .and_then(|muscle| muscle.get("start_time"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0) as f32;
    let (packed, packed_counts, packed_notes, packed_extent) = match raw {
        Some(raw) => build_packed_curves(raw, start_time, resolver),
        None => (Vec::new(), BTreeMap::new(), Vec::new(), None),
    };
    curves.extend(packed);
    notes.extend(packed_notes);
    // Data extent across every emitted curve and the
    // packed segments (a streamed curve no binding
    // consumes still bounds the clip's data).
    let mut data_extent: Option<f64> = packed_extent.map(f64::from);
    for curve in &curves {
        if let Some(keyframes) = curve.get("keyframes").and_then(Value::as_array) {
            for keyframe in keyframes {
                if let Some(time) = keyframe.get("time").and_then(Value::as_f64) {
                    data_extent = Some(data_extent.map_or(time, |e: f64| e.max(time)));
                }
            }
        }
    }
    if let Some(events) = curves_doc.get("events").and_then(Value::as_array) {
        for event in events {
            if let Some(time) = event.get("time").and_then(Value::as_f64) {
                data_extent = Some(data_extent.map_or(time, |e: f64| e.max(time)));
            }
        }
    }
    // Curve counts: the record's census counts (legacy
    // arrays) with the packed reconstructions added.
    let legacy_counts = record.get("curve_counts").cloned().unwrap_or(json!({}));
    let mut counts = json!({
        "compressed_rotation": legacy_counts.get("compressed_rotation").cloned().unwrap_or(json!(0)),
        "euler": legacy_counts.get("euler").cloned().unwrap_or(json!(0)),
        "float": legacy_counts.get("float").cloned().unwrap_or(json!(0)),
        "position": legacy_counts.get("position").cloned().unwrap_or(json!(0)),
        "pptr": legacy_counts.get("pptr").cloned().unwrap_or(json!(0)),
        "rotation": legacy_counts.get("rotation").cloned().unwrap_or(json!(0)),
        "scale": legacy_counts.get("scale").cloned().unwrap_or(json!(0)),
    });
    for (kind, extra) in &packed_counts {
        let current = counts.get(*kind).and_then(Value::as_u64).unwrap_or(0);
        counts[*kind] = json!(current + *extra as u64);
    }
    let packed_segments = raw
        .and_then(|raw| raw.muscle.as_ref())
        .map(|muscle| {
            json!({
                "constant_curves": muscle.constant_values.len(),
                "dense_curves": muscle.dense_curve_count,
                "discrete_curves": muscle.discrete_curve_count,
                "streamed_curves": muscle.streamed_curve_count,
            })
        })
        .unwrap_or(Value::Null);
    json!({
        "curve_counts": counts,
        "curves": curves,
        "data_extent_seconds": data_extent.map_or(Value::Null, |e| json!(e)),
        "duration_seconds": record.get("duration_seconds").cloned().unwrap_or(Value::Null),
        "events": curves_doc.get("events").cloned().unwrap_or(json!([])),
        "format": "fathom-animation-clip/1",
        "name": record.get("name").cloned().unwrap_or(Value::Null),
        "notes": notes,
        "packed_segments": packed_segments,
        "path_id": path_id,
        "sample_rate": record.get("sample_rate").cloned().unwrap_or(Value::Null),
        "wrap_mode": record.get("wrap_mode").cloned().unwrap_or(Value::Null),
    })
}

// ---------------------------------------------------------------------
// Source collection + the tool
// ---------------------------------------------------------------------

/// One SerializedFile the rung descends into: a loose
/// file, or one serialized node of a UnityFS bundle
/// (mirrors the texture codec's source shape).
struct PayloadSource {
    display: String,
    bytes: Vec<u8>,
    /// A path in the directory sibling resources resolve
    /// against: the loose file itself, or its bundle.
    sibling_anchor: PathBuf,
    /// The non-serialized nodes of the source's bundle,
    /// by final component. Empty for loose sources.
    bundle_resources: Vec<(String, BundleResource)>,
}

/// One non-serialized bundle node a payload's stream
/// record can resolve against: held whole when the
/// bundle's aggregate node bytes fit the materialising
/// bound, or served by range reads from the bundle when
/// they do not (the R-4 streaming shape — a streamed
/// texture or mesh only ever reads the byte range its
/// own stream record declares, so the node itself is
/// never held).
#[derive(Clone)]
enum BundleResource {
    Materialized(Vec<u8>),
    Streamed { bundle: PathBuf, node_path: String },
}

/// Whether a file opens with the UnityFS signature.
fn is_unityfs_file(path: &Path) -> bool {
    File::open(path)
        .and_then(|mut file| {
            let mut sig = [0_u8; 8];
            file.read_exact(&mut sig).map(|()| sig)
        })
        .map(|sig| &sig == b"UnityFS\0")
        .unwrap_or(false)
}

/// Expand a target into its SerializedFile sources: a
/// single file is taken as-is (a bundle expands to its
/// serialized nodes); a directory contributes every
/// candidate the census walk admits. A bundle that does
/// not decode contributes no sources (its failure is
/// the census's surface to name). Bounded by
/// PAYLOAD_SOURCES_MAX.
fn collect_payload_sources(
    target: &Path,
) -> Result<(Vec<PayloadSource>, Vec<String>), FathomError> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if target.is_file() {
        candidates.push(target.to_path_buf());
    } else {
        let (walked, _capped, _unreadable) = walk_mb_candidates(target);
        candidates = walked;
    }
    candidates.sort();
    let mut sources: Vec<PayloadSource> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    for candidate in &candidates {
        if sources.len() >= PAYLOAD_SOURCES_MAX {
            break;
        }
        if is_unityfs_file(candidate) {
            // Two serving shapes, chosen by the bundle's
            // own node directory: when the aggregate node
            // bytes fit the materialising bound, nodes are
            // held whole (the historical shape); when they
            // cross it, serialized nodes are materialised
            // one at a time through the streaming reader
            // and the resource nodes are served by range
            // reads (the R-4 shape — the park residency
            // bundle, aggregate 4,316,391,531 B against
            // the 4 GiB bound, is the proving artefact).
            // A bundle that decodes under neither shape
            // contributes no sources, and its failure is
            // named in the run's notes, never swallowed.
            let rows = match bundle_node_rows(candidate) {
                Ok(rows) => rows,
                Err(reason) => {
                    notes.push(format!("{}: {reason}", candidate.display()));
                    continue;
                }
            };
            let aggregate: u64 = rows.iter().map(|row| row.size.max(0) as u64).sum();
            if aggregate <= ARCHIVE_TARGET_BYTES_MAX {
                let nodes = match bundle_all_nodes(candidate) {
                    Ok(nodes) => nodes,
                    Err(reason) => {
                        notes.push(format!("{}: {reason}", candidate.display()));
                        continue;
                    }
                };
                let bundle_resources: Vec<(String, BundleResource)> = nodes
                    .iter()
                    .filter(|(_, _, is_serialized)| !is_serialized)
                    .map(|(node_path, bytes, _)| {
                        let base = node_path
                            .rsplit(['/', '\\'])
                            .next()
                            .unwrap_or(node_path)
                            .to_string();
                        (base, BundleResource::Materialized(bytes.clone()))
                    })
                    .collect();
                for (node_path, bytes, is_serialized) in nodes {
                    if !is_serialized || sources.len() >= PAYLOAD_SOURCES_MAX {
                        continue;
                    }
                    sources.push(PayloadSource {
                        display: format!("{}!{node_path}", candidate.display()),
                        bytes,
                        sibling_anchor: candidate.clone(),
                        bundle_resources: bundle_resources.clone(),
                    });
                }
            } else {
                let bundle_resources: Vec<(String, BundleResource)> = rows
                    .iter()
                    .filter(|row| !row.serialized)
                    .map(|row| {
                        let base = row
                            .path
                            .rsplit(['/', '\\'])
                            .next()
                            .unwrap_or(&row.path)
                            .to_string();
                        (
                            base,
                            BundleResource::Streamed {
                                bundle: candidate.clone(),
                                node_path: row.path.clone(),
                            },
                        )
                    })
                    .collect();
                let nodes = match bundle_serialized_nodes_streaming(candidate) {
                    Ok(nodes) => nodes,
                    Err(reason) => {
                        notes.push(format!("{}: {reason}", candidate.display()));
                        continue;
                    }
                };
                notes.push(format!(
                    "{}: bundle nodes total {aggregate} uncompressed bytes, over the materialising bound ARCHIVE_TARGET_BYTES_MAX ({ARCHIVE_TARGET_BYTES_MAX}); serialized nodes materialised individually and resource nodes served by range reads",
                    candidate.display()
                ));
                for (node_path, bytes) in nodes {
                    if sources.len() >= PAYLOAD_SOURCES_MAX {
                        continue;
                    }
                    sources.push(PayloadSource {
                        display: format!("{}!{node_path}", candidate.display()),
                        bytes,
                        sibling_anchor: candidate.clone(),
                        bundle_resources: bundle_resources.clone(),
                    });
                }
            }
        } else {
            let bytes = std::fs::read(candidate).map_err(|error| {
                FathomError::new(
                    ErrorCode::TargetUnavailable,
                    format!("cannot read {}: {error}", candidate.display()),
                )
            })?;
            sources.push(PayloadSource {
                display: candidate.display().to_string(),
                bytes,
                sibling_anchor: candidate.clone(),
                bundle_resources: Vec::new(),
            });
        }
    }
    Ok((sources, notes))
}

/// Resolve one recorded stream range to its bytes.
/// Only the path's final component is ever used: matched
/// against the source bundle's nodes, else read as a
/// sibling file of the SerializedFile (or its bundle).
/// The recorded path itself is never followed. A payload
/// only ever consumes the byte range its own stream
/// record declares, so resolution is ranged end to end:
/// a materialised node is sliced, a streamed node is
/// served by `bundle_read_node_range`, and a sibling
/// file is read at its offset — the whole resource is
/// never held for one object's range.
fn resolve_resource_range(
    source: &PayloadSource,
    recorded_path: &str,
    offset: u64,
    size: u64,
    cache: &mut Vec<(String, u64, u64, Vec<u8>)>,
) -> Result<Vec<u8>, String> {
    let name = recorded_path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(recorded_path);
    if name.is_empty() || name == "." || name == ".." {
        return Err(format!(
            "stream path {recorded_path} does not reduce to a sibling resource name"
        ));
    }
    if size > ARCHIVE_TARGET_BYTES_MAX {
        return Err(format!(
            "stream range declares {size} bytes, over ARCHIVE_TARGET_BYTES_MAX ({ARCHIVE_TARGET_BYTES_MAX})"
        ));
    }
    if let Some((_, _, _, bytes)) = cache
        .iter()
        .find(|(cached, at, len, _)| cached == name && *at == offset && *len == size)
    {
        return Ok(bytes.clone());
    }
    let bytes = if let Some((_, resource)) = source
        .bundle_resources
        .iter()
        .find(|(node_name, _)| node_name == name)
    {
        match resource {
            BundleResource::Materialized(whole) => {
                let start =
                    usize::try_from(offset).map_err(|_| "stream offset overflows".to_string())?;
                let end = start
                    .checked_add(
                        usize::try_from(size).map_err(|_| "stream size overflows".to_string())?,
                    )
                    .ok_or_else(|| "stream range overflows".to_string())?;
                whole
                    .get(start..end)
                    .ok_or_else(|| {
                        format!("stream range {start}..{end} lies outside its resource")
                    })?
                    .to_vec()
            }
            BundleResource::Streamed { bundle, node_path } => {
                bundle_read_node_range(bundle, node_path, offset, size)?
            }
        }
    } else {
        let resource_path = source.sibling_anchor.with_file_name(name);
        let mut file = File::open(&resource_path)
            .map_err(|error| format!("cannot open resource {name}: {error}"))?;
        file.seek(SeekFrom::Start(offset))
            .map_err(|error| format!("cannot seek resource {name}: {error}"))?;
        let mut buffer = vec![0_u8; usize::try_from(size).unwrap_or(usize::MAX)];
        file.read_exact(&mut buffer)
            .map_err(|error| format!("cannot read resource {name}: {error}"))?;
        buffer
    };
    cache.push((name.to_string(), offset, size, bytes.clone()));
    Ok(bytes)
}

fn class_name(class_id: i64) -> Option<&'static str> {
    match class_id {
        CLASS_GAME_OBJECT => Some("GameObject"),
        CLASS_TRANSFORM => Some("Transform"),
        CLASS_MATERIAL => Some("Material"),
        CLASS_MESH_RENDERER => Some("MeshRenderer"),
        CLASS_TEXTURE_2D => Some("Texture2D"),
        CLASS_MESH_FILTER => Some("MeshFilter"),
        CLASS_MESH => Some("Mesh"),
        CLASS_TEXT_ASSET => Some("TextAsset"),
        CLASS_ANIMATION_CLIP => Some("AnimationClip"),
        CLASS_MONO_BEHAVIOUR => Some("MonoBehaviour"),
        CLASS_SKINNED_MESH_RENDERER => Some("SkinnedMeshRenderer"),
        CLASS_SPRITE_RENDERER => Some("SpriteRenderer"),
        CLASS_SPRITE => Some("Sprite"),
        CLASS_RECT_TRANSFORM => Some("RectTransform"),
        _ => None,
    }
}

/// Classify a TextAsset's script bytes from the bytes
/// themselves (never the asset name): the Spine-JSON
/// shape first (a JSON document whose `skeleton` object
/// carries the `spine` version string), then the moc3
/// magic, then any other JSON document, then plain
/// UTF-8 text without NUL bytes, else binary. Returns
/// the kind and, for `spine_json`, the Spine version.
fn text_asset_content(script: &[u8]) -> (&'static str, Option<String>) {
    if script.starts_with(b"MOC3") {
        return ("moc3", None);
    }
    if let Ok(document) = serde_json::from_slice::<Value>(script) {
        let version = document
            .get("skeleton")
            .and_then(|skeleton| skeleton.get("spine"))
            .and_then(|spine| spine.as_str());
        return match version {
            Some(version) => ("spine_json", Some(version.to_string())),
            None => ("json", None),
        };
    }
    if std::str::from_utf8(script).is_ok_and(|text| !text.contains('\0')) {
        return ("text", None);
    }
    ("binary", None)
}
/// The decoded document for one MonoBehaviour value:
/// serialise and write it beside the raw payload,
/// returning the manifest `decoded` record. `borrowed`
/// marks a decode carried by a sibling-cache tree
/// (route 1) and records the provenance on the entry.
fn write_decoded_document(
    state: &mut ExtractState,
    dir: &Path,
    file_stem: &str,
    path_id: i64,
    root_type: &str,
    value: Value,
    borrowed: Option<&str>,
) -> Result<Value, FathomError> {
    let document = json!({
        "format": "fathom-typetree-value/1",
        "path_id": path_id,
        "root_type": root_type,
        "value": value,
    });
    let document_bytes = serde_json::to_vec_pretty(&document).map_err(|error| {
        FathomError::new(
            ErrorCode::InvalidRequest,
            format!("typetree document does not serialise: {error}"),
        )
    })?;
    let decoded_name = format!("mb_{path_id}.json");
    match write_budgeted(state, dir, &decoded_name, &document_bytes)? {
        Some(digest) => {
            let mut decoded = json!({
                "file_written": format!("behaviours/{file_stem}/{decoded_name}"),
                "sha256": digest,
                "status": "extracted",
            });
            if let Some(type_hash) = borrowed {
                decoded["type_hash"] = json!(type_hash);
                decoded["typetree_source"] = json!("sibling_cache");
            }
            Ok(decoded)
        }
        None => Ok(json!({ "status": "skipped_budget" })),
    }
}

/// Sibling type-tree cache (typetree recovery route 1):
/// type trees keyed by (class_id, type_hash), shared by
/// every source in one run and — where the caller names
/// a cache directory — persisted across the runs of one
/// title, so a tree-less file's objects can be decoded
/// against a hash-matching sibling tree. A borrowed
/// tree is a hypothesis: the decode must still consume
/// the payload exactly, and a collision (two different
/// trees under one key) keeps the first tree and is
/// recorded in the run's notes, never silently resolved.
struct TypeTreeCache {
    dir: Option<PathBuf>,
    memory: std::collections::HashMap<(i64, String), TtTree>,
    notes: Vec<String>,
}

/// The canonical cache-entry document for one tree:
/// the flat depth-first node table (type, name, meta
/// flags, level) — enough to rebuild the tree exactly.
fn tree_cache_document(tree: &TtTree, class_id: i64, type_hash: &str) -> Value {
    fn walk(tree: &TtTree, index: usize, level: u32, out: &mut Vec<Value>) {
        let node = &tree.nodes[index];
        out.push(json!({
            "level": level,
            "meta_flags": node.meta_flags,
            "name": node.name,
            "type": node.type_name,
        }));
        for child in &node.children {
            walk(tree, *child, level + 1, out);
        }
    }
    let mut nodes = Vec::with_capacity(tree.nodes.len());
    if !tree.nodes.is_empty() {
        walk(tree, 0, 0, &mut nodes);
    }
    json!({
        "class_id": class_id,
        "format": "fathom-typetree-cache/1",
        "nodes": nodes,
        "type_hash": type_hash,
    })
}

/// Rebuild a tree from its cache-entry document. The
/// level table must form one rooted tree, exactly as
/// `build_tree` requires of a file's own table.
fn tree_from_cache_document(document: &Value) -> Result<TtTree, String> {
    if document["format"] != "fathom-typetree-cache/1" {
        return Err("cache entry is not a fathom-typetree-cache/1 document".to_string());
    }
    let rows = document["nodes"]
        .as_array()
        .ok_or("cache entry carries no node table")?;
    if rows.is_empty() {
        return Err("cache entry carries an empty node table".to_string());
    }
    let mut nodes: Vec<TtNode> = Vec::with_capacity(rows.len());
    let mut levels: Vec<usize> = Vec::with_capacity(rows.len());
    for row in rows {
        nodes.push(TtNode {
            type_name: row["type"].as_str().unwrap_or_default().to_string(),
            name: row["name"].as_str().unwrap_or_default().to_string(),
            meta_flags: row["meta_flags"].as_i64().unwrap_or(0) as i32,
            children: Vec::new(),
        });
        levels.push(row["level"].as_u64().unwrap_or(0) as usize);
    }
    link_tree_nodes(&mut nodes, &levels)?;
    Ok(TtTree { nodes })
}

/// Link a flat node table into a tree by its level
/// column (the stack discipline `build_tree` applies to
/// a file's own table, shared with the cache reader).
fn link_tree_nodes(nodes: &mut [TtNode], levels: &[usize]) -> Result<(), String> {
    let mut stack: Vec<usize> = Vec::new();
    for (index, level) in levels.iter().enumerate() {
        let level = *level;
        if index == 0 {
            if level != 0 {
                return Err("type tree root is not at level 0".to_string());
            }
            stack.push(0);
            continue;
        }
        if level == 0 {
            return Err("type tree carries a second level-0 node".to_string());
        }
        if level > stack.len() {
            return Err(format!(
                "type tree node {index} jumps to level {level} with no parent"
            ));
        }
        stack.truncate(level);
        let parent = *stack.last().ok_or("type tree stack underflow")?;
        nodes[parent].children.push(index);
        stack.push(index);
    }
    Ok(())
}

impl TypeTreeCache {
    fn new(dir: Option<PathBuf>) -> Self {
        TypeTreeCache {
            dir,
            memory: std::collections::HashMap::new(),
            notes: Vec::new(),
        }
    }

    fn file_name(class_id: i64, type_hash: &str) -> String {
        format!("{class_id}_{type_hash}.json")
    }

    /// Offer one file's own tree under its key. The
    /// first tree under a key wins, in memory and on
    /// disk alike; a differing second tree is a hash
    /// collision and is recorded, never adopted.
    fn offer(&mut self, class_id: i64, type_hash: &str, tree: &TtTree) {
        let key = (class_id, type_hash.to_string());
        let offered = tree_cache_document(tree, class_id, type_hash);
        if let Some(existing) = self.memory.get(&key) {
            if tree_cache_document(existing, class_id, type_hash) != offered {
                self.notes.push(format!(
                    "typetree cache collision for class {class_id} type hash {type_hash}: first tree kept"
                ));
            }
            return;
        }
        if let Some(dir) = &self.dir {
            let path = dir.join(Self::file_name(class_id, type_hash));
            if path.exists() {
                match std::fs::read_to_string(&path)
                    .map_err(|error| error.to_string())
                    .and_then(|text| {
                        serde_json::from_str::<Value>(&text).map_err(|error| error.to_string())
                    })
                    .and_then(|document| tree_from_cache_document(&document).map(|t| (document, t)))
                {
                    Ok((document, loaded)) => {
                        if document != offered {
                            self.notes.push(format!(
                                "typetree cache collision for class {class_id} type hash {type_hash}: first tree kept"
                            ));
                        }
                        self.memory.insert(key, loaded);
                    }
                    Err(error) => {
                        self.notes.push(format!(
                            "typetree cache entry for class {class_id} type hash {type_hash} is unreadable ({error}); in-memory tree used for this run"
                        ));
                        self.memory.insert(key, tree.clone());
                    }
                }
                return;
            }
            if std::fs::create_dir_all(dir).is_ok() {
                let bytes = serde_json::to_vec_pretty(&offered).unwrap_or_default();
                let _ = std::fs::write(&path, bytes);
            }
        }
        self.memory.insert(key, tree.clone());
    }

    /// Borrow the tree held under a key, loading the
    /// persisted entry on first use.
    fn borrow(&mut self, class_id: i64, type_hash: &str) -> Option<TtTree> {
        let key = (class_id, type_hash.to_string());
        if let Some(tree) = self.memory.get(&key) {
            return Some(tree.clone());
        }
        if let Some(dir) = &self.dir {
            let path = dir.join(Self::file_name(class_id, type_hash));
            let text = std::fs::read_to_string(&path).ok()?;
            let document: Value = serde_json::from_str(&text).ok()?;
            if document["class_id"].as_i64() != Some(class_id)
                || document["type_hash"].as_str() != Some(type_hash)
            {
                self.notes.push(format!(
                    "typetree cache entry {} does not carry its file name's key; not borrowed",
                    path.display()
                ));
                return None;
            }
            let tree = tree_from_cache_document(&document).ok()?;
            self.memory.insert(key, tree.clone());
            return Some(tree);
        }
        None
    }
}

/// Extract the payload objects of one source into the
/// output tree, appending manifest entries to `state`.
fn extract_payloads_from_source(
    source: &PayloadSource,
    out_dir: &Path,
    state: &mut ExtractState,
    type_cache: &mut TypeTreeCache,
    arm_written: &mut u64,
) -> Result<(), FathomError> {
    let row_window = match checked_payload_row_window(UNITY_PAYLOAD_OBJECTS_MAX) {
        Ok(window) => window,
        Err(reason) => {
            state.notes.push(format!("{}: {reason}", source.display));
            return Ok(());
        }
    };
    let (summary, trees, enable_type_tree, ref_types, ref_types_error) =
        match parse_serialized_file_with_trees(&source.bytes, row_window) {
            Ok(parsed) => parsed,
            Err(error) => {
                state
                    .notes
                    .push(format!("{}: {}", source.display, error.message));
                return Ok(());
            }
        };
    if summary.objects_truncated {
        state.notes.push(format!(
            "{}: payload rows past the named window UNITY_PAYLOAD_OBJECTS_MAX              ({UNITY_PAYLOAD_OBJECTS_MAX}) were not retained",
            source.display
        ));
    }
    let file_stem = safe_file_name(
        source
            .display
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("serialized"),
        "serialized",
    );
    // The file's referenced-type table as the
    // MonoBehaviour decoder consumes it (managed
    // references). A table that could not be read leaves
    // the map empty; values that need it refuse by name
    // with the read failure attached where it is known.
    let mut ref_trees: RefTreeMap = std::collections::HashMap::new();
    for ref_type in &ref_types {
        let key = (
            ref_type.class_name.clone(),
            ref_type.name_space.clone(),
            ref_type.assembly_name.clone(),
        );
        let built = match &ref_type.tree {
            Some(data) => build_tree(data),
            None => Err(match &ref_types_error {
                Some(reason) => {
                    format!("the file's referenced-type table could not be read: {reason}")
                }
                None => "referenced type carries no type tree".to_string(),
            }),
        };
        ref_trees.insert(key, built);
    }
    if let Some(reason) = &ref_types_error
        && summary
            .payloads
            .iter()
            .any(|payload| payload.class_id == CLASS_MONO_BEHAVIOUR)
    {
        state.notes.push(format!(
            "{}: referenced-type table could not be read: {reason}",
            source.display
        ));
    }
    // Offer this file's own trees to the sibling cache
    // (route 1) under their (class, type-hash) keys, so
    // tree-less files of the same title can borrow them.
    for (index, type_row) in summary.types.iter().enumerate() {
        let (Some(class_id), Some(type_hash)) = (
            type_row["class_id"].as_i64(),
            type_row["type_hash"].as_str(),
        ) else {
            continue;
        };
        if let Some(Some(tree_data)) = trees.get(index)
            && let Ok(built) = build_tree(tree_data)
        {
            type_cache.offer(class_id, type_hash, &built);
        }
    }
    let layout = summary
        .unity_version
        .as_deref()
        .and_then(TextureLayout::pinned_for_generator_version);
    // Native-class arm pre-pass: the file's object
    // table (path id -> class id) and the parsed
    // GameObject / Transform / SkinnedMeshRenderer
    // objects plus mesh names, so the per-object arms
    // below resolve cross-references (bone names,
    // component classes, mesh names) deterministically
    // regardless of object order in the file.
    let mut class_of: std::collections::HashMap<i64, i64> = std::collections::HashMap::new();
    for payload in &summary.payloads {
        class_of.insert(payload.path_id, payload.class_id);
    }
    let mut game_objects: std::collections::HashMap<i64, Result<GameObjectData, String>> =
        std::collections::HashMap::new();
    let mut transforms: std::collections::HashMap<i64, Result<TransformData, String>> =
        std::collections::HashMap::new();
    let mut skinned_renderers: std::collections::HashMap<i64, Result<SmrData, String>> =
        std::collections::HashMap::new();
    let mut mesh_renderers: std::collections::HashMap<i64, Result<MeshRendererData, String>> =
        std::collections::HashMap::new();
    let mut mesh_filters: std::collections::HashMap<i64, Result<MeshFilterData, String>> =
        std::collections::HashMap::new();
    let mut materials: std::collections::HashMap<i64, Result<MaterialData, String>> =
        std::collections::HashMap::new();
    let mut sprites: std::collections::HashMap<i64, Result<SpriteData, String>> =
        std::collections::HashMap::new();
    let mut sprite_renderers: std::collections::HashMap<i64, Result<SpriteRendererData, String>> =
        std::collections::HashMap::new();
    let mut mesh_names: std::collections::HashMap<i64, (String, usize, u32)> =
        std::collections::HashMap::new();
    for payload in &summary.payloads {
        let Some(slice) = payload_slice(&source.bytes, &summary, payload) else {
            continue;
        };
        match payload.class_id {
            CLASS_GAME_OBJECT => {
                game_objects.insert(payload.path_id, parse_game_object(slice, summary.little));
            }
            CLASS_TRANSFORM | CLASS_RECT_TRANSFORM => {
                transforms.insert(
                    payload.path_id,
                    parse_transform(
                        slice,
                        summary.little,
                        payload.class_id == CLASS_RECT_TRANSFORM,
                    ),
                );
            }
            CLASS_SKINNED_MESH_RENDERER => {
                skinned_renderers
                    .insert(payload.path_id, parse_smr(slice, summary.little, &class_of));
            }
            CLASS_MESH_RENDERER => {
                mesh_renderers.insert(
                    payload.path_id,
                    parse_mesh_renderer(slice, summary.little, &class_of),
                );
            }
            CLASS_MESH_FILTER => {
                mesh_filters.insert(
                    payload.path_id,
                    parse_mesh_filter(slice, summary.little, &class_of),
                );
            }
            CLASS_MATERIAL => {
                materials.insert(
                    payload.path_id,
                    parse_material(slice, summary.little, &class_of),
                );
            }
            CLASS_SPRITE => {
                sprites.insert(
                    payload.path_id,
                    parse_sprite(slice, summary.little, summary.unity_version.as_deref()),
                );
            }
            CLASS_SPRITE_RENDERER => {
                sprite_renderers.insert(
                    payload.path_id,
                    parse_sprite_renderer(slice, summary.little, &class_of),
                );
            }
            CLASS_MESH => {
                if let Ok(mesh) =
                    parse_mesh(slice, summary.little, summary.unity_version.as_deref())
                {
                    mesh_names.insert(
                        payload.path_id,
                        (mesh.name, mesh.bind_pose_count, mesh.vertex_count),
                    );
                }
            }
            _ => {}
        }
    }
    let go_name = |path_id: i64| -> Option<String> {
        game_objects
            .get(&path_id)
            .and_then(|result| result.as_ref().ok())
            .map(|object| object.name.clone())
    };
    let material_name = |pptr: PPtr| -> Option<String> {
        if pptr.0 != 0 {
            return None;
        }
        materials
            .get(&pptr.1)
            .and_then(|result| result.as_ref().ok())
            .map(|material| material.name.clone())
    };
    let transform_name = |path_id: i64| -> Option<String> {
        transforms
            .get(&path_id)
            .and_then(|result| result.as_ref().ok())
            .and_then(|transform| {
                if transform.game_object.0 == 0 {
                    go_name(transform.game_object.1)
                } else {
                    None
                }
            })
    };
    let path_resolver = build_path_resolver(&summary, &source.bytes);
    let mut resource_cache: Vec<(String, u64, u64, Vec<u8>)> = Vec::new();
    // Emission order (exhibitionist follow-on rung,
    // 2026-12-08): stable sort by class rank so the arm
    // classes emit before the legs that consumed the whole
    // shared budget in the run of record.
    let mut ordered: Vec<&crate::unity::SfPayload> = summary.payloads.iter().collect();
    ordered.sort_by_key(|payload| payload_class_rank(payload.class_id));
    for payload in ordered {
        let Some(name_of_class) = class_name(payload.class_id) else {
            continue;
        };
        let mut entry = json!({
            "bytes": payload.byte_size,
            "class": name_of_class,
            "class_id": payload.class_id,
            "file": source.display,
            "kind": "payload_object",
            "path_id": payload.path_id,
            "status": "not_extracted",
            "unity_version": summary.unity_version,
        });
        let Some(slice) = payload_slice(&source.bytes, &summary, payload) else {
            entry["reason"] = json!("payload range lies outside the serialized file");
            state.entries.push(entry);
            continue;
        };
        match payload.class_id {
            CLASS_TEXTURE_2D => {
                let Some(layout) = layout else {
                    entry["reason"] = json!(format!(
                        "no pinned Texture2D layout for Unity version {}",
                        summary.unity_version.as_deref().unwrap_or("unknown")
                    ));
                    state.entries.push(entry);
                    continue;
                };
                let object = match parse_texture2d_object(slice, summary.little, layout) {
                    Ok(object) => object,
                    Err(error) => {
                        entry["reason"] = json!(format!("Texture2D parse refused: {error}"));
                        state.entries.push(entry);
                        continue;
                    }
                };
                entry["texture"] = json!({
                    "format_code": object.format_code,
                    "height": object.height,
                    "mip_count": object.mip_count,
                    "name": object.name,
                    "width": object.width,
                });
                // A streamed texture's image data is the
                // exact range its stream record declares:
                // resolve that range and rebase the object
                // to it as inline data, so the codec sees
                // precisely the bytes it would have sliced
                // out of the whole resource.
                let rebased = match &object.placement {
                    ImagePlacement::Streamed { path, offset, size } => {
                        match resolve_resource_range(
                            source,
                            path,
                            *offset,
                            u64::from(*size),
                            &mut resource_cache,
                        ) {
                            Ok(range) => {
                                let mut rebased = object.clone();
                                rebased.placement = ImagePlacement::Inline(range);
                                Some(rebased)
                            }
                            Err(error) => {
                                entry["reason"] = json!(error);
                                state.entries.push(entry);
                                continue;
                            }
                        }
                    }
                    ImagePlacement::Inline(_) => None,
                };
                let levels = match match &rebased {
                    Some(rebased) => rebased.decode_rgba(None),
                    None => object.decode_rgba(None),
                } {
                    Ok(levels) => levels,
                    Err(error) => {
                        entry["reason"] = json!(format!("Texture2D decode refused: {error}"));
                        state.entries.push(entry);
                        continue;
                    }
                };
                let Some(base) = levels.into_iter().next() else {
                    entry["reason"] = json!("Texture2D decode produced no levels");
                    state.entries.push(entry);
                    continue;
                };
                let png = match png_encode_rgba(base.width, base.height, &base.rgba) {
                    Ok(png) => png,
                    Err(error) => {
                        entry["reason"] = json!(error);
                        state.entries.push(entry);
                        continue;
                    }
                };
                let dir = out_dir.join("textures").join(&file_stem);
                std::fs::create_dir_all(&dir).map_err(|error| io_error("create", &dir, error))?;
                let file_name = format!(
                    "{}_{}.png",
                    safe_file_name(&object.name, "texture2d"),
                    payload.path_id
                );
                match write_budgeted(state, &dir, &file_name, &png)? {
                    Some(digest) => {
                        entry["bytes_written"] = json!(png.len());
                        entry["file_written"] = json!(format!("textures/{file_stem}/{file_name}"));
                        entry["sha256"] = json!(digest);
                        entry["status"] = json!("extracted");
                    }
                    None => {
                        entry["status"] = json!("skipped_budget");
                    }
                }
                state.entries.push(entry);
            }
            CLASS_MESH => {
                let mesh = match parse_mesh(slice, summary.little, summary.unity_version.as_deref())
                {
                    Ok(mesh) => mesh,
                    Err(error) => {
                        entry["reason"] = json!(error);
                        state.entries.push(entry);
                        continue;
                    }
                };
                let resource = if mesh.vertex_data.is_empty() {
                    match &mesh.stream {
                        Some((path, offset, size)) => resolve_resource_range(
                            source,
                            path,
                            *offset,
                            u64::from(*size),
                            &mut resource_cache,
                        )
                        .ok(),
                        None => None,
                    }
                } else {
                    None
                };
                let emit = match emit_mesh_obj(&mesh, resource.as_deref(), summary.little) {
                    Ok(emit) => emit,
                    Err(error) => {
                        entry["reason"] = json!(error);
                        entry["mesh"] = json!({
                            "name": mesh.name,
                            "vertex_count": mesh.vertex_count,
                        });
                        state.entries.push(entry);
                        continue;
                    }
                };
                entry["mesh"] = emit.facts;
                let skin = emit.skin;
                let blend = emit.blend;
                let dir = out_dir.join("meshes").join(&file_stem);
                std::fs::create_dir_all(&dir).map_err(|error| io_error("create", &dir, error))?;
                let file_name = format!(
                    "{}_{}.obj",
                    safe_file_name(&mesh.name, "mesh"),
                    payload.path_id
                );
                // The skin sidecar is an arm-class document
                // (exhibitionist follow-on rung, 2026-12-08):
                // bind-pose matrices and per-vertex bone
                // weights / indices as VALUES, plus the
                // blend-shape table (channel names, frame
                // spans, per-vertex deltas, full weights)
                // where the mesh carries one. It is written
                // FIRST, under the arm budget, so a mesh whose
                // OBJ leg is budget-skipped still lands its
                // skinning values.
                let has_blend = !blend.channels.is_empty()
                    || !blend.vertices.is_empty()
                    || !blend.shapes.is_empty();
                if skin.is_some() || has_blend {
                    let mut document = json!({
                        "format": "fathom-unity-skin/1",
                        "mesh": mesh.name,
                        "path_id": payload.path_id,
                    });
                    if let Some(skin) = &skin {
                        document["bind_poses"] = json!(skin.bind_poses);
                        document["bone_indices"] = json!(skin.bone_indices);
                        document["bone_name_hashes"] = json!(skin.bone_name_hashes);
                        document["bone_weights"] = json!(skin.bone_weights);
                        document["root_bone_name_hash"] = json!(skin.root_bone_name_hash);
                        document["source"] = json!(skin.source);
                    }
                    if has_blend {
                        document["blend_shapes"] = json!({
                            "channels": blend.channels.iter().map(|channel| json!({
                                "frame_count": channel.frame_count,
                                "frame_index": channel.frame_index,
                                "name": channel.name,
                                "name_hash": channel.name_hash,
                            })).collect::<Vec<_>>(),
                            "full_weights": blend.full_weights,
                            "shapes": blend.shapes.iter().map(|shape| json!({
                                "first_vertex": shape.first_vertex,
                                "has_normals": shape.has_normals,
                                "has_tangents": shape.has_tangents,
                                "vertex_count": shape.vertex_count,
                            })).collect::<Vec<_>>(),
                            "vertices": blend.vertices.iter().map(|vertex| json!({
                                "delta_normal": vertex.delta_normal,
                                "delta_position": vertex.delta_position,
                                "delta_tangent": vertex.delta_tangent,
                                "index": vertex.index,
                            })).collect::<Vec<_>>(),
                        });
                    }
                    let document_bytes = serde_json::to_vec(&document).map_err(|error| {
                        FathomError::new(
                            ErrorCode::InvalidRequest,
                            format!("skin document does not serialise: {error}"),
                        )
                    })?;
                    let skin_name = format!(
                        "{}_{}.skin.json",
                        safe_file_name(&mesh.name, "mesh"),
                        payload.path_id
                    );
                    match write_arm_budgeted(arm_written, &dir, &skin_name, &document_bytes)? {
                        Some(skin_digest) => {
                            entry["skin_bytes_written"] = json!(document_bytes.len());
                            entry["skin_file_written"] =
                                json!(format!("meshes/{file_stem}/{skin_name}"));
                            entry["skin_sha256"] = json!(skin_digest);
                        }
                        None => {
                            entry["skin_status"] = json!("skipped_budget");
                        }
                    }
                }
                let obj_bytes = emit.obj.into_bytes();
                match write_budgeted(state, &dir, &file_name, &obj_bytes)? {
                    Some(digest) => {
                        entry["bytes_written"] = json!(obj_bytes.len());
                        entry["file_written"] = json!(format!("meshes/{file_stem}/{file_name}"));
                        entry["sha256"] = json!(digest);
                        entry["status"] = json!("extracted");
                    }
                    None => {
                        entry["status"] = json!("skipped_budget");
                    }
                }
                state.entries.push(entry);
            }
            CLASS_ANIMATION_CLIP => {
                let Some((record, curves, raw)) = parse_animation_clip(slice, summary.little, true)
                else {
                    entry["reason"] =
                        json!("AnimationClip payload did not parse under the serialized layout");
                    state.entries.push(entry);
                    continue;
                };
                let document = build_clip_document(
                    &record,
                    &curves,
                    raw.as_ref(),
                    payload.path_id,
                    Some(&path_resolver),
                );
                entry["clip"] = json!({
                    "curve_counts": document["curve_counts"].clone(),
                    "duration_seconds": document["duration_seconds"].clone(),
                    "name": document["name"].clone(),
                    "notes": document["notes"].clone(),
                    "sample_rate": document["sample_rate"].clone(),
                });
                let clip_name = record["name"].as_str().unwrap_or("clip");
                let dir = out_dir.join("animation").join(&file_stem);
                std::fs::create_dir_all(&dir).map_err(|error| io_error("create", &dir, error))?;
                let file_name = format!(
                    "{}_{}.animclip.json",
                    safe_file_name(clip_name, "clip"),
                    payload.path_id
                );
                let document_bytes = serde_json::to_vec_pretty(&document).map_err(|error| {
                    FathomError::new(
                        ErrorCode::InvalidRequest,
                        format!("animation clip document does not serialise: {error}"),
                    )
                })?;
                match write_budgeted(state, &dir, &file_name, &document_bytes)? {
                    Some(digest) => {
                        entry["bytes_written"] = json!(document_bytes.len());
                        entry["file_written"] = json!(format!("animation/{file_stem}/{file_name}"));
                        entry["sha256"] = json!(digest);
                        entry["status"] = json!("extracted");
                    }
                    None => {
                        entry["status"] = json!("skipped_budget");
                    }
                }
                state.entries.push(entry);
            }
            CLASS_MONO_BEHAVIOUR => {
                let dir = out_dir.join("behaviours").join(&file_stem);
                std::fs::create_dir_all(&dir).map_err(|error| io_error("create", &dir, error))?;
                let raw_name = format!("mb_{}.bin", payload.path_id);
                let raw_digest = write_budgeted(state, &dir, &raw_name, slice)?;
                match raw_digest {
                    Some(digest) => {
                        entry["raw_file_written"] =
                            json!(format!("behaviours/{file_stem}/{raw_name}"));
                        entry["raw_sha256"] = json!(digest);
                        entry["status"] = json!("extracted");
                    }
                    None => {
                        entry["status"] = json!("skipped_budget");
                        state.entries.push(entry);
                        continue;
                    }
                }
                // The decoded leg. The object's own tree
                // carries the decode where the file ships
                // one; a tree-less object borrows a
                // hash-matching sibling tree from the
                // cache (route 1) — a hypothesis the
                // exact-consumption gate still decides.
                let type_index = usize::try_from(payload.type_index).ok();
                let tree_data = type_index
                    .and_then(|index| trees.get(index))
                    .and_then(|tree| tree.as_ref());
                if let Some(tree_data) = tree_data {
                    let decoded = build_tree(tree_data).and_then(|tree| {
                        decode_typetree_value(&tree, slice, summary.little, &ref_trees)
                    });
                    entry["decoded"] = match decoded {
                        Ok(value) => write_decoded_document(
                            state,
                            &dir,
                            &file_stem,
                            payload.path_id,
                            &tree_string(tree_data, tree_data.nodes[0].type_offset)
                                .unwrap_or_default(),
                            value,
                            None,
                        )?,
                        Err(error) => json!({
                            "reason": error,
                            "status": "refused",
                        }),
                    };
                    state.entries.push(entry);
                    continue;
                }
                let type_hash = type_index
                    .and_then(|index| summary.types.get(index))
                    .and_then(|row| row["type_hash"].as_str())
                    .map(str::to_string);
                if let Some(hash) = &type_hash
                    && let Some(borrowed) = type_cache.borrow(payload.class_id, hash)
                {
                    entry["decoded"] =
                        match decode_typetree_value(&borrowed, slice, summary.little, &ref_trees) {
                            Ok(value) => write_decoded_document(
                                state,
                                &dir,
                                &file_stem,
                                payload.path_id,
                                &borrowed.nodes[0].type_name,
                                value,
                                Some(hash),
                            )?,
                            Err(error) => json!({
                                "reason": format!("typetree_borrowed_inexact: {error}"),
                                "status": "refused",
                                "type_hash": hash,
                            }),
                        };
                    state.entries.push(entry);
                    continue;
                }
                entry["decoded"] = json!({
                    "reason": if enable_type_tree {
                        "typetree_absent: the object's type carries no type tree"
                    } else {
                        "typetree_absent: the file ships with type trees disabled"
                    },
                    "status": "refused",
                    "type_hash": type_hash,
                });
                state.entries.push(entry);
            }
            CLASS_TEXT_ASSET => {
                let dir = out_dir.join("textassets").join(&file_stem);
                std::fs::create_dir_all(&dir).map_err(|error| io_error("create", &dir, error))?;
                let (file_name, data, form, name, content) =
                    match parse_text_asset(slice, summary.little) {
                        Some((name, script)) => {
                            let content = text_asset_content(script);
                            (
                                safe_file_name(&name, &format!("textasset_{}", payload.path_id)),
                                script,
                                "text_asset_script",
                                Some(name),
                                Some(content),
                            )
                        }
                        None => (
                            format!("textasset_{}.bin", payload.path_id),
                            slice,
                            "raw_object",
                            None,
                            None,
                        ),
                    };
                // HM-T4: the bytes written are the payload
                // bytes verbatim, and a payload classified
                // binary whose name carries no extension is
                // written under a `.bin` name, so no
                // downstream reader can mistake it for text
                // (the lossy `.txt` export this cures wrote
                // binary m_Script payloads through a text
                // decode under a text name).
                let file_name = match &content {
                    Some((kind, _)) if *kind == "binary" && !file_name.contains('.') => {
                        format!("{file_name}.bin")
                    }
                    _ => file_name,
                };
                entry["payload_form"] = json!(form);
                entry["payload_verbatim"] = json!(true);
                if form == "raw_object" {
                    entry["reason"] = json!(
                        "TextAsset header does not parse (m_Name / m_Script); raw object payload retained"
                    );
                }
                if let Some(name) = &name {
                    entry["name"] = json!(name);
                }
                if let Some((kind, spine_version)) = &content {
                    entry["content"] = json!({ "kind": kind });
                    if let Some(version) = spine_version {
                        entry["content"]["spine_version"] = json!(version);
                    }
                }
                match write_budgeted(state, &dir, &file_name, data)? {
                    Some(digest) => {
                        entry["bytes_written"] = json!(data.len());
                        entry["file_written"] =
                            json!(format!("textassets/{file_stem}/{file_name}"));
                        entry["sha256"] = json!(digest);
                        entry["status"] = json!("extracted");
                    }
                    None => {
                        entry["status"] = json!("skipped_budget");
                    }
                }
                state.entries.push(entry);
            }
            CLASS_GAME_OBJECT => {
                let result = game_objects.get(&payload.path_id);
                let Some(Ok(object)) = result else {
                    entry["reason"] = json!(match result {
                        Some(Err(error)) => error.clone(),
                        _ =>
                            "game object payload range lies outside the serialized file".to_string(),
                    });
                    state.entries.push(entry);
                    continue;
                };
                let document = json!({
                    "components": object.components.iter().map(|component| {
                        let class_id = if component.0 == 0 {
                            class_of.get(&component.1).copied()
                        } else {
                            None
                        };
                        json!({
                            "class": class_id.and_then(component_class_name),
                            "class_id": class_id,
                            "file_id": component.0,
                            "path_id": component.1,
                        })
                    }).collect::<Vec<_>>(),
                    "format": "fathom-unity-game-object/1",
                    "is_active": object.is_active,
                    "layer": object.layer,
                    "name": object.name,
                    "path_id": payload.path_id,
                });
                entry["game_object"] = json!({
                    "component_count": object.components.len(),
                    "name": object.name,
                });
                let dir = out_dir.join("gameobjects").join(&file_stem);
                std::fs::create_dir_all(&dir).map_err(|error| io_error("create", &dir, error))?;
                let file_name = format!("gameobject_{}.json", payload.path_id);
                let document_bytes = serde_json::to_vec_pretty(&document).map_err(|error| {
                    FathomError::new(
                        ErrorCode::InvalidRequest,
                        format!("game object document does not serialise: {error}"),
                    )
                })?;
                match write_arm_budgeted(arm_written, &dir, &file_name, &document_bytes)? {
                    Some(digest) => {
                        entry["bytes_written"] = json!(document_bytes.len());
                        entry["file_written"] =
                            json!(format!("gameobjects/{file_stem}/{file_name}"));
                        entry["sha256"] = json!(digest);
                        entry["status"] = json!("extracted");
                    }
                    None => {
                        entry["status"] = json!("skipped_budget");
                    }
                }
                state.entries.push(entry);
            }
            CLASS_TRANSFORM | CLASS_RECT_TRANSFORM => {
                let result = transforms.get(&payload.path_id);
                let Some(Ok(transform)) = result else {
                    entry["reason"] = json!(match result {
                        Some(Err(error)) => error.clone(),
                        _ => "transform payload range lies outside the serialized file".to_string(),
                    });
                    state.entries.push(entry);
                    continue;
                };
                let named_pptr = |pptr: PPtr| -> Value {
                    let mut value = pptr_json(pptr);
                    if pptr.0 == 0 {
                        value["game_object_name"] = json!(transform_name(pptr.1));
                    }
                    value
                };
                let mut document = json!({
                    "children": transform.children.iter().map(|child| named_pptr(*child)).collect::<Vec<_>>(),
                    "father": named_pptr(transform.father),
                    "format": "fathom-unity-transform/1",
                    "game_object": {
                        "file_id": transform.game_object.0,
                        "name": if transform.game_object.0 == 0 {
                            go_name(transform.game_object.1)
                        } else {
                            None
                        },
                        "path_id": transform.game_object.1,
                    },
                    "local_position": transform.local_position,
                    "local_rotation": transform.local_rotation,
                    "local_scale": transform.local_scale,
                    "path_id": payload.path_id,
                    "root_order": transform.root_order,
                });
                if let Some(anchors) = &transform.anchors {
                    document["anchor_min"] = json!(anchors[0]);
                    document["anchor_max"] = json!(anchors[1]);
                    document["anchored_position"] = json!(anchors[2]);
                    document["size_delta"] = json!(anchors[3]);
                    document["pivot"] = json!(anchors[4]);
                }
                entry["transform"] = json!({
                    "child_count": transform.children.len(),
                    "father": pptr_json(transform.father),
                    "game_object_name": if transform.game_object.0 == 0 {
                        go_name(transform.game_object.1)
                    } else {
                        None
                    },
                });
                let dir = out_dir.join("transforms").join(&file_stem);
                std::fs::create_dir_all(&dir).map_err(|error| io_error("create", &dir, error))?;
                let file_name = format!("transform_{}.json", payload.path_id);
                let document_bytes = serde_json::to_vec_pretty(&document).map_err(|error| {
                    FathomError::new(
                        ErrorCode::InvalidRequest,
                        format!("transform document does not serialise: {error}"),
                    )
                })?;
                match write_arm_budgeted(arm_written, &dir, &file_name, &document_bytes)? {
                    Some(digest) => {
                        entry["bytes_written"] = json!(document_bytes.len());
                        entry["file_written"] =
                            json!(format!("transforms/{file_stem}/{file_name}"));
                        entry["sha256"] = json!(digest);
                        entry["status"] = json!("extracted");
                    }
                    None => {
                        entry["status"] = json!("skipped_budget");
                    }
                }
                state.entries.push(entry);
            }
            CLASS_SKINNED_MESH_RENDERER => {
                let result = skinned_renderers.get(&payload.path_id);
                let Some(Ok(smr)) = result else {
                    entry["reason"] = json!(match result {
                        Some(Err(error)) => error.clone(),
                        _ => "skinned mesh renderer payload range lies outside the serialized file"
                            .to_string(),
                    });
                    state.entries.push(entry);
                    continue;
                };
                let bone_json = |pptr: PPtr| -> Value {
                    let mut value = pptr_json(pptr);
                    if pptr.0 == 0 {
                        value["game_object_name"] = json!(transform_name(pptr.1));
                    }
                    value
                };
                let mesh_facts = if smr.mesh.0 == 0 {
                    mesh_names.get(&smr.mesh.1).map(|(name, poses, verts)| {
                        json!({
                            "bind_pose_count": poses,
                            "name": name,
                            "vertex_count": verts,
                        })
                    })
                } else {
                    None
                };
                let document = json!({
                    "aabb": {
                        "center": smr.aabb_center,
                        "extent": smr.aabb_extent,
                    },
                    "blend_shape_weights": smr.blend_shape_weights,
                    "bones": smr.bones.iter().map(|bone| bone_json(*bone)).collect::<Vec<_>>(),
                    "format": "fathom-unity-skinned-mesh-renderer/1",
                    "game_object": {
                        "file_id": smr.game_object.0,
                        "name": if smr.game_object.0 == 0 {
                            go_name(smr.game_object.1)
                        } else {
                            None
                        },
                        "path_id": smr.game_object.1,
                    },
                    "layout": smr.layout,
                    "materials": smr.materials.iter().map(|m| pptr_json(*m)).collect::<Vec<_>>(),
                    "mesh": {
                        "facts": mesh_facts,
                        "file_id": smr.mesh.0,
                        "path_id": smr.mesh.1,
                    },
                    "path_id": payload.path_id,
                    "quality": smr.quality,
                    "root_bone": bone_json(smr.root_bone),
                });
                entry["skinned_mesh_renderer"] = json!({
                    "bone_count": smr.bones.len(),
                    "layout": smr.layout,
                    "mesh": pptr_json(smr.mesh),
                    "root_bone": pptr_json(smr.root_bone),
                });
                let dir = out_dir.join("renderers").join(&file_stem);
                std::fs::create_dir_all(&dir).map_err(|error| io_error("create", &dir, error))?;
                let file_name = format!("smr_{}.json", payload.path_id);
                let document_bytes = serde_json::to_vec_pretty(&document).map_err(|error| {
                    FathomError::new(
                        ErrorCode::InvalidRequest,
                        format!("skinned mesh renderer document does not serialise: {error}"),
                    )
                })?;
                match write_arm_budgeted(arm_written, &dir, &file_name, &document_bytes)? {
                    Some(digest) => {
                        entry["bytes_written"] = json!(document_bytes.len());
                        entry["file_written"] = json!(format!("renderers/{file_stem}/{file_name}"));
                        entry["sha256"] = json!(digest);
                        entry["status"] = json!("extracted");
                    }
                    None => {
                        entry["status"] = json!("skipped_budget");
                    }
                }
                state.entries.push(entry);
            }
            CLASS_SPRITE => {
                let result = sprites.get(&payload.path_id);
                let Some(Ok(sprite)) = result else {
                    entry["reason"] = json!(match result {
                        Some(Err(error)) => error.clone(),
                        _ => "sprite payload range lies outside the serialized file".to_string(),
                    });
                    state.entries.push(entry);
                    continue;
                };
                let vertices = match decode_sprite_vertices(sprite, summary.little) {
                    Ok(vertices) => vertices,
                    Err(error) => {
                        entry["reason"] = json!(error);
                        state.entries.push(entry);
                        continue;
                    }
                };
                if sprite.index_buffer.len() % 2 != 0 {
                    entry["reason"] =
                        json!("sprite index buffer has an odd byte count for u16 indices");
                    state.entries.push(entry);
                    continue;
                }
                let indices: Vec<u32> = sprite
                    .index_buffer
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|raw| {
                        u32::from(if summary.little {
                            u16::from_le_bytes(*raw)
                        } else {
                            u16::from_be_bytes(*raw)
                        })
                    })
                    .collect();
                let document = json!({
                    "alpha_texture": pptr_json(sprite.alpha_texture),
                    "atlas_rect_offset": sprite.atlas_rect_offset,
                    "bind_poses": sprite.bind_poses,
                    "bone_indices": vertices.bone_indices,
                    "bone_weights": vertices.bone_weights,
                    "bones": sprite.bones.iter().map(|bone| {
                        json!({
                            "color": bone.color,
                            "guid": bone.guid,
                            "length": bone.length,
                            "name": bone.name,
                            "parent_id": bone.parent_id,
                            "position": bone.position,
                            "rotation": bone.rotation,
                        })
                    }).collect::<Vec<_>>(),
                    "border": sprite.border,
                    "channels": sprite.channels.iter().map(|channel| {
                        json!({
                            "dimension": channel.3,
                            "format": channel.2,
                            "offset": channel.1,
                            "stream": channel.0,
                        })
                    }).collect::<Vec<_>>(),
                    "downscale_multiplier": sprite.downscale_multiplier,
                    "extrude": sprite.extrude,
                    "format": "fathom-unity-sprite/1",
                    "indices": indices,
                    "is_polygon": sprite.is_polygon,
                    "name": sprite.name,
                    "offset": sprite.offset,
                    "path_id": payload.path_id,
                    "physics_shapes": sprite.physics_shapes,
                    "pivot": sprite.pivot,
                    "pixels_to_units": sprite.pixels_to_units,
                    "positions": vertices.positions,
                    "rect": sprite.rect,
                    "scriptable_objects": sprite.scriptable_objects.iter().map(|pptr| {
                        pptr_json(*pptr)
                    }).collect::<Vec<_>>(),
                    "secondary_textures": sprite.secondary_textures.iter().map(|(pptr, sec_name)| {
                        json!({ "name": sec_name, "texture": pptr_json(*pptr) })
                    }).collect::<Vec<_>>(),
                    "settings_raw": sprite.settings_raw,
                    "sprite_atlas": pptr_json(sprite.sprite_atlas),
                    "submeshes": sprite.submeshes.iter().map(|submesh| {
                        json!({
                            "aabb": { "center": submesh.aabb_center, "extent": submesh.aabb_extent },
                            "base_vertex": submesh.base_vertex,
                            "first_byte": submesh.first_byte,
                            "first_vertex": submesh.first_vertex,
                            "index_count": submesh.index_count,
                            "topology": submesh.topology,
                            "vertex_count": submesh.vertex_count,
                        })
                    }).collect::<Vec<_>>(),
                    "texture": pptr_json(sprite.texture),
                    "texture_rect": sprite.texture_rect,
                    "texture_rect_offset": sprite.texture_rect_offset,
                    "uv_transform": sprite.uv_transform,
                    "uvs": vertices.uvs,
                    "vertex_count": sprite.vertex_count,
                    "weight_sum_max_deviation": vertices.weight_sum_max_deviation,
                });
                entry["sprite"] = json!({
                    "bind_pose_count": sprite.bind_poses.len(),
                    "bone_count": sprite.bones.len(),
                    "index_count": indices.len(),
                    "name": sprite.name,
                    "scriptable_object_count": sprite.scriptable_objects.len(),
                    "vertex_count": sprite.vertex_count,
                    "weight_sum_max_deviation": vertices.weight_sum_max_deviation,
                });
                let dir = out_dir.join("sprites").join(&file_stem);
                std::fs::create_dir_all(&dir).map_err(|error| io_error("create", &dir, error))?;
                let file_name = format!("sprite_{}.json", payload.path_id);
                let document_bytes = serde_json::to_vec_pretty(&document).map_err(|error| {
                    FathomError::new(
                        ErrorCode::InvalidRequest,
                        format!("sprite document does not serialise: {error}"),
                    )
                })?;
                match write_budgeted(state, &dir, &file_name, &document_bytes)? {
                    Some(digest) => {
                        entry["bytes_written"] = json!(document_bytes.len());
                        entry["file_written"] = json!(format!("sprites/{file_stem}/{file_name}"));
                        entry["sha256"] = json!(digest);
                        entry["status"] = json!("extracted");
                    }
                    None => {
                        entry["status"] = json!("skipped_budget");
                    }
                }
                state.entries.push(entry);
            }
            CLASS_SPRITE_RENDERER => {
                let result = sprite_renderers.get(&payload.path_id);
                let Some(Ok(renderer)) = result else {
                    entry["reason"] = json!(match result {
                        Some(Err(error)) => error.clone(),
                        _ => "sprite renderer payload range lies outside the serialized file"
                            .to_string(),
                    });
                    state.entries.push(entry);
                    continue;
                };
                let sprite_name = if renderer.sprite.0 == 0 {
                    sprites
                        .get(&renderer.sprite.1)
                        .and_then(|result| result.as_ref().ok())
                        .map(|sprite| sprite.name.clone())
                } else {
                    None
                };
                let mut sprite_json = pptr_json(renderer.sprite);
                sprite_json["name"] = json!(sprite_name);
                let document = json!({
                    "adaptive_mode_threshold": renderer.adaptive_mode_threshold,
                    "color": renderer.color,
                    "draw_mode": renderer.draw_mode,
                    "enabled": renderer.enabled,
                    "flip_x": renderer.flip_x,
                    "flip_y": renderer.flip_y,
                    "format": "fathom-unity-sprite-renderer/1",
                    "game_object": {
                        "file_id": renderer.game_object.0,
                        "name": if renderer.game_object.0 == 0 {
                            go_name(renderer.game_object.1)
                        } else {
                            None
                        },
                        "path_id": renderer.game_object.1,
                    },
                    "mask_interaction": renderer.mask_interaction,
                    "materials": renderer.materials.iter().map(|m| pptr_json(*m)).collect::<Vec<_>>(),
                    "path_id": payload.path_id,
                    "size": renderer.size,
                    "sorting_layer": renderer.sorting_layer,
                    "sorting_layer_id": renderer.sorting_layer_id,
                    "sorting_order": renderer.sorting_order,
                    "sprite": sprite_json,
                    "sprite_sort_point": renderer.sprite_sort_point,
                    "sprite_tile_mode": renderer.sprite_tile_mode,
                    "was_sprite_assigned": renderer.was_sprite_assigned,
                });
                entry["sprite_renderer"] = json!({
                    "game_object": pptr_json(renderer.game_object),
                    "material_count": renderer.materials.len(),
                    "sprite": pptr_json(renderer.sprite),
                    "sprite_name": sprite_name,
                });
                let dir = out_dir.join("renderers").join(&file_stem);
                std::fs::create_dir_all(&dir).map_err(|error| io_error("create", &dir, error))?;
                let file_name = format!("spriterenderer_{}.json", payload.path_id);
                let document_bytes = serde_json::to_vec_pretty(&document).map_err(|error| {
                    FathomError::new(
                        ErrorCode::InvalidRequest,
                        format!("sprite renderer document does not serialise: {error}"),
                    )
                })?;
                match write_budgeted(state, &dir, &file_name, &document_bytes)? {
                    Some(digest) => {
                        entry["bytes_written"] = json!(document_bytes.len());
                        entry["file_written"] = json!(format!("renderers/{file_stem}/{file_name}"));
                        entry["sha256"] = json!(digest);
                        entry["status"] = json!("extracted");
                    }
                    None => {
                        entry["status"] = json!("skipped_budget");
                    }
                }
                state.entries.push(entry);
            }
            CLASS_MESH_RENDERER => {
                let result = mesh_renderers.get(&payload.path_id);
                let Some(Ok(renderer)) = result else {
                    entry["reason"] = json!(match result {
                        Some(Err(error)) => error.clone(),
                        _ => "mesh renderer payload range lies outside the serialized file"
                            .to_string(),
                    });
                    state.entries.push(entry);
                    continue;
                };
                let named_material = |pptr: PPtr| -> Value {
                    let mut value = pptr_json(pptr);
                    value["name"] = json!(material_name(pptr));
                    value
                };
                let document = json!({
                    "additional_vertex_streams": pptr_json(renderer.additional_vertex_streams),
                    "cast_shadows": renderer.cast_shadows,
                    "enabled": renderer.enabled,
                    "enlighten_vertex_stream": pptr_json(renderer.enlighten_vertex_stream),
                    "format": "fathom-unity-mesh-renderer/1",
                    "game_object": {
                        "file_id": renderer.game_object.0,
                        "name": if renderer.game_object.0 == 0 {
                            go_name(renderer.game_object.1)
                        } else {
                            None
                        },
                        "path_id": renderer.game_object.1,
                    },
                    "layout": renderer.layout,
                    "materials": renderer.materials.iter().map(|m| named_material(*m)).collect::<Vec<_>>(),
                    "path_id": payload.path_id,
                    "receive_shadows": renderer.receive_shadows,
                    "sorting_layer": renderer.sorting_layer,
                    "sorting_layer_id": renderer.sorting_layer_id,
                    "sorting_order": renderer.sorting_order,
                });
                entry["mesh_renderer"] = json!({
                    "game_object": pptr_json(renderer.game_object),
                    "layout": renderer.layout,
                    "material_count": renderer.materials.len(),
                });
                let dir = out_dir.join("renderers").join(&file_stem);
                std::fs::create_dir_all(&dir).map_err(|error| io_error("create", &dir, error))?;
                let file_name = format!("meshrenderer_{}.json", payload.path_id);
                let document_bytes = serde_json::to_vec_pretty(&document).map_err(|error| {
                    FathomError::new(
                        ErrorCode::InvalidRequest,
                        format!("mesh renderer document does not serialise: {error}"),
                    )
                })?;
                match write_arm_budgeted(arm_written, &dir, &file_name, &document_bytes)? {
                    Some(digest) => {
                        entry["bytes_written"] = json!(document_bytes.len());
                        entry["file_written"] = json!(format!("renderers/{file_stem}/{file_name}"));
                        entry["sha256"] = json!(digest);
                        entry["status"] = json!("extracted");
                    }
                    None => {
                        entry["status"] = json!("skipped_budget");
                    }
                }
                state.entries.push(entry);
            }
            CLASS_MESH_FILTER => {
                let result = mesh_filters.get(&payload.path_id);
                let Some(Ok(filter)) = result else {
                    entry["reason"] = json!(match result {
                        Some(Err(error)) => error.clone(),
                        _ =>
                            "mesh filter payload range lies outside the serialized file".to_string(),
                    });
                    state.entries.push(entry);
                    continue;
                };
                let mesh_facts = if filter.mesh.0 == 0 {
                    mesh_names.get(&filter.mesh.1).map(|(name, poses, verts)| {
                        json!({
                            "bind_pose_count": poses,
                            "name": name,
                            "vertex_count": verts,
                        })
                    })
                } else {
                    None
                };
                let document = json!({
                    "format": "fathom-unity-mesh-filter/1",
                    "game_object": {
                        "file_id": filter.game_object.0,
                        "name": if filter.game_object.0 == 0 {
                            go_name(filter.game_object.1)
                        } else {
                            None
                        },
                        "path_id": filter.game_object.1,
                    },
                    "mesh": {
                        "facts": mesh_facts,
                        "file_id": filter.mesh.0,
                        "path_id": filter.mesh.1,
                    },
                    "path_id": payload.path_id,
                });
                entry["mesh_filter"] = json!({
                    "game_object": pptr_json(filter.game_object),
                    "mesh": pptr_json(filter.mesh),
                });
                let dir = out_dir.join("meshfilters").join(&file_stem);
                std::fs::create_dir_all(&dir).map_err(|error| io_error("create", &dir, error))?;
                let file_name = format!("meshfilter_{}.json", payload.path_id);
                let document_bytes = serde_json::to_vec_pretty(&document).map_err(|error| {
                    FathomError::new(
                        ErrorCode::InvalidRequest,
                        format!("mesh filter document does not serialise: {error}"),
                    )
                })?;
                match write_arm_budgeted(arm_written, &dir, &file_name, &document_bytes)? {
                    Some(digest) => {
                        entry["bytes_written"] = json!(document_bytes.len());
                        entry["file_written"] =
                            json!(format!("meshfilters/{file_stem}/{file_name}"));
                        entry["sha256"] = json!(digest);
                        entry["status"] = json!("extracted");
                    }
                    None => {
                        entry["status"] = json!("skipped_budget");
                    }
                }
                state.entries.push(entry);
            }
            CLASS_MATERIAL => {
                let result = materials.get(&payload.path_id);
                let Some(Ok(material)) = result else {
                    entry["reason"] = json!(match result {
                        Some(Err(error)) => error.clone(),
                        _ => "material payload range lies outside the serialized file".to_string(),
                    });
                    state.entries.push(entry);
                    continue;
                };
                let document = json!({
                    "colors": material.colors.iter().map(|(name, value)| {
                        json!({ "name": name, "value": value })
                    }).collect::<Vec<_>>(),
                    "custom_render_queue": material.custom_render_queue,
                    "disabled_shader_passes": material.disabled_shader_passes,
                    "double_sided_gi": material.double_sided_gi,
                    "enable_instancing_variants": material.enable_instancing_variants,
                    "floats": material.floats.iter().map(|(name, value)| {
                        json!({ "name": name, "value": value })
                    }).collect::<Vec<_>>(),
                    "format": "fathom-unity-material/1",
                    "ints": material.ints.iter().map(|(name, value)| {
                        json!({ "name": name, "value": value })
                    }).collect::<Vec<_>>(),
                    "invalid_keywords": material.invalid_keywords,
                    "layout": material.layout,
                    "lightmap_flags": material.lightmap_flags,
                    "name": material.name,
                    "path_id": payload.path_id,
                    "shader": pptr_json(material.shader),
                    "shader_keywords": material.shader_keywords,
                    "string_tag_map": material.string_tag_map.iter().map(|(key, value)| {
                        json!({ "key": key, "value": value })
                    }).collect::<Vec<_>>(),
                    "tex_envs": material.tex_envs.iter().map(|env| {
                        json!({
                            "name": env.name,
                            "offset": env.offset,
                            "scale": env.scale,
                            "texture": pptr_json(env.texture),
                        })
                    }).collect::<Vec<_>>(),
                    "valid_keywords": material.valid_keywords,
                });
                entry["material"] = json!({
                    "layout": material.layout,
                    "name": material.name,
                    "shader": pptr_json(material.shader),
                    "tex_env_count": material.tex_envs.len(),
                });
                let dir = out_dir.join("materials").join(&file_stem);
                std::fs::create_dir_all(&dir).map_err(|error| io_error("create", &dir, error))?;
                let file_name = format!("material_{}.json", payload.path_id);
                let document_bytes = serde_json::to_vec_pretty(&document).map_err(|error| {
                    FathomError::new(
                        ErrorCode::InvalidRequest,
                        format!("material document does not serialise: {error}"),
                    )
                })?;
                match write_arm_budgeted(arm_written, &dir, &file_name, &document_bytes)? {
                    Some(digest) => {
                        entry["bytes_written"] = json!(document_bytes.len());
                        entry["file_written"] = json!(format!("materials/{file_stem}/{file_name}"));
                        entry["sha256"] = json!(digest);
                        entry["status"] = json!("extracted");
                    }
                    None => {
                        entry["status"] = json!("skipped_budget");
                    }
                }
                state.entries.push(entry);
            }
            _ => unreachable!("class_name gate admits only the rung classes"),
        }
    }
    Ok(())
}

/// Extract Unity payload objects (Texture2D → PNG,
/// Mesh → OBJ + skin sidecar, TextAsset → script bytes verbatim with
/// a content classification, AnimationClip → curve
/// document, MonoBehaviour → raw + typetree-decoded,
/// GameObject / Transform / RectTransform /
/// SkinnedMeshRenderer / Sprite / SpriteRenderer /
/// MeshRenderer / MeshFilter / Material →
/// native-class JSON documents)
/// from a UnityFS bundle, a standalone SerializedFile,
/// or a directory of them.
pub fn extract_unity_payloads(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let out_dir = paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    // Optional sibling type-tree cache directory
    // (typetree recovery route 1): validated like the
    // output directory, shared across the sources of
    // this run and persisted across the runs of a title.
    let cache_dir = match args.get("typetree_cache_dir") {
        Some(value) => {
            let raw = value.as_str().ok_or_else(|| {
                FathomError::new(
                    ErrorCode::InvalidRequest,
                    "typetree_cache_dir must be a string",
                )
            })?;
            Some(paths::validate_output_dir(config, Path::new(raw))?)
        }
        None => None,
    };
    // Retention subject: a single file target keeps the
    // file subject; a directory run keys retention on a
    // content digest of the sources it actually read.
    let (subject, subject_sha256) = if target.is_file() {
        // The subject hash streams in chunks, so the
        // retention subject follows the streaming bundle
        // bound, not the whole-file archive bound
        // (cap-cure lane, 2026-12-07: a >4 GiB standalone
        // SerializedFile target was refused here before
        // any reader ran, although the directory leg of
        // this same arm reads such files uncapped).
        let subject = subject_for_file_with_bound(&target, UNITY_BUNDLE_TARGET_BYTES_MAX)?;
        let sha = subject.sha256.clone();
        (Some(subject), sha)
    } else {
        (None, String::new())
    };
    let (sources, collect_notes) = collect_payload_sources(&target)?;
    if sources.is_empty() {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "no readable SerializedFiles at {} ({})",
                target.display(),
                collect_notes.join("; ")
            ),
        ));
    }
    let subject_sha256 = if subject_sha256.is_empty() {
        let mut digest_input = Vec::new();
        for source in &sources {
            digest_input.extend_from_slice(source.display.as_bytes());
            digest_input.extend_from_slice(sha256_hex(&source.bytes).as_bytes());
        }
        sha256_hex(&digest_input)
    } else {
        subject_sha256
    };
    let mut state = ExtractState {
        entries: Vec::new(),
        notes: collect_notes,
        written_bytes: 0,
    };
    let mut type_cache = TypeTreeCache::new(cache_dir);
    let mut arm_written: u64 = 0;
    for source in &sources {
        extract_payloads_from_source(
            source,
            &out_dir,
            &mut state,
            &mut type_cache,
            &mut arm_written,
        )?;
    }
    state.notes.extend(type_cache.notes.iter().cloned());
    let extracted = state
        .entries
        .iter()
        .filter(|entry| entry["status"] == "extracted")
        .count();
    let skipped_budget = state
        .entries
        .iter()
        .filter(|entry| entry["status"] == "skipped_budget")
        .count();
    let totals = json!({
        "arm_bytes_written": arm_written,
        "bytes_written": state.written_bytes,
        "entries": state.entries.len(),
        "extracted": extracted,
        "skipped_budget": skipped_budget,
        "sources": sources.len(),
    });
    let manifest = json!({
        "entries": state.entries,
        "notes": state.notes,
        "target": target.display().to_string(),
        "target_sha256": subject_sha256,
        "tool": "extract_unity_payloads",
        "totals": totals,
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|error| {
        FathomError::new(
            ErrorCode::InvalidRequest,
            format!("payload manifest does not serialise: {error}"),
        )
    })?;
    write_extracted(&out_dir, "manifest.json", &manifest_bytes)?;
    let mut facts = json!({
        "entries": state.entries.len(),
        "extracted": extracted,
        "manifest_path": out_dir.join("manifest.json").display().to_string(),
        "output_dir": out_dir.display().to_string(),
        "sources": sources.len(),
        "target": target.display().to_string(),
        "totals": totals,
    });
    facts["skipped_budget"] = json!(skipped_budget);
    let mut evidence = Evidence::new("extract_unity_payloads", "unity");
    evidence.subject = subject;
    evidence.add_finding(Finding::new(
        "unity_payload_extract",
        Confidence::Observed,
        facts,
    ));
    for note in &state.notes {
        evidence.add_unknown("extraction", note.clone());
    }
    let exhaustive = state.notes.is_empty()
        && state
            .entries
            .iter()
            .all(|entry| entry["status"] == "extracted");
    evidence.coverage.examined = state.entries.len() as u64;
    evidence.coverage.total = state.entries.len() as u64;
    evidence.coverage.exhaustive = exhaustive;
    match proof::retain_export(config, &subject_sha256, "unity_payload_extract", &manifest) {
        Ok(digest) => {
            evidence.add_finding(Finding::new(
                "unity_payload_extract_export",
                Confidence::Observed,
                json!({ "export_digest": digest }),
            ));
        }
        Err(error) => {
            evidence.add_unknown(
                "retention",
                format!("payload manifest retention failed: {}", error.message),
            );
        }
    }
    Ok(evidence.to_value())
}

// ---------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use fathom_core::config::Config;
    use fathom_core::registry::Registry;

    // -- byte-writer helpers (serialized-field shapes) --

    fn align4(out: &mut Vec<u8>) {
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }

    /// MediaCursor string/byte-array shape: align
    /// before, i32 length, bytes, align after.
    fn w_field_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
        align4(out);
        out.extend_from_slice(&(bytes.len() as i32).to_le_bytes());
        out.extend_from_slice(bytes);
        align4(out);
    }

    fn w_str(out: &mut Vec<u8>, text: &str) {
        w_field_bytes(out, text.as_bytes());
    }

    fn w_i32(out: &mut Vec<u8>, value: i32) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn w_u32(out: &mut Vec<u8>, value: u32) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn w_f32(out: &mut Vec<u8>, value: f32) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    // -- pure-function gates --

    #[test]
    fn crc32_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn half_to_f32_known_values() {
        assert_eq!(half_to_f32(0x3C00), 1.0);
        assert_eq!(half_to_f32(0x0000), 0.0);
        assert_eq!(half_to_f32(0xC000), -2.0);
        assert!(half_to_f32(0x7C00).is_infinite());
        assert!((half_to_f32(0x3555) - 0.33325).abs() < 0.001);
    }

    #[test]
    fn png_encode_is_deterministic_and_valid() {
        // 2x2 RGBA, distinct pixels.
        let rgba: Vec<u8> = vec![
            255, 0, 0, 255, 0, 255, 0, 255, //
            0, 0, 255, 255, 255, 255, 255, 255,
        ];
        let png = png_encode_rgba(2, 2, &rgba).unwrap();
        assert_eq!(
            png,
            png_encode_rgba(2, 2, &rgba).unwrap(),
            "twin-run PNG differs"
        );
        assert!(png.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]));
        // Walk the chunks, checking CRCs; inflate IDAT.
        let mut position = 8_usize;
        let mut idat = Vec::new();
        let mut dims = (0_u32, 0_u32);
        while position < png.len() {
            let len = u32::from_be_bytes(png[position..position + 4].try_into().unwrap()) as usize;
            let kind = &png[position + 4..position + 8];
            let data = &png[position + 8..position + 8 + len];
            let stored_crc = u32::from_be_bytes(
                png[position + 8 + len..position + 12 + len]
                    .try_into()
                    .unwrap(),
            );
            let mut crc_input = kind.to_vec();
            crc_input.extend_from_slice(data);
            assert_eq!(crc32(&crc_input), stored_crc, "chunk CRC mismatch");
            match kind {
                b"IHDR" => {
                    dims = (
                        u32::from_be_bytes(data[0..4].try_into().unwrap()),
                        u32::from_be_bytes(data[4..8].try_into().unwrap()),
                    );
                    assert_eq!(data[8], 8);
                    assert_eq!(data[9], 6);
                }
                b"IDAT" => idat.extend_from_slice(data),
                b"IEND" => assert_eq!(len, 0),
                other => panic!("unexpected chunk {other:?}"),
            }
            position += 12 + len;
        }
        assert_eq!(dims, (2, 2));
        let mut decoder = flate2::read::ZlibDecoder::new(&idat[..]);
        let mut raw = Vec::new();
        std::io::Read::read_to_end(&mut decoder, &mut raw).unwrap();
        let mut expected = Vec::new();
        for row in rgba.as_chunks::<8>().0 {
            expected.push(0_u8);
            expected.extend_from_slice(row);
        }
        assert_eq!(raw, expected);
    }

    #[test]
    fn png_encode_refuses_wrong_byte_count() {
        assert!(png_encode_rgba(2, 2, &[0_u8; 15]).is_err());
    }

    // -- payload row window + arm budget (exhibitionist
    // follow-on rung, 2026-12-08) --

    #[test]
    fn validation_payload_row_window_accepts_named_bound() {
        assert_eq!(
            checked_payload_row_window(UNITY_PAYLOAD_OBJECTS_MAX),
            Ok(UNITY_PAYLOAD_OBJECTS_MAX)
        );
        assert_eq!(checked_payload_row_window(1), Ok(1));
        // The lifted window is the MonoBehaviour walk's
        // existing bound, not a new number.
        assert_eq!(
            UNITY_PAYLOAD_OBJECTS_MAX,
            fathom_core::limits::UNITY_MB_OBJECTS_MAX
        );
    }

    #[test]
    fn adversarial_payload_row_window_refuses_absurd_by_name() {
        for bad in [0, UNITY_PAYLOAD_OBJECTS_MAX + 1, usize::MAX] {
            let err = checked_payload_row_window(bad).unwrap_err();
            assert!(
                err.contains("UNITY_PAYLOAD_OBJECTS_MAX"),
                "refusal must name the bound: {err}"
            );
        }
    }

    #[test]
    fn validation_payload_class_rank_orders_arm_first() {
        assert!(payload_class_rank(CLASS_GAME_OBJECT) < payload_class_rank(CLASS_MESH));
        assert!(payload_class_rank(CLASS_TRANSFORM) < payload_class_rank(CLASS_MESH));
        assert!(payload_class_rank(CLASS_SKINNED_MESH_RENDERER) < payload_class_rank(CLASS_MESH));
        assert!(payload_class_rank(CLASS_MESH) < payload_class_rank(CLASS_TEXTURE_2D));
        assert!(payload_class_rank(CLASS_ANIMATION_CLIP) < payload_class_rank(CLASS_TEXTURE_2D));
    }

    #[test]
    fn adversarial_arm_classes_emit_first_under_stable_rank_sort() {
        // File order has the bulky legs first; the walk's
        // stable rank sort must still put every arm class
        // ahead of Mesh and Texture2D.
        let mut classes = [
            CLASS_TEXTURE_2D,
            CLASS_MESH,
            CLASS_MONO_BEHAVIOUR,
            CLASS_GAME_OBJECT,
            CLASS_TRANSFORM,
            CLASS_SKINNED_MESH_RENDERER,
        ];
        classes.sort_by_key(|class_id| payload_class_rank(*class_id));
        assert_eq!(
            classes,
            [
                CLASS_GAME_OBJECT,
                CLASS_TRANSFORM,
                CLASS_SKINNED_MESH_RENDERER,
                CLASS_MESH,
                CLASS_MONO_BEHAVIOUR,
                CLASS_TEXTURE_2D,
            ]
        );
    }

    #[test]
    fn validation_arm_budget_writer_writes_under_bound() {
        let dir = std::env::temp_dir().join(format!("fathom-arm-budget-ok-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut arm_written = 0_u64;
        let digest =
            write_arm_budgeted_with_max(&mut arm_written, 8, &dir, "doc.json", &[1_u8; 5]).unwrap();
        assert!(digest.is_some());
        assert_eq!(arm_written, 5);
        assert_eq!(std::fs::read(dir.join("doc.json")).unwrap(), vec![1_u8; 5]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn adversarial_arm_budget_refuses_past_bound_and_spends_nothing() {
        // A deliberately tiny arm bound: an arm document
        // larger than the whole bound is refused whole —
        // no file, no spend — while a document that fits
        // is still admitted after the refusal.
        let dir =
            std::env::temp_dir().join(format!("fathom-arm-budget-tiny-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut arm_written = 0_u64;
        let refused =
            write_arm_budgeted_with_max(&mut arm_written, 4, &dir, "big.json", &[0_u8; 8]).unwrap();
        assert!(refused.is_none());
        assert_eq!(arm_written, 0);
        assert!(!dir.join("big.json").exists());
        let admitted =
            write_arm_budgeted_with_max(&mut arm_written, 4, &dir, "small.json", &[0_u8; 4])
                .unwrap();
        assert!(admitted.is_some());
        assert_eq!(arm_written, 4);
        // The shared-budget legs cannot touch this counter:
        // it moves only through the arm writer.
        assert!(arm_budget_admits(
            arm_written,
            UNITY_ARM_EXTRACT_BYTES_MAX,
            1
        ));
        std::fs::remove_dir_all(&dir).ok();
    }

    // -- streamed clip decode --

    fn frame_words(time: f32, keys: &[(u32, f32, f32, f32)]) -> Vec<u32> {
        let mut words = vec![time.to_bits(), keys.len() as u32];
        for (curve, in_slope, out_slope, value) in keys {
            words.push(*curve);
            words.push(in_slope.to_bits());
            words.push(out_slope.to_bits());
            words.push(0); // weight
            words.push(value.to_bits());
        }
        words
    }

    #[test]
    fn streamed_frames_decode_and_flags() {
        let mut words = frame_words(-f32::MAX, &[(0, 0.0, 0.0, 1.5)]);
        words.extend(frame_words(0.5, &[(0, 0.1, 0.2, 2.5)]));
        words.extend(frame_words(f32::INFINITY, &[]));
        let decoded = decode_streamed_frames(&words).unwrap();
        assert_eq!(decoded.frames.len(), 3);
        assert!(decoded.opens_with_sentinel);
        assert!(decoded.closes_empty);
        assert_eq!(decoded.frames[1].1[0].value, 2.5);
        assert_eq!(decoded.frames[1].1[0].in_slope, 0.1);
    }

    #[test]
    fn streamed_frames_refuse_truncation() {
        // Header promises one key; the words end early.
        let words = vec![0.0_f32.to_bits(), 1_u32, 0_u32, 0_u32];
        assert!(decode_streamed_frames(&words).is_err());
        assert!(decode_streamed_frames(&[]).is_err());
    }

    fn binding(type_id: i32, attribute: u32, pptr: bool) -> GenericBindingRow {
        GenericBindingRow {
            path: 77,
            attribute,
            script_file: 0,
            script_path: 0,
            type_id,
            custom_type: 0,
            is_pptr_curve: pptr,
            tail_flags: [0, 0],
        }
    }

    fn empty_muscle() -> MuscleClipRaw {
        MuscleClipRaw {
            streamed_words: Vec::new(),
            streamed_curve_count: 0,
            discrete_curve_count: 0,
            dense_frame_count: 0,
            dense_curve_count: 0,
            dense_sample_rate: 0.0,
            dense_begin_time: 0.0,
            dense_samples: Vec::new(),
            constant_values: Vec::new(),
        }
    }

    #[test]
    fn packed_curves_streamed_position() {
        let mut muscle = empty_muscle();
        muscle.streamed_curve_count = 3;
        let mut words = frame_words(
            -f32::MAX,
            &[(0, 0.0, 0.0, 1.0), (1, 0.0, 0.0, 2.0), (2, 0.0, 0.0, 3.0)],
        );
        words.extend(frame_words(
            0.25,
            &[(0, 0.0, 0.0, 4.0), (1, 0.0, 0.0, 5.0), (2, 0.0, 0.0, 6.0)],
        ));
        words.extend(frame_words(f32::INFINITY, &[]));
        muscle.streamed_words = words;
        let raw = ClipRaw {
            muscle: Some(muscle),
            bindings: vec![binding(4, 1, false)],
        };
        let (curves, counts, notes, _) = build_packed_curves(&raw, 0.0, None);
        assert!(notes.is_empty(), "notes: {notes:?}");
        assert_eq!(curves.len(), 1);
        assert_eq!(counts.get("position"), Some(&1));
        assert_eq!(curves[0]["kind"], "position");
        assert_eq!(curves[0]["source"], "streamed");
        let keyframes = curves[0]["keyframes"].as_array().unwrap();
        assert_eq!(keyframes.len(), 2);
        assert_eq!(keyframes[0]["time"], 0.0); // sentinel frame lands at start
        assert_eq!(keyframes[0]["value"], json!([1.0, 2.0, 3.0]));
        assert_eq!(keyframes[1]["value"], json!([4.0, 5.0, 6.0]));
    }

    #[test]
    fn packed_curves_dense_and_constant() {
        let mut muscle = empty_muscle();
        muscle.dense_curve_count = 1;
        muscle.dense_frame_count = 2;
        muscle.dense_sample_rate = 10.0;
        muscle.dense_samples = vec![0.5, 1.5];
        muscle.constant_values = vec![7.0];
        let raw = ClipRaw {
            muscle: Some(muscle),
            bindings: vec![binding(114, 999, false), binding(114, 998, false)],
        };
        let (curves, counts, notes, _) = build_packed_curves(&raw, 0.0, None);
        assert!(notes.is_empty(), "notes: {notes:?}");
        assert_eq!(curves.len(), 2);
        assert_eq!(counts.get("float"), Some(&2));
        assert_eq!(curves[0]["source"], "dense");
        let keyframes = curves[0]["keyframes"].as_array().unwrap();
        assert_eq!(keyframes.len(), 2);
        assert_eq!(keyframes[1]["time"], json!(f64::from(1.0_f32 / 10.0_f32)));
        assert_eq!(keyframes[1]["value"], json!([1.5]));
        assert_eq!(curves[1]["source"], "constant");
        assert_eq!(curves[1]["keyframes"][0]["value"], json!([7.0]));
    }

    #[test]
    fn packed_curves_refuse_bad_dense_shape() {
        let mut muscle = empty_muscle();
        muscle.dense_curve_count = 2;
        muscle.dense_frame_count = 3;
        muscle.dense_sample_rate = 30.0;
        muscle.dense_samples = vec![0.0; 5]; // 5 != 3 * 2
        let raw = ClipRaw {
            muscle: Some(muscle),
            bindings: vec![binding(114, 1, false), binding(114, 2, false)],
        };
        let (curves, _counts, notes, _) = build_packed_curves(&raw, 0.0, None);
        assert!(curves.is_empty());
        assert!(
            notes
                .iter()
                .any(|note| note.contains("dense curves refused")),
            "notes: {notes:?}"
        );
    }

    #[test]
    fn crc32_matches_binding_ground_truth() {
        // Positive control: hashes taken verbatim from
        // the Hypnotic Eyes AnimationClip binding
        // constants, names from its Transform hierarchy
        // and the Cubism parameter property.
        assert_eq!(crc32_ieee(b"Value"), 3_702_945_584);
        assert_eq!(crc32_ieee(b"Parameters/ParamAngleX"), 397_467_875);
        assert_eq!(crc32_ieee(b"Parameters/ParamBreath"), 3_823_476_906);
        assert_eq!(resolve_attribute_name(3_702_945_584), Some("Value"));
        assert_eq!(resolve_attribute_name(1), None);
    }

    #[test]
    fn resolver_resolves_relative_suffix_uniquely() {
        let resolver = BindingPathResolver::from_full_paths(&[
            "PERS A/Parameters/ParamAngleX".to_string(),
            "PERS B/Parameters/ParamAngleX".to_string(),
            "PERS A/Drawables/ArtMesh1".to_string(),
        ]);
        let (suffix, fulls) = resolver.resolve(crc32_ieee(b"Parameters/ParamAngleX"));
        assert_eq!(suffix, Some("Parameters/ParamAngleX"));
        assert_eq!(fulls.len(), 2);
        let (suffix, _) = resolver.resolve(crc32_ieee(b"Drawables/ArtMesh1"));
        assert_eq!(suffix, Some("Drawables/ArtMesh1"));
        let (suffix, fulls) = resolver.resolve(12_345);
        assert_eq!(suffix, None);
        assert!(fulls.is_empty());
    }

    #[test]
    fn packed_curves_streamed_weight_and_unbound() {
        let mut muscle = empty_muscle();
        muscle.streamed_curve_count = 2;
        let mut words = frame_words(-f32::MAX, &[(0, 0.0, 0.0, 1.0), (1, 0.0, 0.0, 9.0)]);
        words.extend(frame_words(0.5, &[(1, 0.3, 0.4, 8.0)]));
        words.extend(frame_words(f32::INFINITY, &[]));
        muscle.streamed_words = words;
        let raw = ClipRaw {
            muscle: Some(muscle),
            bindings: vec![binding(114, 3_702_945_584, false)],
        };
        let (curves, counts, _notes, _) = build_packed_curves(&raw, 0.0, None);
        assert_eq!(curves.len(), 2);
        assert_eq!(curves[0]["source"], "streamed");
        assert_eq!(curves[0]["attribute_resolved"], "Value");
        assert_eq!(counts.get("streamed_unbound"), Some(&1));
        assert_eq!(curves[1]["source"], "streamed_unbound");
        assert_eq!(curves[1]["curve_index"], 1);
        assert_eq!(curves[1]["keyframes"][1]["value"], 8.0);
        assert_eq!(
            curves[1]["keyframes"][1]["in_slope"],
            json!(f64::from(0.3_f32))
        );
    }

    // -- mesh fixtures --

    fn mesh_payload(position_format: u8, compression: u8) -> Vec<u8> {
        let mut out = Vec::new();
        w_str(&mut out, "quad");
        // SubMeshes: one triangle submesh over 4 verts.
        w_i32(&mut out, 1);
        w_u32(&mut out, 0); // firstByte
        w_u32(&mut out, 6); // indexCount
        w_i32(&mut out, 0); // topology triangles
        w_u32(&mut out, 0); // baseVertex
        w_u32(&mut out, 0); // firstVertex
        w_u32(&mut out, 4); // vertexCount
        out.extend_from_slice(&[0; 24]); // localAABB
        // Shapes: all empty.
        w_i32(&mut out, 0); // vertices
        w_i32(&mut out, 0); // shapes
        w_i32(&mut out, 0); // channels
        w_i32(&mut out, 0); // fullWeights
        // BindPose / bone facts: empty.
        w_i32(&mut out, 0);
        w_i32(&mut out, 0);
        w_u32(&mut out, 0); // root bone hash
        w_i32(&mut out, 0); // bones AABB
        w_i32(&mut out, 0); // variable weights
        out.push(compression); // m_MeshCompression
        out.push(1); // m_IsReadable
        out.push(1); // m_KeepVertices
        out.push(1); // m_KeepIndices
        align4(&mut out);
        w_i32(&mut out, 0); // m_IndexFormat u16
        let indices: [u16; 6] = [0, 1, 2, 2, 1, 3];
        let mut index_bytes = Vec::new();
        for index in indices {
            index_bytes.extend_from_slice(&index.to_le_bytes());
        }
        w_field_bytes(&mut out, &index_bytes);
        // VertexData: 4 vertices, one position channel.
        w_u32(&mut out, 4);
        w_i32(&mut out, 1); // channels
        out.extend_from_slice(&[0, 0, position_format, 3]);
        let mut vertex_bytes = Vec::new();
        let points: [[f32; 3]; 4] = [
            [0.0, 0.0, 0.0],
            [1.0, 0.0, 0.0],
            [1.0, 1.0, 0.0],
            [0.0, 1.0, 0.0],
        ];
        for point in points {
            for component in point {
                vertex_bytes.extend_from_slice(&component.to_le_bytes());
            }
        }
        w_field_bytes(&mut out, &vertex_bytes);
        // CompressedMesh: ten packed bit vectors, all empty.
        for float_variant in [
            true, true, true, true, false, false, false, true, false, false,
        ] {
            w_u32(&mut out, 0); // numItems
            if float_variant {
                w_f32(&mut out, 0.0);
                w_f32(&mut out, 0.0);
            }
            w_field_bytes(&mut out, &[]);
            out.push(0); // bitSize
            align4(&mut out);
        }
        w_u32(&mut out, 0); // m_UVInfo
        for component in [0.5, 0.5, 0.0] {
            w_f32(&mut out, component); // localAABB center
        }
        for component in [0.5, 0.5, 0.0] {
            w_f32(&mut out, component); // localAABB extent
        }
        w_i32(&mut out, 0); // m_MeshUsageFlags
        // Tail: no cooking options, u32 stream offset, no LOD.
        w_field_bytes(&mut out, &[]); // baked convex
        w_field_bytes(&mut out, &[]); // baked triangle
        w_f32(&mut out, 0.0);
        w_f32(&mut out, 0.0);
        w_u32(&mut out, 0); // stream offset
        w_u32(&mut out, 0); // stream size
        w_str(&mut out, ""); // stream path
        out
    }

    /// The quad fixture with a TexCoord0 channel:
    /// five channel rows (position at offset 0,
    /// TexCoord0 at offset 12, both on stream 0), so
    /// each vertex row is position (3 f32) + UV (2 f32).
    fn uv_mesh_payload() -> Vec<u8> {
        let mut out = Vec::new();
        w_str(&mut out, "uvquad");
        w_i32(&mut out, 1);
        w_u32(&mut out, 0);
        w_u32(&mut out, 6);
        w_i32(&mut out, 0);
        w_u32(&mut out, 0);
        w_u32(&mut out, 0);
        w_u32(&mut out, 4);
        out.extend_from_slice(&[0; 24]);
        w_i32(&mut out, 0);
        w_i32(&mut out, 0);
        w_i32(&mut out, 0);
        w_i32(&mut out, 0);
        w_i32(&mut out, 0);
        w_i32(&mut out, 0);
        w_u32(&mut out, 0);
        w_i32(&mut out, 0);
        w_i32(&mut out, 0);
        out.push(0);
        out.push(1);
        out.push(1);
        out.push(1);
        align4(&mut out);
        w_i32(&mut out, 0);
        let indices: [u16; 6] = [0, 1, 2, 2, 1, 3];
        let mut index_bytes = Vec::new();
        for index in indices {
            index_bytes.extend_from_slice(&index.to_le_bytes());
        }
        w_field_bytes(&mut out, &index_bytes);
        w_u32(&mut out, 4);
        w_i32(&mut out, 5); // channels
        out.extend_from_slice(&[0, 0, 0, 3]); // position
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&[0, 12, 0, 2]); // TexCoord0
        let points: [[f32; 5]; 4] = [
            [0.0, 0.0, 0.0, 0.0, 0.0],
            [1.0, 0.0, 0.0, 1.0, 0.0],
            [1.0, 1.0, 0.0, 1.0, 1.0],
            [0.0, 1.0, 0.0, 0.0, 1.0],
        ];
        let mut vertex_bytes = Vec::new();
        for point in points {
            for component in point {
                vertex_bytes.extend_from_slice(&component.to_le_bytes());
            }
        }
        w_field_bytes(&mut out, &vertex_bytes);
        for float_variant in [
            true, true, true, true, false, false, false, true, false, false,
        ] {
            w_u32(&mut out, 0);
            if float_variant {
                w_f32(&mut out, 0.0);
                w_f32(&mut out, 0.0);
            }
            w_field_bytes(&mut out, &[]);
            out.push(0);
            align4(&mut out);
        }
        w_u32(&mut out, 0);
        for component in [0.5, 0.5, 0.0] {
            w_f32(&mut out, component);
        }
        for component in [0.5, 0.5, 0.0] {
            w_f32(&mut out, component);
        }
        w_i32(&mut out, 0);
        w_field_bytes(&mut out, &[]);
        w_field_bytes(&mut out, &[]);
        w_f32(&mut out, 0.0);
        w_f32(&mut out, 0.0);
        w_u32(&mut out, 0);
        w_u32(&mut out, 0);
        w_str(&mut out, "");
        out
    }

    #[test]
    fn mesh_obj_emits_uv_rows_and_uv_faces() {
        let payload = uv_mesh_payload();
        let mesh = parse_mesh(&payload, true, Some("2021.3.6f1")).unwrap();
        let emit = emit_mesh_obj(&mesh, None, true).unwrap();
        assert!(emit.obj.contains("vt 0 0\n"), "obj: {}", emit.obj);
        assert!(emit.obj.contains("vt 1 1\n"), "obj: {}", emit.obj);
        assert!(emit.obj.contains("f 1/1 2/2 3/3\n"), "obj: {}", emit.obj);
        assert!(emit.obj.contains("f 3/3 2/2 4/4\n"), "obj: {}", emit.obj);
        assert_eq!(emit.facts["uv_count"], 4);
        assert_eq!(emit.facts["uv_source"], "texcoord0_channel");
        // The position-only fixture still emits plain
        // faces and no vt rows (no fabricated UVs).
        let plain = emit_mesh_obj(
            &parse_mesh(&mesh_payload(0, 0), true, Some("2021.3.6f1")).unwrap(),
            None,
            true,
        )
        .unwrap();
        assert!(!plain.obj.contains("vt "), "obj: {}", plain.obj);
        assert_eq!(plain.facts["uv_count"], 0);
    }

    #[test]
    fn mesh_parse_and_obj_emit() {
        let payload = mesh_payload(0, 0);
        let mesh = parse_mesh(&payload, true, Some("2021.3.6f1")).unwrap();
        assert_eq!(mesh.name, "quad");
        assert_eq!(mesh.vertex_count, 4);
        let emit = emit_mesh_obj(&mesh, None, true).unwrap();
        assert!(emit.obj.contains("v 0 0 0\n"), "obj: {}", emit.obj);
        assert!(emit.obj.contains("v 1 1 0\n"), "obj: {}", emit.obj);
        assert!(emit.obj.contains("f 1 2 3\n"), "obj: {}", emit.obj);
        assert!(emit.obj.contains("f 3 2 4\n"), "obj: {}", emit.obj);
        assert_eq!(emit.facts["vertex_count"], 4);
        assert_eq!(emit.facts["index_count_total"], 6);
        assert_eq!(emit.facts["bounds_computed"]["max"], json!([1.0, 1.0, 0.0]));
        // Deterministic: parse + emit again, byte-identical.
        let again = emit_mesh_obj(
            &parse_mesh(&payload, true, Some("2021.3.6f1")).unwrap(),
            None,
            true,
        )
        .unwrap();
        assert_eq!(emit.obj, again.obj);
    }

    // -- arm fixtures: skin channels, compressed mesh,
    //    native classes --

    /// A skinned variant of the mesh fixture: two
    /// vertices, two bind poses, blend weight (12) and
    /// blend index (13) channels on stream 0.
    fn skinned_mesh_payload() -> Vec<u8> {
        let mut out = Vec::new();
        w_str(&mut out, "skinned");
        w_i32(&mut out, 1); // one submesh
        w_u32(&mut out, 0); // firstByte
        w_u32(&mut out, 3); // indexCount
        w_i32(&mut out, 0); // topology
        w_u32(&mut out, 0); // baseVertex
        w_u32(&mut out, 0); // firstVertex
        w_u32(&mut out, 2); // vertexCount
        out.extend_from_slice(&[0; 24]); // localAABB
        // m_Shapes: one delta vertex (index 1, delta
        // position (0.1, 0, 0)), one frame span, one
        // channel named "smile" at full weight 100.
        w_i32(&mut out, 1); // shape vertices
        for value in [0.1_f32, 0.0, 0.0] {
            w_f32(&mut out, value); // delta position
        }
        for _ in 0..6 {
            w_f32(&mut out, 0.0); // delta normal + tangent
        }
        w_u32(&mut out, 1); // deformed vertex index
        w_i32(&mut out, 1); // shapes
        w_u32(&mut out, 0); // firstVertex
        w_u32(&mut out, 1); // vertexCount
        out.push(0); // hasNormals
        out.push(0); // hasTangents
        align4(&mut out);
        w_i32(&mut out, 1); // channels (blendshape)
        w_str(&mut out, "smile");
        w_u32(&mut out, 12_345); // nameHash
        w_i32(&mut out, 0); // frameIndex
        w_i32(&mut out, 1); // frameCount
        w_i32(&mut out, 1); // fullWeights
        w_f32(&mut out, 100.0);
        // BindPose: two matrices — identity and a
        // translation by (0, 2, 0) in the last column.
        w_i32(&mut out, 2);
        let mut identity = [0.0_f32; 16];
        identity[0] = 1.0;
        identity[5] = 1.0;
        identity[10] = 1.0;
        identity[15] = 1.0;
        let mut shifted = identity;
        shifted[13] = 2.0;
        for matrix in [identity, shifted] {
            for value in matrix {
                w_f32(&mut out, value);
            }
        }
        w_i32(&mut out, 2); // bone name hashes
        w_u32(&mut out, 111);
        w_u32(&mut out, 222);
        w_u32(&mut out, 111); // root bone hash
        w_i32(&mut out, 0); // bones AABB
        w_i32(&mut out, 0); // variable weights
        out.push(0); // m_MeshCompression
        out.push(1);
        out.push(1);
        out.push(1);
        align4(&mut out);
        w_i32(&mut out, 0); // index format u16
        let mut index_bytes = Vec::new();
        for index in [0_u16, 1, 0] {
            index_bytes.extend_from_slice(&index.to_le_bytes());
        }
        w_field_bytes(&mut out, &index_bytes);
        // VertexData: 2 vertices; channels 0 (position
        // f32x3 @0), 12 (blend weight f32x4 @12), 13
        // (blend indices u32x4 @28), all stream 0.
        w_u32(&mut out, 2);
        w_i32(&mut out, 14);
        for semantic in 0..14 {
            match semantic {
                0 => out.extend_from_slice(&[0, 0, 0, 3]),
                12 => out.extend_from_slice(&[0, 12, 0, 4]),
                13 => out.extend_from_slice(&[0, 28, 10, 4]),
                _ => out.extend_from_slice(&[0, 0, 0, 0]),
            }
        }
        let mut vertex_bytes = Vec::new();
        // Vertex 0: pos (0,0,0), weights (0.75, 0.25, 0, 0), indices (0, 1, 0, 0).
        for value in [0.0_f32; 3] {
            vertex_bytes.extend_from_slice(&value.to_le_bytes());
        }
        for value in [0.75_f32, 0.25, 0.0, 0.0] {
            vertex_bytes.extend_from_slice(&value.to_le_bytes());
        }
        for value in [0_u32, 1, 0, 0] {
            vertex_bytes.extend_from_slice(&value.to_le_bytes());
        }
        // Vertex 1: pos (1,0,0), weights (0, 1, 0, 0), indices (1, 0, 0, 0).
        for value in [1.0_f32, 0.0, 0.0] {
            vertex_bytes.extend_from_slice(&value.to_le_bytes());
        }
        for value in [0.0_f32, 1.0, 0.0, 0.0] {
            vertex_bytes.extend_from_slice(&value.to_le_bytes());
        }
        for value in [1_u32, 0, 0, 0] {
            vertex_bytes.extend_from_slice(&value.to_le_bytes());
        }
        w_field_bytes(&mut out, &vertex_bytes);
        for float_variant in [
            true, true, true, true, false, false, false, true, false, false,
        ] {
            w_u32(&mut out, 0);
            if float_variant {
                w_f32(&mut out, 0.0);
                w_f32(&mut out, 0.0);
            }
            w_field_bytes(&mut out, &[]);
            out.push(0);
            align4(&mut out);
        }
        w_u32(&mut out, 0); // UVInfo
        for _ in 0..6 {
            w_f32(&mut out, 0.0);
        }
        w_i32(&mut out, 0); // usage flags
        w_field_bytes(&mut out, &[]);
        w_field_bytes(&mut out, &[]);
        w_f32(&mut out, 0.0);
        w_f32(&mut out, 0.0);
        w_u32(&mut out, 0);
        w_u32(&mut out, 0);
        w_str(&mut out, "");
        out
    }

    /// Unity 6000.3 mesh tail with a MeshLodInfo block:
    /// cooking options present, u64 stream offset, and
    /// an LOD block whose m_SubMeshes array carries one
    /// entry per submesh (2 here), each with its own
    /// m_Levels array. The pre-cure LOD parse conflated
    /// m_NumLevels / submesh count / level count and
    /// under-consumed 4 bytes per submesh, so this
    /// payload refused with the mesh-tail era reason.
    #[test]
    fn mesh_parse_unity6000_lod_tail() {
        // Start from the base payload, strip its tail
        // (baked x2 + metrics x2 + u32 offset + size +
        // empty path = 4+4 +4+4 +4+4 +4 = 28 bytes), and
        // append the 6000.3 tail.
        let base = mesh_payload(0, 0);
        let mut out = base[..base.len() - 28].to_vec();
        w_i32(&mut out, 30); // m_CookingOptions
        w_field_bytes(&mut out, &[]); // baked convex
        w_field_bytes(&mut out, &[]); // baked triangle
        w_f32(&mut out, 1.0); // metrics[0]
        w_f32(&mut out, 1.0); // metrics[1]
        out.extend_from_slice(&0_u64.to_le_bytes()); // stream offset (u64)
        w_u32(&mut out, 0); // stream size
        w_str(&mut out, ""); // stream path
        // MeshLodInfo: slope, bias, numLevels, submeshes.
        w_f32(&mut out, 0.0);
        w_f32(&mut out, 0.0);
        w_i32(&mut out, 1); // m_NumLevels
        w_i32(&mut out, 2); // m_SubMeshes count
        for _ in 0..2 {
            w_i32(&mut out, 1); // m_Levels count
            w_u32(&mut out, 0); // m_IndexStart
            w_u32(&mut out, 0); // m_IndexCount
        }
        let mesh = parse_mesh(&out, true, Some("6000.3.7f1")).unwrap();
        assert_eq!(mesh.name, "quad");
        assert_eq!(mesh.vertex_count, 4);
        assert_eq!(mesh.stream, None);
    }

    #[test]
    fn mesh_skin_values_are_captured() {
        let payload = skinned_mesh_payload();
        let mesh = parse_mesh(&payload, true, Some("2022.3.62f3")).unwrap();
        assert_eq!(mesh.bind_poses.len(), 2);
        assert_eq!(mesh.bind_poses[0][0], 1.0);
        assert_eq!(mesh.bind_poses[1][13], 2.0);
        assert_eq!(mesh.bone_name_hashes, vec![111, 222]);
        assert_eq!(mesh.root_bone_name_hash, 111);
        let emit = emit_mesh_obj(&mesh, None, true).unwrap();
        let skin = emit.skin.expect("skin must be present");
        assert_eq!(skin.source, "vertex_channels");
        assert_eq!(skin.bone_weights.len(), 2);
        assert_eq!(skin.bone_weights[0], [0.75, 0.25, 0.0, 0.0]);
        assert_eq!(skin.bone_weights[1], [0.0, 1.0, 0.0, 0.0]);
        assert_eq!(skin.bone_indices[0], [0, 1, 0, 0]);
        assert_eq!(skin.bone_indices[1], [1, 0, 0, 0]);
        assert_eq!(emit.facts["skin"]["weight_sum_max_deviation"], 0.0);
        assert_eq!(emit.facts["skin"]["skinned_vertices"], 2);
        // Blend-shape values: name, delta, full weight.
        assert_eq!(mesh.blend.channels.len(), 1);
        assert_eq!(mesh.blend.channels[0].name, "smile");
        assert_eq!(mesh.blend.channels[0].name_hash, 12_345);
        assert_eq!(mesh.blend.channels[0].frame_count, 1);
        assert_eq!(mesh.blend.vertices.len(), 1);
        assert_eq!(mesh.blend.vertices[0].index, 1);
        assert_eq!(mesh.blend.vertices[0].delta_position, [0.1, 0.0, 0.0]);
        assert_eq!(mesh.blend.shapes[0].vertex_count, 1);
        assert_eq!(mesh.blend.full_weights, vec![100.0]);
        assert_eq!(emit.facts["blend_shape_names"], json!(["smile"]));
    }

    fn w_packed(
        out: &mut Vec<u8>,
        num_items: u32,
        float_variant: bool,
        range: f32,
        start: f32,
        data: &[u8],
        bit_size: u8,
    ) {
        w_u32(out, num_items);
        if float_variant {
            w_f32(out, range);
            w_f32(out, start);
        }
        w_field_bytes(out, data);
        out.push(bit_size);
        align4(out);
    }

    /// A compressed-mesh fixture: 3 vertices at integer
    /// coordinates (bit size 8, range 255, start 0), one
    /// triangle (bit size 2), no skin. `mode` is the
    /// m_MeshCompression byte (1 = Low, 2 = High — the
    /// scheme is identical, only the byte differs).
    fn compressed_mesh_payload_mode(mode: u8) -> Vec<u8> {
        let mut out = Vec::new();
        w_str(&mut out, "packed");
        w_i32(&mut out, 1);
        w_u32(&mut out, 0); // firstByte
        w_u32(&mut out, 3); // indexCount
        w_i32(&mut out, 0);
        w_u32(&mut out, 0);
        w_u32(&mut out, 0);
        w_u32(&mut out, 3); // vertexCount
        out.extend_from_slice(&[0; 24]);
        w_i32(&mut out, 0);
        w_i32(&mut out, 0);
        w_i32(&mut out, 0);
        w_i32(&mut out, 0);
        w_i32(&mut out, 0); // bind poses
        w_i32(&mut out, 0); // bone hashes
        w_u32(&mut out, 0); // root hash
        w_i32(&mut out, 0);
        w_i32(&mut out, 0);
        out.push(mode); // m_MeshCompression
        out.push(1);
        out.push(1);
        out.push(1);
        align4(&mut out);
        w_i32(&mut out, 1); // index format u32
        w_field_bytes(&mut out, &[]); // index buffer (packed instead)
        w_u32(&mut out, 0); // vertex count (compressed carries it)
        w_i32(&mut out, 0); // channels
        w_field_bytes(&mut out, &[]); // vertex data
        // CompressedMesh sections.
        w_packed(
            &mut out,
            9,
            true,
            255.0,
            0.0,
            &[0, 0, 0, 1, 0, 0, 0, 1, 0],
            8,
        ); // vertices
        w_packed(&mut out, 0, true, 0.0, 0.0, &[], 0); // uv
        w_packed(&mut out, 0, true, 0.0, 0.0, &[], 0); // normals
        w_packed(&mut out, 0, true, 0.0, 0.0, &[], 0); // tangents
        w_packed(&mut out, 0, false, 0.0, 0.0, &[], 0); // weights
        w_packed(&mut out, 0, false, 0.0, 0.0, &[], 0); // normal signs
        w_packed(&mut out, 0, false, 0.0, 0.0, &[], 0); // tangent signs
        w_packed(&mut out, 0, true, 0.0, 0.0, &[], 0); // float colors
        w_packed(&mut out, 0, false, 0.0, 0.0, &[], 0); // bone indices
        w_packed(&mut out, 3, false, 0.0, 0.0, &[0x24], 2); // triangles 0,1,2
        w_u32(&mut out, 0); // UVInfo
        for _ in 0..6 {
            w_f32(&mut out, 0.0);
        }
        w_i32(&mut out, 0);
        w_field_bytes(&mut out, &[]);
        w_field_bytes(&mut out, &[]);
        w_f32(&mut out, 0.0);
        w_f32(&mut out, 0.0);
        w_u32(&mut out, 0);
        w_u32(&mut out, 0);
        w_str(&mut out, "");
        out
    }

    fn compressed_mesh_payload() -> Vec<u8> {
        compressed_mesh_payload_mode(1)
    }

    #[test]
    fn compressed_mesh_mode2_is_decoded() {
        // m_MeshCompression = 2 (the project-exhibitionist
        // Stadium Shell mode): same CompressedMeshData
        // scheme, decoded by the same route.
        let payload = compressed_mesh_payload_mode(2);
        let mesh = parse_mesh(&payload, true, Some("2022.3.62f3")).unwrap();
        assert_eq!(mesh.mesh_compression, 2);
        let emit = emit_mesh_obj(&mesh, None, true).unwrap();
        assert!(emit.obj.contains("v 1 0 0\n"), "obj: {}", emit.obj);
        assert!(emit.obj.contains("f 1 2 3\n"), "obj: {}", emit.obj);
        assert_eq!(emit.facts["vertex_count"], 3);
    }

    #[test]
    fn compressed_mesh_is_decoded() {
        let payload = compressed_mesh_payload();
        let mesh = parse_mesh(&payload, true, Some("2022.3.62f3")).unwrap();
        assert_eq!(mesh.mesh_compression, 1);
        let emit = emit_mesh_obj(&mesh, None, true).unwrap();
        assert!(emit.obj.contains("v 0 0 0\n"), "obj: {}", emit.obj);
        assert!(emit.obj.contains("v 1 0 0\n"), "obj: {}", emit.obj);
        assert!(emit.obj.contains("v 0 1 0\n"), "obj: {}", emit.obj);
        assert!(emit.obj.contains("f 1 2 3\n"), "obj: {}", emit.obj);
        assert_eq!(emit.facts["vertex_count"], 3);
        assert_eq!(emit.facts["index_count_total"], 3);
    }

    #[test]
    fn packed_bit_vector_unpacks_reference_order() {
        // Items of 3 bits: values 5, 2, 7 packed low-first
        // (each item's bits enter the stream low-bit first,
        // the reference reader's order, UnityPy
        // PackedBitVector.unpack_ints). Stream bits by
        // position: 1,0,1 | 0,1,0 | 1,1,1 -> byte 0 =
        // 0b11010101, byte 1 = 0b00000001.
        let vector = PackedBitVector {
            num_items: 3,
            range: 7.0,
            start: 0.0,
            data: vec![0b1101_0101, 0b0000_0001],
            bit_size: 3,
        };
        assert_eq!(unpack_packed_ints(&vector, 0, 3).unwrap(), vec![5, 2, 7]);
        let floats = unpack_packed_floats(&vector, 0, 3).unwrap();
        assert_eq!(floats, vec![5.0, 2.0, 7.0]);
    }

    fn w_pptr(out: &mut Vec<u8>, file_id: i32, path_id: i64) {
        w_i32(out, file_id);
        out.extend_from_slice(&path_id.to_le_bytes());
    }

    fn transform_payload() -> Vec<u8> {
        let mut out = Vec::new();
        w_pptr(&mut out, 0, 492);
        for value in [0.0_f32, 0.0, 0.0, 1.0] {
            w_f32(&mut out, value); // rotation
        }
        for value in [1.0_f32, 2.0, 3.0] {
            w_f32(&mut out, value); // position
        }
        for value in [1.0_f32, 1.0, 1.0] {
            w_f32(&mut out, value); // scale
        }
        w_i32(&mut out, 1); // children
        w_pptr(&mut out, 0, 999);
        w_pptr(&mut out, 0, 111); // father
        out
    }

    #[test]
    fn transform_parse_matches_fitted_layout() {
        let parsed = parse_transform(&transform_payload(), true, false).unwrap();
        assert_eq!(parsed.game_object, (0, 492));
        assert_eq!(parsed.local_position, [1.0, 2.0, 3.0]);
        assert_eq!(parsed.local_rotation, [0.0, 0.0, 0.0, 1.0]);
        assert_eq!(parsed.children, vec![(0, 999)]);
        assert_eq!(parsed.father, (0, 111));
        assert_eq!(parsed.root_order, None);
    }

    #[test]
    fn game_object_parse_matches_fitted_layout() {
        let mut out = Vec::new();
        w_i32(&mut out, 2);
        w_pptr(&mut out, 0, 10);
        w_pptr(&mut out, 0, 11);
        w_u32(&mut out, 5); // layer
        w_str(&mut out, "Hero");
        out.extend_from_slice(&0_u16.to_le_bytes()); // tag
        out.push(1); // isActive
        let parsed = parse_game_object(&out, true).unwrap();
        assert_eq!(parsed.name, "Hero");
        assert_eq!(parsed.layer, 5);
        assert!(parsed.is_active);
        assert_eq!(parsed.components, vec![(0, 10), (0, 11)]);
    }

    fn smr_payload(generation_6000: bool) -> Vec<u8> {
        let mut out = Vec::new();
        w_pptr(&mut out, 0, 23); // game object
        out.extend_from_slice(&[1, 1, 1, 1, 0, 1, 1, 1, 3, 0, 0, 0]); // flags
        w_u32(&mut out, 1); // rendering layer mask
        if generation_6000 {
            out.extend_from_slice(&[0xFF, 0xFF, 0, 0]); // lightmap pair
            w_i32(&mut out, 0); // priority
            out.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF]); // 6000 block
        } else {
            w_i32(&mut out, 0); // priority
            out.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]); // lightmap pair
        }
        for value in [1.0_f32, 1.0, 0.0, 0.0, 1.0, 1.0, 0.0, 0.0] {
            w_f32(&mut out, value); // tiling offsets
        }
        w_i32(&mut out, 1); // materials
        w_pptr(&mut out, 2, 7);
        out.extend_from_slice(&[0; 4]); // static batch info
        w_pptr(&mut out, 0, 0); // static batch root
        w_pptr(&mut out, 0, 320); // probe anchor
        w_pptr(&mut out, 0, 0); // light probe volume override
        w_i32(&mut out, 0); // sorting layer id
        out.extend_from_slice(&[0; 4]); // sorting layer + order
        w_i32(&mut out, 0); // quality
        if generation_6000 {
            w_i32(&mut out, 0); // 6000 quality extra word
        }
        out.push(0); // update when offscreen
        out.push(1); // motion flag
        align4(&mut out);
        w_pptr(&mut out, 0, 55); // mesh
        w_i32(&mut out, 2); // bones
        w_pptr(&mut out, 0, 101);
        w_pptr(&mut out, 0, 102);
        w_i32(&mut out, 0); // blend shape weights
        w_pptr(&mut out, 0, 101); // root bone
        for value in [0.0_f32, 0.0, 0.0] {
            w_f32(&mut out, value); // aabb center
        }
        for value in [1.0_f32, 1.0, 1.0] {
            w_f32(&mut out, value); // aabb extent
        }
        out.push(0); // dirty aabb
        align4(&mut out);
        out
    }

    #[test]
    fn smr_parse_matches_fitted_layouts() {
        let mut class_of: std::collections::HashMap<i64, i64> = std::collections::HashMap::new();
        class_of.insert(55, CLASS_MESH);
        class_of.insert(101, CLASS_TRANSFORM);
        class_of.insert(102, CLASS_TRANSFORM);
        for generation_6000 in [false, true] {
            let parsed = parse_smr(&smr_payload(generation_6000), true, &class_of).unwrap();
            assert_eq!(parsed.game_object, (0, 23));
            assert_eq!(parsed.mesh, (0, 55));
            assert_eq!(parsed.bones, vec![(0, 101), (0, 102)]);
            assert_eq!(parsed.root_bone, (0, 101));
            assert_eq!(parsed.materials, vec![(2, 7)]);
            assert_eq!(
                parsed.layout,
                if generation_6000 {
                    "unity6000"
                } else {
                    "unity2022"
                }
            );
        }
        // Cross-validation bites: with the mesh pointer
        // resolving to a non-Mesh object, no variant is
        // believed.
        let mut wrong: std::collections::HashMap<i64, i64> = std::collections::HashMap::new();
        wrong.insert(55, CLASS_TRANSFORM);
        wrong.insert(101, CLASS_TRANSFORM);
        wrong.insert(102, CLASS_TRANSFORM);
        assert!(parse_smr(&smr_payload(false), true, &wrong).is_err());
    }

    /// An SMR payload (2022 layout) whose binding
    /// table carries a null bone slot and whose mesh
    /// pointer is null — the shape the Kotama refusal
    /// population carries.
    fn smr_payload_nulls() -> Vec<u8> {
        let mut out = Vec::new();
        w_pptr(&mut out, 0, 23); // game object
        out.extend_from_slice(&[1, 1, 1, 1, 0, 1, 1, 1, 3, 0, 0, 0]); // flags
        w_u32(&mut out, 1); // rendering layer mask
        w_i32(&mut out, 0); // priority
        out.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]); // lightmap pair
        for value in [1.0_f32, 1.0, 0.0, 0.0, 1.0, 1.0, 0.0, 0.0] {
            w_f32(&mut out, value); // tiling offsets
        }
        w_i32(&mut out, 0); // materials
        out.extend_from_slice(&[0; 4]); // static batch info
        w_pptr(&mut out, 0, 0); // static batch root
        w_pptr(&mut out, 0, 0); // probe anchor
        w_pptr(&mut out, 0, 0); // light probe volume override
        w_i32(&mut out, 0); // sorting layer id
        out.extend_from_slice(&[0; 4]); // sorting layer + order
        w_i32(&mut out, 0); // quality
        out.push(0); // update when offscreen
        out.push(1); // motion flag
        align4(&mut out);
        w_pptr(&mut out, 0, 0); // mesh: null
        w_i32(&mut out, 2); // bones
        w_pptr(&mut out, 0, 0); // bone: null slot
        w_pptr(&mut out, 0, 101); // bone: the Hero transform
        w_i32(&mut out, 0); // blend shape weights
        w_pptr(&mut out, 0, 0); // root bone: null
        for value in [0.0_f32, 0.0, 0.0] {
            w_f32(&mut out, value); // aabb center
        }
        for value in [1.0_f32, 1.0, 1.0] {
            w_f32(&mut out, value); // aabb extent
        }
        out.push(0); // dirty aabb
        align4(&mut out);
        out
    }

    fn sprite_payload() -> Vec<u8> {
        let mut out = Vec::new();
        w_str(&mut out, "skinned_part");
        for value in [0.0_f32, 0.0, 64.0, 32.0] {
            w_f32(&mut out, value); // rect
        }
        for value in [0.0_f32, 0.0] {
            w_f32(&mut out, value); // offset
        }
        for value in [0.0_f32, 0.0, 0.0, 0.0] {
            w_f32(&mut out, value); // border
        }
        w_f32(&mut out, 100.0); // pixels to units
        for value in [0.5_f32, 0.5] {
            w_f32(&mut out, value); // pivot
        }
        w_u32(&mut out, 1); // extrude
        out.push(0); // is polygon
        align4(&mut out);
        out.extend_from_slice(&[0; 24]); // render data key
        w_i32(&mut out, 0); // atlas tags
        w_pptr(&mut out, 0, 0); // sprite atlas
        w_pptr(&mut out, 0, 777); // RD texture
        w_pptr(&mut out, 0, 0); // RD alpha texture
        w_i32(&mut out, 0); // secondary textures
        w_i32(&mut out, 1); // submeshes
        w_u32(&mut out, 0); // first byte
        w_u32(&mut out, 6); // index count
        w_i32(&mut out, 0); // topology
        w_u32(&mut out, 0); // base vertex
        w_u32(&mut out, 0); // first vertex
        w_u32(&mut out, 2); // vertex count
        for value in [0.0_f32, 0.0, 0.0] {
            w_f32(&mut out, value); // aabb center
        }
        for value in [1.0_f32, 1.0, 0.0] {
            w_f32(&mut out, value); // aabb extent
        }
        let mut index_bytes = Vec::new();
        for index in [0_u16, 1, 0] {
            index_bytes.extend_from_slice(&index.to_le_bytes());
        }
        w_field_bytes(&mut out, &index_bytes);
        w_u32(&mut out, 2); // vertex count
        let channels: [SpriteChannel; 14] = [
            (0, 0, 0, 3),
            (0, 0, 0, 0),
            (0, 0, 0, 0),
            (0, 0, 0, 0),
            (1, 0, 0, 2),
            (0, 0, 0, 0),
            (0, 0, 0, 0),
            (0, 0, 0, 0),
            (0, 0, 0, 0),
            (0, 0, 0, 0),
            (0, 0, 0, 0),
            (0, 0, 0, 0),
            (1, 8, 0, 4),
            (1, 24, 10, 4),
        ];
        w_i32(&mut out, channels.len() as i32);
        for channel in channels {
            out.push(channel.0);
            out.push(channel.1);
            out.push(channel.2);
            out.push(channel.3);
        }
        align4(&mut out);
        let mut blob = Vec::new();
        for value in [1.0_f32, 2.0, 3.0, 4.0, 5.0, 6.0] {
            blob.extend_from_slice(&value.to_le_bytes()); // stream 0 positions
        }
        // stream 1, vertex 0: uv, weights, indices
        for value in [0.25_f32, 0.75] {
            blob.extend_from_slice(&value.to_le_bytes());
        }
        for value in [1.0_f32, 0.0, 0.0, 0.0] {
            blob.extend_from_slice(&value.to_le_bytes());
        }
        for value in [2_u32, 0, 0, 0] {
            blob.extend_from_slice(&value.to_le_bytes());
        }
        // stream 1, vertex 1
        for value in [0.5_f32, 0.5] {
            blob.extend_from_slice(&value.to_le_bytes());
        }
        for value in [0.25_f32, 0.75, 0.0, 0.0] {
            blob.extend_from_slice(&value.to_le_bytes());
        }
        for value in [0_u32, 1, 0, 0] {
            blob.extend_from_slice(&value.to_le_bytes());
        }
        w_field_bytes(&mut out, &blob);
        w_i32(&mut out, 1); // bind poses
        for value in [
            1.0_f32, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0,
        ] {
            w_f32(&mut out, value);
        }
        for value in [0.0_f32, 0.0, 64.0, 32.0] {
            w_f32(&mut out, value); // texture rect
        }
        for value in [0.0_f32, 0.0] {
            w_f32(&mut out, value); // texture rect offset
        }
        for value in [-1.0_f32, -1.0] {
            w_f32(&mut out, value); // atlas rect offset
        }
        w_u32(&mut out, 64); // settings raw
        for value in [100.0_f32, 32.0, 100.0, 64.0] {
            w_f32(&mut out, value); // uv transform
        }
        w_f32(&mut out, 1.0); // downscale multiplier
        w_i32(&mut out, 1); // physics shapes
        w_i32(&mut out, 2); // shape points
        for value in [0.0_f32, 0.0, 1.0, 0.0] {
            w_f32(&mut out, value);
        }
        w_i32(&mut out, 1); // bones
        w_str(&mut out, "root");
        w_str(&mut out, "0123456789abcdef0123456789abcdef");
        for value in [0.0_f32, 0.0, 0.0] {
            w_f32(&mut out, value); // bone position
        }
        for value in [0.0_f32, 0.0, 0.0, 1.0] {
            w_f32(&mut out, value); // bone rotation
        }
        w_f32(&mut out, 1.5); // bone length
        w_i32(&mut out, -1); // parent id
        w_u32(&mut out, 0xFFFF_FFFF); // color
        out
    }

    #[test]
    fn sprite_parse_matches_fitted_layout() {
        let parsed = parse_sprite(&sprite_payload(), true, None).unwrap();
        assert_eq!(parsed.name, "skinned_part");
        assert_eq!(parsed.vertex_count, 2);
        assert_eq!(parsed.bind_poses.len(), 1);
        assert_eq!(parsed.bones.len(), 1);
        assert_eq!(parsed.bones[0].name, "root");
        assert_eq!(parsed.bones[0].parent_id, -1);
        assert_eq!(parsed.physics_shapes.len(), 1);
        let vertices = decode_sprite_vertices(&parsed, true).unwrap();
        assert_eq!(vertices.positions, vec![[1.0, 2.0, 3.0], [4.0, 5.0, 6.0]]);
        assert_eq!(vertices.uvs, Some(vec![[0.25, 0.75], [0.5, 0.5]]));
        assert_eq!(
            vertices.bone_weights,
            Some(vec![[1.0, 0.0, 0.0, 0.0], [0.25, 0.75, 0.0, 0.0]])
        );
        assert_eq!(
            vertices.bone_indices,
            Some(vec![[2, 0, 0, 0], [0, 1, 0, 0]])
        );
        assert_eq!(vertices.weight_sum_max_deviation, Some(0.0));
        // Truncation refuses in the parser.
        let payload = sprite_payload();
        assert!(parse_sprite(&payload[..payload.len() - 8], true, None).is_err());
    }

    #[test]
    fn sprite_parse_accepts_scriptable_objects_tail() {
        // Unity 6000-era layout: m_ScriptableObjects
        // (a counted PPtr array) serialized after
        // m_Bones, closing the payload exactly.
        let mut payload = sprite_payload();
        w_i32(&mut payload, 1);
        w_pptr(&mut payload, 0, 4242);
        let parsed = parse_sprite(&payload, true, Some("6000.2.8f1")).unwrap();
        assert_eq!(parsed.scriptable_objects, vec![(0, 4242)]);
        // The empty tail (the Maji_Iki corpus shape:
        // a bare zero count, 4 trailing bytes) closes.
        let mut payload = sprite_payload();
        w_i32(&mut payload, 0);
        let parsed = parse_sprite(&payload, true, Some("6000.2.8f1")).unwrap();
        assert!(parsed.scriptable_objects.is_empty());
        assert_eq!(parsed.bones.len(), 1);
        // A tail that does not close refuses: an
        // out-of-bound count, and stray bytes.
        let mut payload = sprite_payload();
        w_i32(&mut payload, i32::MAX);
        assert!(parse_sprite(&payload, true, Some("6000.2.8f1")).is_err());
        let mut payload = sprite_payload();
        payload.extend_from_slice(&[0, 0]);
        assert!(parse_sprite(&payload, true, Some("6000.2.8f1")).is_err());
    }

    fn sprite_renderer_payload() -> Vec<u8> {
        let mut out = Vec::new();
        w_pptr(&mut out, 0, 42); // game object
        out.push(1); // enabled
        out.extend_from_slice(&[0, 0, 1, 0, 1, 1, 1, 0, 0]); // renderer flags
        align4(&mut out);
        w_u32(&mut out, 1); // rendering layer mask
        w_i32(&mut out, 0); // renderer priority
        out.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]); // lightmap pair
        for value in [1.0_f32, 1.0, 0.0, 0.0, 1.0, 1.0, 0.0, 0.0] {
            w_f32(&mut out, value); // tiling offsets
        }
        w_i32(&mut out, 1); // materials
        w_pptr(&mut out, 0, 519);
        out.extend_from_slice(&[0; 4]); // static batch info
        w_pptr(&mut out, 0, 0); // static batch root
        w_pptr(&mut out, 0, 0); // probe anchor
        w_pptr(&mut out, 0, 0); // light probe volume override
        w_i32(&mut out, -7); // sorting layer id
        out.extend_from_slice(&3_i16.to_le_bytes()); // sorting layer
        out.extend_from_slice(&20_i16.to_le_bytes()); // sorting order
        w_pptr(&mut out, 0, 555); // sprite
        for value in [1.0_f32, 1.0, 1.0, 1.0] {
            w_f32(&mut out, value); // color
        }
        out.push(0); // flip x
        out.push(0); // flip y
        align4(&mut out);
        w_i32(&mut out, 0); // draw mode
        for value in [1.5_f32, 1.0] {
            w_f32(&mut out, value); // size
        }
        w_f32(&mut out, 0.5); // adaptive threshold
        w_i32(&mut out, 0); // tile mode
        out.push(1); // was sprite assigned
        align4(&mut out);
        w_i32(&mut out, 0); // mask interaction
        w_i32(&mut out, 0); // sprite sort point
        out
    }

    #[test]
    fn smr_null_pointers_resolve() {
        let mut class_of: std::collections::HashMap<i64, i64> = std::collections::HashMap::new();
        class_of.insert(101, CLASS_TRANSFORM);
        let parsed = parse_smr(&smr_payload_nulls(), true, &class_of).unwrap();
        assert_eq!(parsed.mesh, (0, 0));
        assert_eq!(parsed.bones, vec![(0, 0), (0, 101)]);
        assert_eq!(parsed.root_bone, (0, 0));
        // A non-null bone resolving to a non-Transform
        // still refuses: the null exemption is not a
        // validation bypass.
        let mut wrong: std::collections::HashMap<i64, i64> = std::collections::HashMap::new();
        wrong.insert(101, CLASS_MESH);
        assert!(parse_smr(&smr_payload_nulls(), true, &wrong).is_err());
    }

    // -- managed references (typetree recovery) --

    fn tt_node(type_name: &str, name: &str, children: Vec<usize>) -> TtNode {
        TtNode {
            type_name: type_name.to_string(),
            name: name.to_string(),
            meta_flags: 0,
            children,
        }
    }

    /// Root tree: a MonoBehaviour holding one
    /// ReferencedObject field (rid + type + data).
    fn ref_root_tree() -> TtTree {
        TtTree {
            nodes: vec![
                tt_node("MonoBehaviour", "Base", vec![1]),
                tt_node("ReferencedObject", "m_Ref", vec![2, 3, 7]),
                tt_node("SInt64", "rid", vec![]),
                tt_node("ReferencedManagedType", "type", vec![4, 5, 6]),
                tt_node("string", "class", vec![]),
                tt_node("string", "ns", vec![]),
                tt_node("string", "asm", vec![]),
                tt_node("ReferencedObjectData", "data", vec![]),
            ],
        }
    }

    fn ref_target_tree() -> TtTree {
        TtTree {
            nodes: vec![
                tt_node("Widget", "Base", vec![1, 2]),
                tt_node("int", "m_Count", vec![]),
                tt_node("string", "m_Label", vec![]),
            ],
        }
    }

    fn w_tt_string(out: &mut Vec<u8>, text: &str) {
        out.extend_from_slice(&(text.len() as i32).to_le_bytes());
        out.extend_from_slice(text.as_bytes());
        align4(out);
    }

    fn ref_payload(class: &str, with_data: bool) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&42_i64.to_le_bytes()); // rid
        w_tt_string(&mut out, class);
        w_tt_string(&mut out, "");
        w_tt_string(&mut out, "Asm");
        if with_data {
            out.extend_from_slice(&7_i32.to_le_bytes()); // m_Count
            w_tt_string(&mut out, "x"); // m_Label
        }
        out
    }

    #[test]
    fn managed_reference_decodes_through_ref_table() {
        let mut refs = RefTreeMap::new();
        refs.insert(
            ("Widget".to_string(), String::new(), "Asm".to_string()),
            Ok(ref_target_tree()),
        );
        let value =
            decode_typetree_value(&ref_root_tree(), &ref_payload("Widget", true), true, &refs)
                .unwrap();
        assert_eq!(value["m_Ref"]["rid"], 42);
        assert_eq!(value["m_Ref"]["type"]["class"], "Widget");
        assert_eq!(value["m_Ref"]["data"]["m_Count"], 7);
        assert_eq!(value["m_Ref"]["data"]["m_Label"], "x");
        // A target the table does not carry refuses by
        // name — never an approximate decode.
        let error = decode_typetree_value(
            &ref_root_tree(),
            &ref_payload("Widget", true),
            true,
            &RefTreeMap::new(),
        )
        .unwrap_err();
        assert!(
            error.contains("Widget") && error.contains("referenced-type table"),
            "error: {error}"
        );
    }

    #[test]
    fn binary_string_field_is_never_lossy_decoded() {
        // HM-T4: a typetree `string` field carrying
        // non-UTF8 bytes (the binary m_Script shape) must
        // not come back as U+FFFD replacement text. It
        // lands as a byte summary over the exact bytes;
        // a valid UTF-8 neighbour field still decodes as
        // a plain string.
        let tree = TtTree {
            nodes: vec![
                tt_node("MonoBehaviour", "Base", vec![1, 2]),
                tt_node("string", "m_Label", vec![]),
                tt_node("string", "m_Blob", vec![]),
            ],
        };
        let binary: [u8; 4] = [0xFF, 0x00, 0xFE, 0x41];
        let mut payload = Vec::new();
        w_tt_string(&mut payload, "ok");
        payload.extend_from_slice(&4_i32.to_le_bytes());
        payload.extend_from_slice(&binary);
        let value = decode_typetree_value(&tree, &payload, true, &RefTreeMap::new()).unwrap();
        assert_eq!(value["m_Label"], "ok");
        assert_eq!(value["m_Blob"]["kind"], "binary_string");
        assert_eq!(value["m_Blob"]["byte_len"], 4);
        assert_eq!(value["m_Blob"]["bytes_sha256"], sha256_hex(&binary));
    }

    #[test]
    fn nested_registry_is_skipped_whole() {
        // The stream carries the registry once, at the
        // root; the referenced type's own tree also
        // declares a registry node, but inside the data
        // that node has no bytes and emits no key. The
        // root tree here is the registry-carrying shape
        // (registry_tree), the payload the registry
        // payload, and the Widget tree carries the
        // nested placeholder.
        let root = TtTree {
            nodes: vec![
                tt_node("MonoBehaviour", "Base", vec![1]),
                tt_node("ManagedReferencesRegistry", "references", vec![2, 3]),
                tt_node("int", "version", vec![]),
                tt_node("vector", "RefIds", vec![4]),
                tt_node("Array", "Array", vec![5, 6]),
                tt_node("int", "size", vec![]),
                tt_node("ReferencedObject", "data", vec![7, 8, 12]),
                tt_node("SInt64", "rid", vec![]),
                tt_node("ReferencedManagedType", "type", vec![9, 10, 11]),
                tt_node("string", "class", vec![]),
                tt_node("string", "ns", vec![]),
                tt_node("string", "asm", vec![]),
                tt_node("ReferencedObjectData", "data", vec![]),
            ],
        };
        // Array node carries the align-after flag.
        let mut root = root;
        root.nodes[4].meta_flags = 0x4001;
        let mut target = ref_target_tree();
        target.nodes[0].children.push(3);
        target.nodes.push(tt_node(
            "ManagedReferencesRegistry",
            "references",
            vec![4, 5],
        ));
        target.nodes.push(tt_node("int", "version", vec![]));
        target.nodes.push(tt_node("vector", "RefIds", vec![]));
        let mut refs = RefTreeMap::new();
        refs.insert(
            ("Widget".to_string(), String::new(), "Asm".to_string()),
            Ok(target),
        );
        let value = decode_typetree_value(&root, &registry_payload(), true, &refs).unwrap();
        let reference = &value["references"]["RefIds"][0];
        assert_eq!(reference["data"]["m_Count"], 7);
        assert!(reference["data"].get("references").is_none());
    }

    #[test]
    fn managed_reference_null_class_is_null_data() {
        let payload = ref_payload("", false);
        let value =
            decode_typetree_value(&ref_root_tree(), &payload, true, &RefTreeMap::new()).unwrap();
        assert_eq!(value["m_Ref"]["data"], Value::Null);
    }

    #[test]
    fn sprite_renderer_parse_matches_fitted_layout() {
        let mut class_of: std::collections::HashMap<i64, i64> = std::collections::HashMap::new();
        class_of.insert(42, CLASS_GAME_OBJECT);
        class_of.insert(555, CLASS_SPRITE);
        let parsed = parse_sprite_renderer(&sprite_renderer_payload(), true, &class_of).unwrap();
        assert_eq!(parsed.game_object, (0, 42));
        assert_eq!(parsed.sprite, (0, 555));
        assert_eq!(parsed.materials, vec![(0, 519)]);
        assert_eq!(parsed.sorting_order, 20);
        assert!(parsed.was_sprite_assigned);
        // Cross-validation bites: a sprite pointer
        // resolving to a non-Sprite object is refused.
        let mut wrong: std::collections::HashMap<i64, i64> = std::collections::HashMap::new();
        wrong.insert(42, CLASS_GAME_OBJECT);
        wrong.insert(555, CLASS_TRANSFORM);
        assert!(parse_sprite_renderer(&sprite_renderer_payload(), true, &wrong).is_err());
    }

    #[test]
    fn mesh_refusals_are_named() {
        // Position channel in a refused format.
        let payload = mesh_payload(7, 0);
        let mesh = parse_mesh(&payload, true, Some("2021.3.6f1")).unwrap();
        let error = emit_mesh_obj(&mesh, None, true).unwrap_err();
        assert!(
            error.contains("position channel format 7"),
            "error: {error}"
        );
        // Compressed mesh.
        let payload = mesh_payload(0, 1);
        let mesh = parse_mesh(&payload, true, Some("2021.3.6f1")).unwrap();
        let error = emit_mesh_obj(&mesh, None, true).unwrap_err();
        assert!(error.contains("mesh_compression_1"), "error: {error}");
        // Truncated payload refuses in the parser.
        let payload = mesh_payload(0, 0);
        let truncated = &payload[..payload.len() - 10];
        assert!(parse_mesh(truncated, true, Some("2021.3.6f1")).is_err());
    }

    // -- typetree fixtures --

    struct StrTab {
        buffer: Vec<u8>,
    }

    impl StrTab {
        fn add(&mut self, text: &str) -> u32 {
            let offset = self.buffer.len() as u32;
            self.buffer.extend_from_slice(text.as_bytes());
            self.buffer.push(0);
            offset
        }
    }

    /// The 8-node tree used by the decode tests and the
    /// SerializedFile fixture: MonoBehaviour { string
    /// m_Name, float m_Value, bool m_Flag, vector<int>
    /// m_Items }.
    fn fixture_tree() -> TypeTreeData {
        let mut tab = StrTab { buffer: Vec::new() };
        let specs: [(&str, &str, u8, i32); 8] = [
            ("MonoBehaviour", "Base", 0, 0),
            ("string", "m_Name", 1, 0),
            ("float", "m_Value", 1, 0),
            ("bool", "m_Flag", 1, 0),
            ("vector", "m_Items", 1, 0),
            ("Array", "Array", 2, 0x4001),
            ("int", "size", 3, 0),
            ("int", "data", 3, 0),
        ];
        let mut nodes = Vec::new();
        for (type_name, name, level, meta) in specs {
            nodes.push(crate::unity::TypeTreeNodeRaw {
                version: 1,
                level,
                is_array: false,
                type_offset: tab.add(type_name),
                name_offset: tab.add(name),
                byte_size: -1,
                index: 0,
                meta_flags: meta,
            });
        }
        TypeTreeData {
            nodes,
            buffer: tab.buffer,
        }
    }

    fn fixture_mb_payload() -> Vec<u8> {
        let mut out = Vec::new();
        // m_Name (typetree string: length + bytes + align).
        out.extend_from_slice(&2_i32.to_le_bytes());
        out.extend_from_slice(b"hi");
        align4(&mut out);
        // m_Value, m_Flag.
        out.extend_from_slice(&2.5_f32.to_le_bytes());
        out.push(1);
        // m_Items: count + elements; the Array node's
        // align flag pads after.
        out.extend_from_slice(&3_i32.to_le_bytes());
        for value in [10_i32, 20, 30] {
            out.extend_from_slice(&value.to_le_bytes());
        }
        align4(&mut out);
        out
    }

    #[test]
    fn typetree_decode_round_trip() {
        let tree = build_tree(&fixture_tree()).unwrap();
        let payload = fixture_mb_payload();
        let value = decode_typetree_value(&tree, &payload, true, &RefTreeMap::new()).unwrap();
        assert_eq!(value["m_Name"], "hi");
        assert_eq!(value["m_Value"], 2.5);
        assert_eq!(value["m_Flag"], true);
        assert_eq!(value["m_Items"], json!([10, 20, 30]));
    }

    #[test]
    fn typetree_decode_refuses_inexact() {
        let tree = build_tree(&fixture_tree()).unwrap();
        let payload = fixture_mb_payload();
        // Truncated: the last element is missing bytes.
        assert!(
            decode_typetree_value(
                &tree,
                &payload[..payload.len() - 4],
                true,
                &RefTreeMap::new()
            )
            .is_err()
        );
        // Trailing garbage: consumption is not exact.
        let mut longer = payload.clone();
        longer.push(0);
        assert!(decode_typetree_value(&tree, &longer, true, &RefTreeMap::new()).is_err());
    }

    // -- SerializedFile fixture + tool-level gates --

    fn tree_blob(tree: &TypeTreeData) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(tree.nodes.len() as u32).to_le_bytes());
        out.extend_from_slice(&(tree.buffer.len() as u32).to_le_bytes());
        for node in &tree.nodes {
            out.extend_from_slice(&node.version.to_le_bytes());
            out.push(node.level);
            out.push(u8::from(node.is_array));
            out.extend_from_slice(&node.type_offset.to_le_bytes());
            out.extend_from_slice(&node.name_offset.to_le_bytes());
            out.extend_from_slice(&node.byte_size.to_le_bytes());
            out.extend_from_slice(&node.index.to_le_bytes());
            out.extend_from_slice(&node.meta_flags.to_le_bytes());
            out.extend_from_slice(&0_u64.to_le_bytes()); // ref hash (v>=19)
        }
        out.extend_from_slice(&tree.buffer);
        out
    }

    fn texture_payload() -> Vec<u8> {
        let mut out = Vec::new();
        w_str(&mut out, "tex");
        out.extend_from_slice(&[0; 8]); // layout prefix
        w_i32(&mut out, 2); // width
        w_i32(&mut out, 2); // height
        w_i32(&mut out, 16); // complete image size
        w_i32(&mut out, 0); // mips stripped
        w_i32(&mut out, 4); // format RGBA32
        w_i32(&mut out, 1); // mip count
        // Structural tail (Modern): flag bools, streaming
        // bool, priority/count/dimension, GL settings,
        // lightmap, color space, platform blob (empty).
        out.extend_from_slice(&[0; 3]);
        out.push(0);
        out.extend_from_slice(&[0; 12]);
        out.extend_from_slice(&[0; 24]);
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&[0; 4]);
        align4(&mut out);
        w_i32(&mut out, 0); // platform blob length
        align4(&mut out);
        // Inline image data + empty streaming info.
        w_i32(&mut out, 16);
        for i in 0..16_u8 {
            out.push(i * 16);
        }
        align4(&mut out);
        out.extend_from_slice(&0_u64.to_le_bytes()); // stream offset
        w_u32(&mut out, 0); // stream size
        w_str(&mut out, ""); // stream path
        out
    }

    fn clip_payload() -> Vec<u8> {
        // Muscle clip first (its size prefixes it).
        let mut muscle = Vec::new();
        for _ in 0..10 {
            w_f32(&mut muscle, 0.0); // delta pose xform
        }
        for _ in 0..7 {
            w_f32(&mut muscle, 0.0); // look-at position + weight
        }
        w_i32(&mut muscle, 0); // goals
        for _ in 0..2 {
            // Hand poses.
            for _ in 0..10 {
                w_f32(&mut muscle, 0.0);
            }
            w_i32(&mut muscle, 0); // dof
            for _ in 0..4 {
                w_f32(&mut muscle, 0.0);
            }
        }
        w_i32(&mut muscle, 0); // dof
        w_i32(&mut muscle, 0); // tdof
        for _ in 0..40 {
            w_f32(&mut muscle, 0.0); // start/stop/feet xforms
        }
        for _ in 0..3 {
            w_f32(&mut muscle, 0.0); // average speed
        }
        w_i32(&mut muscle, 0); // streamed words
        muscle.extend_from_slice(&0_u16.to_le_bytes()); // streamed curves
        muscle.extend_from_slice(&0_u16.to_le_bytes()); // discrete curves
        w_i32(&mut muscle, 0); // dense frames
        w_u32(&mut muscle, 0); // dense curves
        w_f32(&mut muscle, 30.0); // dense rate
        w_f32(&mut muscle, 0.0); // dense begin
        w_i32(&mut muscle, 0); // dense samples
        w_i32(&mut muscle, 0); // constant words
        w_f32(&mut muscle, 0.0); // start
        w_f32(&mut muscle, 1.0); // stop
        for _ in 0..4 {
            w_f32(&mut muscle, 0.0);
        }
        w_i32(&mut muscle, 0); // index count
        w_i32(&mut muscle, 0); // deltas
        w_i32(&mut muscle, 0); // reference pose
        muscle.extend_from_slice(&[0; 11]); // bools
        align4(&mut muscle);

        let mut out = Vec::new();
        w_str(&mut out, "clip0");
        out.push(0); // legacy
        out.push(0); // compressed
        out.push(0); // use high quality
        align4(&mut out);
        w_i32(&mut out, 0); // rotation curves
        w_i32(&mut out, 0); // compressed rotation curves
        w_i32(&mut out, 0); // euler curves
        w_i32(&mut out, 0); // position curves
        w_i32(&mut out, 0); // scale curves
        w_i32(&mut out, 0); // float curves
        w_i32(&mut out, 0); // pptr curves
        w_f32(&mut out, 30.0); // sample rate
        w_i32(&mut out, 0); // wrap mode
        for _ in 0..6 {
            w_f32(&mut out, 0.0); // bounds
        }
        w_u32(&mut out, muscle.len() as u32);
        out.extend_from_slice(&muscle);
        w_i32(&mut out, 0); // bindings
        w_i32(&mut out, 0); // pptr mapping
        out.push(0); // has generic root transform
        out.push(0); // has motion float curves
        align4(&mut out);
        w_i32(&mut out, 0); // events
        out
    }

    /// A version-22 SerializedFile (little-endian) with
    /// four types (MonoBehaviour carrying the fixture
    /// tree; Mesh / Texture2D / AnimationClip with empty
    /// trees) and one object of each class.
    fn build_payload_sf() -> Vec<u8> {
        let payloads: [(i64, i32, Vec<u8>); 4] = [
            (1001, 0, fixture_mb_payload()),
            (1002, 1, mesh_payload(0, 0)),
            (1003, 2, texture_payload()),
            (1004, 3, clip_payload()),
        ];
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(b"2021.3.6f1\0");
        body.extend_from_slice(&0_u32.to_le_bytes()); // script compat
        body.push(1); // enableTypeTree
        body.extend_from_slice(&4_u32.to_le_bytes()); // type count
        let tree = fixture_tree();
        for (index, class_id) in [114_i32, 43, 28, 74].iter().enumerate() {
            body.extend_from_slice(&class_id.to_le_bytes());
            body.push(0); // is_stripped
            body.extend_from_slice(&0_i16.to_le_bytes()); // script index
            if *class_id == 114 {
                body.extend_from_slice(&[0x11; 16]); // script id
            }
            body.extend_from_slice(&[0x22; 16]); // type hash
            if index == 0 {
                body.extend_from_slice(&tree_blob(&tree));
            } else {
                body.extend_from_slice(&0_u32.to_le_bytes()); // nodes
                body.extend_from_slice(&0_u32.to_le_bytes()); // buffer
            }
            body.extend_from_slice(&0_i32.to_le_bytes()); // dependencies
        }
        body.extend_from_slice(&4_u32.to_le_bytes()); // object count
        align4(&mut body);
        let mut byte_start = 0_u64;
        for (path_id, type_index, payload) in &payloads {
            body.extend_from_slice(&path_id.to_le_bytes());
            body.extend_from_slice(&byte_start.to_le_bytes());
            body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            body.extend_from_slice(&type_index.to_le_bytes());
            byte_start += payload.len() as u64;
        }
        let total = 48 + body.len() + payloads.iter().map(|(_, _, p)| p.len()).sum::<usize>();
        let data_offset = (48 + body.len()) as i64;
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&0_u32.to_be_bytes()); // legacy metadata size
        out.extend_from_slice(&0_u32.to_be_bytes()); // legacy file size
        out.extend_from_slice(&22_u32.to_be_bytes()); // version
        out.extend_from_slice(&0_u32.to_be_bytes()); // legacy data offset
        out.push(0); // little-endian
        out.extend_from_slice(&[0; 3]);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&(total as i64).to_be_bytes());
        out.extend_from_slice(&data_offset.to_be_bytes());
        out.extend_from_slice(&0_i64.to_be_bytes());
        out.extend_from_slice(&body);
        for (_, _, payload) in &payloads {
            out.extend_from_slice(payload);
        }
        assert_eq!(out.len(), total);
        out
    }

    fn run_payload_tool(test_name: &str, sf: &[u8]) -> (PathBuf, Value) {
        let root = std::env::temp_dir().join(format!(
            "fathom-payload-test-{}-{test_name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let target = root.join("fixture.assets");
        std::fs::write(&target, sf).unwrap();
        let out_dir = root.join("out");
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let args = json!({
            "output_dir": out_dir.display().to_string(),
            "target": target.display().to_string(),
        });
        let value = extract_unity_payloads(&Registry::new(), &config, &args).unwrap();
        (root, value)
    }

    fn manifest_at(root: &Path) -> Value {
        let text = std::fs::read_to_string(root.join("out").join("manifest.json")).unwrap();
        serde_json::from_str(&text).unwrap()
    }

    fn entry_for(manifest: &Value, class: &str) -> Value {
        manifest["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["class"] == class)
            .unwrap_or_else(|| panic!("no manifest entry for {class}"))
            .clone()
    }

    #[test]
    fn tool_extracts_all_four_classes() {
        let sf = build_payload_sf();
        let (root, _value) = run_payload_tool("four-classes", &sf);
        let manifest = manifest_at(&root);
        assert_eq!(manifest["totals"]["entries"], 4);
        assert_eq!(manifest["totals"]["extracted"], 4, "manifest: {manifest}");

        let texture = entry_for(&manifest, "Texture2D");
        assert_eq!(texture["status"], "extracted");
        let png_path = root
            .join("out")
            .join(texture["file_written"].as_str().unwrap());
        let png = std::fs::read(&png_path).unwrap();
        assert!(png.starts_with(&[0x89, 0x50, 0x4E, 0x47]));

        let mesh = entry_for(&manifest, "Mesh");
        assert_eq!(mesh["status"], "extracted");
        assert_eq!(mesh["mesh"]["vertex_count"], 4);
        let obj_path = root
            .join("out")
            .join(mesh["file_written"].as_str().unwrap());
        let obj = std::fs::read_to_string(&obj_path).unwrap();
        assert!(obj.contains("f 1 2 3\n"));

        let clip = entry_for(&manifest, "AnimationClip");
        assert_eq!(clip["status"], "extracted");
        assert_eq!(clip["clip"]["duration_seconds"], 1.0);
        let clip_path = root
            .join("out")
            .join(clip["file_written"].as_str().unwrap());
        let document: Value =
            serde_json::from_str(&std::fs::read_to_string(&clip_path).unwrap()).unwrap();
        assert_eq!(document["format"], "fathom-animation-clip/1");

        let behaviour = entry_for(&manifest, "MonoBehaviour");
        assert_eq!(behaviour["status"], "extracted");
        assert_eq!(behaviour["decoded"]["status"], "extracted");
        let decoded_path = root
            .join("out")
            .join(behaviour["decoded"]["file_written"].as_str().unwrap());
        let decoded: Value =
            serde_json::from_str(&std::fs::read_to_string(&decoded_path).unwrap()).unwrap();
        assert_eq!(decoded["value"]["m_Name"], "hi");
        assert_eq!(decoded["value"]["m_Items"], json!([10, 20, 30]));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A TextAsset object payload: m_Name then
    /// m_Script, both serialized byte fields.
    fn text_asset_payload(name: &str, script: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        w_str(&mut out, name);
        w_field_bytes(&mut out, script);
        out
    }

    /// The Spine-JSON positive control: a minimal
    /// Spine 4.2 document whose every byte is known by
    /// construction here, so the extraction can be
    /// checked against it two ways (byte equality and
    /// an independently computed digest).
    const SPINE_CONTROL_SCRIPT: &[u8] = br#"{"skeleton":{"hash":"a-tl-1-fixture","spine":"4.2.38","width":100.0,"height":200.0},"bones":[{"name":"root"}],"slots":[],"skins":[],"animations":{"idle":{"bones":{"root":{"translate":[{"time":0,"x":0,"y":0},{"time":1,"x":10,"y":0}]}}}}}"#;

    const TEXT_CONTROL_SCRIPT: &[u8] = b"hello text asset\nsecond line\n";

    /// A version-22 SerializedFile (little-endian)
    /// with one type (TextAsset, empty tree) and three
    /// TextAsset objects: the Spine control, a plain
    /// text asset, and a header that does not parse.
    fn build_textasset_sf() -> Vec<u8> {
        let payloads: [(i64, Vec<u8>); 3] = [
            (
                2001,
                text_asset_payload("fixture_spine.json", SPINE_CONTROL_SCRIPT),
            ),
            (2002, text_asset_payload("notes", TEXT_CONTROL_SCRIPT)),
            (2003, vec![0xFF; 8]),
        ];
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(b"2021.3.6f1\0");
        body.extend_from_slice(&0_u32.to_le_bytes()); // script compat
        body.push(1); // enableTypeTree
        body.extend_from_slice(&1_u32.to_le_bytes()); // type count
        body.extend_from_slice(&49_i32.to_le_bytes()); // TextAsset
        body.push(0); // is_stripped
        body.extend_from_slice(&0_i16.to_le_bytes()); // script index
        body.extend_from_slice(&[0x22; 16]); // type hash
        body.extend_from_slice(&0_u32.to_le_bytes()); // nodes
        body.extend_from_slice(&0_u32.to_le_bytes()); // buffer
        body.extend_from_slice(&0_i32.to_le_bytes()); // dependencies
        body.extend_from_slice(&3_u32.to_le_bytes()); // object count
        align4(&mut body);
        let mut byte_start = 0_u64;
        for (path_id, payload) in &payloads {
            body.extend_from_slice(&path_id.to_le_bytes());
            body.extend_from_slice(&byte_start.to_le_bytes());
            body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            body.extend_from_slice(&0_u32.to_le_bytes()); // type index
            byte_start += payload.len() as u64;
        }
        let total = 48 + body.len() + payloads.iter().map(|(_, p)| p.len()).sum::<usize>();
        let data_offset = (48 + body.len()) as i64;
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&0_u32.to_be_bytes()); // legacy metadata size
        out.extend_from_slice(&0_u32.to_be_bytes()); // legacy file size
        out.extend_from_slice(&22_u32.to_be_bytes()); // version
        out.extend_from_slice(&0_u32.to_be_bytes()); // legacy data offset
        out.push(0); // little-endian
        out.extend_from_slice(&[0; 3]);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&(total as i64).to_be_bytes());
        out.extend_from_slice(&data_offset.to_be_bytes());
        out.extend_from_slice(&0_i64.to_be_bytes());
        out.extend_from_slice(&body);
        for (_, payload) in &payloads {
            out.extend_from_slice(payload);
        }
        assert_eq!(out.len(), total);
        out
    }

    /// The HM-T4 fixture script: non-UTF8, NUL-carrying
    /// bytes of the HotUpdateScripts shape.
    const BINARY_CONTROL_SCRIPT: &[u8] = b"\x89BIN\xff\x00\xfe\xd4\xc3\x28\x9a\x00\x01\x02";

    /// A version-22 SerializedFile with two TextAssets:
    /// a binary payload under an extensionless name, and
    /// a plain text payload under an extensionless name.
    fn build_binary_textasset_sf() -> Vec<u8> {
        let payloads: [(i64, Vec<u8>); 2] = [
            (
                3001,
                text_asset_payload("HotUpdateScripts", BINARY_CONTROL_SCRIPT),
            ),
            (3002, text_asset_payload("readme", TEXT_CONTROL_SCRIPT)),
        ];
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(b"2021.3.6f1\0");
        body.extend_from_slice(&0_u32.to_le_bytes()); // script compat
        body.push(1); // enableTypeTree
        body.extend_from_slice(&1_u32.to_le_bytes()); // type count
        body.extend_from_slice(&49_i32.to_le_bytes()); // TextAsset
        body.push(0); // is_stripped
        body.extend_from_slice(&0_i16.to_le_bytes()); // script index
        body.extend_from_slice(&[0x22; 16]); // type hash
        body.extend_from_slice(&0_u32.to_le_bytes()); // nodes
        body.extend_from_slice(&0_u32.to_le_bytes()); // buffer
        body.extend_from_slice(&0_i32.to_le_bytes()); // dependencies
        body.extend_from_slice(&2_u32.to_le_bytes()); // object count
        align4(&mut body);
        let mut byte_start = 0_u64;
        for (path_id, payload) in &payloads {
            body.extend_from_slice(&path_id.to_le_bytes());
            body.extend_from_slice(&byte_start.to_le_bytes());
            body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            body.extend_from_slice(&0_u32.to_le_bytes()); // type index
            byte_start += payload.len() as u64;
        }
        let total = 48 + body.len() + payloads.iter().map(|(_, p)| p.len()).sum::<usize>();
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
        for (_, payload) in &payloads {
            out.extend_from_slice(payload);
        }
        assert_eq!(out.len(), total);
        out
    }

    #[test]
    fn binary_text_asset_exports_verbatim_under_bin_name() {
        let sf = build_binary_textasset_sf();
        let (root, _value) = run_payload_tool("binary-text-assets", &sf);
        let manifest = manifest_at(&root);
        let entries: Vec<Value> = manifest["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["class"] == "TextAsset")
            .cloned()
            .collect();
        assert_eq!(entries.len(), 2, "manifest: {manifest}");
        let by_id = |path_id: i64| {
            entries
                .iter()
                .find(|entry| entry["path_id"] == path_id)
                .unwrap_or_else(|| panic!("no TextAsset entry for path_id {path_id}"))
                .clone()
        };
        // Byte identity is the gate: the exported file is
        // the payload's script bytes exactly, under a
        // `.bin` name, with the test's own digest.
        let binary = by_id(3001);
        assert_eq!(binary["status"], "extracted");
        assert_eq!(binary["content"]["kind"], "binary");
        assert_eq!(binary["payload_verbatim"], true);
        assert_eq!(binary["sha256"], sha256_hex(BINARY_CONTROL_SCRIPT));
        let written = binary["file_written"].as_str().unwrap();
        assert!(written.ends_with("HotUpdateScripts.bin"), "file: {written}");
        let path = root.join("out").join(written);
        assert_eq!(std::fs::read(&path).unwrap(), BINARY_CONTROL_SCRIPT);
        // The text control renders exactly as before:
        // own name, verbatim bytes.
        let text = by_id(3002);
        assert_eq!(text["content"]["kind"], "text");
        let written = text["file_written"].as_str().unwrap();
        assert!(written.ends_with("readme"), "file: {written}");
        let path = root.join("out").join(written);
        assert_eq!(std::fs::read(&path).unwrap(), TEXT_CONTROL_SCRIPT);
        let _ = std::fs::remove_dir_all(&root);
    }

    // -- tool-level typetree recovery gates --

    fn spec_tree(specs: &[(&str, &str, u8, i32)]) -> TypeTreeData {
        let mut tab = StrTab { buffer: Vec::new() };
        let mut nodes = Vec::new();
        for (type_name, name, level, meta) in specs {
            nodes.push(crate::unity::TypeTreeNodeRaw {
                version: 1,
                level: *level,
                is_array: false,
                type_offset: tab.add(type_name),
                name_offset: tab.add(name),
                byte_size: -1,
                index: 0,
                meta_flags: *meta,
            });
        }
        TypeTreeData {
            nodes,
            buffer: tab.buffer,
        }
    }

    /// The registry-carrying MonoBehaviour tree of a
    /// managed-reference script (measured shape, §1.3 of
    /// the lane record): version word + RefIds vector of
    /// ReferencedObject.
    fn registry_tree() -> TypeTreeData {
        spec_tree(&[
            ("MonoBehaviour", "Base", 0, 0),
            ("ManagedReferencesRegistry", "references", 1, 0),
            ("int", "version", 2, 0),
            ("vector", "RefIds", 2, 0),
            ("Array", "Array", 3, 0x4001),
            ("int", "size", 4, 0),
            ("ReferencedObject", "data", 4, 0),
            ("SInt64", "rid", 5, 0),
            ("ReferencedManagedType", "type", 5, 0),
            ("string", "class", 6, 0),
            ("string", "ns", 6, 0),
            ("string", "asm", 6, 0),
            ("ReferencedObjectData", "data", 5, 0),
        ])
    }

    fn widget_tree() -> TypeTreeData {
        spec_tree(&[
            ("Widget", "Base", 0, 0),
            ("int", "m_Count", 1, 0),
            ("string", "m_Label", 1, 0),
        ])
    }

    fn registry_payload() -> Vec<u8> {
        let mut out = Vec::new();
        w_i32(&mut out, 2); // registry version
        w_i32(&mut out, 1); // RefIds count
        out.extend_from_slice(&42_i64.to_le_bytes()); // rid
        w_tt_string(&mut out, "Widget");
        w_tt_string(&mut out, "");
        w_tt_string(&mut out, "Asm");
        w_i32(&mut out, 7); // m_Count
        w_tt_string(&mut out, "x"); // m_Label
        align4(&mut out); // the Array node's align-after
        out
    }

    fn sf_header(body: &[u8], payload_bytes: usize) -> Vec<u8> {
        let total = 48 + body.len() + payload_bytes;
        let data_offset = (48 + body.len()) as i64;
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&0_u32.to_be_bytes());
        out.extend_from_slice(&0_u32.to_be_bytes());
        out.extend_from_slice(&22_u32.to_be_bytes());
        out.extend_from_slice(&0_u32.to_be_bytes());
        out.push(0);
        out.extend_from_slice(&[0; 3]);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&(total as i64).to_be_bytes());
        out.extend_from_slice(&data_offset.to_be_bytes());
        out.extend_from_slice(&0_i64.to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    /// A version-22 SerializedFile whose single
    /// MonoBehaviour carries a managed-reference
    /// registry, with the referenced-type table written
    /// after the object table (script types, externals,
    /// then one ref type: Widget in Asm).
    fn build_ref_sf() -> Vec<u8> {
        let payload = registry_payload();
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(b"2022.3.62f3\0");
        body.extend_from_slice(&0_u32.to_le_bytes()); // script compat
        body.push(1); // enableTypeTree
        body.extend_from_slice(&1_u32.to_le_bytes()); // type count
        body.extend_from_slice(&114_i32.to_le_bytes());
        body.push(0); // is_stripped
        body.extend_from_slice(&0_i16.to_le_bytes()); // script index
        body.extend_from_slice(&[0x11; 16]); // script id
        body.extend_from_slice(&[0x22; 16]); // type hash
        body.extend_from_slice(&tree_blob(&registry_tree()));
        body.extend_from_slice(&0_i32.to_le_bytes()); // dependencies
        body.extend_from_slice(&1_u32.to_le_bytes()); // object count
        align4(&mut body);
        body.extend_from_slice(&3001_i64.to_le_bytes());
        body.extend_from_slice(&0_u64.to_le_bytes()); // byte start
        body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        body.extend_from_slice(&0_i32.to_le_bytes()); // type index
        body.extend_from_slice(&0_i32.to_le_bytes()); // script types
        body.extend_from_slice(&0_i32.to_le_bytes()); // externals
        body.extend_from_slice(&1_i32.to_le_bytes()); // ref types
        body.extend_from_slice(&(-1_i32).to_le_bytes()); // ref class id
        body.push(0); // is_stripped
        body.extend_from_slice(&0_i16.to_le_bytes()); // script index
        body.extend_from_slice(&[0x33; 16]); // script id
        body.extend_from_slice(&[0x44; 16]); // old type hash
        body.extend_from_slice(&tree_blob(&widget_tree()));
        body.extend_from_slice(b"Widget\0");
        body.extend_from_slice(b"\0");
        body.extend_from_slice(b"Asm\0");
        let mut out = sf_header(&body, payload.len());
        out.extend_from_slice(&payload);
        out
    }

    #[test]
    fn tool_decodes_managed_reference_with_ref_table() {
        let sf = build_ref_sf();
        let (root, _value) = run_payload_tool("ref-table", &sf);
        let manifest = manifest_at(&root);
        let behaviour = entry_for(&manifest, "MonoBehaviour");
        assert_eq!(
            behaviour["decoded"]["status"], "extracted",
            "manifest: {manifest}"
        );
        let decoded_path = root
            .join("out")
            .join(behaviour["decoded"]["file_written"].as_str().unwrap());
        let decoded: Value =
            serde_json::from_str(&std::fs::read_to_string(&decoded_path).unwrap()).unwrap();
        let reference = &decoded["value"]["references"]["RefIds"][0];
        assert_eq!(decoded["value"]["references"]["version"], 2);
        assert_eq!(reference["rid"], 42);
        assert_eq!(reference["type"]["class"], "Widget");
        assert_eq!(reference["data"]["m_Count"], 7);
        assert_eq!(reference["data"]["m_Label"], "x");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The payload SF of `build_payload_sf` with type
    /// trees disabled: same type rows (same type hashes),
    /// no tree blobs, no dependency lists.
    fn build_treeless_sf(mb_payload: &[u8]) -> Vec<u8> {
        let payloads: [(i64, i32, Vec<u8>); 4] = [
            (1001, 0, mb_payload.to_vec()),
            (1002, 1, mesh_payload(0, 0)),
            (1003, 2, texture_payload()),
            (1004, 3, clip_payload()),
        ];
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(b"2021.3.6f1\0");
        body.extend_from_slice(&0_u32.to_le_bytes()); // script compat
        body.push(0); // enableTypeTree = 0
        body.extend_from_slice(&4_u32.to_le_bytes()); // type count
        for class_id in [114_i32, 43, 28, 74] {
            body.extend_from_slice(&class_id.to_le_bytes());
            body.push(0); // is_stripped
            body.extend_from_slice(&0_i16.to_le_bytes()); // script index
            if class_id == 114 {
                body.extend_from_slice(&[0x11; 16]); // script id
            }
            body.extend_from_slice(&[0x22; 16]); // type hash
        }
        body.extend_from_slice(&4_u32.to_le_bytes()); // object count
        align4(&mut body);
        let mut byte_start = 0_u64;
        for (path_id, type_index, payload) in &payloads {
            body.extend_from_slice(&path_id.to_le_bytes());
            body.extend_from_slice(&byte_start.to_le_bytes());
            body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            body.extend_from_slice(&type_index.to_le_bytes());
            byte_start += payload.len() as u64;
        }
        let payload_bytes: usize = payloads.iter().map(|(_, _, p)| p.len()).sum();
        let mut out = sf_header(&body, payload_bytes);
        for (_, _, payload) in &payloads {
            out.extend_from_slice(payload);
        }
        out
    }

    fn run_tool_args(
        root: &Path,
        target: &Path,
        out_dir: &Path,
        cache_dir: Option<&Path>,
    ) -> Value {
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let mut args = json!({
            "output_dir": out_dir.display().to_string(),
            "target": target.display().to_string(),
        });
        if let Some(cache) = cache_dir {
            args["typetree_cache_dir"] = json!(cache.display().to_string());
        }
        extract_unity_payloads(&Registry::new(), &config, &args).unwrap();
        let text = std::fs::read_to_string(out_dir.join("manifest.json")).unwrap();
        serde_json::from_str(&text).unwrap()
    }

    #[test]
    fn sibling_tree_transplant_decodes_treeless_file() {
        let root = std::env::temp_dir().join(format!(
            "fathom-payload-test-{}-transplant",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let donor = root.join("donor.assets");
        std::fs::write(&donor, build_payload_sf()).unwrap();
        let recipient = root.join("recipient.assets");
        std::fs::write(&recipient, build_treeless_sf(&fixture_mb_payload())).unwrap();
        let cache = root.join("cache");

        // Donor run populates the cache under the
        // MonoBehaviour type hash (0x22 x 16).
        let _ = run_tool_args(&root, &donor, &root.join("out-donor"), Some(&cache));
        let entry_path = cache.join(format!("114_{}.json", "22".repeat(16)));
        assert!(entry_path.exists(), "cache entry missing");

        // Recipient run borrows the tree and decodes
        // exactly, with the provenance on the entry.
        let manifest = run_tool_args(&root, &recipient, &root.join("out-recipient"), Some(&cache));
        let behaviour = entry_for(&manifest, "MonoBehaviour");
        assert_eq!(
            behaviour["decoded"]["status"], "extracted",
            "manifest: {manifest}"
        );
        assert_eq!(behaviour["decoded"]["typetree_source"], "sibling_cache");
        let decoded_path = root
            .join("out-recipient")
            .join(behaviour["decoded"]["file_written"].as_str().unwrap());
        let decoded: Value =
            serde_json::from_str(&std::fs::read_to_string(&decoded_path).unwrap()).unwrap();
        assert_eq!(decoded["value"]["m_Name"], "hi");
        assert_eq!(decoded["value"]["m_Items"], json!([10, 20, 30]));

        // Negative control: an empty cache refuses by
        // name, with the type hash recorded.
        let fresh = root.join("cache-fresh");
        let manifest = run_tool_args(
            &root,
            &recipient,
            &root.join("out-recipient-fresh"),
            Some(&fresh),
        );
        let behaviour = entry_for(&manifest, "MonoBehaviour");
        assert_eq!(behaviour["decoded"]["status"], "refused");
        assert!(
            behaviour["decoded"]["reason"]
                .as_str()
                .unwrap()
                .starts_with("typetree_absent"),
            "decoded: {}",
            behaviour["decoded"]
        );
        assert_eq!(behaviour["decoded"]["type_hash"], "22".repeat(16));

        // Inexact control: a truncated payload against
        // the borrowed tree refuses as a borrowed-tree
        // failure, never an approximate decode.
        let mut truncated = fixture_mb_payload();
        truncated.truncate(truncated.len() - 4);
        let bad = root.join("recipient-bad.assets");
        std::fs::write(&bad, build_treeless_sf(&truncated)).unwrap();
        let manifest = run_tool_args(&root, &bad, &root.join("out-bad"), Some(&cache));
        let behaviour = entry_for(&manifest, "MonoBehaviour");
        assert_eq!(behaviour["decoded"]["status"], "refused");
        assert!(
            behaviour["decoded"]["reason"]
                .as_str()
                .unwrap()
                .starts_with("typetree_borrowed_inexact"),
            "decoded: {}",
            behaviour["decoded"]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// GameObject fixture for the skin SF: one
    /// component (the Transform at 2003), name "Hero".
    fn hero_game_object_payload() -> Vec<u8> {
        let mut out = Vec::new();
        w_i32(&mut out, 1);
        w_pptr(&mut out, 0, 2003);
        w_u32(&mut out, 0); // layer
        w_str(&mut out, "Hero");
        out.extend_from_slice(&0_u16.to_le_bytes()); // tag
        out.push(1); // isActive
        out
    }

    /// Transform fixture for the skin SF: the Hero bone
    /// at position (0, 1, 0), no children, no father.
    fn hero_transform_payload() -> Vec<u8> {
        let mut out = Vec::new();
        w_pptr(&mut out, 0, 2002); // game object
        for value in [0.0_f32, 0.0, 0.0, 1.0] {
            w_f32(&mut out, value); // rotation
        }
        for value in [0.0_f32, 1.0, 0.0] {
            w_f32(&mut out, value); // position
        }
        for value in [1.0_f32, 1.0, 1.0] {
            w_f32(&mut out, value); // scale
        }
        w_i32(&mut out, 0); // children
        w_pptr(&mut out, 0, 0); // father
        out
    }

    /// SkinnedMeshRenderer fixture (Unity 2022 layout
    /// race winner): mesh 2001, one bone (Transform
    /// 2003), root bone 2003, no materials.
    fn hero_smr_payload() -> Vec<u8> {
        let mut out = Vec::new();
        w_pptr(&mut out, 0, 2002); // game object
        out.extend_from_slice(&[0; 12]); // renderer flags
        w_u32(&mut out, 1); // rendering layer mask
        w_i32(&mut out, 0); // renderer priority (2022)
        out.extend_from_slice(&[0; 4]); // lightmap pair (2022)
        out.extend_from_slice(&[0; 32]); // lightmap tiling
        w_i32(&mut out, 0); // materials
        out.extend_from_slice(&[0; 4]); // static batch info
        w_pptr(&mut out, 0, 0); // static batch root
        w_pptr(&mut out, 0, 0); // probe anchor
        w_pptr(&mut out, 0, 0); // light probe volume override
        w_i32(&mut out, 0); // sorting layer id
        out.extend_from_slice(&[0; 4]); // sorting layer + order
        w_i32(&mut out, 0); // quality
        out.push(0); // update when offscreen
        out.push(0); // motion flag
        align4(&mut out);
        w_pptr(&mut out, 0, 2001); // mesh
        w_i32(&mut out, 1); // bones
        w_pptr(&mut out, 0, 2003);
        w_i32(&mut out, 0); // blend shape weights
        w_pptr(&mut out, 0, 2003); // root bone
        for value in [0.0_f32; 6] {
            w_f32(&mut out, value); // AABB center + extent
        }
        out.push(0); // dirty AABB
        align4(&mut out);
        out
    }

    /// MeshRenderer fixture (Unity 6000 layout race
    /// winner): GameObject 2002, one material (2012).
    fn hero_mesh_renderer_payload() -> Vec<u8> {
        let mut out = Vec::new();
        w_pptr(&mut out, 0, 2002); // game object
        out.push(1); // enabled
        out.push(1); // cast shadows
        out.push(1); // receive shadows
        out.extend_from_slice(&[0; 9]); // remaining flag bytes
        w_u32(&mut out, 1); // rendering layer mask
        out.extend_from_slice(&[0; 4]); // lightmap pair (6000)
        w_i32(&mut out, 0); // renderer priority (6000)
        out.extend_from_slice(&[0; 12]); // small-culling / mesh-LOD block
        out.extend_from_slice(&[0; 32]); // lightmap tiling
        w_i32(&mut out, 1); // materials
        w_pptr(&mut out, 0, 2012);
        out.extend_from_slice(&[0; 4]); // static batch info
        w_pptr(&mut out, 0, 0); // static batch root
        w_pptr(&mut out, 0, 0); // probe anchor
        w_pptr(&mut out, 0, 0); // light probe volume override
        w_i32(&mut out, 0); // sorting layer id
        out.extend_from_slice(&[0; 4]); // sorting layer + order
        w_pptr(&mut out, 0, 0); // additional vertex streams
        w_pptr(&mut out, 0, 0); // enlighten vertex stream
        out
    }

    /// MeshFilter fixture: GameObject 2002, mesh 2001.
    fn hero_mesh_filter_payload() -> Vec<u8> {
        let mut out = Vec::new();
        w_pptr(&mut out, 0, 2002);
        w_pptr(&mut out, 0, 2001);
        out
    }

    /// Material fixture (Unity 6000 layout): name
    /// "FixtureMat", shader 2014, one texture
    /// environment (_MainTex → external file 1, path
    /// 47, scale 1/1, offset 0/0), one float, one
    /// color, empty build texture stacks.
    fn hero_material_payload() -> Vec<u8> {
        let mut out = Vec::new();
        w_str(&mut out, "FixtureMat");
        w_pptr(&mut out, 0, 2014); // shader
        w_i32(&mut out, 1); // valid keywords
        w_str(&mut out, "_FIXTURE");
        w_i32(&mut out, 0); // invalid keywords
        w_u32(&mut out, 4); // lightmap flags
        out.push(0); // enable instancing variants
        out.push(0); // double sided GI
        align4(&mut out);
        w_i32(&mut out, -1); // custom render queue
        w_i32(&mut out, 0); // string tag map
        w_i32(&mut out, 0); // disabled shader passes
        w_i32(&mut out, 1); // tex envs
        w_str(&mut out, "_MainTex");
        w_pptr(&mut out, 1, 47);
        w_f32(&mut out, 1.0);
        w_f32(&mut out, 1.0);
        w_f32(&mut out, 0.0);
        w_f32(&mut out, 0.0);
        w_i32(&mut out, 0); // ints
        w_i32(&mut out, 1); // floats
        w_str(&mut out, "_Glossiness");
        w_f32(&mut out, 0.5);
        w_i32(&mut out, 1); // colors
        w_str(&mut out, "_Color");
        for _ in 0..4 {
            w_f32(&mut out, 1.0);
        }
        w_i32(&mut out, 0); // build texture stacks
        out
    }

    #[test]
    fn mesh_renderer_and_filter_parse_and_validate() {
        let mut class_of = std::collections::HashMap::new();
        class_of.insert(2001, CLASS_MESH);
        class_of.insert(2002, CLASS_GAME_OBJECT);
        class_of.insert(2012, CLASS_MATERIAL);
        let renderer = parse_mesh_renderer(&hero_mesh_renderer_payload(), true, &class_of).unwrap();
        assert_eq!(renderer.game_object, (0, 2002));
        assert!(renderer.enabled);
        assert_eq!(renderer.materials, vec![(0, 2012)]);
        assert_eq!(renderer.layout, "unity6000");
        let filter = parse_mesh_filter(&hero_mesh_filter_payload(), true, &class_of).unwrap();
        assert_eq!(filter.mesh, (0, 2001));
        // Adversarial: a filter whose mesh pointer
        // resolves to a GameObject is refused, and a
        // truncated renderer payload matches no variant.
        let mut bad_filter = Vec::new();
        w_pptr(&mut bad_filter, 0, 2002);
        w_pptr(&mut bad_filter, 0, 2002);
        assert!(parse_mesh_filter(&bad_filter, true, &class_of).is_err());
        let mut truncated = hero_mesh_renderer_payload();
        truncated.truncate(truncated.len() - 4);
        assert!(parse_mesh_renderer(&truncated, true, &class_of).is_err());
    }

    #[test]
    fn material_parse_6000_and_legacy() {
        let mut class_of = std::collections::HashMap::new();
        class_of.insert(2014, CLASS_SHADER);
        let material = parse_material(&hero_material_payload(), true, &class_of).unwrap();
        assert_eq!(material.name, "FixtureMat");
        assert_eq!(material.shader, (0, 2014));
        assert_eq!(material.valid_keywords, vec!["_FIXTURE".to_string()]);
        assert_eq!(material.layout, "unity6000");
        assert_eq!(material.tex_envs.len(), 1);
        assert_eq!(material.tex_envs[0].name, "_MainTex");
        assert_eq!(material.tex_envs[0].texture, (1, 47));
        assert_eq!(material.tex_envs[0].scale, [1.0, 1.0]);
        assert_eq!(material.floats, vec![("_Glossiness".to_string(), 0.5)]);
        // Legacy variant: one shader-keywords string
        // in place of the keyword arrays, no stacks
        // table at the tail.
        let mut legacy = Vec::new();
        w_str(&mut legacy, "LegacyMat");
        w_pptr(&mut legacy, 0, 2014);
        w_str(&mut legacy, "");
        w_u32(&mut legacy, 4);
        legacy.push(0);
        legacy.push(0);
        align4(&mut legacy);
        w_i32(&mut legacy, -1);
        w_i32(&mut legacy, 0);
        w_i32(&mut legacy, 0);
        w_i32(&mut legacy, 0); // tex envs
        w_i32(&mut legacy, 0); // ints
        w_i32(&mut legacy, 0); // floats
        w_i32(&mut legacy, 0); // colors
        let material = parse_material(&legacy, true, &class_of).unwrap();
        assert_eq!(material.layout, "legacy");
        assert_eq!(material.shader_keywords.as_deref(), Some(""));
        // Adversarial: a shader pointer resolving to
        // the wrong class refuses both variants.
        class_of.insert(2014, CLASS_MESH);
        assert!(parse_material(&hero_material_payload(), true, &class_of).is_err());
    }

    /// A version-22 SerializedFile carrying the arm's
    /// planted control: a skinned Mesh (known bind poses
    /// and per-vertex weights), its GameObject, its bone
    /// Transform, and the SkinnedMeshRenderer binding
    /// them.
    fn build_skin_sf() -> Vec<u8> {
        let payloads: [(i64, i32, Vec<u8>); 4] = [
            (2001, 0, skinned_mesh_payload()),
            (2002, 1, hero_game_object_payload()),
            (2003, 2, hero_transform_payload()),
            (2005, 3, hero_smr_payload()),
        ];
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(b"2022.3.62f3\0");
        body.extend_from_slice(&0_u32.to_le_bytes()); // script compat
        body.push(1); // enableTypeTree
        body.extend_from_slice(&4_u32.to_le_bytes()); // type count
        for class_id in [43_i32, 1, 4, 137] {
            body.extend_from_slice(&class_id.to_le_bytes());
            body.push(0); // is_stripped
            body.extend_from_slice(&0_i16.to_le_bytes()); // script index
            body.extend_from_slice(&[0x22; 16]); // type hash
            body.extend_from_slice(&0_u32.to_le_bytes()); // nodes
            body.extend_from_slice(&0_u32.to_le_bytes()); // buffer
            body.extend_from_slice(&0_i32.to_le_bytes()); // dependencies
        }
        body.extend_from_slice(&4_u32.to_le_bytes()); // object count
        align4(&mut body);
        let mut byte_start = 0_u64;
        for (path_id, type_index, payload) in &payloads {
            body.extend_from_slice(&path_id.to_le_bytes());
            body.extend_from_slice(&byte_start.to_le_bytes());
            body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            body.extend_from_slice(&type_index.to_le_bytes());
            byte_start += payload.len() as u64;
        }
        let total = 48 + body.len() + payloads.iter().map(|(_, _, p)| p.len()).sum::<usize>();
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
        for (_, _, payload) in &payloads {
            out.extend_from_slice(payload);
        }
        assert_eq!(out.len(), total);
        out
    }

    #[test]
    fn tool_extracts_text_assets_with_spine_control() {
        let sf = build_textasset_sf();
        let (root, _value) = run_payload_tool("text-assets", &sf);
        let manifest = manifest_at(&root);
        assert_eq!(manifest["totals"]["entries"], 3, "manifest: {manifest}");
        assert_eq!(manifest["totals"]["extracted"], 3, "manifest: {manifest}");
        let entries: Vec<Value> = manifest["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|entry| entry["class"] == "TextAsset")
            .cloned()
            .collect();
        assert_eq!(entries.len(), 3, "manifest: {manifest}");
        let by_id = |path_id: i64| {
            entries
                .iter()
                .find(|entry| entry["path_id"] == path_id)
                .unwrap_or_else(|| panic!("no TextAsset entry for path_id {path_id}"))
                .clone()
        };

        // Positive control: the planted Spine document
        // comes back byte-for-byte, with the digest the
        // test computes itself, classified from its own
        // bytes with its version recorded.
        let spine = by_id(2001);
        assert_eq!(spine["status"], "extracted");
        assert_eq!(spine["name"], "fixture_spine.json");
        assert_eq!(spine["payload_form"], "text_asset_script");
        assert_eq!(spine["content"]["kind"], "spine_json");
        assert_eq!(spine["content"]["spine_version"], "4.2.38");
        assert_eq!(spine["sha256"], sha256_hex(SPINE_CONTROL_SCRIPT));
        let spine_path = root
            .join("out")
            .join(spine["file_written"].as_str().unwrap());
        assert_eq!(std::fs::read(&spine_path).unwrap(), SPINE_CONTROL_SCRIPT);

        let text = by_id(2002);
        assert_eq!(text["status"], "extracted");
        assert_eq!(text["content"]["kind"], "text");
        assert_eq!(text["sha256"], sha256_hex(TEXT_CONTROL_SCRIPT));
        let text_path = root
            .join("out")
            .join(text["file_written"].as_str().unwrap());
        assert_eq!(std::fs::read(&text_path).unwrap(), TEXT_CONTROL_SCRIPT);

        // The unparseable header falls back to the raw
        // object payload, recorded as such — never a
        // silent skip.
        let raw = by_id(2003);
        assert_eq!(raw["status"], "extracted");
        assert_eq!(raw["payload_form"], "raw_object");
        let raw_path = root.join("out").join(raw["file_written"].as_str().unwrap());
        assert_eq!(std::fs::read(&raw_path).unwrap(), vec![0xFF; 8]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tool_extracts_skinning_values_exactly() {
        let sf = build_skin_sf();
        let (root, _value) = run_payload_tool("skin-values", &sf);
        let manifest = manifest_at(&root);
        assert_eq!(manifest["totals"]["entries"], 4);
        assert_eq!(manifest["totals"]["extracted"], 4, "manifest: {manifest}");

        // The planted skin values return exactly.
        let mesh = entry_for(&manifest, "Mesh");
        assert_eq!(mesh["status"], "extracted");
        let skin_path = root
            .join("out")
            .join(mesh["skin_file_written"].as_str().unwrap());
        let skin: Value =
            serde_json::from_str(&std::fs::read_to_string(&skin_path).unwrap()).unwrap();
        assert_eq!(skin["format"], "fathom-unity-skin/1");
        assert_eq!(skin["bind_poses"].as_array().unwrap().len(), 2);
        assert_eq!(skin["bind_poses"][1][13], 2.0);
        assert_eq!(skin["bone_weights"][0], json!([0.75, 0.25, 0.0, 0.0]));
        assert_eq!(skin["bone_weights"][1], json!([0.0, 1.0, 0.0, 0.0]));
        assert_eq!(skin["bone_indices"][0], json!([0, 1, 0, 0]));
        assert_eq!(skin["bone_name_hashes"], json!([111, 222]));
        assert_eq!(skin["root_bone_name_hash"], 111);
        assert_eq!(skin["blend_shapes"]["channels"][0]["name"], "smile");
        assert_eq!(skin["blend_shapes"]["full_weights"], json!([100.0]));
        assert_eq!(skin["blend_shapes"]["vertices"][0]["index"], 1);
        assert_eq!(
            skin["blend_shapes"]["vertices"][0]["delta_position"][0].as_f64(),
            Some(f64::from(0.1_f32))
        );

        // The SMR binding table, with the bone's
        // GameObject name resolved through its Transform.
        let smr = entry_for(&manifest, "SkinnedMeshRenderer");
        assert_eq!(smr["status"], "extracted");
        assert_eq!(smr["skinned_mesh_renderer"]["bone_count"], 1);
        let smr_path = root.join("out").join(smr["file_written"].as_str().unwrap());
        let smr_doc: Value =
            serde_json::from_str(&std::fs::read_to_string(&smr_path).unwrap()).unwrap();
        assert_eq!(smr_doc["bones"][0]["path_id"], 2003);
        assert_eq!(smr_doc["bones"][0]["game_object_name"], "Hero");
        assert_eq!(smr_doc["root_bone"]["path_id"], 2003);
        assert_eq!(smr_doc["mesh"]["path_id"], 2001);
        assert_eq!(smr_doc["mesh"]["facts"]["name"], "skinned");
        assert_eq!(smr_doc["mesh"]["facts"]["bind_pose_count"], 2);
        assert_eq!(smr_doc["game_object"]["name"], "Hero");

        // The Transform hierarchy document.
        let transform = entry_for(&manifest, "Transform");
        assert_eq!(transform["status"], "extracted");
        let transform_path = root
            .join("out")
            .join(transform["file_written"].as_str().unwrap());
        let transform_doc: Value =
            serde_json::from_str(&std::fs::read_to_string(&transform_path).unwrap()).unwrap();
        assert_eq!(transform_doc["game_object"]["name"], "Hero");
        assert_eq!(transform_doc["local_position"], json!([0.0, 1.0, 0.0]));
        assert_eq!(transform_doc["father"]["path_id"], 0);

        // The GameObject document names its Transform.
        let game_object = entry_for(&manifest, "GameObject");
        assert_eq!(game_object["status"], "extracted");
        let go_path = root
            .join("out")
            .join(game_object["file_written"].as_str().unwrap());
        let go_doc: Value =
            serde_json::from_str(&std::fs::read_to_string(&go_path).unwrap()).unwrap();
        assert_eq!(go_doc["name"], "Hero");
        assert_eq!(go_doc["components"][0]["class"], "Transform");
        assert_eq!(go_doc["components"][0]["path_id"], 2003);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A version-22 SerializedFile carrying the FR-01
    /// binding chain: a Mesh, its GameObject, the
    /// MeshFilter and MeshRenderer binding them, the
    /// Material, and a Shader stub (class 48 emits no
    /// document; it exists so the Material's shader
    /// pointer cross-validates in-file).
    fn build_binding_sf() -> Vec<u8> {
        let payloads: [(i64, i32, Vec<u8>); 6] = [
            (2001, 0, skinned_mesh_payload()),
            (2002, 1, hero_game_object_payload()),
            (2010, 2, hero_mesh_filter_payload()),
            (2011, 3, hero_mesh_renderer_payload()),
            (2012, 4, hero_material_payload()),
            (2014, 5, vec![0; 4]),
        ];
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(b"2022.3.62f3\0");
        body.extend_from_slice(&0_u32.to_le_bytes());
        body.push(1);
        body.extend_from_slice(&6_u32.to_le_bytes());
        for class_id in [43_i32, 1, 33, 23, 21, 48] {
            body.extend_from_slice(&class_id.to_le_bytes());
            body.push(0);
            body.extend_from_slice(&0_i16.to_le_bytes());
            body.extend_from_slice(&[0x22; 16]);
            body.extend_from_slice(&0_u32.to_le_bytes());
            body.extend_from_slice(&0_u32.to_le_bytes());
            body.extend_from_slice(&0_i32.to_le_bytes());
        }
        body.extend_from_slice(&6_u32.to_le_bytes());
        align4(&mut body);
        let mut byte_start = 0_u64;
        for (path_id, type_index, payload) in &payloads {
            body.extend_from_slice(&path_id.to_le_bytes());
            body.extend_from_slice(&byte_start.to_le_bytes());
            body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            body.extend_from_slice(&type_index.to_le_bytes());
            byte_start += payload.len() as u64;
        }
        let total = 48 + body.len() + payloads.iter().map(|(_, _, p)| p.len()).sum::<usize>();
        let data_offset = (48 + body.len()) as i64;
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&0_u32.to_be_bytes());
        out.extend_from_slice(&0_u32.to_be_bytes());
        out.extend_from_slice(&22_u32.to_be_bytes());
        out.extend_from_slice(&0_u32.to_be_bytes());
        out.push(0);
        out.extend_from_slice(&[0; 3]);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&(total as i64).to_be_bytes());
        out.extend_from_slice(&data_offset.to_be_bytes());
        out.extend_from_slice(&0_i64.to_be_bytes());
        out.extend_from_slice(&body);
        for (_, _, payload) in &payloads {
            out.extend_from_slice(payload);
        }
        assert_eq!(out.len(), total);
        out
    }

    #[test]
    fn tool_extracts_binding_chain_documents() {
        let sf = build_binding_sf();
        let (root, _value) = run_payload_tool("binding-chain", &sf);
        let manifest = manifest_at(&root);
        assert_eq!(manifest["totals"]["entries"], 5, "manifest: {manifest}");
        assert_eq!(manifest["totals"]["extracted"], 5, "manifest: {manifest}");

        let renderer = entry_for(&manifest, "MeshRenderer");
        assert_eq!(renderer["status"], "extracted");
        assert_eq!(renderer["mesh_renderer"]["material_count"], 1);
        let renderer_path = root
            .join("out")
            .join(renderer["file_written"].as_str().unwrap());
        let renderer_doc: Value =
            serde_json::from_str(&std::fs::read_to_string(&renderer_path).unwrap()).unwrap();
        assert_eq!(renderer_doc["format"], "fathom-unity-mesh-renderer/1");
        assert_eq!(renderer_doc["game_object"]["name"], "Hero");
        assert_eq!(renderer_doc["materials"][0]["path_id"], 2012);
        assert_eq!(renderer_doc["materials"][0]["name"], "FixtureMat");

        let filter = entry_for(&manifest, "MeshFilter");
        assert_eq!(filter["status"], "extracted");
        let filter_path = root
            .join("out")
            .join(filter["file_written"].as_str().unwrap());
        let filter_doc: Value =
            serde_json::from_str(&std::fs::read_to_string(&filter_path).unwrap()).unwrap();
        assert_eq!(filter_doc["mesh"]["path_id"], 2001);
        assert_eq!(filter_doc["mesh"]["facts"]["name"], "skinned");

        let material = entry_for(&manifest, "Material");
        assert_eq!(material["status"], "extracted");
        let material_path = root
            .join("out")
            .join(material["file_written"].as_str().unwrap());
        let material_doc: Value =
            serde_json::from_str(&std::fs::read_to_string(&material_path).unwrap()).unwrap();
        assert_eq!(material_doc["format"], "fathom-unity-material/1");
        assert_eq!(material_doc["name"], "FixtureMat");
        assert_eq!(material_doc["shader"]["path_id"], 2014);
        assert_eq!(material_doc["tex_envs"][0]["name"], "_MainTex");
        assert_eq!(material_doc["tex_envs"][0]["texture"]["path_id"], 47);
        assert_eq!(material_doc["tex_envs"][0]["texture"]["file_id"], 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tool_twin_run_is_byte_identical() {
        let sf = build_payload_sf();
        let (root_a, _) = run_payload_tool("twin-a", &sf);
        let (root_b, _) = run_payload_tool("twin-b", &sf);
        let manifest_a = std::fs::read(root_a.join("out").join("manifest.json")).unwrap();
        let manifest_b = std::fs::read(root_b.join("out").join("manifest.json")).unwrap();
        // The manifests name their own target paths; the
        // extracted payload files must be byte-identical.
        assert_ne!(manifest_a, manifest_b);
        let manifest = manifest_at(&root_a);
        for entry in manifest["entries"].as_array().unwrap() {
            for key in ["file_written", "raw_file_written"] {
                if let Some(written) = entry[key].as_str() {
                    let a = std::fs::read(root_a.join("out").join(written)).unwrap();
                    let b = std::fs::read(root_b.join("out").join(written)).unwrap();
                    assert_eq!(a, b, "twin-run file {written} differs");
                }
            }
            if let Some(written) = entry["decoded"]["file_written"].as_str() {
                let a = std::fs::read(root_a.join("out").join(written)).unwrap();
                let b = std::fs::read(root_b.join("out").join(written)).unwrap();
                assert_eq!(a, b, "twin-run decoded file {written} differs");
            }
        }
        let _ = std::fs::remove_dir_all(&root_a);
        let _ = std::fs::remove_dir_all(&root_b);
    }
}
