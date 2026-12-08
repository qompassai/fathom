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
//! - Mesh (43) → OBJ: a pinned serialized-layout parser
//!   in this module (the media rung's discipline:
//!   exact-consumption or a named refusal), emitting the
//!   position channel and triangle submeshes as a
//!   deterministic Wavefront OBJ plus a facts record.
//!   Compressed meshes (m_MeshCompression != 0), streamed
//!   meshes whose resource does not resolve, non-triangle
//!   topologies, and position channels in formats other
//!   than float32/float16 are refused by name.
//! - AnimationClip (74) → `fathom-animation-clip/1`
//!   JSON: the media rung's pinned clip parse retains the
//!   packed data on this path (streamed word stream,
//!   dense samples, constant values, generic bindings);
//!   the rung decodes the streamed frame format and
//!   reconstructs per-binding curves, classified
//!   position / rotation / euler / scale / float, beside
//!   the legacy editor curves.
//! - MonoBehaviour (114) → raw payload bytes always;
//!   plus a type-tree-decoded JSON document where the
//!   object's type carries a tree. Files shipped with
//!   type trees disabled refuse the decoded leg by name
//!   (`typetree_absent`); a decode that does not consume
//!   the payload exactly refuses by name with the counts.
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
use std::io::Read as _;
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{
    Confidence, Evidence, Finding, sha256_hex, subject_for_file_with_bound,
};
use fathom_core::limits::{ARCHIVE_TARGET_BYTES_MAX, UNITY_OBJECTS_MAX};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};

use crate::texture_codec::{ImagePlacement, TextureLayout, parse_texture2d_object};
use crate::unity::{
    ClipRaw, ExtractState, GenericBindingRow, MediaCursor, MuscleClipRaw, SfSummary, TypeTreeData,
    bundle_all_nodes, io_error, parse_animation_clip, parse_serialized_file_with_trees,
    payload_slice, safe_file_name, walk_mb_candidates, write_budgeted, write_extracted,
};

const CLASS_TEXTURE_2D: i64 = 28;
const CLASS_MESH: i64 = 43;
const CLASS_ANIMATION_CLIP: i64 = 74;
const CLASS_MONO_BEHAVIOUR: i64 = 114;

/// SerializedFiles descended into per run (mirrors the
/// texture codec's TOOL_FILES_MAX).
const PAYLOAD_SOURCES_MAX: usize = 512;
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

    /// One serialized string value: i32 length + bytes,
    /// then align. No align before the length (see the
    /// cursor's note).
    fn string(&mut self) -> Option<String> {
        let length = self.i32()?;
        if !(0..=TREE_STRING_BYTES_MAX).contains(&length) {
            return None;
        }
        let bytes = self.take(length as usize)?;
        let text = String::from_utf8_lossy(bytes).into_owned();
        self.align();
        Some(text)
    }
}

/// A type tree rebuilt from the flat node table: nodes
/// keep their table order; `children` indexes into the
/// same vector.
struct TtTree {
    nodes: Vec<TtNode>,
}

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
fn build_tree(data: &TypeTreeData) -> Result<TtTree, String> {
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
    // Stack of open node indexes by level.
    let mut stack: Vec<usize> = Vec::new();
    for (index, raw) in data.nodes.iter().enumerate() {
        let level = raw.level as usize;
        if index == 0 {
            if raw.level != 0 {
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
fn decode_typetree_value(tree: &TtTree, payload: &[u8], little: bool) -> Result<Value, String> {
    let mut cursor = TtCursor::new(payload, little);
    let mut visits = 0_usize;
    let value = decode_node(tree, 0, &mut cursor, 0, &mut visits)?;
    if cursor.position != payload.len() {
        return Err(format!(
            "type-tree decode consumed {} of {} payload bytes",
            cursor.position,
            payload.len()
        ));
    }
    Ok(value)
}

fn decode_node(
    tree: &TtTree,
    index: usize,
    cursor: &mut TtCursor,
    depth: usize,
    visits: &mut usize,
) -> Result<Value, String> {
    *visits += 1;
    if *visits > TREE_VISITS_MAX {
        return Err("type-tree decode exceeds the node-visit bound".to_string());
    }
    if depth > TREE_DEPTH_MAX {
        return Err("type-tree decode exceeds the depth bound".to_string());
    }
    let node = &tree.nodes[index];
    let value = decode_node_value(tree, node, cursor, depth, visits)?;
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
            let v = cursor.string().ok_or_else(|| fail("string"))?;
            Ok(json!(v))
        }
        "TypelessData" => {
            let bytes = read_byte_block(cursor)?;
            Ok(byte_summary(&bytes))
        }
        "ReferencedObject" | "ManagedReferencesRegistry" => {
            Err("managed reference data is not decoded by this rung".to_string())
        }
        _ => {
            // Array field: the first child is the Array
            // node (size + data children).
            if let Some(array_index) = node.children.first().copied()
                && tree.nodes[array_index].type_name == "Array"
            {
                return decode_array(tree, node, array_index, cursor, depth, visits);
            }
            if node.type_name == "pair" {
                if node.children.len() != 2 {
                    return Err("pair node does not carry two children".to_string());
                }
                let first = decode_node(tree, node.children[0], cursor, depth + 1, visits)?;
                let second = decode_node(tree, node.children[1], cursor, depth + 1, visits)?;
                return Ok(json!([first, second]));
            }
            // Class: children in tree order.
            let mut object = Map::new();
            for child_index in &node.children {
                let child = &tree.nodes[*child_index];
                let child_value = decode_node(tree, *child_index, cursor, depth + 1, visits)?;
                object.insert(child.name.clone(), child_value);
            }
            Ok(Value::Object(object))
        }
    }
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

fn decode_array(
    tree: &TtTree,
    node: &TtNode,
    array_index: usize,
    cursor: &mut TtCursor,
    depth: usize,
    visits: &mut usize,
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
        values.push(decode_node(tree, elem_index, cursor, depth + 1, visits)?);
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
    bind_pose_count: usize,
}

/// Skip one PackedBitVector (compressed-mesh section):
/// item count, the float variant's range + start, the
/// data byte array, the bit size byte, align.
fn skip_packed_bit_vector(cursor: &mut MediaCursor, float_variant: bool) -> Option<u32> {
    let num_items = cursor.u32()?;
    if float_variant {
        cursor.f32()?;
        cursor.f32()?;
    }
    let _data = cursor.byte_array()?;
    cursor.u8()?;
    cursor.align();
    Some(num_items)
}

/// Parse the mesh tail variants after m_MeshUsageFlags
/// from `saved` position: optional cooking options,
/// the two baked-collision byte arrays, the metrics
/// pair, the stream-data locator, and (Unity 6000.6)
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
        cursor.f32()?; // lodSlope
        cursor.f32()?; // lodBias
        let levels = cursor.count(MESH_ELEMENTS_MAX)?;
        for _ in 0..levels {
            let ranges = cursor.count(MESH_ELEMENTS_MAX)?;
            for _ in 0..ranges {
                cursor.u32()?;
                cursor.u32()?;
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
    // m_Shapes.
    let shape_vertices = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("blend shape vertices count"))?;
    cursor
        .take(
            shape_vertices
                .checked_mul(40)
                .ok_or("blend shape vertices overflow")?,
        )
        .ok_or_else(|| fail("blend shape vertices"))?;
    let shape_count = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("blend shapes count"))?;
    for _ in 0..shape_count {
        cursor
            .u32()
            .ok_or_else(|| fail("blend shape firstVertex"))?;
        cursor
            .u32()
            .ok_or_else(|| fail("blend shape vertexCount"))?;
        cursor
            .boolean()
            .ok_or_else(|| fail("blend shape hasNormals"))?;
        cursor
            .boolean()
            .ok_or_else(|| fail("blend shape hasTangents"))?;
        cursor.align(); // per-element align (hasTangents meta)
    }
    let channel_count = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("blend shape channels count"))?;
    for _ in 0..channel_count {
        let _channel_name = cursor.string().ok_or_else(|| fail("blend channel name"))?;
        cursor.u32().ok_or_else(|| fail("blend channel nameHash"))?;
        cursor
            .i32()
            .ok_or_else(|| fail("blend channel frameIndex"))?;
        cursor
            .i32()
            .ok_or_else(|| fail("blend channel frameCount"))?;
    }
    let full_weights = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("blend fullWeights count"))?;
    cursor
        .skip_f32s(full_weights)
        .ok_or_else(|| fail("blend fullWeights"))?;
    // m_BindPose / bone facts.
    let bind_pose_count = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("m_BindPose count"))?;
    cursor
        .take(
            bind_pose_count
                .checked_mul(64)
                .ok_or("bind pose overflow")?,
        )
        .ok_or_else(|| fail("m_BindPose"))?;
    let bone_hashes = cursor
        .count(MESH_ELEMENTS_MAX)
        .ok_or_else(|| fail("m_BoneNameHashes count"))?;
    cursor
        .take(bone_hashes.checked_mul(4).ok_or("bone hashes overflow")?)
        .ok_or_else(|| fail("m_BoneNameHashes"))?;
    cursor.u32().ok_or_else(|| fail("m_RootBoneNameHash"))?;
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
    // float, int, int), then m_UVInfo.
    for float_variant in [
        true, true, true, true, false, false, false, true, false, false,
    ] {
        skip_packed_bit_vector(&mut cursor, float_variant)
            .ok_or_else(|| fail("m_CompressedMesh"))?;
    }
    cursor.u32().ok_or_else(|| fail("m_UVInfo"))?;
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
        bind_pose_count,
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
        7 => 2,  // UInt16
        8 => 4,  // UInt32
        9 => 1,  // SInt8
        10 => 2, // SInt16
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
        return Err(format!(
            "mesh_compression_{} (compressed mesh geometry is not decoded by this rung)",
            mesh.mesh_compression
        ));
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
        let start = usize::try_from(*offset).map_err(|_| "stream offset overflows".to_string())?;
        let end = start
            .checked_add(*size as usize)
            .ok_or("stream size overflows")?;
        let span = resource.get(start..end).ok_or_else(|| {
            format!("streamed mesh span {start}..{end} lies outside its resource")
        })?;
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
    // OBJ text.
    let mut obj = String::new();
    obj.push_str("# fathom-unity-mesh/1\n");
    obj.push_str(&format!("o {}\n", mesh.name.replace(['\n', '\r'], " ")));
    for point in &positions {
        obj.push_str(&format!("v {} {} {}\n", point[0], point[1], point[2]));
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
            obj.push_str(&format!("f {a} {b} {c}\n"));
        }
        fact["emit"] = json!("triangles");
        submesh_facts.push(fact);
    }
    let facts = json!({
        "bind_pose_count": mesh.bind_pose_count,
        "blend_shape_channels": mesh.blend_shape_channels,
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
        "streamed": mesh.vertex_data.is_empty(),
        "submeshes": submesh_facts,
        "vertex_count": mesh.vertex_count,
    });
    Ok(MeshEmit { obj, facts })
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
        for lane in range_start..range_end.min(streamed_end) {
            consumed_lanes[lane] = true;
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
            let mut per_lane: Vec<Vec<(f32, f32, f32, f32, f32)>> = vec![Vec::new(); lanes];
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
    /// The non-serialized nodes of the source's bundle
    /// (final component, bytes). Empty for loose sources.
    bundle_resources: Vec<(String, Vec<u8>)>,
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
fn collect_payload_sources(target: &Path) -> Result<Vec<PayloadSource>, FathomError> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if target.is_file() {
        candidates.push(target.to_path_buf());
    } else {
        let (walked, _capped, _unreadable) = walk_mb_candidates(target);
        candidates = walked;
    }
    candidates.sort();
    let mut sources: Vec<PayloadSource> = Vec::new();
    for candidate in &candidates {
        if sources.len() >= PAYLOAD_SOURCES_MAX {
            break;
        }
        if is_unityfs_file(candidate) {
            let Ok(nodes) = bundle_all_nodes(candidate) else {
                continue;
            };
            let bundle_resources: Vec<(String, Vec<u8>)> = nodes
                .iter()
                .filter(|(_, _, is_serialized)| !is_serialized)
                .map(|(node_path, bytes, _)| {
                    let base = node_path
                        .rsplit(['/', '\\'])
                        .next()
                        .unwrap_or(node_path)
                        .to_string();
                    (base, bytes.clone())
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
    Ok(sources)
}

/// Resolve one recorded stream path to its resource
/// bytes. Only the path's final component is ever used:
/// matched against the source bundle's nodes, else read
/// as a sibling file of the SerializedFile (or its
/// bundle). The recorded path itself is never followed.
fn resolve_resource_bytes(
    source: &PayloadSource,
    recorded_path: &str,
    cache: &mut Vec<(String, Vec<u8>)>,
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
    if let Some((_, bytes)) = cache.iter().find(|(cached, _)| cached == name) {
        return Ok(bytes.clone());
    }
    if let Some((_, bytes)) = source
        .bundle_resources
        .iter()
        .find(|(node_name, _)| node_name == name)
    {
        cache.push((name.to_string(), bytes.clone()));
        return Ok(bytes.clone());
    }
    let resource_path = source.sibling_anchor.with_file_name(name);
    let bytes = std::fs::read(&resource_path)
        .map_err(|error| format!("cannot read resource {name}: {error}"))?;
    cache.push((name.to_string(), bytes.clone()));
    Ok(bytes)
}

fn class_name(class_id: i64) -> Option<&'static str> {
    match class_id {
        CLASS_TEXTURE_2D => Some("Texture2D"),
        CLASS_MESH => Some("Mesh"),
        CLASS_ANIMATION_CLIP => Some("AnimationClip"),
        CLASS_MONO_BEHAVIOUR => Some("MonoBehaviour"),
        _ => None,
    }
}

/// Extract the payload objects of one source into the
/// output tree, appending manifest entries to `state`.
fn extract_payloads_from_source(
    source: &PayloadSource,
    out_dir: &Path,
    state: &mut ExtractState,
) -> Result<(), FathomError> {
    let (summary, trees, enable_type_tree) =
        match parse_serialized_file_with_trees(&source.bytes, UNITY_OBJECTS_MAX) {
            Ok(parsed) => parsed,
            Err(error) => {
                state
                    .notes
                    .push(format!("{}: {}", source.display, error.message));
                return Ok(());
            }
        };
    let file_stem = safe_file_name(
        source
            .display
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("serialized"),
        "serialized",
    );
    let layout = summary
        .unity_version
        .as_deref()
        .and_then(TextureLayout::pinned_for_generator_version);
    let mut resource_cache: Vec<(String, Vec<u8>)> = Vec::new();
    let path_resolver = build_path_resolver(&summary, &source.bytes);
    for payload in &summary.payloads {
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
                let resource = match &object.placement {
                    ImagePlacement::Streamed { path, .. } => {
                        match resolve_resource_bytes(source, path, &mut resource_cache) {
                            Ok(bytes) => Some(bytes),
                            Err(error) => {
                                entry["reason"] = json!(error);
                                state.entries.push(entry);
                                continue;
                            }
                        }
                    }
                    ImagePlacement::Inline(_) => None,
                };
                let levels = match object.decode_rgba(resource.as_deref()) {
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
                        Some((path, _, _)) => {
                            resolve_resource_bytes(source, path, &mut resource_cache).ok()
                        }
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
                let dir = out_dir.join("meshes").join(&file_stem);
                std::fs::create_dir_all(&dir).map_err(|error| io_error("create", &dir, error))?;
                let file_name = format!(
                    "{}_{}.obj",
                    safe_file_name(&mesh.name, "mesh"),
                    payload.path_id
                );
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
                // The decoded leg.
                if !enable_type_tree {
                    entry["decoded"] = json!({
                        "reason": "typetree_absent: the file ships with type trees disabled",
                        "status": "refused",
                    });
                    state.entries.push(entry);
                    continue;
                }
                let tree_data = usize::try_from(payload.type_index)
                    .ok()
                    .and_then(|index| trees.get(index))
                    .and_then(|tree| tree.as_ref());
                let Some(tree_data) = tree_data else {
                    entry["decoded"] = json!({
                        "reason": "typetree_absent: the object's type carries no type tree",
                        "status": "refused",
                    });
                    state.entries.push(entry);
                    continue;
                };
                let decoded = build_tree(tree_data)
                    .and_then(|tree| decode_typetree_value(&tree, slice, summary.little));
                match decoded {
                    Ok(value) => {
                        let document = json!({
                            "format": "fathom-typetree-value/1",
                            "path_id": payload.path_id,
                            "root_type": tree_string(tree_data, tree_data.nodes[0].type_offset)
                                .unwrap_or_default(),
                            "value": value,
                        });
                        let document_bytes =
                            serde_json::to_vec_pretty(&document).map_err(|error| {
                                FathomError::new(
                                    ErrorCode::InvalidRequest,
                                    format!("typetree document does not serialise: {error}"),
                                )
                            })?;
                        let decoded_name = format!("mb_{}.json", payload.path_id);
                        match write_budgeted(state, &dir, &decoded_name, &document_bytes)? {
                            Some(digest) => {
                                entry["decoded"] = json!({
                                    "file_written": format!(
                                        "behaviours/{file_stem}/{decoded_name}"
                                    ),
                                    "sha256": digest,
                                    "status": "extracted",
                                });
                            }
                            None => {
                                entry["decoded"] = json!({ "status": "skipped_budget" });
                            }
                        }
                    }
                    Err(error) => {
                        entry["decoded"] = json!({
                            "reason": error,
                            "status": "refused",
                        });
                    }
                }
                state.entries.push(entry);
            }
            _ => unreachable!("class_name gate admits only the four classes"),
        }
    }
    Ok(())
}

/// Extract Unity payload objects (Texture2D → PNG,
/// Mesh → OBJ, AnimationClip → curve document,
/// MonoBehaviour → raw + typetree-decoded) from a
/// UnityFS bundle, a standalone SerializedFile, or a
/// directory of them.
pub fn extract_unity_payloads(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let out_dir = paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    // Retention subject: a single file target keeps the
    // file subject; a directory run keys retention on a
    // content digest of the sources it actually read.
    let (subject, subject_sha256) = if target.is_file() {
        let subject = subject_for_file_with_bound(&target, ARCHIVE_TARGET_BYTES_MAX)?;
        let sha = subject.sha256.clone();
        (Some(subject), sha)
    } else {
        (None, String::new())
    };
    let sources = collect_payload_sources(&target)?;
    if sources.is_empty() {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!("no readable SerializedFiles at {}", target.display()),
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
        notes: Vec::new(),
        written_bytes: 0,
    };
    for source in &sources {
        extract_payloads_from_source(source, &out_dir, &mut state)?;
    }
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
        let value = decode_typetree_value(&tree, &payload, true).unwrap();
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
        assert!(decode_typetree_value(&tree, &payload[..payload.len() - 4], true).is_err());
        // Trailing garbage: consumption is not exact.
        let mut longer = payload.clone();
        longer.push(0);
        assert!(decode_typetree_value(&tree, &longer, true).is_err());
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
