//! Unity UnityFS bundle + SerializedFile reader
//! (readers SPEC §7).
//!
//! UnityFS (bundle formats 6–8): a big-endian header, a
//! blocks-info region (node directory + block table, itself
//! possibly compressed), and concatenated data blocks.
//! SerializedFiles (versions 9–22) found inside bundles — or
//! supplied standalone — get a metadata census: types are
//! counted and identified, type trees are SKIPPED byte-exact
//! and never expanded, objects are counted exactly.
//!
//! Honesty contract: LZMA-compressed blocks info and
//! data blocks are decoded by the in-tree LZMA1 decoder
//! (the `lzma1` module — adopted by the 2026-12-05
//! tooling-gaps tranche, superseding the readers SPEC
//! §7.10 decline); a region that does not decode is a
//! named error, never a partial read; the 16-byte
//! blocks-info data hash is
//! recorded as an unverified fact because no public
//! specification of its algorithm was found; a declared
//! bundle size disagreeing with the file is a stated fact,
//! not a refusal. NO estate Unity bundle exists: this
//! reader's acceptance is synthetic-fixture only, and the
//! first real bundle to enter the estate gets its census
//! re-run and filed (retroactive-fixture closure).
//!
//! Streaming path (2026-12-07): the census readers no
//! longer hold a bundle — or a node of one — whole. The
//! subject bound for bundle targets is
//! `UNITY_BUNDLE_TARGET_BYTES_MAX` (the hash streams in
//! fixed chunks), blocks decode one at a time under
//! `UNITY_BLOCK_BYTES_MAX`, a node past
//! `UNITY_NODE_BYTES_MAX` is served by range reads, and
//! its SerializedFile parse holds only the metadata
//! prefix under `UNITY_METADATA_BYTES_MAX`. A stored
//! block over `UNITY_BLOCK_BYTES_MAX` whose stored and
//! uncompressed sizes agree is served by direct seeks
//! over its own byte range in the file (the #398
//! npcoutfititems shape: one 1.75 GB stored block); an
//! oversized compressed block still refuses by name.
//! The first real bundles over the old 4 GiB whole-file
//! bound (the originals studies #389/#393/#404) were
//! censused through this path; their records carry the
//! counts.
//!
//! Cap cure (2026-12-07): the remaining whole-file
//! SerializedFile surfaces — the MonoBehaviour and media
//! censuses' loose-file sources and
//! `extract_unity_bundle`'s standalone leg — now ride
//! the same discipline through `LooseFileSource` (range
//! reads over the loose file; metadata prefix plus one
//! payload in memory at a time). The shared
//! `ARCHIVE_TARGET_BYTES_MAX` whole-file bound no longer
//! refuses a SerializedFile on any census or extraction
//! path in this module; it survives only as the named
//! guard of `bundle_all_nodes`, the whole-bundle
//! materialising surface, which is a different shape.

use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{
    Confidence, Evidence, Finding, sha256_hex, subject_for_file_with_bound,
};
use fathom_core::limits::{
    ARCHIVE_TARGET_BYTES_MAX, TEXTURE_DIMENSION_MAX, UNITY_BLOCK_BYTES_MAX,
    UNITY_BLOCKS_INFO_BYTES_MAX, UNITY_BUNDLE_TARGET_BYTES_MAX, UNITY_EXTERNALS_MAX,
    UNITY_EXTRACT_BYTES_MAX, UNITY_EXTRACT_CARVES_MAX, UNITY_MB_FILES_MAX, UNITY_MB_OBJECTS_MAX,
    UNITY_MB_WALK_DEPTH_MAX, UNITY_MEDIA_OBJECTS_MAX, UNITY_METADATA_BYTES_MAX,
    UNITY_NODE_BYTES_MAX, UNITY_NODES_MAX, UNITY_OBJECTS_MAX, UNITY_SHADER_PROGRAMS_MAX,
    UNITY_TYPES_MAX,
};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};

/// Bundle formats implemented (SPEC §7.8).
const BUNDLE_FORMAT_MAX: u32 = 8;
const BUNDLE_FORMAT_MIN: u32 = 6;
/// Unity class IDs whose payloads extraction writes
/// (game-extract lane): MonoBehaviour, TextAsset, Texture2D.
pub(crate) const CLASS_MONO_BEHAVIOUR: i64 = 114;
const CLASS_TEXT_ASSET: i64 = 49;
const CLASS_TEXTURE_2D: i64 = 28;
/// Header strings (signature, versions) live well inside
/// this prefix.
const HEADER_PREFIX_BYTES: u64 = 65_536;
/// SerializedFile versions implemented (SPEC §7.8).
const SF_VERSION_MAX: u32 = 23;
const SF_VERSION_MIN: u32 = 9;

fn mismatch(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message.into())
        .with_target("unity bundle")
}

fn resource(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::ResourceConstraint, message.into()).with_target("unity bundle")
}

fn truncated(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::Truncated, message.into()).with_target("unity bundle")
}

fn unsupported(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::UnsupportedTarget, message.into()).with_target("unity bundle")
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn compression_name(code: u32) -> String {
    match code {
        0 => "none".to_string(),
        1 => "lzma".to_string(),
        2 => "lz4".to_string(),
        3 => "lz4hc".to_string(),
        other => format!("unknown_{other}"),
    }
}

/// Seek-based bounded reads over the target file.
struct RegionReader {
    file: File,
    len: u64,
}

impl RegionReader {
    fn read_range(&mut self, offset: u64, count: u64) -> Result<Vec<u8>, FathomError> {
        let end = offset
            .checked_add(count)
            .filter(|end| *end <= self.len)
            .ok_or_else(|| truncated("unity region overruns the file"))?;
        let _ = end;
        self.file.seek(SeekFrom::Start(offset)).map_err(|error| {
            FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("cannot seek unity target: {error}"),
            )
        })?;
        let mut buffer = vec![0_u8; usize::try_from(count).unwrap_or(usize::MAX)];
        self.file.read_exact(&mut buffer).map_err(|error| {
            FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("cannot read unity target: {error}"),
            )
        })?;
        Ok(buffer)
    }
}

/// Big-endian cursor over the header prefix.
struct BeCursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> BeCursor<'a> {
    fn read_bytes(&mut self, count: usize) -> Result<&'a [u8], FathomError> {
        let end = self
            .position
            .checked_add(count)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| truncated("unity header ends mid-field"))?;
        let slice = &self.bytes[self.position..end];
        self.position = end;
        Ok(slice)
    }

    fn read_cstring(&mut self) -> Result<String, FathomError> {
        let start = self.position;
        let mut at = start;
        while at < self.bytes.len() && self.bytes[at] != 0 {
            at += 1;
        }
        if at >= self.bytes.len() {
            return Err(truncated("unity header string is unterminated"));
        }
        let text = String::from_utf8_lossy(&self.bytes[start..at]).into_owned();
        self.position = at + 1;
        Ok(text)
    }

    fn read_i64(&mut self) -> Result<i64, FathomError> {
        Ok(i64::from_be_bytes(self.read_bytes(8)?.try_into().unwrap()))
    }

    fn read_u32(&mut self) -> Result<u32, FathomError> {
        Ok(u32::from_be_bytes(self.read_bytes(4)?.try_into().unwrap()))
    }
}

/// The parsed UnityFS header. Flag bits follow Unity's
/// ArchiveFlags (verified against the corpus 2026-11-03):
/// 0x40 = blocks and directory info combined (the blob
/// sits right after the header), 0x80 = blocks info at the
/// end of the file, 0x200 = block info needs padding at
/// the start (the data blocks begin on a 16-byte boundary
/// after a combined blob; under the pre-2020 flag set the
/// same bit announced encryption, which this reader never
/// supported either way).
struct BundleHeader {
    blocks_info_at_end: bool,
    blocks_info_combined: bool,
    blocks_need_padding: bool,
    bundle_size: i64,
    compressed_blocks_info_size: u32,
    data_start: u64,
    flags: u32,
    format_version: u32,
    uncompressed_blocks_info_size: u32,
    unity_revision: String,
    unity_version: String,
}

fn parse_bundle_header(prefix: &[u8]) -> Result<BundleHeader, FathomError> {
    let mut cursor = BeCursor {
        bytes: prefix,
        position: 0,
    };
    let signature = cursor.read_cstring()?;
    if signature != "UnityFS" {
        return Err(unsupported(format!(
            "not a UnityFS bundle (signature '{signature}')"
        )));
    }
    let format_version = cursor.read_u32()?;
    if !(BUNDLE_FORMAT_MIN..=BUNDLE_FORMAT_MAX).contains(&format_version) {
        return Err(unsupported(format!(
            "UnityFS format {format_version} is not implemented (supported: {BUNDLE_FORMAT_MIN}..={BUNDLE_FORMAT_MAX})"
        )));
    }
    let unity_version = cursor.read_cstring()?;
    let unity_revision = cursor.read_cstring()?;
    let bundle_size = cursor.read_i64()?;
    let compressed_blocks_info_size = cursor.read_u32()?;
    let uncompressed_blocks_info_size = cursor.read_u32()?;
    let flags = cursor.read_u32()?;
    let mut data_start = cursor.position as u64;
    if format_version >= 7 {
        data_start = data_start.div_ceil(16) * 16;
    }
    Ok(BundleHeader {
        blocks_info_at_end: flags & 0x80 != 0,
        blocks_info_combined: flags & 0x40 != 0,
        blocks_need_padding: flags & 0x200 != 0,
        bundle_size,
        compressed_blocks_info_size,
        data_start,
        flags,
        format_version,
        uncompressed_blocks_info_size,
        unity_revision,
        unity_version,
    })
}

/// One blocks-info block-table row.
#[derive(Clone, Copy)]
struct Block {
    compressed_size: u32,
    compression: u32,
    uncompressed_size: u32,
}

/// One blocks-info node (file) row.
#[derive(Clone)]
struct Node {
    flags: u32,
    offset: i64,
    path: String,
    size: i64,
}

/// The decoded blocks-info region.
struct BlocksInfo {
    blocks: Vec<Block>,
    data_hash: String,
    nodes: Vec<Node>,
}

fn parse_blocks_info(bytes: &[u8]) -> Result<BlocksInfo, FathomError> {
    let mut cursor = BeCursor { bytes, position: 0 };
    let data_hash = hex_bytes(cursor.read_bytes(16)?);
    let block_count = cursor.read_u32()?;
    let mut blocks = Vec::with_capacity(block_count.min(1_000_000) as usize);
    for _ in 0..block_count {
        let uncompressed_size = cursor.read_u32()?;
        let compressed_size = cursor.read_u32()?;
        let block_flags = u16::from_be_bytes(cursor.read_bytes(2)?.try_into().unwrap());
        blocks.push(Block {
            compressed_size,
            compression: u32::from(block_flags & 0x3F),
            uncompressed_size,
        });
    }
    let node_count = cursor.read_u32()?;
    if node_count as usize > UNITY_NODES_MAX {
        return Err(resource(format!(
            "unity bundle declares {node_count} nodes, over UNITY_NODES_MAX ({UNITY_NODES_MAX})"
        )));
    }
    let mut nodes = Vec::with_capacity(node_count as usize);
    for _ in 0..node_count {
        let offset = cursor.read_i64()?;
        let size = cursor.read_i64()?;
        let flags = cursor.read_u32()?;
        let path = cursor.read_cstring()?;
        nodes.push(Node {
            flags,
            offset,
            path,
            size,
        });
    }
    Ok(BlocksInfo {
        blocks,
        data_hash,
        nodes,
    })
}

/// Endianness-aware cursor over a SerializedFile's bytes.
struct SfCursor<'a> {
    bytes: &'a [u8],
    little: bool,
    position: usize,
}

impl<'a> SfCursor<'a> {
    /// Align the position to a 4-byte boundary (the
    /// alignment object rows use from version 14).
    fn align_stream(&mut self) {
        self.position = self.position.next_multiple_of(4);
    }

    fn read_bytes(&mut self, count: usize) -> Result<&'a [u8], FathomError> {
        let end = self
            .position
            .checked_add(count)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| truncated("serialized file ends mid-structure"))?;
        let slice = &self.bytes[self.position..end];
        self.position = end;
        Ok(slice)
    }

    fn read_cstring(&mut self) -> Result<String, FathomError> {
        let start = self.position;
        let mut at = start;
        while at < self.bytes.len() && self.bytes[at] != 0 {
            at += 1;
        }
        if at >= self.bytes.len() {
            return Err(truncated("serialized file string is unterminated"));
        }
        let text = String::from_utf8_lossy(&self.bytes[start..at]).into_owned();
        self.position = at + 1;
        Ok(text)
    }

    fn read_i16(&mut self) -> Result<i16, FathomError> {
        let raw = self.read_bytes(2)?;
        Ok(if self.little {
            i16::from_le_bytes(raw.try_into().unwrap())
        } else {
            i16::from_be_bytes(raw.try_into().unwrap())
        })
    }

    fn read_i32(&mut self) -> Result<i32, FathomError> {
        let raw = self.read_bytes(4)?;
        Ok(if self.little {
            i32::from_le_bytes(raw.try_into().unwrap())
        } else {
            i32::from_be_bytes(raw.try_into().unwrap())
        })
    }

    fn read_i64(&mut self) -> Result<i64, FathomError> {
        let raw = self.read_bytes(8)?;
        Ok(if self.little {
            i64::from_le_bytes(raw.try_into().unwrap())
        } else {
            i64::from_be_bytes(raw.try_into().unwrap())
        })
    }

    fn read_u8(&mut self) -> Result<u8, FathomError> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, FathomError> {
        let raw = self.read_bytes(2)?;
        Ok(if self.little {
            u16::from_le_bytes(raw.try_into().unwrap())
        } else {
            u16::from_be_bytes(raw.try_into().unwrap())
        })
    }

    fn read_u32(&mut self) -> Result<u32, FathomError> {
        let raw = self.read_bytes(4)?;
        Ok(if self.little {
            u32::from_le_bytes(raw.try_into().unwrap())
        } else {
            u32::from_be_bytes(raw.try_into().unwrap())
        })
    }

    fn read_u64(&mut self) -> Result<u64, FathomError> {
        let raw = self.read_bytes(8)?;
        Ok(if self.little {
            u64::from_le_bytes(raw.try_into().unwrap())
        } else {
            u64::from_be_bytes(raw.try_into().unwrap())
        })
    }
}

/// One object's payload location inside its SerializedFile
/// (game-extract lane): the byte ranges the census counts
/// but does not surface, retained so extraction can slice
/// payloads without re-walking the metadata.
pub(crate) struct SfPayload {
    pub(crate) byte_size: u32,
    pub(crate) byte_start: u64,
    pub(crate) class_id: i64,
    pub(crate) path_id: i64,
    pub(crate) script_type_index: i16,
    pub(crate) type_index: i32,
}

/// The SerializedFile metadata census (SPEC §7.5).
pub(crate) struct SfSummary {
    pub(crate) data_offset: u64,
    pub(crate) endianness: &'static str,
    pub(crate) little: bool,
    pub(crate) object_count: u32,
    pub(crate) objects: Vec<Value>,
    pub(crate) objects_by_class: Value,
    pub(crate) objects_truncated: bool,
    pub(crate) payloads: Vec<SfPayload>,
    pub(crate) type_count: u32,
    pub(crate) types: Vec<Value>,
    pub(crate) unity_version: Option<String>,
    pub(crate) version: u32,
}

fn sf_summary_json(summary: &SfSummary) -> Value {
    json!({
        "endianness": summary.endianness,
        "object_count": summary.object_count,
        "objects": summary.objects,
        "objects_by_class": summary.objects_by_class,
        "objects_truncated": summary.objects_truncated,
        "type_count": summary.type_count,
        "types": summary.types,
        "unity_version": summary.unity_version,
        "version": summary.version,
    })
}

/// One node of a retained type tree (payload rung):
/// the fixed fields of one flat-table row. String
/// offsets resolve against the tree's own buffer, or
/// the shared common-string table when the high bit is
/// set (the payload module carries the resolution).
#[derive(Clone, Debug)]
pub(crate) struct TypeTreeNodeRaw {
    /// Retained record data: the payload rung's decode
    /// walks level/type/name/meta; the remaining row
    /// fields ride for the record and later rungs.
    #[allow(dead_code)]
    pub(crate) version: u16,
    pub(crate) level: u8,
    #[allow(dead_code)]
    pub(crate) is_array: bool,
    pub(crate) type_offset: u32,
    pub(crate) name_offset: u32,
    #[allow(dead_code)]
    pub(crate) byte_size: i32,
    #[allow(dead_code)]
    pub(crate) index: i32,
    pub(crate) meta_flags: i32,
}

/// A retained type tree: the flat depth-first node
/// table plus its string buffer.
#[derive(Clone, Debug)]
pub(crate) struct TypeTreeData {
    pub(crate) nodes: Vec<TypeTreeNodeRaw>,
    pub(crate) buffer: Vec<u8>,
}

/// One entry of a SerializedFile's referenced-type table
/// (the managed-reference registry's type directory,
/// file version >= 20): the identity strings a
/// `ReferencedObject` value names inline, plus the
/// referenced type's own type tree where the file ships
/// one. Retained only on the tree path (payload rung).
#[derive(Clone, Debug)]
pub(crate) struct RefTypeData {
    /// Retained for the record; the decoder keys on
    /// the identity strings.
    #[allow(dead_code)]
    pub(crate) class_id: i32,
    pub(crate) class_name: String,
    pub(crate) name_space: String,
    pub(crate) assembly_name: String,
    pub(crate) tree: Option<TypeTreeData>,
}

/// Read the metadata sections that follow the object
/// table — script types (version >= 11), externals, and
/// the referenced-type table (version >= 20) — in the
/// reference reader's order and field shapes
/// (UnityPy 1.25.4 `SerializedFile` / `SerializedType`,
/// the estate's ground-truth reader for this format).
/// Only the referenced types are retained; the earlier
/// sections are walked to reach them. Any structural
/// surprise is an error the caller records; the sections
/// before the object table are already consumed and are
/// not affected by a failure here.
fn read_ref_type_table(
    cursor: &mut SfCursor,
    version: u32,
    enable_type_tree: bool,
) -> Result<Vec<RefTypeData>, FathomError> {
    const TABLE_ROWS_MAX: i32 = 1_000_000;
    let bounded = |count: i32, what: &str| -> Result<i32, FathomError> {
        if !(0..=TABLE_ROWS_MAX).contains(&count) {
            return Err(mismatch(format!(
                "serialized file declares {count} {what}, outside the bound"
            )));
        }
        Ok(count)
    };
    if version >= 11 {
        let script_count = bounded(cursor.read_i32()?, "script types")?;
        for _ in 0..script_count {
            cursor.read_i32()?; // local serialized file index
            if version < 14 {
                cursor.read_i32()?; // local identifier in file
            } else {
                cursor.align_stream();
                cursor.read_i64()?; // local identifier in file
            }
        }
    }
    let external_count = bounded(cursor.read_i32()?, "externals")?;
    for _ in 0..external_count {
        if version >= 6 {
            cursor.read_cstring()?; // temp-empty slot
        }
        if version >= 5 {
            cursor.read_bytes(16)?; // guid
            cursor.read_i32()?; // kind
        }
        cursor.read_cstring()?; // path
    }
    let ref_count = bounded(cursor.read_i32()?, "referenced types")?;
    let mut ref_types = Vec::with_capacity(ref_count as usize);
    for _ in 0..ref_count {
        let class_id = cursor.read_i32()?;
        if version >= 16 {
            cursor.read_u8()?; // is stripped
        }
        let script_type_index = if version >= 17 {
            cursor.read_i16()?
        } else {
            -1
        };
        if version >= 13 {
            if script_type_index >= 0
                || (version >= 16 && class_id == 114)
                || (version < 16 && class_id < 0)
            {
                cursor.read_bytes(16)?; // script id
            }
            cursor.read_bytes(16)?; // old type hash
        }
        let (tree, class_name, name_space, assembly_name) = if enable_type_tree {
            let tree = read_type_tree(cursor, version)?;
            if version >= 21 {
                (
                    Some(tree),
                    cursor.read_cstring()?,
                    cursor.read_cstring()?,
                    cursor.read_cstring()?,
                )
            } else {
                (Some(tree), String::new(), String::new(), String::new())
            }
        } else {
            (None, String::new(), String::new(), String::new())
        };
        ref_types.push(RefTypeData {
            class_id,
            class_name,
            name_space,
            assembly_name,
            tree,
        });
    }
    Ok(ref_types)
}

/// Parse the fixed node rows of a blob-form tree
/// (24-byte rows, 32 with the version-19 ref-type
/// hash) out of the raw node table bytes.
fn parse_blob_nodes(
    table: &[u8],
    node_count: u32,
    node_bytes: usize,
    little: bool,
) -> Result<Vec<TypeTreeNodeRaw>, FathomError> {
    let rd_u16 = |row: &[u8], at: usize| -> u16 {
        let raw: [u8; 2] = row[at..at + 2].try_into().unwrap();
        if little {
            u16::from_le_bytes(raw)
        } else {
            u16::from_be_bytes(raw)
        }
    };
    let rd_u32 = |row: &[u8], at: usize| -> u32 {
        let raw: [u8; 4] = row[at..at + 4].try_into().unwrap();
        if little {
            u32::from_le_bytes(raw)
        } else {
            u32::from_be_bytes(raw)
        }
    };
    let rd_i32 = |row: &[u8], at: usize| -> i32 { rd_u32(row, at) as i32 };
    let mut nodes = Vec::with_capacity(node_count as usize);
    for index in 0..node_count as usize {
        let row = table
            .get(index * node_bytes..(index + 1) * node_bytes)
            .ok_or_else(|| truncated("type tree node table is shorter than its count"))?;
        nodes.push(TypeTreeNodeRaw {
            version: rd_u16(row, 0),
            level: row[2],
            is_array: row[3] != 0,
            type_offset: rd_u32(row, 4),
            name_offset: rd_u32(row, 8),
            byte_size: rd_i32(row, 12),
            index: rd_i32(row, 16),
            meta_flags: rd_i32(row, 20),
        });
    }
    Ok(nodes)
}

/// Read one type tree (SPEC §7.5), retaining its nodes
/// and string buffer for the payload rung. The skip
/// path below discards the same parse.
fn read_type_tree(cursor: &mut SfCursor, version: u32) -> Result<TypeTreeData, FathomError> {
    if version >= 12 || version == 10 {
        // Blob layout (verified against the UnityPy
        // reader): node count, string-buffer size,
        // fixed-size nodes (24 bytes: hBBIIiii, plus the
        // 8-byte ref-type hash from version 19 = 32), then
        // the string buffer. (Corrected 2026-11-03: the
        // 28/36 sizes and the version-18 threshold were
        // wrong and derailed every tree-carrying file —
        // invisible while the corpus's loose files all ship
        // with trees disabled.)
        let node_bytes = if version >= 19 { 32 } else { 24 };
        // Version-23 chunked variant (measured 2026-12-06 on
        // the Unity 6000.6.4f1 Addressables CABs of game #258;
        // both this reader and UnityPy 1.25.2 failed on them
        // before this fill): with type trees enabled, a v23
        // type carries a second 16-byte type-tree hash, then a
        // self-describing chunk — u32 chunk size, the 4-byte
        // tag `mhtt`, u32 format version (the file version),
        // then the classic blob below. The chunk size counts
        // from the tag through the end of the string buffer:
        // 4 (tag) + 4 (version) + 8 (blob header) + node
        // bytes + buffer bytes. Detection is by peek, exact:
        // the tag and the version must both match, and the
        // size equation must then hold or the type refuses by
        // name — a half-matching variant is corruption, not a
        // classic tree. Anything else reads as the classic
        // layout, unchanged. (Loose v23 files in the #258
        // holding ship with trees disabled, so the v23 census
        // fill never saw this layout; it is the bundle-CAB
        // form.)
        if version >= 23 {
            let start = cursor.position;
            let rest = &cursor.bytes[start..];
            let u32_at = |at: usize| -> Option<u32> {
                let raw: [u8; 4] = rest.get(at..at + 4)?.try_into().ok()?;
                Some(if cursor.little {
                    u32::from_le_bytes(raw)
                } else {
                    u32::from_be_bytes(raw)
                })
            };
            if rest.len() >= 28
                && rest.get(20..24) == Some(b"mhtt".as_slice())
                && u32_at(24) == Some(version)
            {
                let chunk_size = u32_at(16).unwrap_or(0);
                let (node_count, buffer_size) = match (u32_at(28), u32_at(32)) {
                    (Some(nodes), Some(buffer)) => (nodes, buffer),
                    _ => {
                        return Err(truncated(
                            "version-23 type-tree chunk ends before its blob header",
                        ));
                    }
                };
                let nodes_bytes = (node_count as usize)
                    .checked_mul(node_bytes)
                    .ok_or_else(|| resource("type tree node table overflows"))?;
                let expected = 16usize
                    .checked_add(nodes_bytes)
                    .and_then(|n| n.checked_add(buffer_size as usize))
                    .ok_or_else(|| resource("type tree chunk size overflows"))?;
                if expected != chunk_size as usize {
                    return Err(mismatch(format!(
                        "version-23 type-tree chunk declares {chunk_size} bytes but its blob accounts for {expected}"
                    )));
                }
                cursor.position = start + 36;
                let table = cursor.read_bytes(nodes_bytes)?.to_vec();
                let buffer = cursor.read_bytes(buffer_size as usize)?.to_vec();
                let nodes = parse_blob_nodes(&table, node_count, node_bytes, cursor.little)?;
                return Ok(TypeTreeData { nodes, buffer });
            }
        }
        let node_count = cursor.read_u32()?;
        let buffer_size = cursor.read_u32()?;
        let nodes_bytes = (node_count as usize)
            .checked_mul(node_bytes)
            .ok_or_else(|| resource("type tree node table overflows"))?;
        let table = cursor.read_bytes(nodes_bytes)?.to_vec();
        let buffer = cursor.read_bytes(buffer_size as usize)?.to_vec();
        let nodes = parse_blob_nodes(&table, node_count, node_bytes, cursor.little)?;
        return Ok(TypeTreeData { nodes, buffer });
    }
    // Pre-blob layout as modelled by the original reader;
    // no real pre-blob file has been verified against it.
    let node_count = cursor.read_u32()?;
    let mut nodes = Vec::with_capacity(node_count as usize);
    for _ in 0..node_count {
        let version_raw = cursor.read_bytes(2)?;
        let node_version = if cursor.little {
            u16::from_le_bytes(version_raw.try_into().unwrap())
        } else {
            u16::from_be_bytes(version_raw.try_into().unwrap())
        };
        let level = cursor.read_u8()?;
        let is_array = cursor.read_u8()? != 0;
        let type_offset = u32::from(cursor.read_u16()?);
        let name_offset = u32::from(cursor.read_u16()?);
        let byte_size = cursor.read_i64()? as i32;
        let index = cursor.read_i32()?;
        let meta_flags = cursor.read_i32()?;
        if version >= 18 {
            cursor.read_bytes(8)?; // ref-type hash
        }
        nodes.push(TypeTreeNodeRaw {
            version: node_version,
            level,
            is_array,
            type_offset,
            name_offset,
            byte_size,
            index,
            meta_flags,
        });
    }
    let blob_size = cursor.read_u32()?;
    let buffer = cursor.read_bytes(blob_size as usize)?.to_vec();
    Ok(TypeTreeData { nodes, buffer })
}

/// Skip one type tree (SPEC §7.5): node headers then the
/// string blob. Tree bytes are never expanded into types.
fn skip_type_tree(cursor: &mut SfCursor, version: u32) -> Result<(), FathomError> {
    read_type_tree(cursor, version).map(|_| ())
}

/// Parse a SerializedFile's metadata census from its full
/// uncompressed bytes, retaining object rows up to the
/// shared record cap.
fn parse_serialized_file(bytes: &[u8]) -> Result<SfSummary, FathomError> {
    parse_serialized_file_capped(bytes, UNITY_OBJECTS_MAX)
}

/// As `parse_serialized_file`, with the retained payload
/// rows bounded by `payload_cap` instead of the shared
/// record cap. The JSON object rows keep the shared cap
/// either way (they are record bulk, not census data), and
/// `objects_truncated` reports the payload bound, which is
/// the one a census reads.
pub(crate) fn parse_serialized_file_capped(
    bytes: &[u8],
    payload_cap: usize,
) -> Result<SfSummary, FathomError> {
    parse_serialized_file_impl(bytes, payload_cap, false).map(|(summary, _, _, _, _)| summary)
}

/// As `parse_serialized_file_capped`, additionally
/// retaining each type's parsed type tree (payload
/// rung) and the file's enable-type-tree flag. The
/// trees vector is parallel to the type table: one
/// entry per type row, `None` where the file carries
/// no tree for that type.
/// The tree-retaining parse result: the summary, the
/// per-type trees (parallel to the type table), the
/// file's enable-type-tree flag, its referenced-type
/// table, and the reason that table could not be read
/// where it could not.
pub(crate) type ParsedTrees = (
    SfSummary,
    Vec<Option<TypeTreeData>>,
    bool,
    Vec<RefTypeData>,
    Option<String>,
);

pub(crate) fn parse_serialized_file_with_trees(
    bytes: &[u8],
    payload_cap: usize,
) -> Result<ParsedTrees, FathomError> {
    parse_serialized_file_impl(bytes, payload_cap, true)
}

fn parse_serialized_file_impl(
    bytes: &[u8],
    payload_cap: usize,
    want_trees: bool,
) -> Result<ParsedTrees, FathomError> {
    if bytes.len() < 16 {
        return Err(truncated("serialized file is shorter than its header"));
    }
    let be_u32 = |at: usize| u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap());
    // The header layout is fixed (verified 2026-11-02
    // against real version-22 files and the UnityPy
    // reader, discharging the retroactive-fixture debt):
    // four big-endian u32s (metadata size, file size,
    // version at offset 8, data offset), the endianness
    // byte at 16 with three reserved bytes, and — version
    // 22 only — an extended tail (u32 metadata size at 20,
    // i64 file size at 24, i64 data offset at 32, i64
    // unknown at 40) before the metadata at offset 48.
    // Before 22 the legacy u32 fields are authoritative;
    // at 22 the extended fields replace them and the
    // legacy size/offset fields read as zero.
    let version = be_u32(8);
    if !(SF_VERSION_MIN..=SF_VERSION_MAX).contains(&version) {
        return Err(unsupported(format!(
            "serialized file version {version} is not implemented (supported: {SF_VERSION_MIN}..={SF_VERSION_MAX})"
        )));
    }
    let (data_offset, metadata_start) = if version >= 22 {
        if bytes.len() < 48 {
            return Err(truncated(
                "serialized file is shorter than its version-22 header",
            ));
        }
        let data_offset = i64::from_be_bytes(bytes[32..40].try_into().unwrap());
        if data_offset < 0 {
            return Err(mismatch("version-22 data offset is negative"));
        }
        (data_offset as u64, 48usize)
    } else {
        (u64::from(be_u32(12)), 20usize)
    };
    let endian_byte = bytes
        .get(16)
        .copied()
        .ok_or_else(|| truncated("serialized file ends before the endianness byte"))?;
    let little = endian_byte == 0;
    let mut cursor = SfCursor {
        bytes,
        little,
        position: metadata_start,
    };
    let unity_version = if version >= 7 {
        Some(cursor.read_cstring()?)
    } else {
        None
    };
    if version >= 8 {
        cursor.read_u32()?; // script compatibility (skipped)
    }
    let enable_type_tree = if version >= 10 {
        cursor.read_u8()? != 0
    } else {
        true
    };
    let type_count = cursor.read_u32()?;
    if type_count as usize > UNITY_TYPES_MAX {
        return Err(resource(format!(
            "serialized file declares {type_count} types, over UNITY_TYPES_MAX ({UNITY_TYPES_MAX})"
        )));
    }
    let mut types = Vec::with_capacity(type_count as usize);
    let mut trees: Vec<Option<TypeTreeData>> = Vec::with_capacity(type_count as usize);
    for _ in 0..type_count {
        let class_id = cursor.read_i32()?;
        let (_is_stripped, script_type_index) = if version >= 16 {
            (cursor.read_u8()? != 0, cursor.read_i16()?)
        } else {
            (false, -1)
        };
        let type_hash = if version >= 13 {
            if (version >= 16 && class_id == 114) || (version < 16 && class_id < 0) {
                cursor.read_bytes(16)?; // script id
            }
            // The old type hash follows for every type.
            Some(hex_bytes(cursor.read_bytes(16)?))
        } else {
            None
        };
        if enable_type_tree {
            let tree = read_type_tree(&mut cursor, version)?;
            trees.push(if want_trees { Some(tree) } else { None });
            if version >= 21 {
                // Type dependencies (plain types; the
                // reader does not walk ref types).
                let dependency_count = cursor.read_i32()?;
                if dependency_count < 0 {
                    return Err(mismatch(
                        "serialized type declares a negative dependency count",
                    ));
                }
                let dependency_bytes = (dependency_count as usize)
                    .checked_mul(4)
                    .ok_or_else(|| resource("serialized type dependency list overflows"))?;
                cursor.read_bytes(dependency_bytes)?;
            }
        }
        if !enable_type_tree {
            trees.push(None);
        }
        types.push(json!({
            "class_id": class_id,
            "script_type_index": script_type_index,
            "type_hash": type_hash,
        }));
    }
    let object_count = cursor.read_u32()?;
    let mut objects = Vec::new();
    let mut payloads = Vec::new();
    let mut objects_by_class_map: std::collections::BTreeMap<String, u64> = Default::default();
    let mut objects_truncated = false;
    for index in 0..object_count {
        if version >= 14 {
            cursor.align_stream();
        }
        let path_id = if version >= 14 {
            cursor.read_i64()?
        } else {
            i64::from(cursor.read_i32()?)
        };
        let byte_start = if version >= 22 {
            cursor.read_u64()?
        } else {
            u64::from(cursor.read_u32()?)
        };
        let byte_size = cursor.read_u32()?;
        let type_index = cursor.read_i32()?;
        // Before version 16 the row carries its class id;
        // from 16 on, the class comes from the type row
        // and the row holds no class bytes.
        let class_id = if version < 16 {
            Some(cursor.read_u16()?)
        } else {
            None
        };
        if version < 11 {
            cursor.read_u16()?; // is_destroyed (skipped)
        }
        // The row's script type index exists only in
        // versions 11..17; later versions carry it solely
        // in the type row.
        let row_script_type_index = if (11..17).contains(&version) {
            Some(cursor.read_i16()?)
        } else {
            None
        };
        if version == 15 || version == 16 {
            cursor.read_u8()?; // is_stripped (skipped)
        }
        let type_row = types.get(usize::try_from(type_index).unwrap_or(usize::MAX));
        let census_class = match class_id {
            Some(id) => i64::from(id),
            None => type_row
                .and_then(|row| row["class_id"].as_i64())
                .unwrap_or(-1),
        };
        *objects_by_class_map
            .entry(census_class.to_string())
            .or_insert(0) += 1;
        let script_type_index = row_script_type_index
            .or_else(|| {
                type_row
                    .and_then(|row| row["script_type_index"].as_i64())
                    .and_then(|value| i16::try_from(value).ok())
            })
            .unwrap_or(-1);
        if (index as usize) < payload_cap {
            payloads.push(SfPayload {
                byte_size,
                byte_start,
                class_id: census_class,
                path_id,
                script_type_index,
                type_index,
            });
        } else {
            objects_truncated = true;
        }
        if (index as usize) < UNITY_OBJECTS_MAX {
            objects.push(json!({
                "byte_size": byte_size,
                "byte_start": byte_start,
                "class_id": class_id,
                "path_id": path_id,
                "type_index": type_index,
            }));
        }
    }
    // Referenced-type table (managed references): read
    // only on the tree-retaining path and only where the
    // format carries one (version >= 20). A failure here
    // is recorded, not fatal — the census above stands;
    // the payload rung refuses the affected values by
    // name with this reason attached.
    let (ref_types, ref_types_error) = if want_trees && version >= 20 {
        match read_ref_type_table(&mut cursor, version, enable_type_tree) {
            Ok(types) => (types, None),
            Err(error) => (Vec::new(), Some(error.message.clone())),
        }
    } else {
        (Vec::new(), None)
    };
    let objects_by_class = json!(objects_by_class_map);
    Ok((
        SfSummary {
            data_offset,
            endianness: if little { "little" } else { "big" },
            little,
            object_count,
            objects,
            objects_by_class,
            objects_truncated,
            payloads,
            type_count,
            types,
            unity_version,
            version,
        },
        trees,
        enable_type_tree,
        ref_types,
        ref_types_error,
    ))
}

/// The retained-document records for one serialized file
/// (readers SPEC §2.5): the `unity_serialized` summary
/// record keyed by node path (or "standalone"), and the
/// `unity_serialized_objects` rows keyed by decimal path_id.
fn serialized_doc_records(summary: &SfSummary, node_key: &str) -> (Value, Vec<Value>) {
    let record = json!({
        "endianness": summary.endianness,
        "key": node_key,
        "object_count": summary.object_count,
        "objects_by_class": summary.objects_by_class,
        "type_count": summary.type_count,
        "types": summary.types,
        "unity_version": summary.unity_version,
        "version": summary.version,
    });
    let rows = summary
        .objects
        .iter()
        .map(|object| {
            let mut row = object.clone();
            row["key"] = json!(object["path_id"].to_string());
            row["node"] = json!(node_key);
            row
        })
        .collect();
    (record, rows)
}

/// Decompress the blocks a node spans and return the node's
/// uncompressed bytes. Returns Err(message) when a spanned
/// block uses a compression this reader does not decode.
fn node_bytes(
    reader: &mut RegionReader,
    blocks_file_start: u64,
    info: &BlocksInfo,
    node: &Node,
) -> Result<Vec<u8>, String> {
    if node.offset < 0 || node.size < 0 {
        return Err("node declares negative offset/size".to_string());
    }
    let want_start = node.offset as u64;
    let want_end = want_start + node.size as u64;
    let mut out = Vec::with_capacity(node.size as usize);
    let mut uncompressed_at: u64 = 0;
    let mut file_at = blocks_file_start;
    for block in &info.blocks {
        let block_start = uncompressed_at;
        let block_end = block_start + u64::from(block.uncompressed_size);
        let overlaps = block_end > want_start && block_start < want_end;
        if overlaps {
            if block.uncompressed_size > UNITY_BLOCK_BYTES_MAX {
                return Err(format!(
                    "block declares {} uncompressed bytes, over UNITY_BLOCK_BYTES_MAX ({UNITY_BLOCK_BYTES_MAX})",
                    block.uncompressed_size
                ));
            }
            let stored = reader
                .read_range(file_at, u64::from(block.compressed_size))
                .map_err(|error| error.message.clone())?;
            let plain = match block.compression {
                0 => stored,
                1 => crate::lzma1::decode_unity_block(&stored, block.uncompressed_size as usize)
                    .map_err(|error| format!("lzma block does not decode: {error}"))?,
                2 | 3 => lz4_flex::block::decompress(&stored, block.uncompressed_size as usize)
                    .map_err(|error| format!("lz4 block does not decompress: {error}"))?,
                other => {
                    return Err(format!(
                        "node spans a block with compression code {other} (not decoded)"
                    ));
                }
            };
            let slice_start = want_start.saturating_sub(block_start) as usize;
            let slice_end = (want_end.min(block_end) - block_start) as usize;
            out.extend_from_slice(&plain[slice_start..slice_end]);
        }
        uncompressed_at = block_end;
        file_at += u64::from(block.compressed_size);
    }
    if out.len() as u64 != node.size as u64 {
        return Err("node extends past the last data block".to_string());
    }
    Ok(out)
}

// ---------------------------------------------------------------------
// Streaming bundle access (2026-12-07): seek + per-block
// decode, so a census never holds a bundle — or one of
// its nodes — whole in memory. Live buffers are one data
// block (UNITY_BLOCK_BYTES_MAX), one SerializedFile
// metadata prefix (UNITY_METADATA_BYTES_MAX), and the
// ranges a caller explicitly asks for.
// ---------------------------------------------------------------------

/// One open UnityFS bundle served by seeks: the header
/// and blocks info are decoded once; data blocks decode
/// one at a time, on demand, with the last decoded block
/// retained for the near-sequential small reads the
/// censuses make.
struct BundleReader {
    reader: RegionReader,
    info: BlocksInfo,
    /// Uncompressed start offset of each block.
    block_starts: Vec<u64>,
    /// File offset of each block's stored bytes.
    block_file_starts: Vec<u64>,
    /// Total uncompressed bytes across all blocks.
    uncompressed_total: u64,
    /// (block index, decoded bytes) of the last block
    /// decoded.
    cache: Option<(usize, Vec<u8>)>,
}

impl BundleReader {
    /// Open a bundle file and decode its header and
    /// blocks info. Callers check the target size against
    /// their own bound before opening.
    fn open(path: &Path) -> Result<(BundleHeader, Self), FathomError> {
        let file_len = std::fs::metadata(path)
            .map_err(|error| {
                FathomError::new(
                    ErrorCode::TargetUnavailable,
                    format!("cannot stat bundle: {error}"),
                )
            })?
            .len();
        let file = File::open(path).map_err(|error| {
            FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("cannot open bundle: {error}"),
            )
        })?;
        let mut reader = RegionReader {
            file,
            len: file_len,
        };
        let prefix = reader.read_range(0, file_len.min(HEADER_PREFIX_BYTES))?;
        if !prefix.starts_with(b"UnityFS\0") {
            return Err(unsupported("file has no UnityFS signature"));
        }
        let header = parse_bundle_header(&prefix)?;
        let (info, blocks_file_start) = load_blocks_info(&mut reader, &header, file_len)?;
        if info.nodes.len() > UNITY_NODES_MAX {
            return Err(resource(format!(
                "bundle declares {} nodes, over UNITY_NODES_MAX ({UNITY_NODES_MAX})",
                info.nodes.len()
            )));
        }
        let mut block_starts = Vec::with_capacity(info.blocks.len());
        let mut block_file_starts = Vec::with_capacity(info.blocks.len());
        let mut uncompressed_at = 0_u64;
        let mut file_at = blocks_file_start;
        for block in &info.blocks {
            block_starts.push(uncompressed_at);
            block_file_starts.push(file_at);
            uncompressed_at += u64::from(block.uncompressed_size);
            file_at += u64::from(block.compressed_size);
        }
        Ok((
            header,
            Self {
                reader,
                info,
                block_starts,
                block_file_starts,
                uncompressed_total: uncompressed_at,
                cache: None,
            },
        ))
    }

    /// Decode one data block, serving the retained block
    /// when the index matches. A block declaring more
    /// than `UNITY_BLOCK_BYTES_MAX` uncompressed bytes is
    /// refused by name; an unsupported compression code
    /// is refused by name.
    fn block(&mut self, index: usize) -> Result<&[u8], String> {
        if self.cache.as_ref().is_some_and(|(at, _)| *at == index) {
            return Ok(&self.cache.as_ref().unwrap().1);
        }
        let (compressed_size, compression, uncompressed_size) = {
            let block = &self.info.blocks[index];
            (
                block.compressed_size,
                block.compression,
                block.uncompressed_size,
            )
        };
        if uncompressed_size > UNITY_BLOCK_BYTES_MAX {
            return Err(format!(
                "block declares {uncompressed_size} uncompressed bytes, over UNITY_BLOCK_BYTES_MAX ({UNITY_BLOCK_BYTES_MAX})"
            ));
        }
        let stored = self
            .reader
            .read_range(self.block_file_starts[index], u64::from(compressed_size))
            .map_err(|error| error.message.clone())?;
        let plain = match compression {
            0 => stored,
            1 => crate::lzma1::decode_unity_block(&stored, uncompressed_size as usize)
                .map_err(|error| format!("lzma block does not decode: {error}"))?,
            2 | 3 => lz4_flex::block::decompress(&stored, uncompressed_size as usize)
                .map_err(|error| format!("lz4 block does not decompress: {error}"))?,
            other => {
                return Err(format!("block uses compression code {other} (not decoded)"));
            }
        };
        if plain.len() != uncompressed_size as usize {
            return Err(
                "block decompressed size disagrees with the blocks-info declaration".to_string(),
            );
        }
        self.cache = Some((index, plain));
        Ok(&self.cache.as_ref().unwrap().1)
    }

    /// Read `count` uncompressed bytes at `offset` in the
    /// bundle's concatenated block stream, decoding only
    /// the blocks the range overlaps.
    fn read_uncompressed(&mut self, offset: u64, count: u64) -> Result<Vec<u8>, String> {
        let end = offset
            .checked_add(count)
            .filter(|end| *end <= self.uncompressed_total)
            .ok_or_else(|| "read overruns the bundle's uncompressed data".to_string())?;
        let mut out = Vec::with_capacity(usize::try_from(count).unwrap_or(usize::MAX));
        let mut at = offset;
        while at < end {
            let index = self.block_starts.partition_point(|start| *start <= at) - 1;
            let block_start = self.block_starts[index];
            let block = &self.info.blocks[index];
            let slice_start = at - block_start;
            let slice_end = (end - block_start).min(u64::from(block.uncompressed_size));
            let slice_len = slice_end - slice_start;
            if block.uncompressed_size > UNITY_BLOCK_BYTES_MAX {
                // An oversized block is never decoded whole.
                // A stored block whose stored size agrees
                // with its uncompressed size is its own byte
                // range in the file, so the slice is served
                // by a direct seek, holding only the range
                // the caller asked for; any other oversized
                // block refuses by name, as `block` does.
                if block.compression == 0 && block.compressed_size == block.uncompressed_size {
                    let file_at = self.block_file_starts[index] + slice_start;
                    let bytes = self
                        .reader
                        .read_range(file_at, slice_len)
                        .map_err(|error| error.message.clone())?;
                    out.extend_from_slice(&bytes);
                    at = block_start + slice_end;
                    continue;
                }
                return Err(format!(
                    "block declares {} uncompressed bytes, over UNITY_BLOCK_BYTES_MAX ({UNITY_BLOCK_BYTES_MAX})",
                    block.uncompressed_size
                ));
            }
            let plain = self.block(index)?;
            let slice_start = usize::try_from(slice_start).unwrap_or(usize::MAX);
            let slice_end = usize::try_from(slice_end)
                .unwrap_or(usize::MAX)
                .min(plain.len());
            out.extend_from_slice(&plain[slice_start..slice_end]);
            at = block_start + slice_end as u64;
        }
        Ok(out)
    }

    /// Read `count` bytes at `offset` within one node's
    /// uncompressed extent. A node reaching past the last
    /// data block fails with the census's historical
    /// message.
    fn read_node_range(&mut self, node: &Node, offset: u64, count: u64) -> Result<Vec<u8>, String> {
        if node.offset < 0 || node.size < 0 {
            return Err("node declares negative offset/size".to_string());
        }
        let node_end = (node.offset as u64).saturating_add(node.size as u64);
        if node_end > self.uncompressed_total {
            return Err("node extends past the last data block".to_string());
        }
        let end = offset
            .checked_add(count)
            .filter(|end| *end <= node.size as u64)
            .ok_or_else(|| "node read overruns the node".to_string())?;
        let _ = end;
        self.read_uncompressed(node.offset as u64 + offset, count)
    }

    /// Decode one node's full uncompressed bytes through
    /// the streaming reader, block by block. The caller
    /// decides whether holding them is within its bound.
    fn node_bytes(&mut self, node: &Node) -> Result<Vec<u8>, String> {
        if node.offset < 0 || node.size < 0 {
            return Err("node declares negative offset/size".to_string());
        }
        self.read_node_range(node, 0, node.size as u64)
    }
}

/// One serialized node of a bundle, served by range
/// reads over the shared streaming reader. The node is
/// materialised whole only when it fits
/// `UNITY_NODE_BYTES_MAX`; a larger node answers parses
/// from its metadata prefix and payload reads from the
/// blocks they overlap.
pub(crate) struct BundleNodeSource {
    reader: Rc<RefCell<BundleReader>>,
    node: Node,
    materialized: RefCell<Option<Rc<Vec<u8>>>>,
}

impl BundleNodeSource {
    fn len(&self) -> u64 {
        self.node.size.max(0) as u64
    }

    fn materialize(&self) -> Result<Rc<Vec<u8>>, String> {
        if let Some(bytes) = &*self.materialized.borrow() {
            return Ok(bytes.clone());
        }
        let bytes = Rc::new(self.reader.borrow_mut().node_bytes(&self.node)?);
        *self.materialized.borrow_mut() = Some(bytes.clone());
        Ok(bytes)
    }

    /// Drop the materialised node bytes, if any. The
    /// census passes call this between sources so a
    /// run's retained bytes stay bounded by one node,
    /// not by every node it has visited; the next read
    /// re-decodes the node's blocks on demand.
    fn release(&self) {
        *self.materialized.borrow_mut() = None;
    }

    /// Read `count` bytes at `offset` within the node.
    fn read_range(&self, offset: u64, count: u64) -> Result<Vec<u8>, String> {
        if self.len() <= UNITY_NODE_BYTES_MAX {
            let bytes = self.materialize()?;
            let end = offset
                .checked_add(count)
                .filter(|end| *end <= bytes.len() as u64)
                .ok_or_else(|| "node read overruns the node".to_string())?;
            return Ok(bytes[offset as usize..end as usize].to_vec());
        }
        self.reader
            .borrow_mut()
            .read_node_range(&self.node, offset, count)
    }

    /// The node's metadata prefix: bytes [0, data
    /// offset). Everything the SerializedFile census
    /// reads — header, type table, object table,
    /// externals — lives in the prefix.
    fn metadata_prefix(&self) -> Result<Vec<u8>, FathomError> {
        let head = self.read_range(0, self.len().min(48)).map_err(mismatch)?;
        let data_offset = sf_data_offset(&head)?;
        if data_offset > UNITY_METADATA_BYTES_MAX {
            return Err(resource(format!(
                "serialized file declares its data at offset {data_offset}, over UNITY_METADATA_BYTES_MAX ({UNITY_METADATA_BYTES_MAX})"
            )));
        }
        if data_offset > self.len() {
            return Err(truncated("serialized file data offset lies past the node"));
        }
        self.read_range(0, data_offset).map_err(mismatch)
    }

    fn parse_capped(&self, cap: usize) -> Result<SfSummary, FathomError> {
        if self.len() <= UNITY_NODE_BYTES_MAX {
            let bytes = self.materialize().map_err(mismatch)?;
            parse_serialized_file_capped(&bytes, cap)
        } else {
            let prefix = self.metadata_prefix()?;
            parse_serialized_file_capped(&prefix, cap)
        }
    }

    fn externals(&self) -> Result<Vec<String>, FathomError> {
        if self.len() <= UNITY_NODE_BYTES_MAX {
            let bytes = self.materialize().map_err(mismatch)?;
            parse_sf_externals(&bytes)
        } else {
            let prefix = self.metadata_prefix()?;
            parse_sf_externals(&prefix)
        }
    }
}

/// The data offset a SerializedFile header declares —
/// the end of its metadata — read from the header's
/// first 48 bytes. The version and offset fields are the
/// ones `parse_serialized_file_capped` validates in
/// full when it parses the prefix this locates.
fn sf_data_offset(head: &[u8]) -> Result<u64, FathomError> {
    if head.len() < 20 {
        return Err(truncated("serialized file is shorter than its header"));
    }
    let version = u32::from_be_bytes(head[8..12].try_into().unwrap());
    if !(SF_VERSION_MIN..=SF_VERSION_MAX).contains(&version) {
        return Err(unsupported(format!(
            "serialized file version {version} is not implemented (supported: {SF_VERSION_MIN}..={SF_VERSION_MAX})"
        )));
    }
    if version >= 22 {
        if head.len() < 48 {
            return Err(truncated(
                "serialized file is shorter than its version-22 header",
            ));
        }
        let data_offset = i64::from_be_bytes(head[32..40].try_into().unwrap());
        if data_offset < 0 {
            return Err(mismatch("version-22 data offset is negative"));
        }
        Ok(data_offset as u64)
    } else {
        Ok(u64::from(u32::from_be_bytes(
            head[12..16].try_into().unwrap(),
        )))
    }
}

/// Parse a standalone SerializedFile through range reads
/// over its file, holding only the metadata prefix.
fn parse_serialized_file_streaming(
    reader: &mut RegionReader,
    cap: usize,
) -> Result<SfSummary, FathomError> {
    let head = reader.read_range(0, reader.len.min(48))?;
    let data_offset = sf_data_offset(&head)?;
    if data_offset > UNITY_METADATA_BYTES_MAX {
        return Err(resource(format!(
            "serialized file declares its data at offset {data_offset}, over UNITY_METADATA_BYTES_MAX ({UNITY_METADATA_BYTES_MAX})"
        )));
    }
    if data_offset > reader.len {
        return Err(truncated("serialized file data offset lies past the file"));
    }
    let prefix = reader.read_range(0, data_offset)?;
    parse_serialized_file_capped(&prefix, cap)
}

/// One standalone SerializedFile served by range reads
/// over its own file (cap-cure lane, 2026-12-07): the
/// loose-file twin of `BundleNodeSource`. The file is
/// materialised whole only when it fits
/// `UNITY_NODE_BYTES_MAX`; a larger file answers parses
/// from its metadata prefix and payload reads from the
/// ranges they name, so file size alone no longer bounds
/// what the censuses can read. Live buffers are the
/// metadata prefix (`UNITY_METADATA_BYTES_MAX`) plus one
/// payload at a time (`UNITY_NODE_BYTES_MAX`) — the same
/// discipline the bundle-node source already keeps.
pub(crate) struct LooseFileSource {
    reader: RefCell<RegionReader>,
    len: u64,
    materialized: RefCell<Option<Rc<Vec<u8>>>>,
}

impl LooseFileSource {
    fn open(path: &Path) -> Result<Self, String> {
        let len = std::fs::metadata(path)
            .map_err(|error| format!("cannot stat file: {error}"))?
            .len();
        let file = File::open(path).map_err(|error| format!("cannot open file: {error}"))?;
        Ok(Self {
            reader: RefCell::new(RegionReader { file, len }),
            len,
            materialized: RefCell::new(None),
        })
    }

    fn len(&self) -> u64 {
        self.len
    }

    fn materialize(&self) -> Result<Rc<Vec<u8>>, String> {
        if let Some(bytes) = &*self.materialized.borrow() {
            return Ok(bytes.clone());
        }
        let bytes = Rc::new(
            self.reader
                .borrow_mut()
                .read_range(0, self.len)
                .map_err(|error| error.message.clone())?,
        );
        *self.materialized.borrow_mut() = Some(bytes.clone());
        Ok(bytes)
    }

    /// Drop the materialised file bytes, if any (see
    /// `BundleNodeSource::release`).
    fn release(&self) {
        *self.materialized.borrow_mut() = None;
    }

    /// Read `count` bytes at `offset` within the file.
    fn read_range(&self, offset: u64, count: u64) -> Result<Vec<u8>, String> {
        if self.len <= UNITY_NODE_BYTES_MAX {
            let bytes = self.materialize()?;
            let end = offset
                .checked_add(count)
                .filter(|end| *end <= bytes.len() as u64)
                .ok_or_else(|| "file read overruns the file".to_string())?;
            return Ok(bytes[offset as usize..end as usize].to_vec());
        }
        self.reader
            .borrow_mut()
            .read_range(offset, count)
            .map_err(|error| error.message.clone())
    }

    /// The file's metadata prefix: bytes [0, data
    /// offset). Everything the SerializedFile census
    /// reads — header, type table, object table,
    /// externals — lives in the prefix.
    fn metadata_prefix(&self) -> Result<Vec<u8>, FathomError> {
        let head = self.read_range(0, self.len.min(48)).map_err(mismatch)?;
        let data_offset = sf_data_offset(&head)?;
        if data_offset > UNITY_METADATA_BYTES_MAX {
            return Err(resource(format!(
                "serialized file declares its data at offset {data_offset}, over UNITY_METADATA_BYTES_MAX ({UNITY_METADATA_BYTES_MAX})"
            )));
        }
        if data_offset > self.len {
            return Err(truncated("serialized file data offset lies past the file"));
        }
        self.read_range(0, data_offset).map_err(mismatch)
    }

    fn parse_capped(&self, cap: usize) -> Result<SfSummary, FathomError> {
        if self.len <= UNITY_NODE_BYTES_MAX {
            let bytes = self.materialize().map_err(mismatch)?;
            parse_serialized_file_capped(&bytes, cap)
        } else {
            let prefix = self.metadata_prefix()?;
            parse_serialized_file_capped(&prefix, cap)
        }
    }

    fn externals(&self) -> Result<Vec<String>, FathomError> {
        if self.len <= UNITY_NODE_BYTES_MAX {
            let bytes = self.materialize().map_err(mismatch)?;
            parse_sf_externals(&bytes)
        } else {
            let prefix = self.metadata_prefix()?;
            parse_sf_externals(&prefix)
        }
    }
}

/// The SerializedFile bytes a census pass works over: a
/// materialised buffer, one bundle node served by the
/// streaming reader, or one loose file served by range
/// reads over its own file.
pub(crate) enum SfSource {
    /// An in-memory buffer a caller already holds (the
    /// test/control surface; production sources are the
    /// two streaming variants below).
    #[allow(dead_code)]
    Memory(Rc<Vec<u8>>),
    BundleNode(Rc<BundleNodeSource>),
    LooseFile(Rc<LooseFileSource>),
}

impl SfSource {
    pub(crate) fn len(&self) -> u64 {
        match self {
            SfSource::Memory(bytes) => bytes.len() as u64,
            SfSource::BundleNode(node) => node.len(),
            SfSource::LooseFile(file) => file.len(),
        }
    }

    pub(crate) fn parse_capped(&self, cap: usize) -> Result<SfSummary, FathomError> {
        match self {
            SfSource::Memory(bytes) => parse_serialized_file_capped(bytes, cap),
            SfSource::BundleNode(node) => node.parse_capped(cap),
            SfSource::LooseFile(file) => file.parse_capped(cap),
        }
    }

    /// Release any retained source bytes (see
    /// `BundleNodeSource::release`); a no-op for an
    /// in-memory source, whose buffer is the caller's.
    pub(crate) fn release(&self) {
        match self {
            SfSource::Memory(_) => {}
            SfSource::BundleNode(node) => node.release(),
            SfSource::LooseFile(file) => file.release(),
        }
    }

    pub(crate) fn externals(&self) -> Result<Vec<String>, FathomError> {
        match self {
            SfSource::Memory(bytes) => parse_sf_externals(bytes),
            SfSource::BundleNode(node) => node.externals(),
            SfSource::LooseFile(file) => file.externals(),
        }
    }

    /// The payload bytes of one object row: `Ok(None)`
    /// when the row's range lies outside the source (the
    /// censuses' anomaly case), `Err` when the source
    /// itself refuses — an oversized payload on a
    /// streaming source, or a block that does not decode.
    pub(crate) fn payload(
        &self,
        summary: &SfSummary,
        payload: &SfPayload,
    ) -> Result<Option<Vec<u8>>, String> {
        let start = summary
            .data_offset
            .checked_add(payload.byte_start)
            .ok_or_else(|| "payload range overflows".to_string())?;
        let size = u64::from(payload.byte_size);
        let end = start
            .checked_add(size)
            .ok_or_else(|| "payload range overflows".to_string())?;
        if end > self.len() {
            return Ok(None);
        }
        match self {
            SfSource::Memory(bytes) => Ok(Some(bytes[start as usize..end as usize].to_vec())),
            SfSource::BundleNode(node) => {
                if size > UNITY_NODE_BYTES_MAX {
                    return Err(format!(
                        "payload declares {size} bytes, over UNITY_NODE_BYTES_MAX ({UNITY_NODE_BYTES_MAX})"
                    ));
                }
                node.read_range(start, size).map(Some)
            }
            SfSource::LooseFile(file) => {
                if size > UNITY_NODE_BYTES_MAX {
                    return Err(format!(
                        "payload declares {size} bytes, over UNITY_NODE_BYTES_MAX ({UNITY_NODE_BYTES_MAX})"
                    ));
                }
                file.read_range(start, size).map(Some)
            }
        }
    }
}

/// The payload bytes of one object row in a materialised
/// buffer, bounds-checked against the file's data area.
/// Retained beside `SfSource::payload` for consumers that
/// work over bytes they already hold (the Cubism recovery
/// graph walk).
pub(crate) fn payload_slice<'a>(
    bytes: &'a [u8],
    summary: &SfSummary,
    payload: &SfPayload,
) -> Option<&'a [u8]> {
    let start = summary.data_offset.checked_add(payload.byte_start)?;
    let end = start.checked_add(u64::from(payload.byte_size))?;
    bytes.get(usize::try_from(start).ok()?..usize::try_from(end).ok()?)
}

/// Open a bundle and build one streaming source per
/// serialized node, in directory order.
pub(crate) fn bundle_serialized_sources(
    path: &Path,
) -> Result<Vec<(String, Rc<BundleNodeSource>)>, String> {
    let file_len = std::fs::metadata(path)
        .map_err(|error| format!("cannot stat bundle: {error}"))?
        .len();
    if file_len > UNITY_BUNDLE_TARGET_BYTES_MAX {
        return Err(format!(
            "bundle declares {file_len} bytes, over UNITY_BUNDLE_TARGET_BYTES_MAX ({UNITY_BUNDLE_TARGET_BYTES_MAX})"
        ));
    }
    let (_header, reader) = BundleReader::open(path).map_err(|error| error.message)?;
    let reader = Rc::new(RefCell::new(reader));
    let nodes: Vec<Node> = reader.borrow().info.nodes.clone();
    let mut out = Vec::new();
    for node in nodes {
        if node.flags & 4 == 0 {
            continue;
        }
        out.push((
            node.path.clone(),
            Rc::new(BundleNodeSource {
                reader: reader.clone(),
                node,
                materialized: RefCell::new(None),
            }),
        ));
    }
    Ok(out)
}

/// Decode every node of one UnityFS bundle to
/// (node path, bytes, is-serialized) triples — the
/// materialising surface `decode_unity_textures` builds
/// on. The streaming censuses use
/// `bundle_serialized_sources` instead; this surface
/// keeps its own guard: a bundle whose nodes total more
/// than `ARCHIVE_TARGET_BYTES_MAX` uncompressed bytes is
/// refused by name rather than held whole.
pub(crate) fn bundle_all_nodes(path: &Path) -> Result<Vec<(String, Vec<u8>, bool)>, String> {
    let file_len = std::fs::metadata(path)
        .map_err(|error| format!("cannot stat bundle: {error}"))?
        .len();
    if file_len > UNITY_BUNDLE_TARGET_BYTES_MAX {
        return Err(format!(
            "bundle declares {file_len} bytes, over UNITY_BUNDLE_TARGET_BYTES_MAX ({UNITY_BUNDLE_TARGET_BYTES_MAX})"
        ));
    }
    let (_header, mut reader) = BundleReader::open(path).map_err(|error| error.message)?;
    let total: u64 = reader
        .info
        .nodes
        .iter()
        .map(|node| node.size.max(0) as u64)
        .sum();
    if total > ARCHIVE_TARGET_BYTES_MAX {
        return Err(format!(
            "bundle nodes total {total} uncompressed bytes, over the materialising bound ARCHIVE_TARGET_BYTES_MAX ({ARCHIVE_TARGET_BYTES_MAX})"
        ));
    }
    let nodes: Vec<Node> = reader.info.nodes.clone();
    let mut out = Vec::with_capacity(nodes.len());
    for node in &nodes {
        let is_serialized = node.flags & 4 != 0;
        let bytes = reader.node_bytes(node)?;
        out.push((node.path.clone(), bytes, is_serialized));
    }
    Ok(out)
}

/// One node row of a bundle's directory, read from the
/// blocks info alone: no node bytes are decoded or held.
/// The payload rung uses the directory to decide how a
/// bundle's nodes may be served (see `bundle_all_nodes`
/// for the materialising shape and
/// `bundle_serialized_nodes_streaming` for the streaming
/// shape).
#[derive(Clone, Debug)]
pub(crate) struct BundleNodeRow {
    pub(crate) path: String,
    pub(crate) serialized: bool,
    pub(crate) size: i64,
}

/// Read one bundle's node directory (paths, sizes,
/// serialized flags) without decoding any node bytes.
pub(crate) fn bundle_node_rows(path: &Path) -> Result<Vec<BundleNodeRow>, String> {
    let (_header, reader) = BundleReader::open(path).map_err(|error| error.message)?;
    Ok(reader
        .info
        .nodes
        .iter()
        .map(|node| BundleNodeRow {
            path: node.path.clone(),
            serialized: node.flags & 4 != 0,
            size: node.size,
        })
        .collect())
}

/// Materialise only the serialized nodes of one bundle,
/// decoding block ranges through the streaming reader:
/// non-serialized nodes (`.resS` / `.resource` streams)
/// are never held, so a bundle whose aggregate node
/// bytes cross `ARCHIVE_TARGET_BYTES_MAX` still serves
/// its SerializedFiles — the park residency bundle is
/// the proving artefact (aggregate 4,316,391,531 B
/// against the 4 GiB bound, driven by a 3.78 GB `.resS`
/// node its payloads only ever read in ranges). Each
/// serialized node is itself bounded by
/// `ARCHIVE_TARGET_BYTES_MAX`; a larger one refuses by
/// name. Streamed resources of these nodes are served
/// by `bundle_read_node_range`.
pub(crate) fn bundle_serialized_nodes_streaming(
    path: &Path,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let file_len = std::fs::metadata(path)
        .map_err(|error| format!("cannot stat bundle: {error}"))?
        .len();
    if file_len > UNITY_BUNDLE_TARGET_BYTES_MAX {
        return Err(format!(
            "bundle declares {file_len} bytes, over UNITY_BUNDLE_TARGET_BYTES_MAX ({UNITY_BUNDLE_TARGET_BYTES_MAX})"
        ));
    }
    let (_header, mut reader) = BundleReader::open(path).map_err(|error| error.message)?;
    let nodes: Vec<Node> = reader.info.nodes.clone();
    let mut out = Vec::new();
    for node in &nodes {
        if node.flags & 4 == 0 {
            continue;
        }
        if node.size < 0 || node.size as u64 > ARCHIVE_TARGET_BYTES_MAX {
            return Err(format!(
                "serialized node {} declares {} bytes, over the per-node materialising bound ARCHIVE_TARGET_BYTES_MAX ({ARCHIVE_TARGET_BYTES_MAX})",
                node.path, node.size
            ));
        }
        let bytes = reader.node_bytes(node)?;
        out.push((node.path.clone(), bytes));
    }
    Ok(out)
}

/// Read `count` bytes at `offset` within one named node
/// of a bundle, decoding only the blocks the range
/// overlaps. This is how a streamed resource (a texture's
/// mip chain, a mesh's vertex span) is served from a
/// bundle too large to materialise: the caller names the
/// exact range its object's stream record declares.
pub(crate) fn bundle_read_node_range(
    path: &Path,
    node_path: &str,
    offset: u64,
    count: u64,
) -> Result<Vec<u8>, String> {
    let (_header, mut reader) = BundleReader::open(path).map_err(|error| error.message)?;
    let node = reader
        .info
        .nodes
        .iter()
        .find(|node| node.path == node_path)
        .cloned()
        .ok_or_else(|| format!("bundle carries no node named {node_path}"))?;
    reader.read_node_range(&node, offset, count)
}

#[allow(clippy::too_many_lines)]
pub fn inspect_unity_bundle(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, UNITY_BUNDLE_TARGET_BYTES_MAX)?;
    let subject_sha256 = subject.sha256.clone();
    let file_len = subject.size_bytes;
    let file = File::open(&path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot open target: {error}"),
        )
    })?;
    let mut reader = RegionReader {
        file,
        len: file_len,
    };
    let prefix = reader.read_range(0, file_len.min(HEADER_PREFIX_BYTES))?;
    // Standalone SerializedFile targets: the header probe is
    // the whole detection — stated in the container record.
    if !prefix.starts_with(b"UnityFS\0") {
        let summary = if file_len <= UNITY_NODE_BYTES_MAX {
            let bytes = reader.read_range(0, file_len)?;
            parse_serialized_file(&bytes)?
        } else {
            parse_serialized_file_streaming(&mut reader, UNITY_OBJECTS_MAX)?
        };
        let record = json!({
            "container": "serialized_file",
            "detection": "heuristic — header probe (no UnityFS signature)",
            "serialized_file": sf_summary_json(&summary),
        });
        let (serialized_record, object_rows) = serialized_doc_records(&summary, "standalone");
        let object_total = summary.object_count;
        let objects_truncated = summary.objects_truncated;
        let document = json!({
            "unity_bundle": record.clone(),
            "unity_bundle_entries": [],
            "unity_bundle_entries_total": 0,
            "unity_bundle_entries_truncated": false,
            "unity_serialized": [serialized_record],
            "unity_serialized_objects": object_rows,
            "unity_serialized_objects_total": object_total,
            "unity_serialized_objects_truncated": objects_truncated,
            "unity_serialized_total": 1,
            "unity_serialized_truncated": false,
        });
        let mut evidence = Evidence::new("inspect_unity_bundle", "unity");
        evidence.subject = Some(subject);
        let (digest, retention_note) =
            match proof::retain_export(config, &subject_sha256, "archive_census", &document) {
                Ok(digest) => (Some(digest), None),
                Err(error) => (None, Some(error.message)),
            };
        let mut facts = record;
        facts["export_digest"] = match &digest {
            Some(digest) => json!(digest),
            None => Value::Null,
        };
        evidence.add_finding(Finding::new("unity_bundle", Confidence::Observed, facts));
        if let Some(note) = retention_note {
            evidence.add_unknown(
                "retention",
                format!(
                    "census retention failed ({note}); the census facts stand, but no proof can bind this run"
                ),
            );
        }
        evidence.coverage.examined = 1;
        evidence.coverage.total = 1;
        evidence.coverage.exhaustive = evidence.unknowns.is_empty();
        return Ok(evidence.to_value());
    }
    // The bundle leg runs on the streaming reader: header
    // and blocks info decoded once, node parses served by
    // range reads (the blocks-info compression and size
    // refusals live in `load_blocks_info`, by name).
    let (header, bundle) = BundleReader::open(&path)?;
    let bundle = Rc::new(RefCell::new(bundle));
    let (info_blocks, info_data_hash, info_nodes) = {
        let bundle = bundle.borrow();
        (
            bundle.info.blocks.clone(),
            bundle.info.data_hash.clone(),
            bundle.info.nodes.clone(),
        )
    };
    let compression = header.flags & 0x3F;
    let mut record = json!({
        "blocks_info_at_end": header.blocks_info_at_end,
        "blocks_info_compression": compression_name(compression),
        "blocks_info_compressed_bytes": header.compressed_blocks_info_size,
        "blocks_info_uncompressed_bytes": header.uncompressed_blocks_info_size,
        "bundle_size_actual": file_len,
        "bundle_size_declared": header.bundle_size,
        "bundle_size_discrepancy": header.bundle_size >= 0 && header.bundle_size as u64 != file_len,
        "container": "unityfs",
        "format_version": header.format_version,
        "blocks_info_combined": header.blocks_info_combined,
        "unity_revision": header.unity_revision,
        "unity_version": header.unity_version,
    });
    let mut evidence = Evidence::new("inspect_unity_bundle", "unity");
    evidence.subject = Some(subject);
    record["blocks"] = json!(
        info_blocks
            .iter()
            .map(|block| json!({
                "compressed_size": block.compressed_size,
                "compression": compression_name(block.compression),
                "uncompressed_size": block.uncompressed_size,
            }))
            .collect::<Vec<_>>()
    );
    record["blocks_info_decoded"] = json!(true);
    record["data_hash"] = json!(info_data_hash);
    record["data_hash_verification"] =
        json!("recorded_unverified — no public algorithm specification found");
    let mut rows: Vec<Value> = Vec::with_capacity(info_nodes.len());
    let mut examined: u64 = 0;
    let mut serialized_count: u64 = 0;
    let mut serialized_records: Vec<Value> = Vec::new();
    let mut serialized_object_rows: Vec<Value> = Vec::new();
    let mut serialized_object_total: u64 = 0;
    let mut serialized_objects_truncated = false;
    let mut unreadable_notes: Vec<String> = Vec::new();
    for node in &info_nodes {
        let is_serialized = node.flags & 4 != 0;
        let mut row = json!({
            "deleted": node.flags & 2 != 0,
            "directory": node.flags & 1 != 0,
            "flags": node.flags,
            "kind": if is_serialized { "serialized_file" } else { "file" },
            "offset": node.offset,
            "path": node.path,
            "serialized": is_serialized,
            "size": node.size,
            "status": "listed",
        });
        if is_serialized {
            serialized_count += 1;
            let source = SfSource::BundleNode(Rc::new(BundleNodeSource {
                reader: bundle.clone(),
                node: node.clone(),
                materialized: RefCell::new(None),
            }));
            match source.parse_capped(UNITY_OBJECTS_MAX) {
                Ok(summary) => {
                    row["serialized"] = sf_summary_json(&summary);
                    row["status"] = json!("censused");
                    examined += 1;
                    serialized_object_total += u64::from(summary.object_count);
                    serialized_objects_truncated |= summary.objects_truncated;
                    let (record, object_rows) = serialized_doc_records(&summary, &node.path);
                    serialized_records.push(record);
                    serialized_object_rows.extend(object_rows);
                }
                Err(error) => {
                    row["status"] = json!("unreadable");
                    unreadable_notes.push(format!("{}: {}", node.path, error.message));
                }
            }
        } else {
            examined += 1;
        }
        rows.push(row);
    }
    record["node_count"] = json!(info_nodes.len());
    record["serialized_file_count"] = json!(serialized_count);
    let total = info_nodes.len() as u64;
    let doc_rows: Vec<Value> = rows
        .iter()
        .map(|row| {
            let mut doc_row = row.clone();
            doc_row["key"] = row["path"].clone();
            doc_row
        })
        .collect();
    let serialized_total = serialized_records.len() as u64;
    let document = json!({
        "unity_bundle": record.clone(),
        "unity_bundle_entries": doc_rows,
        "unity_bundle_entries_total": total,
        "unity_bundle_entries_truncated": false,
        "unity_serialized": serialized_records,
        "unity_serialized_objects": serialized_object_rows,
        "unity_serialized_objects_total": serialized_object_total,
        "unity_serialized_objects_truncated": serialized_objects_truncated,
        "unity_serialized_total": serialized_total,
        "unity_serialized_truncated": false,
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &subject_sha256, "archive_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    let mut facts = record;
    facts["export_digest"] = match &digest {
        Some(digest) => json!(digest),
        None => Value::Null,
    };
    evidence.add_finding(Finding::new("unity_bundle", Confidence::Observed, facts));
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({"entries": rows, "returned": total, "total": total}),
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    if !unreadable_notes.is_empty() {
        evidence.add_unknown(
            "serialized files",
            format!(
                "{} serialized file(s) could not be censused: {}",
                unreadable_notes.len(),
                unreadable_notes.join("; ")
            ),
        );
    }
    evidence.add_unknown(
        "data hash",
        "the blocks-info data hash is recorded as a fact; its algorithm has no public specification, so it is not verified",
    );
    evidence.coverage.examined = examined;
    evidence.coverage.total = total;
    evidence.coverage.exhaustive = examined == total && evidence.unknowns.is_empty();
    Ok(evidence.to_value())
}

// ---------------------------------------------------------------------
// MonoBehaviour census (BQ-2): typetree-independent.
// ---------------------------------------------------------------------

/// Unity class ID of MonoScript, the fixed-layout identity
/// record a MonoBehaviour's `m_Script` pointer names.
pub(crate) const CLASS_MONO_SCRIPT: i64 = 115;

/// Per-object anomaly rows retained in the census record;
/// the anomaly counts themselves stay exact past the cap.
const MB_ANOMALIES_RETAINED_MAX: usize = 100;

/// A MonoScript's identity, parsed from its fixed-layout
/// payload: the script class a MonoBehaviour belongs to.
/// Field order is the census's sort order (assembly,
/// namespace, class), matching the record's grouping.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct ScriptIdentity {
    pub(crate) assembly: String,
    pub(crate) namespace: String,
    pub(crate) class: String,
}

/// Read one 4-aligned, length-prefixed string from a payload
/// cursor positioned at the payload's start. Payload strings
/// are strict UTF-8; the error is a plain message because a
/// bad payload is an anomaly in the caller's census, not a
/// failure of the census itself.
fn read_payload_string(cursor: &mut SfCursor) -> Result<String, String> {
    let len = cursor.read_i32().map_err(|error| error.message)?;
    if len < 0 || len as usize > cursor.bytes.len() {
        return Err(format!("payload string declares {len} bytes"));
    }
    let raw = cursor
        .read_bytes(len as usize)
        .map_err(|error| error.message)?;
    let text =
        String::from_utf8(raw.to_vec()).map_err(|_| "payload string is not UTF-8".to_string())?;
    cursor.align_stream();
    Ok(text)
}

/// Parse a MonoScript payload (fixed layout, verified
/// against the corpus): m_Name, m_ExecutionOrder,
/// m_PropertiesHash (16 bytes), m_ClassName, m_Namespace,
/// m_AssemblyName. Trailing bytes (m_IsEditorScript) are
/// not part of the identity and are not read.
pub(crate) fn parse_mono_script(slice: &[u8], little: bool) -> Result<ScriptIdentity, String> {
    let mut cursor = SfCursor {
        bytes: slice,
        little,
        position: 0,
    };
    let _name = read_payload_string(&mut cursor)?;
    cursor.read_i32().map_err(|error| error.message)?;
    cursor.read_bytes(16).map_err(|error| error.message)?;
    let class = read_payload_string(&mut cursor)?;
    let namespace = read_payload_string(&mut cursor)?;
    let assembly = read_payload_string(&mut cursor)?;
    Ok(ScriptIdentity {
        assembly,
        namespace,
        class,
    })
}

/// The fixed-layout head of one MonoBehaviour payload.
/// m_Name is parsed (it validates the header's shape) and
/// retained for the field-expansion lane; the census groups
/// by script class and does not surface it.
pub(crate) struct MbHeader {
    pub(crate) name: String,
    pub(crate) payload_bytes: usize,
    pub(crate) script_file: i32,
    pub(crate) script_path: i64,
}

/// Parse a MonoBehaviour header (fixed layout):
/// m_GameObject (PPtr), m_Enabled, m_Script (PPtr), m_Name;
/// everything after the name is script field data, counted
/// in bytes and never expanded — the per-script type trees
/// that would describe it are not present in shipped builds
/// (every type row in the corpus carries zero tree nodes).
pub(crate) fn parse_mb_header(slice: &[u8], little: bool) -> Result<MbHeader, String> {
    if slice.len() < 32 {
        return Err(format!(
            "payload is {} bytes, under the 32-byte header",
            slice.len()
        ));
    }
    let mut cursor = SfCursor {
        bytes: slice,
        little,
        position: 0,
    };
    cursor.read_i32().map_err(|error| error.message)?; // m_GameObject file index
    cursor.read_i64().map_err(|error| error.message)?; // m_GameObject path id
    let enabled = cursor.read_u8().map_err(|error| error.message)?;
    if enabled > 1 {
        return Err(format!("m_Enabled is {enabled}, not 0 or 1"));
    }
    cursor.position = 16;
    let script_file = cursor.read_i32().map_err(|error| error.message)?;
    let script_path = cursor.read_i64().map_err(|error| error.message)?;
    cursor.position = 28;
    let name = read_payload_string(&mut cursor)?;
    Ok(MbHeader {
        name,
        payload_bytes: slice.len() - cursor.position,
        script_file,
        script_path,
    })
}

/// Second-pass walk of one SerializedFile's metadata to its
/// externals table — the file names a PPtr file index
/// resolves through. `parse_serialized_file` stops after the
/// object table by design (its census never needed
/// externals); this walk re-covers the same ground with the
/// same cursor discipline and fails closed on any byte-layout
/// disagreement. Returns external file base names in table
/// order (index + 1 is the PPtr file index).
pub(crate) fn parse_sf_externals(bytes: &[u8]) -> Result<Vec<String>, FathomError> {
    if bytes.len() < 20 {
        return Err(truncated("serialized file is shorter than its header"));
    }
    let be_u32 = |at: usize| u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap());
    let version = be_u32(8);
    if !(SF_VERSION_MIN..=SF_VERSION_MAX).contains(&version) {
        return Err(unsupported(format!(
            "serialized file version {version} is not implemented (supported: {SF_VERSION_MIN}..={SF_VERSION_MAX})"
        )));
    }
    let metadata_start = if version >= 22 {
        if bytes.len() < 48 {
            return Err(truncated(
                "serialized file is shorter than its version-22 header",
            ));
        }
        48usize
    } else {
        20usize
    };
    let little = bytes[16] == 0;
    let mut cursor = SfCursor {
        bytes,
        little,
        position: metadata_start,
    };
    if version >= 7 {
        cursor.read_cstring()?;
    }
    if version >= 8 {
        cursor.read_u32()?; // script compatibility (skipped)
    }
    let enable_type_tree = if version >= 10 {
        cursor.read_u8()? != 0
    } else {
        true
    };
    let type_count = cursor.read_u32()?;
    if type_count as usize > UNITY_TYPES_MAX {
        return Err(resource(format!(
            "serialized file declares {type_count} types, over UNITY_TYPES_MAX ({UNITY_TYPES_MAX})"
        )));
    }
    for _ in 0..type_count {
        let class_id = cursor.read_i32()?;
        if version >= 16 {
            cursor.read_u8()?; // is_stripped (skipped)
            cursor.read_i16()?; // script type index (skipped)
        }
        if version >= 13 {
            if (version >= 16 && class_id == 114) || (version < 16 && class_id < 0) {
                cursor.read_bytes(16)?; // script id
            }
            cursor.read_bytes(16)?; // type hash
        }
        if enable_type_tree {
            skip_type_tree(&mut cursor, version)?;
            if version >= 21 {
                let dependency_count = cursor.read_i32()?;
                if dependency_count < 0 {
                    return Err(mismatch(
                        "serialized type declares a negative dependency count",
                    ));
                }
                let dependency_bytes = (dependency_count as usize)
                    .checked_mul(4)
                    .ok_or_else(|| resource("serialized type dependency list overflows"))?;
                cursor.read_bytes(dependency_bytes)?;
            }
        }
    }
    // Object rows are skipped, never retained: the walk only
    // needs their byte widths, which the layout fixes.
    let object_count = cursor.read_u32()?;
    for _ in 0..object_count {
        if version >= 14 {
            cursor.align_stream();
        }
        if version >= 14 {
            cursor.read_i64()?;
        } else {
            cursor.read_i32()?;
        }
        if version >= 22 {
            cursor.read_u64()?;
        } else {
            cursor.read_u32()?;
        }
        cursor.read_u32()?; // byte size
        cursor.read_i32()?; // type index
        if version < 16 {
            cursor.read_u16()?; // class id
        }
        if version < 11 {
            cursor.read_u16()?; // is_destroyed
        }
        if (11..17).contains(&version) {
            cursor.read_i16()?; // row script type index
        }
        if version == 15 || version == 16 {
            cursor.read_u8()?; // is_stripped
        }
    }
    if version >= 11 {
        let script_count = cursor.read_i32()?;
        if script_count < 0 || script_count as usize > UNITY_EXTERNALS_MAX {
            return Err(resource(format!(
                "serialized file declares {script_count} script-type rows, over UNITY_EXTERNALS_MAX ({UNITY_EXTERNALS_MAX})"
            )));
        }
        for _ in 0..script_count {
            cursor.read_i32()?; // local serialized file index
            if version < 14 {
                cursor.read_i32()?;
            } else {
                cursor.align_stream();
                cursor.read_i64()?;
            }
        }
    }
    let external_count = cursor.read_i32()?;
    if external_count < 0 || external_count as usize > UNITY_EXTERNALS_MAX {
        return Err(resource(format!(
            "serialized file declares {external_count} externals, over UNITY_EXTERNALS_MAX ({UNITY_EXTERNALS_MAX})"
        )));
    }
    let mut names = Vec::with_capacity(external_count as usize);
    for _ in 0..external_count {
        if version >= 6 {
            cursor.read_cstring()?; // temp_empty (skipped)
        }
        if version >= 5 {
            cursor.read_bytes(16)?; // guid
            cursor.read_i32()?; // type
        }
        let path = cursor.read_cstring()?;
        names.push(path.rsplit(['/', '\\']).next().unwrap_or(&path).to_string());
    }
    Ok(names)
}

/// Loose SerializedFile names in a Unity data directory: the
/// engine's own file vocabulary (bundle nodes are discovered
/// by signature instead and need no name rule).
fn is_serialized_name(name: &str) -> bool {
    name == "globalgamemanagers"
        || name == "globalgamemanagers.assets"
        || name == "resources.assets"
        || name == "unity default resources"
        || name == "unity_builtin_extra"
        || name.ends_with(".assets")
        || (name.len() > 5
            && name.starts_with("level")
            && name[5..].chars().all(|c| c.is_ascii_digit()))
}

/// One census source: a SerializedFile whose bytes live in a
/// loose file or in one node of a UnityFS bundle.
pub(crate) struct MbSource {
    /// Registry key: the file base name scripts resolve by.
    pub(crate) key: String,
    /// Human-facing source name (relative path, or
    /// `bundle!node` for bundle members).
    pub(crate) display: String,
    pub(crate) container: &'static str,
    pub(crate) load: MbSourceLoad,
}

pub(crate) enum MbSourceLoad {
    Loose(PathBuf),
    /// Bundle members ride the streaming node source;
    /// the census never holds a bundle's nodes whole.
    BundleNode(Rc<BundleNodeSource>),
}

/// Build the census byte source for one source: a loose
/// file rides its streaming file handle (cap-cure lane,
/// 2026-12-07 — the historical whole-file read under the
/// archive bound refused every loose SerializedFile over
/// 4 GiB by name), a bundle member rides its streaming
/// node handle.
pub(crate) fn mb_source_sf(load: &MbSourceLoad) -> Result<SfSource, String> {
    match load {
        MbSourceLoad::Loose(path) => Ok(SfSource::LooseFile(Rc::new(LooseFileSource::open(path)?))),
        MbSourceLoad::BundleNode(node) => Ok(SfSource::BundleNode(node.clone())),
    }
}

/// Walk a data directory (bounded) and collect candidate
/// files: UnityFS bundles by signature, loose SerializedFiles
/// by name. Returns (candidates, capped, unreadable).
pub(crate) fn walk_mb_candidates(root: &Path) -> (Vec<PathBuf>, bool, usize) {
    let mut candidates: Vec<PathBuf> = Vec::new();
    let mut capped = false;
    let mut unreadable = 0usize;
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => {
                unreadable += 1;
                continue;
            }
        };
        let mut paths: Vec<PathBuf> = entries
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .collect();
        paths.sort();
        for path in paths {
            let Ok(file_type) = std::fs::symlink_metadata(&path).map(|m| m.file_type()) else {
                unreadable += 1;
                continue;
            };
            if file_type.is_dir() {
                if depth < UNITY_MB_WALK_DEPTH_MAX {
                    stack.push((path, depth + 1));
                }
                continue;
            }
            if !file_type.is_file() {
                continue;
            }
            if candidates.len() >= UNITY_MB_FILES_MAX {
                capped = true;
                continue;
            }
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let is_bundle = std::fs::File::open(&path)
                .and_then(|mut f| {
                    let mut sig = [0u8; 8];
                    f.read_exact(&mut sig).map(|()| sig)
                })
                .map(|sig| &sig == b"UnityFS\0")
                .unwrap_or(false);
            if is_bundle || is_serialized_name(&name) {
                candidates.push(path);
            }
        }
    }
    candidates.sort();
    (candidates, capped, unreadable)
}

/// Per-source parse retained between the census's two
/// passes (script registry first, behaviours second), so a
/// MonoBehaviour can resolve a script declared in a file
/// the walk meets later.
struct MbParsed {
    display: String,
    key: String,
    container: &'static str,
    externals: Vec<String>,
    /// The byte source pass 2 reads payloads from: a
    /// materialised buffer for a loose file, the
    /// streaming node handle for a bundle member.
    source: SfSource,
    summary: SfSummary,
}

/// Accumulates the census across sources.
#[derive(Default)]
struct MbAccum {
    anomalies: Vec<String>,
    anomaly_count: u64,
    counts: BTreeMap<ScriptIdentity, u64>,
    null_script_references: u64,
    script_anomalies: Vec<String>,
    script_anomaly_count: u64,
    unresolved: BTreeMap<String, u64>,
}

impl MbAccum {
    fn anomaly(&mut self, message: String) {
        self.anomaly_count += 1;
        if self.anomalies.len() < MB_ANOMALIES_RETAINED_MAX {
            self.anomalies.push(message);
        }
    }

    fn script_anomaly(&mut self, message: String) {
        self.script_anomaly_count += 1;
        if self.script_anomalies.len() < MB_ANOMALIES_RETAINED_MAX {
            self.script_anomalies.push(message);
        }
    }
}

/// Census the MonoBehaviours of one Unity data directory
/// without consulting any type tree: fixed-layout headers
/// and MonoScript identities from raw payloads, script
/// references resolved through each file's externals table.
#[allow(clippy::too_many_lines)]
pub fn census_unity_monobehaviours(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    let metadata = std::fs::metadata(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot stat target {}: {error}", target.display()),
        )
    })?;
    if !metadata.is_dir() {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "census_unity_monobehaviours target {} is not a directory",
                target.display()
            ),
        ));
    }
    let target_name = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let (candidates, walk_capped, walk_unreadable) = walk_mb_candidates(&target);
    // Expand candidates into sources (loose files + bundle
    // nodes). Bundle members ride streaming node sources:
    // the census walks its sources twice without ever
    // holding a bundle's nodes whole.
    let mut sources: Vec<MbSource> = Vec::new();
    let mut failed: Vec<Value> = Vec::new();
    for candidate in &candidates {
        let rel = candidate
            .strip_prefix(&target)
            .unwrap_or(candidate)
            .display()
            .to_string();
        let name = candidate
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let is_bundle = std::fs::File::open(candidate)
            .and_then(|mut f| {
                let mut sig = [0u8; 8];
                f.read_exact(&mut sig).map(|()| sig)
            })
            .map(|sig| &sig == b"UnityFS\0")
            .unwrap_or(false);
        if is_bundle {
            match bundle_serialized_sources(candidate) {
                Ok(nodes) => {
                    for (node_path, node) in nodes {
                        let display = format!("{rel}!{node_path}");
                        let key = node_path
                            .rsplit(['/', '\\'])
                            .next()
                            .unwrap_or(&node_path)
                            .to_string();
                        sources.push(MbSource {
                            key,
                            display,
                            container: "bundle_node",
                            load: MbSourceLoad::BundleNode(node),
                        });
                    }
                }
                Err(reason) => failed.push(json!({"error": reason, "source": rel})),
            }
        } else {
            sources.push(MbSource {
                key: name,
                display: rel,
                container: "serialized_file",
                load: MbSourceLoad::Loose(candidate.clone()),
            });
        }
    }
    if sources.is_empty() {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "no readable SerializedFiles under {} ({} candidate file(s), {} failed)",
                target.display(),
                candidates.len(),
                failed.len()
            ),
        ));
    }
    // Pass 1: parse every source and build the script
    // registry — (file base name, path id) -> identity.
    let mut accum = MbAccum::default();
    let mut parsed: Vec<MbParsed> = Vec::new();
    let mut registry: BTreeMap<(String, i64), ScriptIdentity> = BTreeMap::new();
    let mut monoscripts_total: u64 = 0;
    for source in &sources {
        let sf = match mb_source_sf(&source.load) {
            Ok(sf) => sf,
            Err(reason) => {
                failed.push(json!({"error": reason, "source": source.display}));
                continue;
            }
        };
        let summary = match sf.parse_capped(UNITY_MB_OBJECTS_MAX) {
            Ok(summary) => summary,
            Err(error) => {
                failed.push(json!({"error": error.message, "source": source.display}));
                continue;
            }
        };
        let externals = match sf.externals() {
            Ok(externals) => externals,
            Err(error) => {
                failed.push(json!({"error": error.message, "source": source.display}));
                continue;
            }
        };
        for payload in &summary.payloads {
            if payload.class_id != CLASS_MONO_SCRIPT {
                continue;
            }
            monoscripts_total += 1;
            let slice = match sf.payload(&summary, payload) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => {
                    accum.script_anomaly(format!(
                        "{}: MonoScript {} payload lies outside the file bytes",
                        source.display, payload.path_id
                    ));
                    continue;
                }
                Err(reason) => {
                    accum.script_anomaly(format!(
                        "{}: MonoScript {} payload does not read ({reason})",
                        source.display, payload.path_id
                    ));
                    continue;
                }
            };
            match parse_mono_script(&slice, summary.little) {
                Ok(identity) => {
                    let reg_key = (source.key.clone(), payload.path_id);
                    if let Some(existing) = registry.get(&reg_key) {
                        if *existing != identity {
                            accum.script_anomaly(format!(
                                "{}: MonoScript {} redeclared with a different identity; the first stands",
                                source.display, payload.path_id
                            ));
                        }
                    } else {
                        registry.insert(reg_key, identity);
                    }
                }
                Err(reason) => accum.script_anomaly(format!(
                    "{}: MonoScript {} does not parse ({reason})",
                    source.display, payload.path_id
                )),
            }
        }
        // Pass 1 is done with this source's bytes; the
        // retained parse stands on its own. Releasing
        // here keeps the run's node bytes bounded by
        // one node across both passes.
        sf.release();
        parsed.push(MbParsed {
            display: source.display.clone(),
            key: source.key.clone(),
            container: source.container,
            externals,
            source: sf,
            summary,
        });
    }
    // Pass 2: census the MonoBehaviours of every parsed
    // source against the completed registry.
    let mut file_rows: Vec<Value> = Vec::new();
    let mut monobehaviours_total: u64 = 0;
    let mut payload_bytes_total: u64 = 0;
    let mut truncated_files: Vec<String> = Vec::new();
    for source in &parsed {
        let mut file_behaviours: u64 = 0;
        let mut file_payload_bytes: u64 = 0;
        for payload in &source.summary.payloads {
            if payload.class_id != CLASS_MONO_BEHAVIOUR {
                continue;
            }
            file_behaviours += 1;
            let slice = match source.source.payload(&source.summary, payload) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => {
                    accum.anomaly(format!(
                        "{}: MonoBehaviour {} payload lies outside the file bytes",
                        source.display, payload.path_id
                    ));
                    continue;
                }
                Err(reason) => {
                    accum.anomaly(format!(
                        "{}: MonoBehaviour {} payload does not read ({reason})",
                        source.display, payload.path_id
                    ));
                    continue;
                }
            };
            let header = match parse_mb_header(&slice, source.summary.little) {
                Ok(header) => header,
                Err(reason) => {
                    accum.anomaly(format!(
                        "{}: MonoBehaviour {} header does not parse ({reason})",
                        source.display, payload.path_id
                    ));
                    continue;
                }
            };
            file_payload_bytes += header.payload_bytes as u64;
            if header.script_path == 0 {
                accum.null_script_references += 1;
                continue;
            }
            let target_key = if header.script_file == 0 {
                Some(source.key.clone())
            } else if header.script_file > 0 {
                source
                    .externals
                    .get((header.script_file - 1) as usize)
                    .cloned()
            } else {
                None
            };
            match target_key {
                Some(script_file_name) => {
                    match registry.get(&(script_file_name.clone(), header.script_path)) {
                        Some(identity) => {
                            *accum.counts.entry(identity.clone()).or_insert(0) += 1;
                        }
                        None => {
                            *accum
                                .unresolved
                                .entry(format!("{script_file_name}:{}", header.script_path))
                                .or_insert(0) += 1;
                        }
                    }
                }
                None => {
                    *accum
                        .unresolved
                        .entry(format!(
                            "<external {}>:{}",
                            header.script_file, header.script_path
                        ))
                        .or_insert(0) += 1;
                }
            }
        }
        source.source.release();
        monobehaviours_total += file_behaviours;
        payload_bytes_total += file_payload_bytes;
        if source.summary.objects_truncated {
            truncated_files.push(source.display.clone());
        }
        file_rows.push(json!({
            "container": source.container,
            "monobehaviours": file_behaviours,
            "objects_total": source.summary.object_count,
            "objects_truncated": source.summary.objects_truncated,
            "payload_bytes_after_header": file_payload_bytes,
            "source": source.display,
        }));
    }
    let counts_by_script_class: Vec<Value> = {
        let mut rows: Vec<(&ScriptIdentity, &u64)> = accum.counts.iter().collect();
        rows.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        rows.iter()
            .map(|(identity, count)| {
                json!({
                    "assembly": identity.assembly,
                    "class": identity.class,
                    "count": count,
                    "namespace": identity.namespace,
                })
            })
            .collect()
    };
    let unresolved_rows: Vec<Value> = accum
        .unresolved
        .iter()
        .map(|(target, count)| json!({"count": count, "target": target}))
        .collect();
    let unresolved_total: u64 = accum.unresolved.values().sum();
    let record = json!({
        "counts_by_script_class": counts_by_script_class,
        "distinct_script_classes": accum.counts.len(),
        "files": file_rows,
        "files_examined": parsed.len(),
        "files_failed": failed,
        "header_anomalies": accum.anomalies,
        "header_anomaly_count": accum.anomaly_count,
        "monoscript_anomalies": accum.script_anomalies,
        "monoscript_anomaly_count": accum.script_anomaly_count,
        "root": target_name,
        "totals": {
            "monobehaviours": monobehaviours_total,
            "monoscripts": monoscripts_total,
            "null_script_references": accum.null_script_references,
            "payload_bytes_after_header": payload_bytes_total,
            "unresolved_script_references": unresolved_total,
        },
        "unresolved_script_references": unresolved_rows,
    });
    // Retention binds to the census record's own hash (the
    // directory-target pattern of the game census).
    let canonical = serde_json::to_string(&record).unwrap_or_default();
    let key = sha256_hex(canonical.as_bytes());
    let (digest, retention_note) =
        match proof::retain_export(config, &key, "unity_monobehaviour_census", &record) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    let mut facts = record.clone();
    facts["export_digest"] = match &digest {
        Some(digest) => json!(digest),
        None => Value::Null,
    };
    let mut evidence = Evidence::new("census_unity_monobehaviours", "unity");
    evidence.add_finding(Finding::new(
        "unity_monobehaviour_census",
        Confidence::Observed,
        facts,
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    if !failed.is_empty() {
        evidence.add_unknown(
            "sources",
            format!(
                "{} source(s) could not be censused: {}",
                failed.len(),
                failed
                    .iter()
                    .map(|row| format!("{} ({})", row["source"], row["error"]))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        );
    }
    if unresolved_total > 0 {
        evidence.add_unknown(
            "script references",
            format!(
                "{unresolved_total} MonoBehaviour(s) reference a MonoScript that is not in the censused files; they are counted under unresolved_script_references by target, never dropped"
            ),
        );
    }
    if accum.anomaly_count > 0 || accum.script_anomaly_count > 0 {
        evidence.add_unknown(
            "payload anomalies",
            format!(
                "{} MonoBehaviour header(s) and {} MonoScript payload(s) did not parse; they are named in the census record and counted in its totals",
                accum.anomaly_count, accum.script_anomaly_count
            ),
        );
    }
    if !truncated_files.is_empty() {
        evidence.add_unknown(
            "object rows",
            format!(
                "object rows were truncated at UNITY_MB_OBJECTS_MAX in: {}; counts for those files are a floor, not a total",
                truncated_files.join(", ")
            ),
        );
    }
    if walk_capped {
        evidence.add_unknown(
            "walk coverage",
            format!(
                "the directory walk stopped at UNITY_MB_FILES_MAX ({UNITY_MB_FILES_MAX}) candidate files; counts are a floor, not a total"
            ),
        );
    }
    if walk_unreadable > 0 {
        evidence.add_unknown(
            "walk coverage",
            format!("{walk_unreadable} directory entries could not be read and are uncounted"),
        );
    }
    evidence.coverage.examined = parsed.len() as u64;
    evidence.coverage.total = sources.len() as u64;
    evidence.coverage.exhaustive =
        evidence.coverage.examined == evidence.coverage.total && evidence.unknowns.is_empty();
    Ok(evidence.to_value())
}

// ---------------------------------------------------------------------
// Extraction (game-extract lane)
// ---------------------------------------------------------------------

/// Unity class IDs for the two fixed-layout string
/// carriers the serialized-strings rung decodes:
/// GameObject (`m_Name`) and TextMesh (`m_Text`).
const CLASS_GAME_OBJECT: i64 = 1;
const CLASS_TEXT_MESH: i64 = 102;

/// Retained decode-anomaly messages for the
/// serialized-strings rung (the MonoBehaviour census's
/// retention pattern: the count is kept whole, the
/// retained messages are a sample).
const SF_STRINGS_ANOMALIES_RETAINED_MAX: usize = 100;

/// Decode a GameObject payload's `m_Name` (fixed layout:
/// the component PPtr array, `m_Layer`, then the string).
/// The layout is the one the Maji_Iki data lane's in-lane
/// SerializedFile parser proved byte-for-byte against this
/// crate's own level0 object table (8,620 objects), with
/// spot decodes on the title's real payloads. `None` on
/// any overrun or implausible component count — never a
/// partial read.
fn decode_game_object_name(slice: &[u8], little: bool) -> Option<String> {
    let mut cursor = MediaCursor::new(slice, little);
    let components = cursor.i32()?;
    if !(0..=10_000).contains(&components) {
        return None;
    }
    // One 12-byte PPtr (file id + path id) per component.
    cursor.take(usize::try_from(components).ok()?.checked_mul(12)?)?;
    cursor.i32()?; // m_Layer
    cursor.string()
}

/// Decode a TextMesh payload's `m_Text` (fixed layout:
/// the `m_GameObject` PPtr, then the string). Provenance
/// as `decode_game_object_name`.
fn decode_text_mesh_text(slice: &[u8], little: bool) -> Option<String> {
    let mut cursor = MediaCursor::new(slice, little);
    cursor.take(12)?; // m_GameObject PPtr
    cursor.string()
}

/// Extract the fixed-layout string fields of a Unity
/// SerializedFile population — GameObject `m_Name` and
/// TextMesh `m_Text` — the standing rung the Maji_Iki
/// data lane built in-lane for its CG-6 hardcoded-text
/// census (the T5 rung this crate lacked:
/// `expand_unity_monobehaviours` covers MonoBehaviour
/// string leaves, and no rung read these two classes'
/// strings). The target is one loose SerializedFile or a
/// directory walked for loose SerializedFiles (the
/// MonoBehaviour census's candidate walk); UnityFS bundle
/// members are named as not walked by this rung, never
/// silently skipped. Decodes ride the crate's own
/// SerializedFile parser and object table — the same
/// table the in-lane parser validated byte-for-byte on
/// the title's level0 (8,620 objects).
pub fn extract_unity_serialized_strings(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    let metadata = std::fs::metadata(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot stat target {}: {error}", target.display()),
        )
    })?;
    let mut candidates: Vec<PathBuf> = Vec::new();
    let mut walk_capped = false;
    let mut walk_unreadable = 0usize;
    if metadata.is_dir() {
        let (walked, capped, unreadable) = walk_mb_candidates(&target);
        candidates = walked;
        walk_capped = capped;
        walk_unreadable = unreadable;
    } else if metadata.is_file() {
        candidates.push(target.clone());
    } else {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "extract_unity_serialized_strings target {} is neither a file nor a directory",
                target.display()
            ),
        ));
    }
    // Expand candidates into loose-file sources; bundle
    // members are refused by name (this rung walks loose
    // SerializedFiles only).
    let mut sources: Vec<(String, String, PathBuf)> = Vec::new();
    let mut failed: Vec<Value> = Vec::new();
    for candidate in &candidates {
        let rel = if metadata.is_dir() {
            candidate
                .strip_prefix(&target)
                .unwrap_or(candidate)
                .display()
                .to_string()
        } else {
            candidate
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default()
        };
        let key = candidate
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let is_bundle = std::fs::File::open(candidate)
            .and_then(|mut f| {
                let mut sig = [0u8; 8];
                f.read_exact(&mut sig).map(|()| sig)
            })
            .map(|sig| &sig == b"UnityFS\0")
            .unwrap_or(false);
        if is_bundle {
            failed.push(json!({
                "error": "UnityFS bundle members are not walked by this rung (loose SerializedFiles only)",
                "source": rel,
            }));
        } else {
            sources.push((key, rel, candidate.clone()));
        }
    }
    if sources.is_empty() {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "no readable loose SerializedFiles at {} ({} candidate file(s), {} failed)",
                target.display(),
                candidates.len(),
                failed.len()
            ),
        ));
    }
    let mut rows: Vec<Value> = Vec::new();
    let mut rows_truncated = false;
    let mut files: Vec<Value> = Vec::new();
    let mut total_names: u64 = 0;
    let mut total_texts: u64 = 0;
    let mut anomaly_count: u64 = 0;
    let mut anomalies: Vec<String> = Vec::new();
    let mut parsed_count = 0usize;
    for (key, display, path) in &sources {
        let sf = match LooseFileSource::open(path) {
            Ok(source) => SfSource::LooseFile(Rc::new(source)),
            Err(reason) => {
                failed.push(json!({"error": reason, "source": display}));
                continue;
            }
        };
        let summary = match sf.parse_capped(UNITY_OBJECTS_MAX) {
            Ok(summary) => summary,
            Err(error) => {
                failed.push(json!({"error": error.message, "source": display}));
                continue;
            }
        };
        parsed_count += 1;
        let mut file_names: u64 = 0;
        let mut file_texts: u64 = 0;
        let mut file_anomalies: u64 = 0;
        for payload in &summary.payloads {
            let (class_name, field_name) = match payload.class_id {
                CLASS_GAME_OBJECT => ("GameObject", "m_Name"),
                CLASS_TEXT_MESH => ("TextMesh", "m_Text"),
                _ => continue,
            };
            let decoded = match sf.payload(&summary, payload) {
                Ok(Some(slice)) => {
                    if payload.class_id == CLASS_GAME_OBJECT {
                        decode_game_object_name(&slice, summary.little)
                    } else {
                        decode_text_mesh_text(&slice, summary.little)
                    }
                }
                Ok(None) => None,
                Err(_) => None,
            };
            match decoded {
                Some(text) => {
                    if payload.class_id == CLASS_GAME_OBJECT {
                        file_names += 1;
                    } else {
                        file_texts += 1;
                    }
                    if rows.len() < UNITY_OBJECTS_MAX {
                        rows.push(json!({
                            "class": class_name,
                            "field": field_name,
                            "file": key,
                            "path_id": payload.path_id,
                            "text": text,
                        }));
                    } else {
                        rows_truncated = true;
                    }
                }
                None => {
                    file_anomalies += 1;
                    anomaly_count += 1;
                    if anomalies.len() < SF_STRINGS_ANOMALIES_RETAINED_MAX {
                        anomalies.push(format!(
                            "{display}: {class_name} {} payload does not fit the fixed layout",
                            payload.path_id
                        ));
                    }
                }
            }
        }
        total_names += file_names;
        total_texts += file_texts;
        files.push(json!({
            "decode_anomalies": file_anomalies,
            "display": display,
            "file": key,
            "game_object_names": file_names,
            "object_count": summary.object_count,
            "text_mesh_texts": file_texts,
            "unity_version": summary.unity_version,
        }));
    }
    let record = json!({
        "decode_anomalies": anomalies,
        "decode_anomaly_count": anomaly_count,
        "failed_sources": failed,
        "files": files,
        "strings": rows,
        "strings_retained": rows.len(),
        "strings_truncated": rows_truncated,
        "total_game_object_names": total_names,
        "total_strings": total_names + total_texts,
        "total_text_mesh_texts": total_texts,
    });
    let mut evidence = Evidence::new("extract_unity_serialized_strings", "unity");
    evidence.add_finding(Finding::new(
        "unity_serialized_strings",
        Confidence::Observed,
        record,
    ));
    if !failed.is_empty() {
        evidence.add_unknown(
            "sources",
            format!(
                "{} source(s) could not be read: {}",
                failed.len(),
                failed
                    .iter()
                    .map(|row| format!("{} ({})", row["source"], row["error"]))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        );
    }
    if anomaly_count > 0 {
        evidence.add_unknown(
            "payload anomalies",
            format!(
                "{anomaly_count} GameObject/TextMesh payload(s) did not fit the fixed layouts; they are named in the record and counted in its totals, never dropped"
            ),
        );
    }
    if rows_truncated {
        evidence.add_unknown(
            "string rows",
            format!(
                "string rows were truncated at UNITY_OBJECTS_MAX ({UNITY_OBJECTS_MAX}); counts are whole, the retained rows are a prefix"
            ),
        );
    }
    if walk_capped {
        evidence.add_unknown(
            "walk coverage",
            format!(
                "the directory walk stopped at UNITY_MB_FILES_MAX ({UNITY_MB_FILES_MAX}) candidate files; counts are a floor, not a total"
            ),
        );
    }
    if walk_unreadable > 0 {
        evidence.add_unknown(
            "walk coverage",
            format!("{walk_unreadable} directory entries could not be read and are uncounted"),
        );
    }
    evidence.coverage.examined = parsed_count as u64;
    evidence.coverage.total = sources.len() as u64;
    evidence.coverage.exhaustive =
        evidence.coverage.examined == evidence.coverage.total && evidence.unknowns.is_empty();
    Ok(evidence.to_value())
}

/// Accumulates one extraction run: manifest entries, notes
/// for anything not extracted, and the byte budget spent.
pub(crate) struct ExtractState {
    pub(crate) entries: Vec<Value>,
    pub(crate) notes: Vec<String>,
    pub(crate) written_bytes: u64,
}

/// Find embedded moc3 payloads inside a MonoBehaviour
/// payload (the hand census's carve rule): scan for the
/// MOC3 magic; take the length from the int32 at 4/8/12
/// bytes before the magic when it lands plausibly,
/// otherwise carve to the end of the payload.
fn carve_moc3_spans(payload: &[u8], little: bool) -> Vec<(usize, usize, String)> {
    let mut spans = Vec::new();
    let mut search_from = 0usize;
    while spans.len() < UNITY_EXTRACT_CARVES_MAX {
        let Some(relative) = payload[search_from..]
            .windows(4)
            .position(|window| window == b"MOC3")
        else {
            break;
        };
        let offset = search_from + relative;
        let mut carved = None;
        for back in [4usize, 8, 12] {
            if offset < back {
                continue;
            }
            let raw = &payload[offset - back..offset];
            let length = if little {
                i32::from_le_bytes(raw.try_into().unwrap())
            } else {
                i32::from_be_bytes(raw.try_into().unwrap())
            };
            if length <= 1024 {
                continue;
            }
            let Ok(length) = usize::try_from(length) else {
                continue;
            };
            let Some(end) = offset.checked_add(length) else {
                continue;
            };
            if end > payload.len() || payload.get(end..end + 4) == Some(b"MOC3".as_slice()) {
                continue;
            }
            carved = Some((offset, length, format!("int32_at_minus_{back}")));
            break;
        }
        let span = carved.unwrap_or_else(|| {
            (
                offset,
                payload.len() - offset,
                "to_end_of_payload".to_string(),
            )
        });
        search_from = offset + 4;
        spans.push(span);
    }
    spans
}

/// How a written payload's content was recognised, when it
/// was: moc3 magic, a model3 JSON signature, or a Cubism
/// file-name suffix (the hand census's detection rule).
fn cubism_detection(name: &str, script: &[u8]) -> Option<&'static str> {
    if script.starts_with(b"MOC3") {
        return Some("moc3_magic");
    }
    if script
        .windows(b"\"FileReferences\"".len())
        .any(|window| window == b"\"FileReferences\"")
    {
        return Some("model3_signature");
    }
    let lower = name.to_ascii_lowercase();
    if [".moc3", ".model3.json", ".cdi3.json", ".exp3.json"]
        .iter()
        .any(|suffix| lower.ends_with(suffix))
    {
        return Some("cubism_name");
    }
    None
}

/// Extract every payload of the classes the lane writes
/// from one SerializedFile's bytes into
/// `out_dir/<node name>/`, appending manifest entries.
fn extract_serialized(
    node_key: &str,
    bytes: &[u8],
    out_dir: &Path,
    state: &mut ExtractState,
) -> Result<(), FathomError> {
    let summary = parse_serialized_file(bytes)?;
    let subdir_name = safe_file_name(node_key, "serialized");
    let subdir = out_dir.join(&subdir_name);
    std::fs::create_dir_all(&subdir).map_err(|error| io_error("create", &subdir, error))?;
    for payload in &summary.payloads {
        if !matches!(
            payload.class_id,
            CLASS_MONO_BEHAVIOUR | CLASS_TEXT_ASSET | CLASS_TEXTURE_2D
        ) {
            continue;
        }
        extract_object(
            &summary,
            bytes,
            payload,
            node_key,
            &subdir_name,
            &subdir,
            state,
        )?;
    }
    Ok(())
}

/// Extract one object's payload; every outcome — written,
/// out of bounds, over budget — lands as a manifest entry.
fn extract_object(
    summary: &SfSummary,
    bytes: &[u8],
    payload: &SfPayload,
    node_key: &str,
    subdir_name: &str,
    subdir: &Path,
    state: &mut ExtractState,
) -> Result<(), FathomError> {
    let class_name = match payload.class_id {
        CLASS_MONO_BEHAVIOUR => "MonoBehaviour",
        CLASS_TEXT_ASSET => "TextAsset",
        _ => "Texture2D",
    };
    let mut entry = json!({
        "bytes": payload.byte_size,
        "class": class_name,
        "class_id": payload.class_id,
        "kind": "object",
        "node": node_key,
        "path_id": payload.path_id,
        "status": "not_extracted",
    });
    let Some(start) = summary
        .data_offset
        .checked_add(payload.byte_start)
        .and_then(|value| usize::try_from(value).ok())
    else {
        entry["reason"] = json!("payload offset overflows the file size type");
        state.entries.push(entry);
        return Ok(());
    };
    let Some(slice) = start
        .checked_add(payload.byte_size as usize)
        .and_then(|end| bytes.get(start..end))
    else {
        entry["reason"] = json!("payload range lies outside the serialized file");
        state.entries.push(entry);
        return Ok(());
    };
    dispatch_extract_object(summary, payload, slice, subdir_name, subdir, state, entry)
}

/// Dispatch one resolved payload slice to its class
/// extractor, consuming its manifest entry.
#[allow(clippy::too_many_arguments)]
fn dispatch_extract_object(
    summary: &SfSummary,
    payload: &SfPayload,
    slice: &[u8],
    subdir_name: &str,
    subdir: &Path,
    state: &mut ExtractState,
    entry: Value,
) -> Result<(), FathomError> {
    match payload.class_id {
        CLASS_TEXT_ASSET => {
            extract_text_asset(summary, payload, slice, subdir_name, subdir, state, entry)
        }
        CLASS_TEXTURE_2D => {
            extract_texture(summary, payload, slice, subdir_name, subdir, state, entry)
        }
        _ => extract_mono_behaviour(summary, payload, slice, subdir_name, subdir, state, entry),
    }
}

/// Extract from one streaming SerializedFile source
/// (cap-cure lane, 2026-12-07): the summary comes from
/// the source's metadata prefix and each payload is read
/// as its own range, so a standalone file of any size
/// extracts without whole-file residency. Outcomes land
/// as the same manifest entries `extract_serialized`
/// writes for materialised bytes.
fn extract_serialized_source(
    node_key: &str,
    source: &SfSource,
    out_dir: &Path,
    state: &mut ExtractState,
) -> Result<(), FathomError> {
    let summary = source.parse_capped(UNITY_OBJECTS_MAX)?;
    let subdir_name = safe_file_name(node_key, "serialized");
    let subdir = out_dir.join(&subdir_name);
    std::fs::create_dir_all(&subdir).map_err(|error| io_error("create", &subdir, error))?;
    for payload in &summary.payloads {
        if !matches!(
            payload.class_id,
            CLASS_MONO_BEHAVIOUR | CLASS_TEXT_ASSET | CLASS_TEXTURE_2D
        ) {
            continue;
        }
        let class_name = match payload.class_id {
            CLASS_MONO_BEHAVIOUR => "MonoBehaviour",
            CLASS_TEXT_ASSET => "TextAsset",
            _ => "Texture2D",
        };
        let mut entry = json!({
            "bytes": payload.byte_size,
            "class": class_name,
            "class_id": payload.class_id,
            "kind": "object",
            "node": node_key,
            "path_id": payload.path_id,
            "status": "not_extracted",
        });
        match source.payload(&summary, payload) {
            Ok(Some(slice)) => {
                dispatch_extract_object(
                    &summary,
                    payload,
                    &slice,
                    &subdir_name,
                    &subdir,
                    state,
                    entry,
                )?;
            }
            Ok(None) => {
                entry["reason"] = json!("payload range lies outside the serialized file");
                state.entries.push(entry);
            }
            Err(reason) => {
                entry["reason"] = json!(format!("payload does not read: {reason}"));
                state.entries.push(entry);
            }
        }
    }
    Ok(())
}

/// Map an I/O failure on an extraction path to the typed
/// error the tools return (the house pattern for file
/// access failures, mirroring the census readers).
pub(crate) fn io_error(action: &str, path: &Path, error: std::io::Error) -> FathomError {
    FathomError::new(
        ErrorCode::TargetUnavailable,
        format!("cannot {action} {}: {error}", path.display()),
    )
}

/// Write one payload through the byte budget; Ok(None)
/// means the budget refused it (the caller records the
/// skip), Err is an I/O failure.
pub(crate) fn write_budgeted(
    state: &mut ExtractState,
    dir: &Path,
    file_name: &str,
    bytes: &[u8],
) -> Result<Option<String>, FathomError> {
    if state.written_bytes.saturating_add(bytes.len() as u64) > UNITY_EXTRACT_BYTES_MAX {
        return Ok(None);
    }
    let digest = write_extracted(dir, file_name, bytes)?;
    state.written_bytes += bytes.len() as u64;
    Ok(Some(digest))
}

/// Write one extracted payload atomically (temp file, then
/// rename) and return its sha256.
pub(crate) fn write_extracted(
    dir: &Path,
    file_name: &str,
    bytes: &[u8],
) -> Result<String, FathomError> {
    let temp = dir.join(format!(".tmp-{file_name}"));
    let destination = dir.join(file_name);
    std::fs::write(&temp, bytes).map_err(|error| io_error("write", &temp, error))?;
    std::fs::rename(&temp, &destination)
        .map_err(|error| io_error("rename", &destination, error))?;
    Ok(sha256_hex(bytes))
}

/// Read one i32 at `*position` in the file's endianness.
fn read_i32_at(bytes: &[u8], position: &mut usize, little: bool) -> Option<i32> {
    let raw = bytes.get(*position..position.checked_add(4)?)?;
    *position += 4;
    Some(if little {
        i32::from_le_bytes(raw.try_into().ok()?)
    } else {
        i32::from_be_bytes(raw.try_into().ok()?)
    })
}

/// Read one Unity serialized length-prefixed byte field
/// (i32 length, content, 4-byte alignment of the whole
/// field) at `*position`; None on any overrun or negative
/// length.
fn read_serialized_bytes<'a>(
    bytes: &'a [u8],
    position: &mut usize,
    little: bool,
) -> Option<&'a [u8]> {
    let field_start = *position;
    let length = read_i32_at(bytes, position, little)?;
    if length < 0 {
        return None;
    }
    let length = usize::try_from(length).ok()?;
    let content_start = field_start.checked_add(4)?;
    let content_end = content_start.checked_add(length)?;
    let content = bytes.get(content_start..content_end)?;
    let field_len = 4usize.checked_add(length)?;
    let aligned_len = field_len.checked_add(3)? / 4 * 4;
    *position = field_start.checked_add(aligned_len)?.min(bytes.len());
    Some(content)
}

/// Parse a TextAsset payload's name and script bytes
/// (m_Name then m_Script, both length-prefixed).
pub(crate) fn parse_text_asset(payload: &[u8], little: bool) -> Option<(String, &[u8])> {
    let mut position = 0usize;
    let name = read_serialized_bytes(payload, &mut position, little)?;
    let script = read_serialized_bytes(payload, &mut position, little)?;
    Some((String::from_utf8_lossy(name).into_owned(), script))
}

/// Parse a Texture2D payload's leading metadata (name,
/// width, height, complete image size, format, mip
/// count). Three serialized layouts exist, each verified
/// against shipped files and UnityPy's parse of them:
/// `modern` (Unity 2022-era: a forced-fallback format
/// and flag bytes precede the fields, a mips-stripped
/// count sits before the format), `unity6` (Unity 6000:
/// the fallback fields are gone, one flag word and the
/// mips-stripped count remain), and `legacy` (the fields
/// directly after the name). All three are tried under
/// strict validation — dimensions inside the texture
/// bound, a plausible format code, and a mip count the
/// dimensions can actually carry (a 0×0 record is
/// accepted only as the consistent empty texture a
/// runtime-generated font atlas serializes as) — and
/// the layout that matched is recorded; none matching
/// records the metadata as absent, never guessed. Pixel
/// decoding is out of scope: image-data placement needs
/// the type tree the readers SPEC keeps unexpanded, so
/// the raw payload is what extraction retains and the
/// manifest says so.
fn parse_texture_prefix(payload: &[u8], little: bool) -> Option<Value> {
    let mut position = 0usize;
    let name = read_serialized_bytes(payload, &mut position, little)?;
    let name = String::from_utf8_lossy(name).into_owned();
    // (prefix bytes after the name, mips-stripped count
    // present, layout tag)
    for (skip, stripped, layout) in [
        (8_usize, true, "modern"),
        (4, true, "unity6"),
        (0, false, "legacy"),
    ] {
        if let Some(meta) = texture_fields(payload, position, little, skip, stripped, layout, &name)
        {
            return Some(meta);
        }
    }
    None
}

/// Read the numeric Texture2D fields at `start` under
/// one layout and validate them (see parse_texture_prefix).
fn texture_fields(
    payload: &[u8],
    start: usize,
    little: bool,
    skip: usize,
    stripped: bool,
    layout: &str,
    name: &str,
) -> Option<Value> {
    let mut position = start.checked_add(skip)?;
    if position > payload.len() {
        return None;
    }
    let width = read_i32_at(payload, &mut position, little)?;
    let height = read_i32_at(payload, &mut position, little)?;
    let complete_image_size = read_i32_at(payload, &mut position, little)?;
    if stripped {
        let _mips_stripped = read_i32_at(payload, &mut position, little)?;
    }
    let format = read_i32_at(payload, &mut position, little)?;
    let mip_count = read_i32_at(payload, &mut position, little)?;
    if complete_image_size < 0 || !(0..=128).contains(&format) {
        return None;
    }
    // A texture with pixels records their size; only the
    // consistent empty texture (below) has size 0.
    if width > 0 && complete_image_size == 0 {
        return None;
    }
    let dims_ok = if width == 0 && height == 0 {
        complete_image_size == 0 && mip_count == 1
    } else {
        (1..=TEXTURE_DIMENSION_MAX).contains(&width)
            && (1..=TEXTURE_DIMENSION_MAX).contains(&height)
            && mip_count >= 1
            // A texture cannot carry more mip levels than
            // its largest dimension supports.
            && (mip_count as u32) <= 32 - (width.max(height) as u32).leading_zeros()
    };
    if !dims_ok {
        return None;
    }
    Some(json!({
        "complete_image_size": complete_image_size,
        "format": format,
        "format_name": texture_format_name(format),
        "height": height,
        "layout": layout,
        "mip_count": mip_count,
        "name": name,
        "width": width,
    }))
}

/// Names for the TextureFormat codes the estate's corpus
/// uses; anything else reports as `unknown_<code>` — the
/// numeric code is always recorded alongside.
fn texture_format_name(code: i32) -> String {
    let name = match code {
        1 => "Alpha8",
        2 => "ARGB4444",
        3 => "RGB24",
        4 => "RGBA32",
        5 => "ARGB32",
        7 => "RGB565",
        10 => "DXT1",
        12 => "DXT5",
        25 => "BC7",
        other => return format!("unknown_{other}"),
    };
    name.to_string()
}

/// Reduce a Unity object or node name to one safe
/// file-name component: ASCII alphanumerics and `.`/`-`/`_`
/// survive, everything else becomes `_`; capped at 128
/// chars; an empty or dot-only result falls back.
pub(crate) fn safe_file_name(name: &str, fallback: &str) -> String {
    let out: String = name
        .chars()
        .take(128)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() || out.chars().all(|c| c == '.') {
        return fallback.to_string();
    }
    out
}

/// Extract a TextAsset: the script bytes verbatim under
/// the asset's own name; an unparseable header falls back
/// to the raw object payload, recorded as such.
#[allow(clippy::too_many_arguments)]
fn extract_text_asset(
    summary: &SfSummary,
    payload: &SfPayload,
    slice: &[u8],
    subdir_name: &str,
    subdir: &Path,
    state: &mut ExtractState,
    mut entry: Value,
) -> Result<(), FathomError> {
    let (file_name, data, form, detected) = match parse_text_asset(slice, summary.little) {
        Some((name, script)) => {
            let detected = cubism_detection(&name, script);
            // HM-T4: the script bytes are written verbatim;
            // a payload that is not provably text (invalid
            // UTF-8, or a NUL byte) whose name carries no
            // extension is written under a `.bin` name, so
            // no downstream reader can mistake it for text.
            let provably_text = std::str::from_utf8(script).is_ok() && !script.contains(&0);
            let file_name = safe_file_name(&name, &format!("textasset_{}", payload.path_id));
            let file_name = if !provably_text && !file_name.contains('.') {
                format!("{file_name}.bin")
            } else {
                file_name
            };
            (file_name, script, "text_asset_script", detected)
        }
        None => (
            format!("textasset_{}.bin", payload.path_id),
            slice,
            "raw_object",
            None,
        ),
    };
    entry["detected"] = json!(detected);
    entry["payload_form"] = json!(form);
    entry["payload_verbatim"] = json!(true);
    match write_budgeted(state, subdir, &file_name, data)? {
        Some(digest) => {
            entry["bytes_written"] = json!(data.len());
            entry["file"] = json!(format!("{subdir_name}/{file_name}"));
            entry["sha256"] = json!(digest);
            entry["status"] = json!("extracted");
        }
        None => {
            entry["status"] = json!("skipped_budget");
        }
    }
    state.entries.push(entry);
    Ok(())
}

/// Extract a Texture2D: leading metadata in the manifest,
/// raw payload bytes on disk; pixel data is not decoded
/// (see `parse_texture_prefix`).
#[allow(clippy::too_many_arguments)]
fn extract_texture(
    summary: &SfSummary,
    payload: &SfPayload,
    slice: &[u8],
    subdir_name: &str,
    subdir: &Path,
    state: &mut ExtractState,
    mut entry: Value,
) -> Result<(), FathomError> {
    let metadata = parse_texture_prefix(slice, summary.little);
    let file_name = match metadata.as_ref().and_then(|meta| meta["name"].as_str()) {
        Some(name) => format!(
            "{}.tex2d.bin",
            safe_file_name(name, &format!("texture2d_{}", payload.path_id))
        ),
        None => format!("texture2d_{}.bin", payload.path_id),
    };
    entry["payload_form"] = json!("raw_object");
    entry["pixel_data"] =
        json!("not_decoded — image-data placement requires the type tree; raw payload retained");
    entry["texture"] = metadata.unwrap_or(Value::Null);
    match write_budgeted(state, subdir, &file_name, slice)? {
        Some(digest) => {
            entry["bytes_written"] = json!(slice.len());
            entry["file"] = json!(format!("{subdir_name}/{file_name}"));
            entry["sha256"] = json!(digest);
            entry["status"] = json!("extracted");
        }
        None => {
            entry["status"] = json!("skipped_budget");
        }
    }
    state.entries.push(entry);
    Ok(())
}

/// Extract a MonoBehaviour: raw payload bytes (typetree
/// expansion is out of scope), plus any embedded moc3
/// spans carved out as their own entries.
#[allow(clippy::too_many_arguments)]
fn extract_mono_behaviour(
    summary: &SfSummary,
    payload: &SfPayload,
    slice: &[u8],
    subdir_name: &str,
    subdir: &Path,
    state: &mut ExtractState,
    mut entry: Value,
) -> Result<(), FathomError> {
    let file_name = format!("monobehaviour_{}.bin", payload.path_id);
    entry["payload_form"] = json!("raw_object");
    entry["script_type_index"] = json!(payload.script_type_index);
    entry["type_hash"] = summary
        .types
        .get(usize::try_from(payload.type_index).unwrap_or(usize::MAX))
        .and_then(|row| row.get("type_hash").cloned())
        .unwrap_or(Value::Null);
    match write_budgeted(state, subdir, &file_name, slice)? {
        Some(digest) => {
            entry["bytes_written"] = json!(slice.len());
            entry["file"] = json!(format!("{subdir_name}/{file_name}"));
            entry["sha256"] = json!(digest);
            entry["status"] = json!("extracted");
        }
        None => {
            entry["status"] = json!("skipped_budget");
        }
    }
    let node_value = entry["node"].clone();
    state.entries.push(entry);
    for (index, (offset, length, source)) in carve_moc3_spans(slice, summary.little)
        .into_iter()
        .enumerate()
    {
        let carved = &slice[offset..offset + length];
        let carve_name = format!("monobehaviour_{}_carve{index}.moc3", payload.path_id);
        let mut carve_entry = json!({
            "bytes": length,
            "kind": "moc3_carve",
            "length_source": source,
            "moc3_version": carved.get(4).copied(),
            "node": node_value,
            "offset_in_payload": offset,
            "source_path_id": payload.path_id,
            "status": "not_extracted",
        });
        match write_budgeted(state, subdir, &carve_name, carved)? {
            Some(digest) => {
                carve_entry["bytes_written"] = json!(carved.len());
                carve_entry["file"] = json!(format!("{subdir_name}/{carve_name}"));
                carve_entry["sha256"] = json!(digest);
                carve_entry["status"] = json!("extracted");
            }
            None => {
                carve_entry["status"] = json!("skipped_budget");
            }
        }
        state.entries.push(carve_entry);
    }
    Ok(())
}

/// Decode a bundle's blocks-info block (the parallel of
/// the inline path in `inspect_unity_bundle`, kept separate
/// so the census path is untouched). LZMA-compressed
/// blocks info is decoded by the in-tree LZMA1 decoder.
fn load_blocks_info(
    reader: &mut RegionReader,
    header: &BundleHeader,
    file_len: u64,
) -> Result<(BlocksInfo, u64), FathomError> {
    let compression = header.flags & 0x3F;
    if !matches!(compression, 0..=3) {
        return Err(unsupported(format!(
            "blocks-info compression code {compression} is not implemented (supported: 0 none, 1 LZMA, 2 LZ4, 3 LZ4HC)"
        )));
    }
    if header.uncompressed_blocks_info_size as usize > UNITY_BLOCKS_INFO_BYTES_MAX {
        return Err(resource(format!(
            "blocks info declares {} uncompressed bytes, over UNITY_BLOCKS_INFO_BYTES_MAX ({UNITY_BLOCKS_INFO_BYTES_MAX})",
            header.uncompressed_blocks_info_size
        )));
    }
    let blocks_info_offset = if header.blocks_info_at_end {
        if file_len < u64::from(header.compressed_blocks_info_size) {
            return Err(truncated(
                "file is smaller than the blocks-info region at its end",
            ));
        }
        file_len - u64::from(header.compressed_blocks_info_size)
    } else {
        header.data_start
    };
    let stored_info = reader.read_range(
        blocks_info_offset,
        u64::from(header.compressed_blocks_info_size),
    )?;
    let info_bytes = match compression {
        0 => stored_info,
        1 => crate::lzma1::decode_unity_block(
            &stored_info,
            header.uncompressed_blocks_info_size as usize,
        )
        .map_err(|error| mismatch(format!("blocks info LZMA does not decode: {error}")))?,
        _ => {
            lz4_flex::block::decompress(&stored_info, header.uncompressed_blocks_info_size as usize)
                .map_err(|error| mismatch(format!("blocks info does not decompress: {error}")))?
        }
    };
    if info_bytes.len() != header.uncompressed_blocks_info_size as usize {
        return Err(mismatch(
            "blocks info decompressed size disagrees with the header declaration",
        ));
    }
    let info = parse_blocks_info(&info_bytes)?;
    let blocks_file_start = if header.blocks_info_at_end {
        header.data_start
    } else if header.blocks_need_padding {
        (blocks_info_offset + u64::from(header.compressed_blocks_info_size)).div_ceil(16) * 16
    } else {
        blocks_info_offset + u64::from(header.compressed_blocks_info_size)
    };
    Ok((info, blocks_file_start))
}

/// Header and node-directory census of a UnityFS bundle
/// embedded in a wrapper (the MPSC1 rung, `mpab`). `read`
/// returns `count` bytes at an offset relative to the
/// bundle start; `bundle_len` is the bytes the wrapper
/// holds for the bundle. Data blocks are never decoded.
/// Node extents that are negative, overrun the
/// uncompressed data, or overlap are reported as
/// anomalies, never trusted for reads.
pub(crate) fn unityfs_directory(
    read: &mut dyn FnMut(u64, u64) -> Result<Vec<u8>, FathomError>,
    bundle_len: u64,
) -> Result<Value, FathomError> {
    let prefix = read(0, bundle_len.min(HEADER_PREFIX_BYTES))?;
    let header = parse_bundle_header(&prefix)?;
    let compression = header.flags & 0x3F;
    let mut record = json!({
        "blocks_info_compression": compression_name(compression),
        "bundle_size_declared": header.bundle_size,
        "bundle_size_matches": header.bundle_size >= 0 && header.bundle_size as u64 == bundle_len,
        "flags": header.flags,
        "format_version": header.format_version,
        "unity_revision": header.unity_revision,
        "unity_version": header.unity_version,
    });
    if !matches!(compression, 0..=3) {
        return Err(unsupported(format!(
            "blocks-info compression code {compression} is not implemented"
        )));
    }
    if header.uncompressed_blocks_info_size as usize > UNITY_BLOCKS_INFO_BYTES_MAX {
        return Err(resource(format!(
            "blocks info declares {} uncompressed bytes, over UNITY_BLOCKS_INFO_BYTES_MAX ({UNITY_BLOCKS_INFO_BYTES_MAX})",
            header.uncompressed_blocks_info_size
        )));
    }
    let stored_len = u64::from(header.compressed_blocks_info_size);
    let info_offset = if header.blocks_info_at_end {
        bundle_len
            .checked_sub(stored_len)
            .ok_or_else(|| truncated("embedded bundle is smaller than its blocks-info region"))?
    } else {
        header.data_start
    };
    if info_offset
        .checked_add(stored_len)
        .is_none_or(|end| end > bundle_len)
    {
        return Err(truncated("blocks-info region overruns the embedded bundle"));
    }
    let stored = read(info_offset, stored_len)?;
    let info_bytes = match compression {
        0 => stored,
        1 => {
            crate::lzma1::decode_unity_block(&stored, header.uncompressed_blocks_info_size as usize)
                .map_err(|error| mismatch(format!("blocks info LZMA does not decode: {error}")))?
        }
        _ => lz4_flex::block::decompress(&stored, header.uncompressed_blocks_info_size as usize)
            .map_err(|error| mismatch(format!("blocks info does not decompress: {error}")))?,
    };
    if info_bytes.len() != header.uncompressed_blocks_info_size as usize {
        return Err(mismatch(
            "blocks info decompressed size disagrees with the header declaration",
        ));
    }
    let info = parse_blocks_info(&info_bytes)?;
    let blocks_start = if header.blocks_info_at_end {
        header.data_start
    } else if header.blocks_need_padding {
        (info_offset + stored_len).div_ceil(16) * 16
    } else {
        info_offset + stored_len
    };
    let mut block_compression: BTreeMap<String, u64> = BTreeMap::new();
    let mut compressed_total: u64 = 0;
    let mut uncompressed_total: u64 = 0;
    for block in &info.blocks {
        *block_compression
            .entry(compression_name(block.compression))
            .or_default() += 1;
        compressed_total += u64::from(block.compressed_size);
        uncompressed_total += u64::from(block.uncompressed_size);
    }
    let data_end = blocks_start + compressed_total;
    let expected_end = if header.blocks_info_at_end {
        info_offset
    } else {
        bundle_len
    };
    let mut anomalies: Vec<Value> = Vec::new();
    let mut extents: Vec<(i64, i64, &str)> = Vec::with_capacity(info.nodes.len());
    for node in &info.nodes {
        let end = node.offset.checked_add(node.size);
        if node.offset < 0 || node.size < 0 || end.is_none() {
            anomalies.push(json!({"kind": "negative_extent", "path": node.path}));
        } else if end.is_some_and(|end| end as u64 > uncompressed_total) {
            anomalies.push(json!({"kind": "beyond_data", "path": node.path}));
        } else {
            extents.push((node.offset, node.size, node.path.as_str()));
        }
    }
    extents.sort_unstable();
    for pair in extents.windows(2) {
        if pair[0].0 + pair[0].1 > pair[1].0 {
            anomalies.push(json!({"kind": "overlap", "path": pair[1].2, "with": pair[0].2}));
        }
    }
    record["anomalies"] = json!(anomalies);
    record["block_compression"] = json!(block_compression);
    record["blocks"] = json!(info.blocks.len());
    record["blocks_compressed_bytes"] = json!(compressed_total);
    record["blocks_data_end"] = json!(data_end);
    record["blocks_data_end_matches"] = json!(data_end == expected_end);
    record["blocks_info_decoded"] = json!(true);
    record["blocks_uncompressed_bytes"] = json!(uncompressed_total);
    record["data_hash"] = json!(info.data_hash);
    record["nodes"] = json!(
        info.nodes
            .iter()
            .map(|node| json!({
                "directory": node.flags & 1 != 0,
                "flags": node.flags,
                "offset": node.offset,
                "path": node.path,
                "serialized": node.flags & 4 != 0,
                "size": node.size,
            }))
            .collect::<Vec<_>>()
    );
    Ok(record)
}

/// Extract from a UnityFS bundle target: serialized nodes
/// go through `extract_serialized`, plain nodes are written
/// verbatim, directory nodes are recorded as skipped.
fn extract_from_bundle(
    reader: &mut RegionReader,
    header: &BundleHeader,
    file_len: u64,
    out_dir: &Path,
    state: &mut ExtractState,
    facts: &mut Value,
) -> Result<(), FathomError> {
    facts["container"] = json!("unityfs");
    facts["format_version"] = json!(header.format_version);
    facts["unity_version"] = json!(header.unity_version);
    let (info, blocks_file_start) = load_blocks_info(reader, header, file_len)?;
    facts["blocks_info_decoded"] = json!(true);
    facts["block_count"] = json!(info.blocks.len());
    facts["node_count"] = json!(info.nodes.len());
    if info.nodes.len() > UNITY_NODES_MAX {
        return Err(resource(format!(
            "bundle declares {} nodes, over UNITY_NODES_MAX ({UNITY_NODES_MAX})",
            info.nodes.len()
        )));
    }
    for node in &info.nodes {
        if node.flags & 1 != 0 {
            continue; // directory node: no payload
        }
        let node_data = match node_bytes(reader, blocks_file_start, &info, node) {
            Ok(data) => data,
            Err(message) => {
                state.entries.push(json!({
                    "kind": "node",
                    "node": node.path,
                    "reason": message,
                    "status": "not_extracted",
                }));
                continue;
            }
        };
        if node.flags & 4 != 0 {
            if let Err(error) = extract_serialized(&node.path, &node_data, out_dir, state) {
                state
                    .notes
                    .push(format!("{}: {}", node.path, error.message));
            }
        } else {
            let file_name = safe_file_name(&node.path, "node");
            let mut entry = json!({
                "bytes": node_data.len(),
                "kind": "node_file",
                "node": node.path,
                "status": "not_extracted",
            });
            match write_budgeted(state, out_dir, &file_name, &node_data)? {
                Some(digest) => {
                    entry["bytes_written"] = json!(node_data.len());
                    entry["file"] = json!(file_name);
                    entry["sha256"] = json!(digest);
                    entry["status"] = json!("extracted");
                }
                None => {
                    entry["status"] = json!("skipped_budget");
                }
            }
            state.entries.push(entry);
        }
    }
    Ok(())
}

/// Extract payloads from a UnityFS bundle or a standalone
/// SerializedFile into a caller-named output directory,
/// with a manifest (game-extract lane). TextAsset script
/// bytes verbatim, Texture2D metadata + raw payload
/// (pixels not decoded), MonoBehaviour raw payload plus
/// carved moc3 spans.
#[allow(clippy::too_many_lines)]
pub fn extract_unity_bundle(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let out_dir = paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let subject = subject_for_file_with_bound(&path, UNITY_BUNDLE_TARGET_BYTES_MAX)?;
    let subject_sha256 = subject.sha256.clone();
    let file_len = subject.size_bytes;
    let file = File::open(&path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot open target: {error}"),
        )
    })?;
    let mut reader = RegionReader {
        file,
        len: file_len,
    };
    let prefix = reader.read_range(0, file_len.min(HEADER_PREFIX_BYTES))?;
    let mut state = ExtractState {
        entries: Vec::new(),
        notes: Vec::new(),
        written_bytes: 0,
    };
    let mut facts = json!({ "target": path.display().to_string() });
    if prefix.starts_with(b"UnityFS\0") {
        let header = parse_bundle_header(&prefix)?;
        extract_from_bundle(
            &mut reader,
            &header,
            file_len,
            &out_dir,
            &mut state,
            &mut facts,
        )?;
    } else {
        // The standalone leg rides the streaming file
        // source (cap-cure lane, 2026-12-07): the summary
        // comes from the metadata prefix and payloads are
        // read as ranges, replacing the historical
        // whole-file read and its ARCHIVE_TARGET_BYTES_MAX
        // refusal. Small files materialise inside the
        // source under UNITY_NODE_BYTES_MAX, so their
        // extraction is byte-identical to the whole-file
        // walk this replaces.
        drop(reader);
        let source = SfSource::LooseFile(Rc::new(LooseFileSource::open(&path).map_err(mismatch)?));
        facts["container"] = json!("serialized_file");
        extract_serialized_source("standalone", &source, &out_dir, &mut state)?;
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
    let carves = state
        .entries
        .iter()
        .filter(|entry| entry["kind"] == "moc3_carve")
        .count();
    let totals = json!({
        "bytes_written": state.written_bytes,
        "carves": carves,
        "entries": state.entries.len(),
        "extracted": extracted,
        "skipped_budget": skipped_budget,
    });
    let manifest = json!({
        "container": facts["container"].clone(),
        "entries": state.entries,
        "notes": state.notes,
        "target": path.display().to_string(),
        "target_sha256": subject_sha256,
        "tool": "extract_unity_bundle",
        "totals": totals,
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| mismatch(format!("extraction manifest does not serialise: {error}")))?;
    write_extracted(&out_dir, "manifest.json", &manifest_bytes)?;
    facts["entries"] = json!(state.entries.len());
    facts["extracted"] = json!(extracted);
    facts["manifest_path"] = json!(out_dir.join("manifest.json").display().to_string());
    facts["output_dir"] = json!(out_dir.display().to_string());
    facts["totals"] = totals;
    let mut evidence = Evidence::new("extract_unity_bundle", "unity");
    evidence.subject = Some(subject);
    evidence.add_finding(Finding::new("unity_extract", Confidence::Observed, facts));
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
    match proof::retain_export(config, &subject_sha256, "unity_extract", &manifest) {
        Ok(digest) => {
            evidence.add_finding(Finding::new(
                "unity_extract_export",
                Confidence::Observed,
                json!({ "export_digest": digest }),
            ));
        }
        Err(error) => {
            evidence.add_unknown(
                "retention",
                format!("extraction manifest retention failed: {}", error.message),
            );
        }
    }
    Ok(evidence.to_value())
}

// ---------------------------------------------------------------------
// SerializedFile media-object census + extraction
// (harvest commission ③, 2026-12-05)
// ---------------------------------------------------------------------
//
// The MonoBehaviour census counts media objects by class
// but never opens their payloads: every Unity title's
// AudioClips, AnimationClips, and Texture2Ds close
// NOT-EXTRACTED behind that wall. This rung parses the
// three payload layouts directly (typetree-independent,
// like the MonoBehaviour header reader): AudioClip format
// facts + its streamed-resource locator, AnimationClip
// curve inventories + the muscle clip's timing/dense
// facts, and Texture2D dimensions/format + its stream
// locator (the prefix reader `extract_unity_bundle`
// already validates, plus a full-layout tail walk for the
// stream data). Layouts are the published serialized
// forms, verified field-by-field against the UnityPy
// 1.25.2 type database for Unity 2019.4 / 2020.3 /
// 2022.3 / 6000.0 and against real corpus payloads.
// A payload that does not consume its declared byte size
// exactly under a layout is recorded `header_only` /
// unparsed with the reason — never guessed.

const CLASS_ANIMATION_CLIP: i64 = 74;
const CLASS_SHADER: i64 = 48;
const CLASS_AUDIO_CLIP: i64 = 83;
const CLASS_SPRITE: i64 = 213;
const CLASS_VIDEO_CLIP: i64 = 329;

/// Per-array element bound inside one AnimationClip: a
/// curve array past this is a parse refusal, not a walk.
const MEDIA_CURVE_ELEMENTS_MAX: i32 = 100_000;
/// Keyframes in one AnimationCurve past this bound refuse
/// the clip's full parse (the header census stands).
const MEDIA_KEYFRAMES_MAX: i32 = 1_000_000;

/// A bounded cursor over one object payload. Every read
/// returns None on overrun; `align` aligns the position
/// to 4 bytes from the payload start (Unity's serialized
/// alignment for strings, byte arrays, and bool runs).
pub(crate) struct MediaCursor<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) little: bool,
    pub(crate) position: usize,
}

impl<'a> MediaCursor<'a> {
    pub(crate) fn new(bytes: &'a [u8], little: bool) -> Self {
        MediaCursor {
            bytes,
            little,
            position: 0,
        }
    }

    pub(crate) fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.position.checked_add(count)?;
        let slice = self.bytes.get(self.position..end)?;
        self.position = end;
        Some(slice)
    }

    pub(crate) fn align(&mut self) {
        self.position = self.position.div_ceil(4) * 4;
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    pub(crate) fn boolean(&mut self) -> Option<bool> {
        Some(self.u8()? != 0)
    }

    pub(crate) fn u16(&mut self) -> Option<u16> {
        let raw = self.take(2)?;
        Some(if self.little {
            u16::from_le_bytes(raw.try_into().ok()?)
        } else {
            u16::from_be_bytes(raw.try_into().ok()?)
        })
    }

    pub(crate) fn i32(&mut self) -> Option<i32> {
        let raw = self.take(4)?;
        Some(if self.little {
            i32::from_le_bytes(raw.try_into().ok()?)
        } else {
            i32::from_be_bytes(raw.try_into().ok()?)
        })
    }

    pub(crate) fn u32(&mut self) -> Option<u32> {
        Some(self.i32()? as u32)
    }

    pub(crate) fn u64(&mut self) -> Option<u64> {
        let raw = self.take(8)?;
        Some(if self.little {
            u64::from_le_bytes(raw.try_into().ok()?)
        } else {
            u64::from_be_bytes(raw.try_into().ok()?)
        })
    }

    pub(crate) fn i64(&mut self) -> Option<i64> {
        let raw = self.take(8)?;
        Some(if self.little {
            i64::from_le_bytes(raw.try_into().ok()?)
        } else {
            i64::from_be_bytes(raw.try_into().ok()?)
        })
    }

    pub(crate) fn f32(&mut self) -> Option<f32> {
        Some(f32::from_bits(self.u32()?))
    }

    pub(crate) fn f64(&mut self) -> Option<f64> {
        Some(f64::from_bits(self.u64()?))
    }

    /// One Unity serialized string (i32 length, bytes,
    /// 4-byte alignment of the whole field).
    pub(crate) fn string(&mut self) -> Option<String> {
        let bytes = self.byte_array()?;
        Some(String::from_utf8_lossy(bytes).into_owned())
    }

    /// One Unity serialized byte array (i32 length,
    /// bytes, 4-byte alignment of the whole field).
    pub(crate) fn byte_array(&mut self) -> Option<&'a [u8]> {
        // Unity aligns the stream before an array/string
        // field and again after it (verified on a real
        // AudioClip payload: three pad bytes precede the
        // resource source string at offset 45 -> 48, and
        // the 96-byte payload closes exactly).
        self.align();
        let length = self.i32()?;
        if length < 0 {
            return None;
        }
        let length = usize::try_from(length).ok()?;
        let content = self.take(length)?;
        self.align();
        Some(content)
    }

    /// A bounded element count: negative or over the
    /// caller's bound refuses the parse.
    pub(crate) fn count(&mut self, bound: i32) -> Option<usize> {
        let count = self.i32()?;
        if !(0..=bound).contains(&count) {
            return None;
        }
        usize::try_from(count).ok()
    }

    /// A count for a skip-only array of `elem_size`-byte
    /// elements, bounded structurally: the declared
    /// elements must fit in the bytes that remain. (A
    /// flat element cap refuses real streamed clips —
    /// a 271 s clip in the corpus carries over a million
    /// streamed data words.)
    pub(crate) fn count_sized(&mut self, elem_size: usize) -> Option<usize> {
        let count = self.i32()?;
        if count < 0 {
            return None;
        }
        let count = usize::try_from(count).ok()?;
        if count.checked_mul(elem_size)? > self.bytes.len() - self.position {
            return None;
        }
        Some(count)
    }

    /// Skip `count` f32 values.
    pub(crate) fn skip_f32s(&mut self, count: usize) -> Option<()> {
        self.take(count.checked_mul(4)?)?;
        Some(())
    }

    pub(crate) fn at_end(&self) -> bool {
        self.position == self.bytes.len()
    }
}

/// Names for the AudioCompressionFormat codes; anything
/// else reports as `unknown_<code>` with the code kept.
fn audio_compression_name(code: i32) -> String {
    let name = match code {
        0 => "PCM",
        1 => "Vorbis",
        2 => "ADPCM",
        3 => "MP3",
        4 => "VAG",
        5 => "HEVAG",
        6 => "XMA",
        7 => "AAC",
        8 => "GCADPCM",
        9 => "ATRAC9",
        other => return format!("unknown_{other}"),
    };
    name.to_string()
}

/// Parse an AudioClip payload: name, load type, channel /
/// frequency / bit-depth / length facts, the tracker /
/// preload flags, the streamed resource locator
/// (source path, offset, size), and the compression
/// format. The layout is stable from Unity 2019.4
/// through 6000.0 (verified against the type database);
/// the parse must consume the payload exactly.
fn parse_audio_clip(payload: &[u8], little: bool) -> Option<Value> {
    let mut cursor = MediaCursor::new(payload, little);
    let name = cursor.string()?;
    let load_type = cursor.i32()?;
    let channels = cursor.i32()?;
    let frequency = cursor.i32()?;
    let bits_per_sample = cursor.i32()?;
    let length_seconds = cursor.f32()?;
    let is_tracker_format = cursor.boolean()?;
    let _ambisonic = cursor.boolean()?;
    let subsound_index = cursor.i32()?;
    let preload_audio_data = cursor.boolean()?;
    let load_in_background = cursor.boolean()?;
    let legacy_3d = cursor.boolean()?;
    cursor.align();
    let source = cursor.string()?;
    let offset = cursor.u64()?;
    let size = cursor.u64()?;
    let compression_format = cursor.i32()?;
    if !cursor.at_end() {
        return None;
    }
    if !(1..=8).contains(&channels)
        || !(1_000..=384_000).contains(&frequency)
        || !length_seconds.is_finite()
        || length_seconds < 0.0
    {
        return None;
    }
    Some(json!({
        "bits_per_sample": bits_per_sample,
        "channels": channels,
        "compression_format": compression_format,
        "compression_format_name": audio_compression_name(compression_format),
        "frequency": frequency,
        "is_tracker_format": is_tracker_format,
        "legacy_3d": legacy_3d,
        "length_seconds": length_seconds,
        "load_in_background": load_in_background,
        "load_type": load_type,
        "name": name,
        "preload_audio_data": preload_audio_data,
        "stream": {
            "offset": offset,
            "size": size,
            "source": source,
        },
        "subsound_index": subsound_index,
    }))
}

/// Parse a VideoClip payload (class 329): name, original
/// path, proxy and coded dimensions, pixel aspect ratio,
/// frame rate and count, the audio channel / sample-rate
/// / language vectors, the shader reference count, the
/// streamed resource locator, and the split-alpha / sRGB
/// flags. The layout is the modern one (Unity 2019+
/// through 6000.x), derived field-by-field from real
/// corpus payloads in the BunnyHero title and checked
/// against the UnityPy type database; the parse must
/// consume the payload exactly and the header facts must
/// be plausible, or the payload is unparsed — the older
/// pre-2019 layout is not guessed at.
fn parse_video_clip(payload: &[u8], little: bool) -> Option<Value> {
    let mut cursor = MediaCursor::new(payload, little);
    let name = cursor.string()?;
    let original_path = cursor.string()?;
    let proxy_width = cursor.u32()?;
    let proxy_height = cursor.u32()?;
    let width = cursor.u32()?;
    let height = cursor.u32()?;
    let par_num = cursor.u32()?;
    let par_den = cursor.u32()?;
    let frame_rate = cursor.f64()?;
    let frame_count = cursor.u64()?;
    let format = cursor.i32()?;
    cursor.align();
    let channel_count = cursor.count(64)?;
    let mut audio_channels = Vec::with_capacity(channel_count);
    for _ in 0..channel_count {
        audio_channels.push(cursor.u16()?);
    }
    cursor.align();
    let rate_count = cursor.count(64)?;
    let mut audio_rates = Vec::with_capacity(rate_count);
    for _ in 0..rate_count {
        audio_rates.push(cursor.u32()?);
    }
    cursor.align();
    let language_count = cursor.count(64)?;
    let mut audio_languages = Vec::with_capacity(language_count);
    for _ in 0..language_count {
        audio_languages.push(cursor.string()?);
    }
    cursor.align();
    let shader_count = cursor.count(1024)?;
    for _ in 0..shader_count {
        cursor.i32()?;
        cursor.i64()?;
    }
    let source = cursor.string()?;
    let offset = cursor.u64()?;
    let size = cursor.u64()?;
    let has_split_alpha = cursor.boolean()?;
    let srgb = cursor.boolean()?;
    if !cursor.at_end() {
        return None;
    }
    if !(1..=16_384).contains(&width)
        || !(1..=16_384).contains(&height)
        || par_den == 0
        || !frame_rate.is_finite()
        || frame_rate <= 0.0
        || frame_rate > 1000.0
    {
        return None;
    }
    Some(json!({
        "audio_channel_count": audio_channels,
        "audio_language": audio_languages,
        "audio_sample_rate": audio_rates,
        "duration_seconds": frame_count as f64 / frame_rate,
        "format": format,
        "frame_count": frame_count,
        "frame_rate": frame_rate,
        "has_split_alpha": has_split_alpha,
        "height": height,
        "name": name,
        "original_path": original_path,
        "pixel_aspect_ratio": {"den": par_den, "num": par_num},
        "proxy_height": proxy_height,
        "proxy_width": proxy_width,
        "srgb": srgb,
        "stream": {
            "offset": offset,
            "size": size,
            "source": source,
        },
        "video_shader_count": shader_count,
        "width": width,
    }))
}

/// One AnimationCurve's keyframes for a value of `n`
/// float components (1 float, 3 Vector3, 4 Quaternion):
/// time, value, in/out slopes, weighted mode, in/out
/// weights — the serialized Keyframe form since
/// Unity 2018 (no tangentMode is serialized).
/// Returns the keyframe rows (empty when `keep` is
/// false) and the last keyframe time.
fn parse_animation_curve(
    cursor: &mut MediaCursor,
    components: usize,
    keep: bool,
) -> Option<(Vec<Value>, f32, usize)> {
    let count = cursor.count(MEDIA_KEYFRAMES_MAX)?;
    let mut rows = Vec::new();
    let mut last_time = 0.0_f32;
    for _ in 0..count {
        let time = cursor.f32()?;
        if !time.is_finite() {
            return None;
        }
        last_time = last_time.max(time);
        let read_vec = |cursor: &mut MediaCursor| -> Option<Vec<f32>> {
            let mut values = Vec::with_capacity(components);
            for _ in 0..components {
                values.push(cursor.f32()?);
            }
            Some(values)
        };
        let value = read_vec(cursor)?;
        let in_slope = read_vec(cursor)?;
        let out_slope = read_vec(cursor)?;
        let weighted_mode = cursor.i32()?;
        let in_weight = read_vec(cursor)?;
        let out_weight = read_vec(cursor)?;
        if keep {
            rows.push(json!({
                "in_slope": in_slope,
                "in_weight": in_weight,
                "out_slope": out_slope,
                "out_weight": out_weight,
                "time": time,
                "value": value,
                "weighted_mode": weighted_mode,
            }));
        }
    }
    let _pre_infinity = cursor.i32()?;
    let _post_infinity = cursor.i32()?;
    let _rotation_order = cursor.i32()?;
    Some((rows, last_time, count))
}

/// One PackedBitVector (compressed-curve payload):
/// item count, data byte array, bit size. The float
/// variant carries range + start before the data.
fn parse_packed_bit_vector(cursor: &mut MediaCursor, float_variant: bool) -> Option<u32> {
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

/// The packed clip data the payload rung retains from
/// one muscle clip (payload rung): the streamed word
/// stream verbatim, the dense sample array in full,
/// and the constant values. Retained only on the
/// extraction path (`keep_samples`); bounded by the
/// payload's own size.
pub(crate) struct MuscleClipRaw {
    pub(crate) streamed_words: Vec<u32>,
    pub(crate) streamed_curve_count: u16,
    pub(crate) discrete_curve_count: u16,
    pub(crate) dense_frame_count: i32,
    pub(crate) dense_curve_count: u32,
    pub(crate) dense_sample_rate: f32,
    pub(crate) dense_begin_time: f32,
    pub(crate) dense_samples: Vec<f32>,
    pub(crate) constant_values: Vec<f32>,
}

/// The fork (miHoYo) ClipMuscleConstant signature word,
/// 12 bytes into the fork header (after the three
/// clip-varying words A, B, C).
const FORK_MAGIC: u32 = 0xac11_ac11;
/// The fork kind word, after the magic.
const FORK_KIND: u32 = 0x0c00_0008;
/// Bytes between the fork binding constant and the
/// declared muscle end (proven on the Monster_Palicus
/// family, 4/4 samples; population constancy is the
/// rung-2 census's question, answered by tail
/// validation: a clip whose constant does not sit here
/// fails the parse rather than parsing loosely).
const FORK_BINDINGS_BACKSET: usize = 424;
/// The fork data header's lane field carries the
/// binding lane total plus this bias (831 = 814 + 17 on
/// the proven family; the +17 recurs as the sub-stream
/// index step and the sub-stream-3 pair stride — one
/// constant, three roles, mechanism unproven).
const FORK_LANE_FIELD_BIAS: u32 = 17;
/// Sub-stream 1's head: a 22-word header plus seven
/// 20-byte records precede its payload, so sub-stream 2
/// cannot begin before section byte 228.
const FORK_SUBSTREAM1_HEAD_BYTES: usize = 228;

/// Read the u32 `ahead` bytes past the cursor without
/// moving it.
fn peek_u32(cursor: &MediaCursor, ahead: usize) -> Option<u32> {
    let start = cursor.position.checked_add(ahead)?;
    let raw = cursor.bytes.get(start..start.checked_add(4)?)?;
    Some(if cursor.little {
        u32::from_le_bytes(raw.try_into().ok()?)
    } else {
        u32::from_be_bytes(raw.try_into().ok()?)
    })
}

/// The fork section's structural facts, walked by extent.
struct ForkFacts {
    a: usize,
    b: usize,
    c: u32,
    const_word: u32,
    frames: u32,
    lane_field: u32,
    rate: f32,
    section_len: usize,
    ss2_match: bool,
}

/// Walk the fork section: the 24-byte fork header, the
/// 12-byte data header, and the three sub-streams by
/// their declared extents (sub-stream 1 to word B,
/// sub-stream 2 to word A, sub-stream 3 to the section
/// end). The sub-streams' key data is entropy-coded and
/// is NOT decoded here; the walk accounts every byte by
/// extent and leaves the cursor on the binding constant
/// (declared muscle end minus FORK_BINDINGS_BACKSET).
/// Returns None on any structural surprise.
fn fork_section(cursor: &mut MediaCursor, declared_end: usize) -> Option<ForkFacts> {
    let a = cursor.u32()?;
    let b = cursor.u32()?;
    let c = cursor.u32()?;
    if cursor.u32()? != FORK_MAGIC {
        return None;
    }
    if cursor.u32()? != FORK_KIND {
        return None;
    }
    let const_word = cursor.u32()?;
    let frames = cursor.u32()?;
    let rate = cursor.f32()?;
    let lane_field = cursor.u32()?;
    if frames == 0 || frames > 10_000_000 {
        return None;
    }
    if !rate.is_finite() || rate <= 0.0 || rate > 1000.0 {
        return None;
    }
    if lane_field < FORK_LANE_FIELD_BIAS {
        return None;
    }
    let section_start = cursor.position;
    let section_end = declared_end.checked_sub(FORK_BINDINGS_BACKSET)?;
    if section_end <= section_start || section_end > cursor.bytes.len() {
        return None;
    }
    let section_len = section_end - section_start;
    let a = usize::try_from(a).ok()?;
    let b = usize::try_from(b).ok()?;
    if b < FORK_SUBSTREAM1_HEAD_BYTES || b > a || a > section_len {
        return None;
    }
    // Sub-stream 2's header independently carries the
    // frame count and the sample rate; its declared
    // offset is proven only to within a few bytes, so
    // the check scans a small window and reports,
    // never gates.
    let word = |off: usize| -> Option<u32> {
        let raw = cursor.bytes.get(off..off.checked_add(4)?)?;
        Some(if cursor.little {
            u32::from_le_bytes(raw.try_into().ok()?)
        } else {
            u32::from_be_bytes(raw.try_into().ok()?)
        })
    };
    let ss2_match = (-8_i64..=8).any(|delta| {
        let at = section_start as i64 + b as i64 + delta;
        at >= 0
            && word(at as usize) == Some(frames)
            && word(at as usize + 4) == Some(rate.to_bits())
    });
    cursor.position = section_end;
    Some(ForkFacts {
        a,
        b,
        c,
        const_word,
        frames,
        lane_field,
        rate,
        section_len,
        ss2_match,
    })
}

/// Parse the muscle clip (ClipMuscleConstant) far
/// enough to report its timing and dense/stream/constant
/// clip facts; the pose arrays are walked by size, not
/// retained. Returns None on any structural surprise.
/// On the extraction path the packed data is also
/// retained (see `MuscleClipRaw`). The fork layout (see
/// `fork_section`) is detected after the retained
/// sub-headers and replaces the settings tail.
fn parse_muscle_clip(
    cursor: &mut MediaCursor,
    keep_samples: bool,
    declared_end: Option<usize>,
) -> Option<(Value, Option<MuscleClipRaw>)> {
    // HumanPose (m_DeltaPose).
    parse_xform(cursor)?;
    cursor.skip_f32s(3)?; // m_LookAtPosition
    cursor.skip_f32s(4)?; // m_LookAtWeight
    let goals = cursor.count_sized(64)?;
    for _ in 0..goals {
        parse_xform(cursor)?; // HumanGoal m_X
        cursor.skip_f32s(2)?; // m_WeightT, m_WeightR
        cursor.skip_f32s(3)?; // m_HintT
        cursor.skip_f32s(1)?; // m_HintWeightT
    }
    for _ in 0..2 {
        // HandPose (left, right).
        parse_xform(cursor)?; // m_GrabX
        let dof = cursor.count_sized(4)?;
        cursor.skip_f32s(dof)?;
        cursor.skip_f32s(4)?; // m_Override, m_CloseOpen, m_InOut, m_Grab
    }
    let dof = cursor.count_sized(4)?;
    cursor.skip_f32s(dof)?;
    let tdof = cursor.count_sized(12)?;
    cursor.skip_f32s(tdof.checked_mul(3)?)?;
    // m_StartX, m_StopX, m_LeftFootStartX, m_RightFootStartX.
    for _ in 0..4 {
        parse_xform(cursor)?;
    }
    cursor.skip_f32s(3)?; // m_AverageSpeed
    // m_Clip: StreamedClip + DenseClip + ConstantClip.
    let streamed_word_count = cursor.count_sized(4)?;
    let streamed_words: Vec<u32> = if keep_samples {
        let mut words = Vec::with_capacity(streamed_word_count);
        for _ in 0..streamed_word_count {
            words.push(cursor.u32()?);
        }
        words
    } else {
        cursor.skip_f32s(streamed_word_count)?;
        Vec::new()
    };
    let streamed_curve_count = cursor.u16()?;
    let discrete_curve_count = cursor.u16()?;
    let dense_frame_count = cursor.i32()?;
    let dense_curve_count = cursor.u32()?;
    let dense_sample_rate = cursor.f32()?;
    let dense_begin_time = cursor.f32()?;
    let dense_samples = cursor.count_sized(4)?;
    // The dense sample array IS the clip's motion data:
    // on the extraction path it is retained in full for
    // the payload rung (bounded by the payload itself);
    // the JSON document keeps its size cap (larger
    // arrays stay census-only facts there, and the raw
    // payload file carries the bytes).
    let dense_values: Vec<f32> = if keep_samples {
        let mut values = Vec::with_capacity(dense_samples);
        for _ in 0..dense_samples {
            values.push(cursor.f32()?);
        }
        values
    } else {
        cursor.skip_f32s(dense_samples)?;
        Vec::new()
    };
    let dense_sample_values: Vec<f32> = if dense_values.len() <= 200_000 {
        dense_values.clone()
    } else {
        Vec::new()
    };
    let constant_word_count = cursor.count_sized(4)?;
    let constant_values: Vec<f32> = if keep_samples {
        let mut values = Vec::with_capacity(constant_word_count);
        for _ in 0..constant_word_count {
            values.push(cursor.f32()?);
        }
        values
    } else {
        cursor.skip_f32s(constant_word_count)?;
        Vec::new()
    };
    let tail_start = cursor.position;
    // Fork layout: the fork magic sits 12 bytes into the
    // would-be settings tail. A miss falls through to
    // the estate tail untouched; a hit commits — any
    // later structural surprise fails the parse.
    if let Some(end) = declared_end
        && peek_u32(cursor, 12) == Some(FORK_MAGIC)
    {
        let facts = fork_section(cursor, end)?;
        let duration = f64::from(facts.frames) / f64::from(facts.rate);
        return Some((
            json!({
                "constant_data_words": constant_word_count,
                "dense_clip": {
                    "begin_time": dense_begin_time,
                    "curve_count": dense_curve_count,
                    "frame_count": dense_frame_count,
                    "sample_array_len": dense_samples,
                    "sample_rate": dense_sample_rate,
                },
                "fork": {
                    "const_word": facts.const_word,
                    "data_section_bytes": facts.section_len,
                    "frames": facts.frames,
                    "lane_field": facts.lane_field,
                    "lanes": facts.lane_field - FORK_LANE_FIELD_BIAS,
                    "offset_a": facts.a,
                    "offset_b": facts.b,
                    "sample_rate": facts.rate,
                    "substream2_header_match": facts.ss2_match,
                    "substream_bytes": [
                        facts.b,
                        facts.a - facts.b,
                        facts.section_len - facts.a,
                    ],
                    "word_c": facts.c,
                },
                "start_time": 0.0,
                "stop_time": duration,
                "streamed_clip": {
                    "curve_count": streamed_curve_count,
                    "data_words": streamed_word_count,
                },
            }),
            None,
        ));
    }
    let (start_time, stop_time, s16_index_variant) = match muscle_settings_tail(cursor, false) {
        Some(pair) => (pair.0, pair.1, false),
        None => {
            // Fork small-clip variant (ZZZ Recorded/UI
            // family): the estate tail desyncs and the
            // declared muscle size overruns the payload;
            // rewind and walk the variant tail (see
            // muscle_settings_tail).
            cursor.position = tail_start;
            let pair = muscle_settings_tail(cursor, true)?;
            (pair.0, pair.1, true)
        }
    };
    let raw = if keep_samples {
        Some(MuscleClipRaw {
            streamed_words,
            streamed_curve_count,
            discrete_curve_count,
            dense_frame_count,
            dense_curve_count,
            dense_sample_rate,
            dense_begin_time,
            dense_samples: dense_values,
            constant_values,
        })
    } else {
        None
    };
    let mut dense_clip = json!({
        "begin_time": dense_begin_time,
        "curve_count": dense_curve_count,
        "frame_count": dense_frame_count,
        "sample_array_len": dense_samples,
        "sample_rate": dense_sample_rate,
    });
    if !dense_sample_values.is_empty() {
        dense_clip["sample_array"] = json!(dense_sample_values);
    }
    let mut muscle_record = json!({
        "constant_data_words": constant_word_count,
        "dense_clip": dense_clip,
        "start_time": start_time,
        "stop_time": stop_time,
        "streamed_clip": {
            "curve_count": streamed_curve_count,
            "data_words": streamed_word_count,
        },
    });
    if s16_index_variant {
        muscle_record["s16_index_variant"] = json!(true);
    }
    Some((muscle_record, raw))
}

/// The muscle settings tail after the constant clip:
/// start/stop times, the four orientation/level/cycle/
/// angular-speed words, the index array, the value
/// delta array, the reference pose, and the eleven
/// setting bools. The estate form carries the index
/// array as f32 elements. The fork small-clip variant
/// (ZZZ Recorded/UI family, specimen-walked in the PF-3
/// leg record) carries three further f32 words before
/// the index count - the third is the 0xffc00000 NaN
/// sentinel on every dissected specimen - and the
/// index array as s16 elements (200 entries, all -1 on
/// the specimens). Its declared muscle size overruns
/// the payload because the size accounting carries a
/// fixed 424-byte binding-constant region (the fork
/// backset) that this variant serializes in the clip
/// tail instead: declared size = serialized muscle
/// size + 424 on 7/7 dissected specimens.
fn muscle_settings_tail(cursor: &mut MediaCursor, s16_index_variant: bool) -> Option<(f32, f32)> {
    let start_time = cursor.f32()?;
    let stop_time = cursor.f32()?;
    cursor.skip_f32s(4)?; // orientation offset, level, cycle offset, angular speed
    if s16_index_variant {
        cursor.skip_f32s(3)?;
        let index_count = cursor.count_sized(2)?;
        cursor.take(index_count.checked_mul(2)?)?;
    } else {
        let index_count = cursor.count_sized(4)?;
        cursor.skip_f32s(index_count)?;
    }
    let deltas = cursor.count_sized(8)?;
    cursor.skip_f32s(deltas.checked_mul(2)?)?;
    let reference_pose = cursor.count_sized(4)?;
    cursor.skip_f32s(reference_pose)?;
    for _ in 0..11 {
        cursor.boolean()?;
    }
    cursor.align();
    if !start_time.is_finite() || !stop_time.is_finite() || stop_time < start_time {
        return None;
    }
    Some((start_time, stop_time))
}

/// Read one streamed-data descriptor: the offset of
/// this clip's streamed data inside the companion
/// `.resS` entry (the pinned family is the offset-0
/// special case), the streamed-data size, and its
/// archive path. A non-empty path is NUL-terminated;
/// the degenerate descriptor (size 0, empty path, the
/// Avatar family form) may end the payload with no
/// terminator byte.
fn read_streamed_descriptor(cursor: &mut MediaCursor) -> Option<Value> {
    let offset = cursor.u32()?;
    let size = cursor.u32()?;
    let path_len = usize::try_from(cursor.u32()?).ok()?;
    if path_len > 4096 {
        return None;
    }
    let path = String::from_utf8(cursor.take(path_len)?.to_vec()).ok()?;
    match cursor.u8() {
        Some(0) => {}
        None if path_len == 0 => {}
        _ => return None,
    }
    Some(json!({"offset": offset, "path": path, "size": size}))
}

/// One xform (translation 3, rotation 4, scale 3).
fn parse_xform(cursor: &mut MediaCursor) -> Option<()> {
    cursor.skip_f32s(10)
}

/// One generic binding row of a clip's binding
/// constant, retained on the extraction path (payload
/// rung). The 4-byte tail after the type id is the
/// custom-type byte, the is-PPtr-curve byte, and two
/// further flag bytes, retained verbatim.
pub(crate) struct GenericBindingRow {
    pub(crate) path: u32,
    pub(crate) attribute: u32,
    pub(crate) script_file: i32,
    pub(crate) script_path: i64,
    pub(crate) type_id: i32,
    pub(crate) custom_type: u8,
    pub(crate) is_pptr_curve: bool,
    pub(crate) tail_flags: [u8; 2],
}

/// The packed side of one AnimationClip, retained on
/// the extraction path (payload rung): the muscle
/// clip's raw segments plus the generic binding rows
/// they index.
pub(crate) struct ClipRaw {
    pub(crate) muscle: Option<MuscleClipRaw>,
    pub(crate) bindings: Vec<GenericBindingRow>,
}

/// Parse an AnimationClip payload. The layout is the
/// serialized form stable from Unity 2019.4 through
/// 6000.0 (editor curve arrays, sample rate / wrap mode,
/// muscle clip, binding constant, events); the parse
/// must consume the payload exactly. Keyframe rows are
/// retained only when `keep_keyframes` is set (the
/// extraction path); the census keeps counts and times.
/// Returns (census record, keyframe document, packed
/// raw data for the payload rung).
pub(crate) fn parse_animation_clip(
    payload: &[u8],
    little: bool,
    keep_keyframes: bool,
) -> Option<(Value, Value, Option<ClipRaw>)> {
    let mut cursor = MediaCursor::new(payload, little);
    let name = cursor.string()?;
    let legacy = cursor.boolean()?;
    let compressed = cursor.boolean()?;
    let use_high_quality_curve = cursor.boolean()?;
    cursor.align();
    let mut curves_doc = json!({});
    let mut last_time = 0.0_f32;
    let mut total_keyframes = 0_usize;
    // (field, components) for the AnimationCurve arrays.
    let mut curve_counts = json!({});
    for (field, components) in [
        ("rotation", 4_usize),
        ("euler", 3),
        ("position", 3),
        ("scale", 3),
    ] {
        let elements = cursor.count(MEDIA_CURVE_ELEMENTS_MAX)?;
        let mut element_rows = Vec::new();
        let mut element_keyframes = 0_usize;
        for _ in 0..elements {
            let (rows, element_last, keyframes) =
                parse_animation_curve(&mut cursor, components, keep_keyframes)?;
            last_time = last_time.max(element_last);
            element_keyframes += keyframes;
            let path = cursor.string()?;
            if keep_keyframes {
                element_rows.push(json!({"keyframes": rows, "path": path}));
            }
        }
        total_keyframes += element_keyframes;
        curve_counts[field] = json!(elements);
        if keep_keyframes {
            curves_doc[field] = json!(element_rows);
        }
        if field == "rotation" {
            // Compressed rotation curves sit between the
            // rotation and euler arrays.
            let packed = cursor.count(MEDIA_CURVE_ELEMENTS_MAX)?;
            let mut packed_items = 0_u32;
            for _ in 0..packed {
                let _path = cursor.string()?;
                packed_items = packed_items.max(parse_packed_bit_vector(&mut cursor, false)?);
                packed_items = packed_items.max(parse_packed_bit_vector(&mut cursor, false)?);
                packed_items = packed_items.max(parse_packed_bit_vector(&mut cursor, true)?);
                cursor.i32()?;
                cursor.i32()?;
            }
            curve_counts["compressed_rotation"] = json!(packed);
            if keep_keyframes {
                curves_doc["compressed_rotation_items_max"] = json!(packed_items);
            }
        }
    }
    // Float curves.
    let float_elements = cursor.count(MEDIA_CURVE_ELEMENTS_MAX)?;
    let mut float_rows = Vec::new();
    let mut float_keyframes = 0_usize;
    for _ in 0..float_elements {
        let (rows, element_last, keyframes) =
            parse_animation_curve(&mut cursor, 1, keep_keyframes)?;
        last_time = last_time.max(element_last);
        float_keyframes += keyframes;
        let attribute = cursor.string()?;
        let path = cursor.string()?;
        let _class_id = cursor.i32()?;
        let _script_file = cursor.i32()?;
        let _script_path = cursor.i64()?;
        let _flags = cursor.i32()?;
        if keep_keyframes {
            float_rows.push(json!({
                "attribute": attribute,
                "keyframes": rows,
                "path": path,
            }));
        }
    }
    total_keyframes += float_keyframes;
    curve_counts["float"] = json!(float_elements);
    if keep_keyframes {
        curves_doc["float"] = json!(float_rows);
    }
    // PPtr curves.
    let pptr_elements = cursor.count(MEDIA_CURVE_ELEMENTS_MAX)?;
    for _ in 0..pptr_elements {
        let keys = cursor.count(MEDIA_KEYFRAMES_MAX)?;
        for _ in 0..keys {
            cursor.f32()?;
            cursor.i32()?;
            cursor.i64()?;
        }
        let _attribute = cursor.string()?;
        let _path = cursor.string()?;
        let _class_id = cursor.i32()?;
        let _script_file = cursor.i32()?;
        let _script_path = cursor.i64()?;
        let _flags = cursor.i32()?;
    }
    curve_counts["pptr"] = json!(pptr_elements);
    let sample_rate = cursor.f32()?;
    let wrap_mode = cursor.i32()?;
    cursor.skip_f32s(6)?; // m_Bounds (center + extent)
    let muscle_clip_size = cursor.u32()?;
    let muscle_start = cursor.position;
    let (muscle, muscle_raw) = match parse_muscle_clip(
        &mut cursor,
        keep_keyframes,
        Some(muscle_start + muscle_clip_size as usize),
    ) {
        Some((muscle, raw)) => (muscle, raw),
        None => {
            // Fall back to the declared size: skip the
            // muscle clip and let the tail validation
            // decide whether the layout held.
            cursor.position = muscle_start;
            cursor.take(muscle_clip_size as usize)?;
            (
                json!({"parse": "skipped_by_declared_size", "size": muscle_clip_size}),
                None,
            )
        }
    };
    // Binding constant.
    let bindings = cursor.count(MEDIA_CURVE_ELEMENTS_MAX)?;
    let mut binding_rows: Vec<GenericBindingRow> = Vec::new();
    for _ in 0..bindings {
        let path = cursor.u32()?;
        let attribute = cursor.u32()?;
        let script_file = cursor.i32()?;
        let script_path = cursor.i64()?;
        let type_id = cursor.i32()?;
        let tail = cursor.take(4)?; // custom type + is-PPtr + 2 flag bytes
        if keep_keyframes {
            binding_rows.push(GenericBindingRow {
                path,
                attribute,
                script_file,
                script_path,
                type_id,
                custom_type: tail[0],
                is_pptr_curve: tail[1] != 0,
                tail_flags: [tail[2], tail[3]],
            });
        }
    }
    let pptr_mapping = cursor.count(MEDIA_CURVE_ELEMENTS_MAX)?;
    for _ in 0..pptr_mapping {
        cursor.i32()?;
        cursor.i64()?;
    }
    let has_generic_root_transform = cursor.boolean()?;
    let has_motion_float_curves = cursor.boolean()?;
    cursor.align();
    // Events.
    let events = cursor.count(MEDIA_CURVE_ELEMENTS_MAX)?;
    let mut event_rows = Vec::new();
    for _ in 0..events {
        let time = cursor.f32()?;
        let function_name = cursor.string()?;
        let _data = cursor.string()?;
        cursor.i32()?;
        cursor.i64()?;
        let float_parameter = cursor.f32()?;
        let int_parameter = cursor.i32()?;
        let _message_options = cursor.i32()?;
        if keep_keyframes {
            event_rows.push(json!({
                "float_parameter": float_parameter,
                "function_name": function_name,
                "int_parameter": int_parameter,
                "time": time,
            }));
        }
    }
    // Fork clips carry a trailing streamed-data
    // descriptor after the events: the offset of this
    // clip's streamed data inside the companion .resS
    // entry (the pinned family is the offset-0 special
    // case), the streamed-data size, and its archive
    // path, NUL-terminated, ending exactly at the
    // payload end.
    let fork_streamed_data = if muscle.get("fork").is_some() {
        Some(read_streamed_descriptor(&mut cursor)?)
    } else if !cursor.at_end() {
        // The fork small-clip variant carries the same
        // descriptor after the events in degenerate form
        // (offset 0, size 0, empty path, no terminator);
        // accept it only when it consumes the payload
        // exactly - the at_end check below still decides
        // every other shape.
        let save = cursor.position;
        match read_streamed_descriptor(&mut cursor) {
            Some(descriptor) if cursor.at_end() => Some(descriptor),
            _ => {
                cursor.position = save;
                None
            }
        }
    } else {
        None
    };
    if !cursor.at_end() {
        return None;
    }
    if !sample_rate.is_finite() || sample_rate < 0.0 {
        return None;
    }
    let duration = muscle
        .get("stop_time")
        .and_then(Value::as_f64)
        .map(|stop| {
            let start = muscle
                .get("start_time")
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            stop - start
        })
        .or_else(|| {
            if last_time > 0.0 {
                Some(f64::from(last_time))
            } else {
                None
            }
        });
    let mut record = json!({
        "compressed": compressed,
        "curve_counts": curve_counts,
        "duration_seconds": duration,
        "events": events,
        "generic_bindings": bindings,
        "has_generic_root_transform": has_generic_root_transform,
        "has_motion_float_curves": has_motion_float_curves,
        "keyframes_total": total_keyframes,
        "legacy": legacy,
        "muscle_clip": muscle,
        "name": name,
        "sample_rate": sample_rate,
        "use_high_quality_curve": use_high_quality_curve,
        "wrap_mode": wrap_mode,
    });
    if let Some(streamed) = fork_streamed_data {
        record["fork_streamed_data"] = streamed;
    }
    if keep_keyframes {
        curves_doc["events"] = json!(event_rows);
    }
    let clip_raw = if keep_keyframes {
        Some(ClipRaw {
            muscle: muscle_raw,
            bindings: binding_rows,
        })
    } else {
        None
    };
    Some((record, curves_doc, clip_raw))
}

/// Parse a Texture2D payload for the media census: the
/// validated prefix facts (`parse_texture_prefix`) plus
/// the stream locator, recovered by walking the modern
/// layout's tail (settings, platform blob, image data,
/// stream data) under exact-consumption validation.
/// A texture whose image data is embedded reports the
/// SerializedFile itself as its locator.
fn parse_texture_media(payload: &[u8], little: bool) -> Option<Value> {
    let prefix = parse_texture_prefix(payload, little)?;
    let mut record = prefix.clone();
    record["stream"] = Value::Null;
    // Re-walk to the end of the prefix fields: name,
    // the layout's skip bytes, then six i32 fields.
    let layout = prefix["layout"].as_str()?;
    let skip = match layout {
        "modern" => 8_usize,
        "unity6" => 4,
        _ => 0,
    };
    let mut cursor = MediaCursor::new(payload, little);
    let _name = cursor.string()?;
    cursor.take(skip)?;
    // Width, height, complete image size, [mips
    // stripped], format, mip count as raw words.
    cursor.skip_f32s(if layout == "legacy" { 5 } else { 6 })?;
    // Tail variants: the 2022+ form carries a
    // mipmap-limit group string after the flag bools,
    // the 2021 form does not. Try both under
    // exact-consumption validation.
    for with_group in [true, false] {
        let mut trial = MediaCursor {
            bytes: payload,
            little,
            position: cursor.position,
        };
        if let Some(stream) = texture_tail(&mut trial, with_group)
            && trial.at_end()
        {
            record["stream"] = stream;
            return Some(record);
        }
    }
    Some(record)
}

/// Walk the Texture2D tail after the mip count: the
/// readable / preprocessed / ignore-limit flag bools,
/// the optional mipmap-limit group string, streaming
/// flags, texture settings, lightmap format, colour
/// space, platform blob, and the image data. Returns
/// the stream locator, or Null when the image data is
/// embedded in the payload itself (the SerializedFile
/// is then the locator of record).
fn texture_tail(cursor: &mut MediaCursor, with_group: bool) -> Option<Value> {
    for _ in 0..3 {
        cursor.boolean()?;
    }
    if with_group {
        cursor.align();
        let _group = cursor.string()?;
    }
    cursor.boolean()?; // m_StreamingMipmaps
    cursor.i32()?; // m_StreamingMipmapsPriority
    cursor.i32()?; // m_ImageCount
    cursor.i32()?; // m_TextureDimension
    cursor.skip_f32s(6)?; // GLTextureSettings
    cursor.i32()?; // m_LightmapFormat
    cursor.i32()?; // m_ColorSpace
    let _platform_blob = cursor.byte_array()?;
    let image_data = cursor.byte_array()?;
    if image_data.is_empty() {
        let offset = cursor.u64()?;
        let size = cursor.u32()?;
        let path = cursor.string()?;
        return Some(json!({
            "offset": offset,
            "path": path,
            "size": size,
        }));
    }
    Some(Value::Null)
}

/// The media classes this rung censuses, by class id.
fn media_class_name(class_id: i64) -> Option<&'static str> {
    match class_id {
        CLASS_ANIMATION_CLIP => Some("AnimationClip"),
        CLASS_AUDIO_CLIP => Some("AudioClip"),
        CLASS_SPRITE => Some("Sprite"),
        CLASS_TEXTURE_2D => Some("Texture2D"),
        CLASS_VIDEO_CLIP => Some("VideoClip"),
        _ => None,
    }
}

/// One parsed media object, retained between the
/// census's parse pass and its record assembly.
struct MediaObject {
    class_id: i64,
    file: String,
    parsed: Option<Value>,
    path_id: i64,
    payload_bytes: u32,
}

/// Collect the media sources under a target directory:
/// loose SerializedFiles plus UnityFS bundle nodes,
/// mirroring the MonoBehaviour census's source walk.
/// Returns (sources, failed rows); each source carries
/// the directory its stream locators resolve against.
pub(crate) struct MediaSource {
    pub(crate) base_dir: PathBuf,
    pub(crate) source: SfSource,
    pub(crate) display: String,
}

pub(crate) fn media_sources(target: &Path) -> Result<(Vec<MediaSource>, Vec<Value>), FathomError> {
    let (candidates, _capped, _unreadable) = walk_mb_candidates(target);
    let mut sources = Vec::new();
    let mut failed = Vec::new();
    for candidate in &candidates {
        let rel = candidate
            .strip_prefix(target)
            .unwrap_or(candidate)
            .display()
            .to_string();
        let base_dir = candidate
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        let is_bundle = std::fs::File::open(candidate)
            .and_then(|mut f| {
                let mut sig = [0u8; 8];
                f.read_exact(&mut sig).map(|()| sig)
            })
            .map(|sig| &sig == b"UnityFS\0")
            .unwrap_or(false);
        if is_bundle {
            match bundle_serialized_sources(candidate) {
                Ok(nodes) => {
                    for (node_path, node) in nodes {
                        sources.push(MediaSource {
                            base_dir: base_dir.clone(),
                            source: SfSource::BundleNode(node),
                            display: format!("{rel}!{node_path}"),
                        });
                    }
                }
                Err(reason) => failed.push(json!({"error": reason, "source": rel})),
            }
        } else {
            // A loose SerializedFile rides its streaming
            // file handle (cap-cure lane, 2026-12-07); the
            // historical whole-file read under the archive
            // bound refused every such file over 4 GiB.
            match LooseFileSource::open(candidate) {
                Ok(source) => sources.push(MediaSource {
                    base_dir,
                    source: SfSource::LooseFile(Rc::new(source)),
                    display: rel,
                }),
                Err(error) => failed.push(json!({
                    "error": error,
                    "source": rel,
                })),
            }
        }
    }
    Ok((sources, failed))
}

/// Read exactly `[offset, offset + size)` from a file by
/// seek; `None` when the file is shorter than the range
/// or cannot be read. The caller names the range (a
/// stream locator), so the bytes held are the range's,
/// however large the file is.
fn read_file_range(path: &Path, offset: u64, size: u64) -> Option<Vec<u8>> {
    let mut file = File::open(path).ok()?;
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut bytes = vec![0_u8; usize::try_from(size).ok()?];
    file.read_exact(&mut bytes).ok()?;
    Some(bytes)
}

/// Resolve one stream locator (AudioClip / VideoClip
/// `m_Source`) against the SerializedFile's sibling
/// directory and read exactly its declared range by seek.
/// The locator's leaf name is the only part followed --
/// a recorded path never escapes the sibling directory.
/// On failure the reason names the locator, the range,
/// the resolved path, and (when the named file is absent)
/// the sibling stream files that ARE present, so a seat
/// staged without the named sibling (the
/// Project-exhibitionist R-6 shape: `resources.resource`
/// absent, `resources.assets.resS` present) is diagnosable
/// from the manifest alone. No sibling is ever substituted
/// for the named one: `.resS` bytes are a different stream
/// from `.resource` bytes.
fn read_stream_locator(
    base_dir: &Path,
    source_name: &str,
    offset: u64,
    size: u64,
) -> Result<Vec<u8>, String> {
    let leaf = source_name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(source_name);
    let stream_file = base_dir.join(leaf);
    if let Some(bytes) = read_file_range(&stream_file, offset, size) {
        return Ok(bytes);
    }
    let mut reason = format!(
        "stream locator {} [{offset}, +{size}) does not resolve inside {}",
        source_name,
        stream_file.display()
    );
    if !stream_file.exists() {
        let mut present: Vec<String> = Vec::new();
        if let Ok(rows) = std::fs::read_dir(base_dir) {
            for row in rows.flatten() {
                let name = row.file_name().to_string_lossy().into_owned();
                if name.ends_with(".resource") || name.ends_with(".resS") || name.ends_with(".ress")
                {
                    present.push(name);
                }
            }
        }
        present.sort();
        if present.is_empty() {
            reason.push_str(" (no sibling stream file present)");
        } else {
            reason.push_str(&format!(
                " (sibling stream files present: {})",
                present.join(", ")
            ));
        }
    }
    Err(reason)
}

/// Count FSB5 magics in one stream file, chunked and
/// bounded (the header census of record for FMOD banks
/// embedded in `.resource` streams; bank-level parsing
/// is `census_fsb5_container`'s surface).
fn fsb5_magic_count(path: &Path) -> std::io::Result<u64> {
    let mut file = File::open(path)?;
    let mut count = 0_u64;
    let mut carry: Vec<u8> = Vec::new();
    let mut buffer = vec![0_u8; 1_048_576];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let mut window = carry.clone();
        window.extend_from_slice(&buffer[..read]);
        count += window.windows(4).filter(|w| *w == b"FSB5").count() as u64;
        carry = window[window.len().saturating_sub(3)..].to_vec();
    }
    Ok(count)
}

/// The clip-census core over an already-collected
/// source set: the directory tool below wraps it, and
/// a decoded-container producer (the mhy1 payload
/// rung) plugs into the same entry by constructing
/// `MediaSource`s whose `SfSource::Memory` payloads
/// are decoded SerializedFiles — the census consumes
/// sources, never container paths, so the RE2 output
/// needs no redesign here. Every object in every
/// parsed file enters the coverage ledger; every clip
/// is accounted as measured, no-keyframe, unsupported
/// (its only curves are compressed rotations: counted,
/// never measured), failed with a named reason, or
/// excluded (a selection filter, or the object cap).
/// `complete` states coverage only: every source
/// parsed and no object table truncated. An envelope
/// with zero examined objects never claims it.
#[allow(clippy::too_many_lines)]
pub(crate) fn census_sources(
    sources: &[MediaSource],
    failed_in: &[Value],
    file_filter: Option<&str>,
    path_id_filter: Option<i64>,
) -> Result<Value, FathomError> {
    // Parse every source's object table up front: a
    // bare path_id selection must be refused when the
    // id names clips in more than one file (path ids
    // are unique per SerializedFile only).
    let mut failed: Vec<Value> = failed_in.to_vec();
    let mut parsed: Vec<(&MediaSource, SfSummary)> = Vec::new();
    for source in sources {
        match source.source.parse_capped(UNITY_MB_OBJECTS_MAX) {
            Ok(summary) => parsed.push((source, summary)),
            Err(error) => failed.push(json!({
                "error": error.message,
                "source": source.display,
            })),
        }
    }
    if let Some(path_id) = path_id_filter
        && file_filter.is_none()
    {
        let mut holders: Vec<String> = Vec::new();
        for (source, summary) in &parsed {
            if summary
                .payloads
                .iter()
                .any(|p| p.class_id == CLASS_ANIMATION_CLIP && p.path_id == path_id)
            {
                holders.push(source.display.clone());
            }
        }
        if holders.len() > 1 {
            return Err(FathomError::new(
                ErrorCode::InvalidRequest,
                format!(
                    "path_id {path_id} names AnimationClips in {} files ({}); \
                     add a file selection to disambiguate",
                    holders.len(),
                    holders.join(", ")
                ),
            ));
        }
    }
    let file_selected = |display: &str| -> bool {
        match file_filter {
            None => true,
            Some(want) => {
                display == want
                    || display.ends_with(&format!("/{want}"))
                    || Path::new(display)
                        .file_name()
                        .is_some_and(|name| name == want)
            }
        }
    };
    let mut object_total = 0_u64;
    let mut object_bytes = 0_u64;
    let mut by_class: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut truncated_sources = 0_u64;
    let mut excluded_objects = 0_u64;
    let mut clips_total = 0_u64;
    let mut measured = 0_u64;
    let mut no_keyframes = 0_u64;
    let mut unsupported = 0_u64;
    let mut excluded_clips = 0_u64;
    let mut clips_failed: Vec<Value> = Vec::new();
    let mut rows: Vec<Value> = Vec::new();
    let mut files: Vec<Value> = Vec::new();
    let mut curve_total = 0_u64;
    let mut curve_legacy = 0_u64;
    let mut curve_keys = 0_u64;
    let mut class_held = 0_u64;
    let mut class_stepped = 0_u64;
    let mut class_continuous = 0_u64;
    let mut stats_constant = 0_u64;
    let mut stats_holds = 0_u64;
    let mut stats_moving = 0_u64;
    for (source, summary) in &parsed {
        let mut file_clips = 0_u64;
        let mut file_measured = 0_u64;
        let mut file_no_keyframes = 0_u64;
        let mut file_unsupported = 0_u64;
        let mut file_failed = 0_u64;
        let mut file_excluded = 0_u64;
        let mut file_curves = 0_u64;
        if summary.objects_truncated {
            truncated_sources += 1;
            excluded_objects +=
                u64::from(summary.object_count).saturating_sub(summary.payloads.len() as u64);
        }
        for payload in &summary.payloads {
            object_total += 1;
            object_bytes += u64::from(payload.byte_size);
            let name = media_class_name(payload.class_id)
                .map(str::to_string)
                .unwrap_or_else(|| format!("class_{}", payload.class_id));
            let entry = by_class.entry(name).or_insert((0, 0));
            entry.0 += 1;
            entry.1 += u64::from(payload.byte_size);
            if payload.class_id != CLASS_ANIMATION_CLIP {
                continue;
            }
            clips_total += 1;
            file_clips += 1;
            let selected = file_selected(&source.display)
                && path_id_filter.is_none_or(|want| payload.path_id == want);
            if !selected {
                excluded_clips += 1;
                file_excluded += 1;
                continue;
            }
            let fail = |reason: String, failed: &mut Vec<Value>| {
                failed.push(json!({
                    "path_id": payload.path_id,
                    "reason": reason,
                    "source": source.display,
                }));
            };
            let bytes = match source.source.payload(summary, payload) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => {
                    fail("payload bytes unavailable".to_string(), &mut clips_failed);
                    file_failed += 1;
                    continue;
                }
                Err(error) => {
                    fail(format!("payload read failed: {error}"), &mut clips_failed);
                    file_failed += 1;
                    continue;
                }
            };
            let Some((record, curves_doc, raw)) =
                parse_animation_clip(&bytes, summary.little, true)
            else {
                fail(
                    "clip payload did not parse (structure outside the retained grammar)"
                        .to_string(),
                    &mut clips_failed,
                );
                file_failed += 1;
                continue;
            };
            let mut counted = |row: &Value| {
                curve_total += row["curves"]["total"].as_u64().unwrap_or(0);
                curve_legacy += row["curves"]["legacy"].as_u64().unwrap_or(0);
                curve_keys += row["keys"].as_u64().unwrap_or(0);
                class_held += row["classes"]["held"].as_u64().unwrap_or(0);
                class_stepped += row["classes"]["stepped"].as_u64().unwrap_or(0);
                class_continuous += row["classes"]["continuous"].as_u64().unwrap_or(0);
                stats_constant += row["clipstats"]["constant"].as_u64().unwrap_or(0);
                stats_holds += row["clipstats"]["holds"].as_u64().unwrap_or(0);
                stats_moving += row["clipstats"]["moving_curves"].as_u64().unwrap_or(0);
                file_curves += row["curves"]["total"].as_u64().unwrap_or(0);
            };
            match crate::unity_clip_census::census_clip(&record, &curves_doc, raw.as_ref()) {
                crate::unity_clip_census::ClipOutcome::Measured(mut row) => {
                    let curve_count = |key: &str| row["curves"][key].as_u64().unwrap_or(0);
                    let only_compressed = curve_count("compressed_rotation") > 0
                        && curve_count("legacy") == 0
                        && curve_count("packed_streamed") == 0
                        && curve_count("packed_dense") == 0
                        && curve_count("packed_constant") == 0
                        && curve_count("pptr") == 0
                        && curve_count("discrete") == 0;
                    // A clip is measured when at least one
                    // curve is measured: a legacy curve, a
                    // streamed or dense lane, or a constant
                    // lane (held by construction). Discrete
                    // and object-reference curves are
                    // counted, never measured, so a clip
                    // carrying only those has no keyframes
                    // to measure.
                    let measured_curves = curve_count("legacy")
                        + curve_count("packed_streamed")
                        + curve_count("packed_dense")
                        + curve_count("packed_constant");
                    if only_compressed {
                        unsupported += 1;
                        file_unsupported += 1;
                        row["status"] = json!("unsupported");
                    } else if measured_curves == 0 {
                        no_keyframes += 1;
                        file_no_keyframes += 1;
                        row["status"] = json!("no_keyframes");
                    } else {
                        measured += 1;
                        file_measured += 1;
                        row["status"] = json!("measured");
                    }
                    counted(&row);
                    row["path_id"] = json!(payload.path_id);
                    row["source"] = json!(source.display);
                    rows.push(row);
                }
                crate::unity_clip_census::ClipOutcome::NoKeyframes(mut row) => {
                    no_keyframes += 1;
                    file_no_keyframes += 1;
                    row["path_id"] = json!(payload.path_id);
                    row["source"] = json!(source.display);
                    row["status"] = json!("no_keyframes");
                    rows.push(row);
                }
                crate::unity_clip_census::ClipOutcome::Failed(reason) => {
                    fail(reason, &mut clips_failed);
                    file_failed += 1;
                }
            }
        }
        files.push(json!({
            "clips": {
                "excluded": file_excluded,
                "failed": file_failed,
                "measured": file_measured,
                "no_keyframes": file_no_keyframes,
                "total": file_clips,
                "unsupported": file_unsupported,
            },
            "curves": file_curves,
            "objects": summary.payloads.len(),
            "objects_truncated": summary.objects_truncated,
            "source": source.display,
            "unity_version": summary.unity_version,
        }));
    }
    let by_class_json: serde_json::Map<String, Value> = by_class
        .iter()
        .map(|(name, (count, bytes))| (name.clone(), json!({"bytes": bytes, "count": count})))
        .collect();
    Ok(json!({
        "clips": {
            "excluded": excluded_clips,
            "failed": clips_failed,
            "measured": measured,
            "no_keyframes": no_keyframes,
            "rows": rows,
            "total": clips_total,
            "unsupported": unsupported,
        },
        "complete": failed.is_empty() && truncated_sources == 0,
        "curves": {
            "classes": {
                "continuous": class_continuous,
                "held": class_held,
                "stepped": class_stepped,
            },
            "clipstats_constant": stats_constant,
            "holds": stats_holds,
            "keys": curve_keys,
            "legacy": curve_legacy,
            "moving_curves": stats_moving,
            "total": curve_total,
        },
        "files": files,
        "objects": {
            "by_class": Value::Object(by_class_json),
            "bytes": object_bytes,
            "excluded_by_cap": excluded_objects,
            "total": object_total,
            "truncated_sources": truncated_sources,
        },
        "selection": {
            "file": file_filter,
            "path_id": path_id_filter,
        },
        "sources": {
            "failed": failed,
            "found": sources.len() + failed_in.len(),
            "parsed": parsed.len(),
        },
    }))
}

/// Census the AnimationClips of every SerializedFile
/// under a Unity data directory (UnityFS bundles and
/// loose files alike): the bundle -> SerializedFile ->
/// object -> AnimationClip pipeline as one tool, with
/// the coverage ledger and per-clip curve accounting
/// (held / stepped / continuous, packed lanes
/// distinguished) described on `census_sources`.
pub fn census_unityfs_clips(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    let metadata = std::fs::metadata(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot stat target {}: {error}", target.display()),
        )
    })?;
    if !metadata.is_dir() {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "census_unityfs_clips target {} is not a directory",
                target.display()
            ),
        ));
    }
    let (sources, failed) = media_sources(&target)?;
    if sources.is_empty() {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "no readable SerializedFiles under {} ({} failed)",
                target.display(),
                failed.len()
            ),
        ));
    }
    let file_filter = args.get("file").and_then(Value::as_str);
    let path_id_filter = args.get("path_id").and_then(Value::as_i64);
    let mut out = census_sources(&sources, &failed, file_filter, path_id_filter)?;
    out["target"] = json!(target_raw);
    Ok(out)
}

/// Census the media objects (AudioClip / AnimationClip /
/// Sprite / Texture2D) of every SerializedFile under a Unity data
/// directory: per-object format facts and stream
/// locators, per-file and total counts by class, parse
/// failures named, and an FSB5 magic census of the
/// directory's `.resource` / `.resS` stream files.
#[allow(clippy::too_many_lines)]
pub fn census_unity_media_objects(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    let metadata = std::fs::metadata(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot stat target {}: {error}", target.display()),
        )
    })?;
    if !metadata.is_dir() {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "census_unity_media_objects target {} is not a directory",
                target.display()
            ),
        ));
    }
    let (sources, mut failed) = media_sources(&target)?;
    if sources.is_empty() {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "no readable SerializedFiles under {} ({} failed)",
                target.display(),
                failed.len()
            ),
        ));
    }
    let mut objects: Vec<MediaObject> = Vec::new();
    let mut per_file: Vec<Value> = Vec::new();
    let mut totals: BTreeMap<String, u64> = BTreeMap::new();
    let mut unparsed: Vec<Value> = Vec::new();
    for source in &sources {
        let summary = match source.source.parse_capped(UNITY_MB_OBJECTS_MAX) {
            Ok(summary) => summary,
            Err(error) => {
                failed.push(json!({"error": error.message, "source": source.display}));
                continue;
            }
        };
        let mut file_counts: BTreeMap<String, u64> = BTreeMap::new();
        for payload in &summary.payloads {
            let Some(class_name) = media_class_name(payload.class_id) else {
                continue;
            };
            *totals.entry(class_name.to_string()).or_insert(0) += 1;
            *file_counts.entry(class_name.to_string()).or_insert(0) += 1;
            let parsed = source
                .source
                .payload(&summary, payload)
                .ok()
                .flatten()
                .and_then(|slice| match payload.class_id {
                    CLASS_AUDIO_CLIP => parse_audio_clip(&slice, summary.little),
                    CLASS_SPRITE => crate::unity_payload::sprite_media_record(
                        &slice,
                        summary.little,
                        summary.unity_version.as_deref(),
                    ),
                    CLASS_VIDEO_CLIP => parse_video_clip(&slice, summary.little),
                    CLASS_ANIMATION_CLIP => parse_animation_clip(&slice, summary.little, false)
                        .map(|(record, _, _)| record),
                    _ => parse_texture_media(&slice, summary.little),
                });
            if parsed.is_none() {
                unparsed.push(json!({
                    "class": class_name,
                    "file": source.display,
                    "path_id": payload.path_id,
                    "payload_bytes": payload.byte_size,
                }));
            }
            if objects.len() < UNITY_MEDIA_OBJECTS_MAX {
                objects.push(MediaObject {
                    class_id: payload.class_id,
                    file: source.display.clone(),
                    parsed,
                    path_id: payload.path_id,
                    payload_bytes: payload.byte_size,
                });
            }
        }
        source.source.release();
        per_file.push(json!({
            "file": source.display,
            "media_counts": file_counts,
            "object_count": summary.object_count,
            "unity_version": summary.unity_version,
        }));
    }
    // FSB5 magic census over the stream files.
    let mut stream_files: Vec<Value> = Vec::new();
    let mut stream_scan_failed = 0_u64;
    let mut stack: Vec<PathBuf> = vec![target.clone()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".resource") || name.ends_with(".resS") {
                match fsb5_magic_count(&path) {
                    Ok(count) => {
                        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                        stream_files.push(json!({
                            "bytes": size,
                            "file": path
                                .strip_prefix(&target)
                                .unwrap_or(&path)
                                .display()
                                .to_string(),
                            "fsb5_magics": count,
                        }));
                    }
                    Err(_) => stream_scan_failed += 1,
                }
            }
        }
    }
    stream_files.sort_by(|a, b| a["file"].as_str().cmp(&b["file"].as_str()));
    let fsb5_total: u64 = stream_files
        .iter()
        .map(|row| row["fsb5_magics"].as_u64().unwrap_or(0))
        .sum();
    let rows: Vec<Value> = objects
        .iter()
        .map(|object| {
            json!({
                "class": media_class_name(object.class_id),
                "class_id": object.class_id,
                "file": object.file,
                "media": object.parsed,
                "parse_status": if object.parsed.is_some() { "parsed" } else { "unparsed" },
                "path_id": object.path_id,
                "payload_bytes": object.payload_bytes,
            })
        })
        .collect();
    let parsed_count = objects.iter().filter(|o| o.parsed.is_some()).count();
    let record = json!({
        "files": per_file,
        "fsb5_magics_total": fsb5_total,
        "objects": rows,
        "objects_retained": objects.len(),
        "stream_files": stream_files,
        "target": target.display().to_string(),
        "totals": {
            "animation_clips": totals.get("AnimationClip").copied().unwrap_or(0),
            "audio_clips": totals.get("AudioClip").copied().unwrap_or(0),
            "sprites": totals.get("Sprite").copied().unwrap_or(0),
            "video_clips": totals.get("VideoClip").copied().unwrap_or(0),
            "objects": objects.len(),
            "parsed": parsed_count,
            "sources": sources.len(),
            "textures": totals.get("Texture2D").copied().unwrap_or(0),
            "unparsed": unparsed.len(),
        },
        "unparsed": unparsed,
    });
    let canonical = serde_json::to_string(&record).unwrap_or_default();
    let key = sha256_hex(canonical.as_bytes());
    let (digest, retention_note) =
        match proof::retain_export(config, &key, "unity_media_object_census", &record) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    let mut facts = record.clone();
    facts["export_digest"] = match &digest {
        Some(digest) => json!(digest),
        None => Value::Null,
    };
    let mut evidence = Evidence::new("census_unity_media_objects", "unity");
    evidence.add_finding(Finding::new(
        "unity_media_object_census",
        Confidence::Observed,
        facts,
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!("census retention failed ({note}); the census facts stand, but no proof can bind this run"),
        );
    }
    if !failed.is_empty() {
        evidence.add_unknown(
            "sources",
            format!(
                "{} source(s) could not be censused: {}",
                failed.len(),
                failed
                    .iter()
                    .map(|row| format!("{} ({})", row["source"], row["error"]))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        );
    }
    if !unparsed.is_empty() {
        evidence.add_unknown(
            "payloads",
            format!(
                "{} media object payload(s) did not parse under the serialized layouts; they are counted and named under unparsed, never dropped",
                unparsed.len()
            ),
        );
    }
    if stream_scan_failed > 0 {
        evidence.add_unknown(
            "stream files",
            format!("{stream_scan_failed} stream file(s) could not be scanned for FSB5 magics"),
        );
    }
    evidence.coverage.examined = sources.len() as u64;
    evidence.coverage.total = sources.len() as u64;
    evidence.coverage.exhaustive = evidence.unknowns.is_empty();
    Ok(evidence.to_value())
}

/// Sniff an extracted audio stream's container from its
/// magic bytes (the stream bytes are written verbatim;
/// nothing is decoded or played).
fn audio_stream_extension(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(b"FSB5") {
        "fsb"
    } else if bytes.starts_with(b"OggS") {
        "ogg"
    } else if bytes.starts_with(b"RIFF") {
        "wav"
    } else if bytes.starts_with(b"ID3") || bytes.get(..2) == Some(&[0xFF, 0xFB]) {
        "mp3"
    } else {
        "bin"
    }
}

/// Extract the media payloads of every SerializedFile
/// under a Unity data directory into an output
/// directory: AudioClip stream bytes written verbatim
/// as files (never decoded, never played), AnimationClip
/// curve data written as JSON documents, Texture2Ds
/// recorded in the manifest as census-only (pixel
/// extraction is `decode_unity_textures`' surface).
/// Every outcome lands as a manifest entry.
#[allow(clippy::too_many_lines)]
pub fn extract_unity_media_objects(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    let out_dir = paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let metadata = std::fs::metadata(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot stat target {}: {error}", target.display()),
        )
    })?;
    if !metadata.is_dir() {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "extract_unity_media_objects target {} is not a directory",
                target.display()
            ),
        ));
    }
    let (sources, failed) = media_sources(&target)?;
    if sources.is_empty() {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "no readable SerializedFiles under {} ({} failed)",
                target.display(),
                failed.len()
            ),
        ));
    }
    let mut state = ExtractState {
        entries: Vec::new(),
        notes: Vec::new(),
        written_bytes: 0,
    };
    for row in &failed {
        state.notes.push(format!(
            "{}: {}",
            row["source"].as_str().unwrap_or("?"),
            row["error"].as_str().unwrap_or("?")
        ));
    }
    for source in &sources {
        let summary = match source.source.parse_capped(UNITY_MB_OBJECTS_MAX) {
            Ok(summary) => summary,
            Err(error) => {
                state
                    .notes
                    .push(format!("{}: {}", source.display, error.message));
                continue;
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
        for payload in &summary.payloads {
            let Some(class_name) = media_class_name(payload.class_id) else {
                continue;
            };
            let mut entry = json!({
                "bytes": payload.byte_size,
                "class": class_name,
                "class_id": payload.class_id,
                "file": source.display,
                "kind": "media_object",
                "path_id": payload.path_id,
                "status": "not_extracted",
            });
            let slice = match source.source.payload(&summary, payload) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => {
                    entry["reason"] = json!("payload range lies outside the serialized file");
                    state.entries.push(entry);
                    continue;
                }
                Err(reason) => {
                    entry["reason"] = json!(format!("payload does not read: {reason}"));
                    state.entries.push(entry);
                    continue;
                }
            };
            match payload.class_id {
                CLASS_AUDIO_CLIP => {
                    let Some(clip) = parse_audio_clip(&slice, summary.little) else {
                        entry["reason"] =
                            json!("AudioClip payload did not parse under the serialized layout");
                        state.entries.push(entry);
                        continue;
                    };
                    entry["media"] = clip.clone();
                    let source_name = clip["stream"]["source"].as_str().unwrap_or_default();
                    let offset = clip["stream"]["offset"].as_u64().unwrap_or(0);
                    let size = clip["stream"]["size"].as_u64().unwrap_or(0);
                    // The stream locator's own range is
                    // read by seek, never the whole stream
                    // file (cap-cure lane, 2026-12-07): a
                    // `.resS` / `.resource` sibling can run
                    // to tens of GiB while one clip's range
                    // is small.
                    let stream_bytes =
                        match read_stream_locator(&source.base_dir, source_name, offset, size) {
                            Ok(bytes) => bytes,
                            Err(reason) => {
                                entry["reason"] = json!(reason);
                                state.entries.push(entry);
                                continue;
                            }
                        };
                    let clip_name = clip["name"].as_str().unwrap_or("clip");
                    let extension = audio_stream_extension(&stream_bytes);
                    let dir = out_dir.join("audio").join(&file_stem);
                    std::fs::create_dir_all(&dir)
                        .map_err(|error| io_error("create", &dir, error))?;
                    let file_name = format!(
                        "{}_{}.{}",
                        safe_file_name(clip_name, "clip"),
                        payload.path_id,
                        extension
                    );
                    match write_budgeted(&mut state, &dir, &file_name, &stream_bytes)? {
                        Some(digest) => {
                            entry["bytes_written"] = json!(stream_bytes.len());
                            entry["file_written"] = json!(format!("audio/{file_stem}/{file_name}"));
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
                    let Some((record, curves, _raw)) =
                        parse_animation_clip(&slice, summary.little, true)
                    else {
                        entry["reason"] = json!(
                            "AnimationClip payload did not parse under the serialized layout"
                        );
                        state.entries.push(entry);
                        continue;
                    };
                    entry["media"] = record.clone();
                    let mut document = record;
                    document["curves"] = curves;
                    let document_bytes = serde_json::to_vec_pretty(&document).map_err(|error| {
                        mismatch(format!(
                            "animation clip document does not serialise: {error}"
                        ))
                    })?;
                    let clip_name = document["name"].as_str().unwrap_or("clip");
                    let dir = out_dir.join("animation").join(&file_stem);
                    std::fs::create_dir_all(&dir)
                        .map_err(|error| io_error("create", &dir, error))?;
                    let file_name = format!(
                        "{}_{}.animclip.json",
                        safe_file_name(clip_name, "clip"),
                        payload.path_id
                    );
                    match write_budgeted(&mut state, &dir, &file_name, &document_bytes)? {
                        Some(digest) => {
                            entry["bytes_written"] = json!(document_bytes.len());
                            entry["file_written"] =
                                json!(format!("animation/{file_stem}/{file_name}"));
                            entry["sha256"] = json!(digest);
                            entry["status"] = json!("extracted");
                        }
                        None => {
                            entry["status"] = json!("skipped_budget");
                        }
                    }
                    // The raw payload rides along byte-exact:
                    // the streamed/dense muscle data the JSON
                    // censuses is the motion itself, and the
                    // seat keeps the bytes it was measured from.
                    if entry["status"] == "extracted" {
                        let raw_name = format!(
                            "{}_{}.animclip.bin",
                            safe_file_name(clip_name, "clip"),
                            payload.path_id
                        );
                        match write_budgeted(&mut state, &dir, &raw_name, &slice)? {
                            Some(digest) => {
                                entry["raw_bytes_written"] = json!(slice.len());
                                entry["raw_file"] =
                                    json!(format!("animation/{file_stem}/{raw_name}"));
                                entry["raw_sha256"] = json!(digest);
                            }
                            None => {
                                entry["raw_status"] = json!("skipped_budget");
                            }
                        }
                    }
                    state.entries.push(entry);
                }
                CLASS_VIDEO_CLIP => {
                    let Some(clip) = parse_video_clip(&slice, summary.little) else {
                        entry["reason"] =
                            json!("VideoClip payload did not parse under the serialized layout");
                        state.entries.push(entry);
                        continue;
                    };
                    entry["media"] = clip;
                    entry["reason"] = json!(
                        "VideoClip payloads are census-only in this rung; the streamed video bytes are not extracted"
                    );
                    state.entries.push(entry);
                }
                CLASS_SPRITE => {
                    let Some(sprite) = crate::unity_payload::sprite_media_record(
                        &slice,
                        summary.little,
                        summary.unity_version.as_deref(),
                    ) else {
                        entry["reason"] =
                            json!("Sprite payload did not parse under the serialized layout");
                        state.entries.push(entry);
                        continue;
                    };
                    entry["media"] = sprite;
                    entry["reason"] = json!(
                        "Sprite payloads are census-only in this rung; the full sprite document is extract_unity_payloads' surface"
                    );
                    state.entries.push(entry);
                }
                _ => {
                    entry["media"] =
                        parse_texture_media(&slice, summary.little).unwrap_or(Value::Null);
                    entry["reason"] = json!(
                        "Texture2D payloads are census-only in this rung; pixel extraction is decode_unity_textures' surface"
                    );
                    state.entries.push(entry);
                }
            }
        }
        source.source.release();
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
    });
    let manifest = json!({
        "entries": state.entries,
        "notes": state.notes,
        "target": target.display().to_string(),
        "tool": "extract_unity_media_objects",
        "totals": totals,
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| mismatch(format!("extraction manifest does not serialise: {error}")))?;
    write_extracted(&out_dir, "manifest.json", &manifest_bytes)?;
    let mut facts = json!({
        "entries": state.entries.len(),
        "extracted": extracted,
        "manifest_path": out_dir.join("manifest.json").display().to_string(),
        "output_dir": out_dir.display().to_string(),
        "target": target.display().to_string(),
        "totals": totals,
    });
    facts["sources"] = json!(sources.len());
    let mut evidence = Evidence::new("extract_unity_media_objects", "unity");
    evidence.add_finding(Finding::new(
        "unity_media_extract",
        Confidence::Observed,
        facts,
    ));
    for note in &state.notes {
        evidence.add_unknown("extraction", note.clone());
    }
    evidence.coverage.examined = state.entries.len() as u64;
    evidence.coverage.total = state.entries.len() as u64;
    evidence.coverage.exhaustive = state.notes.is_empty()
        && state
            .entries
            .iter()
            .all(|entry| entry["status"] == "extracted" || entry["class"] == "Texture2D");
    Ok(evidence.to_value())
}

/// Facts read back from a decoded WAV artifact: format
/// tag, channels, sample rate, bits per sample, and the
/// per-channel sample count derived from the data chunk.
/// This is the mechanical verification that a decode
/// produced the sample count the FSB5 header declared —
/// the artifact is measured, never listened to.
fn decoded_wav_facts(bytes: &[u8]) -> Option<Value> {
    if bytes.get(..4) != Some(b"RIFF".as_slice()) || bytes.get(8..12) != Some(b"WAVE".as_slice()) {
        return None;
    }
    let mut format_tag: Option<u16> = None;
    let mut channels: Option<u16> = None;
    let mut sample_rate: Option<u32> = None;
    let mut bits_per_sample: Option<u16> = None;
    let mut data_bytes: Option<u64> = None;
    let mut position = 12usize;
    while position + 8 <= bytes.len() {
        let id = bytes.get(position..position + 4)?;
        let size =
            u32::from_le_bytes(bytes.get(position + 4..position + 8)?.try_into().ok()?) as usize;
        let body = bytes.get(position + 8..position + 8 + size)?;
        match id {
            b"fmt " => {
                format_tag = Some(u16::from_le_bytes(body.get(..2)?.try_into().ok()?));
                channels = Some(u16::from_le_bytes(body.get(2..4)?.try_into().ok()?));
                sample_rate = Some(u32::from_le_bytes(body.get(4..8)?.try_into().ok()?));
                bits_per_sample = Some(u16::from_le_bytes(body.get(14..16)?.try_into().ok()?));
            }
            b"data" => {
                data_bytes = Some(size as u64);
            }
            _ => {}
        }
        position += 8 + size + (size % 2);
    }
    let channels = channels?;
    let bits = bits_per_sample?;
    let data = data_bytes?;
    if channels == 0 || bits == 0 || bits % 8 != 0 {
        return None;
    }
    let frame_bytes = u64::from(channels) * u64::from(bits / 8);
    Some(json!({
        "bits_per_sample": bits,
        "channels": channels,
        "data_bytes": data,
        "format_tag": format_tag?,
        "sample_rate": sample_rate?,
        "samples_per_channel": data / frame_bytes,
    }))
}

/// Extract and decode the AudioClips of every
/// SerializedFile under a Unity data directory — the
/// audio leg the media rung named but never built
/// (`extract_unity_media_objects` writes AudioClip
/// streams verbatim and stops). Per clip: the header
/// facts (the media census's parse), the streamed bytes
/// written verbatim as the raw artifact, the FSB5 bank
/// census of those bytes (the audio-RE reader), and a
/// decode of every subsound to a WAV artifact — PCM
/// subsounds rewrapped in-process, compressed subsounds
/// offered to `vgmstream-cli` when the operator
/// allowlisted it and it is installed under a decoders
/// root. Every decoded WAV is measured back (header
/// facts + per-channel sample count) against the FSB5
/// header's declared sample count. Decode is byte work:
/// nothing is played, no audio device is opened, and
/// the estate's audio-silence rule stands. Every
/// outcome is a manifest entry.
#[allow(clippy::too_many_lines)]
pub fn extract_unity_audio_clips(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    let out_dir = paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let metadata = std::fs::metadata(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot stat target {}: {error}", target.display()),
        )
    })?;
    if !metadata.is_dir() {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "extract_unity_audio_clips target {} is not a directory",
                target.display()
            ),
        ));
    }
    let (sources, failed) = media_sources(&target)?;
    if sources.is_empty() {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "no readable SerializedFiles under {} ({} failed)",
                target.display(),
                failed.len()
            ),
        ));
    }
    // The external decode leg runs only when the
    // operator allowlisted the program; where it is
    // installed is reported per run, never assumed.
    let decode_allowed = config
        .allow_programs
        .iter()
        .any(|name| name == "vgmstream-cli");
    let decoder = if decode_allowed {
        crate::audio_re::locate_vgmstream()
    } else {
        None
    };
    let mut state = ExtractState {
        entries: Vec::new(),
        notes: Vec::new(),
        written_bytes: 0,
    };
    for row in &failed {
        state.notes.push(format!(
            "{}: {}",
            row["source"].as_str().unwrap_or("?"),
            row["error"].as_str().unwrap_or("?")
        ));
    }
    let mut subsounds_total = 0u64;
    let mut subsounds_decoded = 0u64;
    for source in &sources {
        let summary = match source.source.parse_capped(UNITY_MB_OBJECTS_MAX) {
            Ok(summary) => summary,
            Err(error) => {
                state
                    .notes
                    .push(format!("{}: {}", source.display, error.message));
                continue;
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
        for payload in &summary.payloads {
            if payload.class_id != CLASS_AUDIO_CLIP {
                continue;
            }
            let mut entry = json!({
                "bytes": payload.byte_size,
                "class": "AudioClip",
                "class_id": payload.class_id,
                "file": source.display,
                "kind": "audio_clip",
                "path_id": payload.path_id,
                "status": "not_extracted",
            });
            let slice = match source.source.payload(&summary, payload) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => {
                    entry["reason"] = json!("payload range lies outside the serialized file");
                    state.entries.push(entry);
                    continue;
                }
                Err(reason) => {
                    entry["reason"] = json!(format!("payload does not read: {reason}"));
                    state.entries.push(entry);
                    continue;
                }
            };
            let Some(clip) = parse_audio_clip(&slice, summary.little) else {
                entry["reason"] =
                    json!("AudioClip payload did not parse under the serialized layout");
                state.entries.push(entry);
                continue;
            };
            entry["media"] = clip.clone();
            let source_name = clip["stream"]["source"].as_str().unwrap_or_default();
            let offset = clip["stream"]["offset"].as_u64().unwrap_or(0);
            let size = clip["stream"]["size"].as_u64().unwrap_or(0);
            // The declared range is read by seek through
            // the shared resolver, never the whole stream
            // file: a `.resource` / `.resS` sibling can run
            // to tens of GiB while one clip's range is
            // small (the media leg's ranged shape, and the
            // payload walk's, applied here).
            let stream_bytes =
                match read_stream_locator(&source.base_dir, source_name, offset, size) {
                    Ok(bytes) => bytes,
                    Err(reason) => {
                        entry["reason"] = json!(reason);
                        state.entries.push(entry);
                        continue;
                    }
                };
            let clip_name = clip["name"].as_str().unwrap_or("clip");
            let dir = out_dir.join("audio").join(&file_stem);
            std::fs::create_dir_all(&dir).map_err(|error| io_error("create", &dir, error))?;
            let extension = audio_stream_extension(&stream_bytes);
            let raw_name = format!(
                "{}_{}.{}",
                safe_file_name(clip_name, "clip"),
                payload.path_id,
                extension
            );
            let raw_digest = match write_budgeted(&mut state, &dir, &raw_name, &stream_bytes)? {
                Some(digest) => digest,
                None => {
                    entry["status"] = json!("skipped_budget");
                    state.entries.push(entry);
                    continue;
                }
            };
            entry["bytes_written"] = json!(stream_bytes.len());
            entry["file_written"] = json!(format!("audio/{file_stem}/{raw_name}"));
            entry["sha256"] = json!(raw_digest);
            entry["status"] = json!("extracted");
            // FSB5 census + decode leg. A non-FSB stream
            // (bare Ogg/WAV/MP3) is already a playable
            // container as written; only FSB5 banks need
            // the decode leg.
            if stream_bytes.starts_with(b"FSB5") {
                let raw_path = dir.join(&raw_name);
                let parsed = File::open(&raw_path)
                    .map_err(|error| io_error("open", &raw_path, error))
                    .and_then(|mut file| {
                        crate::audio_re::parse_fsb5_banks(&mut file, stream_bytes.len() as u64)
                    });
                match parsed {
                    Ok((banks, limitations)) => {
                        entry["fsb_banks"] = json!(banks.len());
                        if !limitations.is_empty() {
                            entry["fsb_limitations"] = json!(limitations);
                        }
                        let mut rows: Vec<Value> = Vec::new();
                        for bank in &banks {
                            for sub in &bank.subsounds {
                                subsounds_total += 1;
                                let mut row = crate::audio_re::fsb5_subsound_row(bank, sub);
                                let mut decode_status = "not_attempted";
                                if sub.data_size == 0 {
                                    decode_status = "decode_failed";
                                    row["decode_note"] = json!(
                                        "stream size is zero or its data offset is inconsistent"
                                    );
                                } else if let Some((tag, bits)) =
                                    crate::audio_re::fsb5_pcm_format(bank.codec)
                                {
                                    let start =
                                        usize::try_from(row["data_offset"].as_u64().unwrap_or(0))
                                            .unwrap_or(usize::MAX);
                                    let end = start.saturating_add(sub.data_size as usize);
                                    match stream_bytes.get(start..end) {
                                        Some(pcm) => {
                                            let wav = crate::audio_re::wrap_pcm_as_wav(
                                                pcm,
                                                tag,
                                                bits,
                                                sub.channels.unwrap_or(1),
                                                sub.sample_rate.unwrap_or(0),
                                            );
                                            let name = format!(
                                                "{}_{}_bank{:02}_sub{:03}.decoded.wav",
                                                safe_file_name(clip_name, "clip"),
                                                payload.path_id,
                                                bank.bank_index,
                                                sub.index
                                            );
                                            match write_budgeted(&mut state, &dir, &name, &wav)? {
                                                Some(digest) => {
                                                    let facts = decoded_wav_facts(&wav);
                                                    let verified =
                                                        facts.as_ref().is_some_and(|facts| {
                                                            facts["samples_per_channel"].as_u64()
                                                                == Some(sub.num_samples)
                                                        });
                                                    row["decoded_artifact"] = json!({
                                                        "bytes": wav.len(),
                                                        "kind": "decoded-pcm",
                                                        "path": format!("audio/{file_stem}/{name}"),
                                                        "sha256": digest,
                                                        "wav": facts,
                                                    });
                                                    if verified {
                                                        decode_status = "decoded";
                                                        subsounds_decoded += 1;
                                                    } else {
                                                        decode_status = "decode_unverified";
                                                    }
                                                }
                                                None => {
                                                    decode_status = "skipped_budget";
                                                }
                                            }
                                        }
                                        None => {
                                            decode_status = "decode_failed";
                                            row["decode_note"] = json!(
                                                "subsound data range lies outside the stream bytes"
                                            );
                                        }
                                    }
                                } else if let Some(cli) = &decoder {
                                    let bank_start =
                                        usize::try_from(bank.bank_offset).unwrap_or(usize::MAX);
                                    let bank_end =
                                        bank_start.saturating_add(bank.bank_size as usize);
                                    match stream_bytes.get(bank_start..bank_end) {
                                        Some(bank_bytes) => {
                                            let carved_name = format!(
                                                ".bank-{}-{:02}.fsb",
                                                payload.path_id, bank.bank_index
                                            );
                                            let carved_path = dir.join(&carved_name);
                                            let decoded_name = format!(
                                                "{}_{}_bank{:02}_sub{:03}.decoded.wav",
                                                safe_file_name(clip_name, "clip"),
                                                payload.path_id,
                                                bank.bank_index,
                                                sub.index
                                            );
                                            let decoded_path = dir.join(&decoded_name);
                                            let carved = std::fs::write(&carved_path, bank_bytes)
                                                .map_err(|error| {
                                                    io_error("write", &carved_path, error)
                                                });
                                            match carved.and_then(|()| {
                                                crate::audio_re::vgmstream_decode(
                                                    cli,
                                                    &carved_path,
                                                    sub.index,
                                                    &decoded_path,
                                                )
                                                .map_err(|reason| {
                                                    FathomError::new(
                                                        ErrorCode::ArtifactIntegrityMismatch,
                                                        reason,
                                                    )
                                                })
                                            }) {
                                                Ok(bytes) => {
                                                    state.written_bytes += bytes.len() as u64;
                                                    let facts = decoded_wav_facts(&bytes);
                                                    let verified =
                                                        facts.as_ref().is_some_and(|facts| {
                                                            facts["samples_per_channel"].as_u64()
                                                                == Some(sub.num_samples)
                                                        });
                                                    row["decoded_artifact"] = json!({
                                                        "bytes": bytes.len(),
                                                        "kind": "vgmstream-decoded",
                                                        "path": format!("audio/{file_stem}/{decoded_name}"),
                                                        "sha256": sha256_hex(&bytes),
                                                        "wav": facts,
                                                    });
                                                    if verified {
                                                        decode_status = "decoded";
                                                        subsounds_decoded += 1;
                                                    } else {
                                                        decode_status = "decode_unverified";
                                                    }
                                                }
                                                Err(reason) => {
                                                    decode_status = "decode_failed";
                                                    row["decode_note"] = json!(reason.message);
                                                    let _ = std::fs::remove_file(&decoded_path);
                                                }
                                            }
                                            let _ = std::fs::remove_file(&carved_path);
                                        }
                                        None => {
                                            decode_status = "decode_failed";
                                            row["decode_note"] =
                                                json!("bank range lies outside the stream bytes");
                                        }
                                    }
                                } else if decode_allowed {
                                    row["decode_note"] = json!(
                                        "vgmstream-cli is allowlisted but not installed under a decoders root"
                                    );
                                } else {
                                    row["decode_note"] = json!(
                                        "vgmstream-cli is not allowlisted in allow_programs; compressed subsound not decoded"
                                    );
                                }
                                row["decode_status"] = json!(decode_status);
                                rows.push(row);
                            }
                        }
                        entry["subsounds"] = json!(rows);
                    }
                    Err(error) => {
                        entry["fsb_error"] = json!(error.message);
                    }
                }
            }
            state.entries.push(entry);
        }
        source.source.release();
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
        "subsounds": subsounds_total,
        "subsounds_decoded": subsounds_decoded,
    });
    let manifest = json!({
        "decoder": decoder.as_ref().map(|path| path.display().to_string()),
        "entries": state.entries,
        "notes": state.notes,
        "target": target.display().to_string(),
        "tool": "extract_unity_audio_clips",
        "totals": totals,
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| mismatch(format!("extraction manifest does not serialise: {error}")))?;
    write_extracted(&out_dir, "manifest.json", &manifest_bytes)?;
    let mut facts = json!({
        "entries": state.entries.len(),
        "extracted": extracted,
        "manifest_path": out_dir.join("manifest.json").display().to_string(),
        "output_dir": out_dir.display().to_string(),
        "subsounds": subsounds_total,
        "subsounds_decoded": subsounds_decoded,
        "target": target.display().to_string(),
        "totals": totals,
    });
    facts["sources"] = json!(sources.len());
    let mut evidence = Evidence::new("extract_unity_audio_clips", "unity");
    evidence.add_finding(Finding::new(
        "unity_audio_clip_extract_decode",
        Confidence::Observed,
        facts,
    ));
    for note in &state.notes {
        evidence.add_unknown("extraction", note.clone());
    }
    evidence.coverage.examined = state.entries.len() as u64;
    evidence.coverage.total = state.entries.len() as u64;
    evidence.coverage.exhaustive = state.notes.is_empty()
        && extracted == state.entries.len()
        && subsounds_total == subsounds_decoded;
    Ok(evidence.to_value())
}
/// Resolve the compiled shader programs of every Shader
/// object (class 48) under a Unity data directory: locate
/// each payload's compiled-blob tail by validated scan,
/// carve the D3D11 platform's DXBC containers, census
/// every program, and decompile each to readable shader
/// mathematics through the system vkd3d-compiler /
/// spirv-cross route (see `unity_shader`). Decompilation
/// recovers the compiled programs' mathematics, NOT the
/// original ShaderLab source text, names, or comments.
/// Shaders whose blob tail does not validate are reported
/// metadata-only, never guessed at. Carved programs and
/// decompiled texts land in `output_dir` when supplied.
#[allow(clippy::too_many_lines)]
pub fn resolve_unity_shaders(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    let metadata = std::fs::metadata(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot stat target {}: {error}", target.display()),
        )
    })?;
    if !metadata.is_dir() {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "resolve_unity_shaders target {} is not a directory",
                target.display()
            ),
        ));
    }
    let out_dir = match args.get("output_dir").and_then(Value::as_str) {
        Some(raw) => Some(paths::validate_output_dir(config, Path::new(raw))?),
        None => None,
    };
    if let Some(dir) = &out_dir {
        std::fs::create_dir_all(dir).map_err(|error| {
            FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("cannot create output_dir {}: {error}", dir.display()),
            )
        })?;
    }
    let want_decompile = args
        .get("decompile")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let (sources, mut failed) = media_sources(&target)?;
    if sources.is_empty() {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "no readable SerializedFiles under {} ({} failed)",
                target.display(),
                failed.len()
            ),
        ));
    }
    let versions = if want_decompile {
        crate::unity_shader::decompiler_versions()
    } else {
        json!({"available": false, "spirv_cross": null, "vkd3d_compiler": null})
    };
    let decompiler_available = versions["available"].as_bool().unwrap_or(false);
    let scratch =
        std::env::temp_dir().join(format!("fathom-shader-resolve-{}", std::process::id()));
    if want_decompile && decompiler_available {
        let _ = std::fs::create_dir_all(&scratch);
    }
    let sanitize = |name: &str| -> String {
        name.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    };
    let mut shader_rows: Vec<Value> = Vec::new();
    let mut per_file: Vec<Value> = Vec::new();
    let mut totals: BTreeMap<String, u64> = BTreeMap::new();
    let mut programs_seen = 0_usize;
    let mut programs_capped = false;
    for source in &sources {
        let summary = match source.source.parse_capped(UNITY_MB_OBJECTS_MAX) {
            Ok(summary) => summary,
            Err(error) => {
                failed.push(json!({"error": error.message, "source": source.display}));
                continue;
            }
        };
        let mut file_shaders = 0_u64;
        for payload in &summary.payloads {
            if payload.class_id != CLASS_SHADER {
                continue;
            }
            file_shaders += 1;
            *totals.entry("shaders".to_string()).or_insert(0) += 1;
            let slice = source
                .source
                .payload(&summary, payload)
                .ok()
                .flatten()
                .unwrap_or_default();
            let mut row = json!({
                "file": source.display,
                "path_id": payload.path_id,
                "payload_bytes": payload.byte_size,
            });
            let Some(tail) = crate::unity_shader::parse_shader_tail(&slice, summary.little) else {
                row["name"] = Value::Null;
                row["verdict"] = json!("metadata_only_no_blob");
                *totals
                    .entry("metadata_only_no_blob".to_string())
                    .or_insert(0) += 1;
                shader_rows.push(row);
                continue;
            };
            row["name"] = match &tail.name {
                Some(name) => json!(name),
                None => Value::Null,
            };
            let display_name = tail
                .name
                .clone()
                .unwrap_or_else(|| format!("shader_{}", payload.path_id));
            let blob = &slice[tail.blob_range.clone()];
            let mut platform_rows: Vec<Value> = Vec::new();
            let mut d3d_programs = 0_u64;
            let mut resolved = 0_u64;
            let mut asm_only = 0_u64;
            let mut program_failed = 0_u64;
            let mut has_d3d = false;
            for platform in &tail.platforms {
                let mut segment_rows: Vec<Value> = Vec::new();
                for (seg_index, segment) in platform.segments.iter().enumerate() {
                    let seg_bytes = &blob[segment.offset as usize
                        ..(segment.offset + segment.compressed_len) as usize];
                    let Some(stream) = crate::unity_shader::decompress_segment(
                        seg_bytes,
                        segment.compressed_len,
                        segment.decompressed_len,
                    ) else {
                        segment_rows.push(json!({
                            "segment": seg_index,
                            "verdict": "decompress_failed",
                        }));
                        continue;
                    };
                    let mut segment_row = json!({
                        "segment": seg_index,
                        "compressed_bytes": segment.compressed_len,
                        "stream_bytes": stream.len(),
                        "stream_sha256": sha256_hex(&stream),
                    });
                    if platform.platform_id == 4 {
                        has_d3d = true;
                        let mut program_rows: Vec<Value> = Vec::new();
                        for (pos, info) in crate::unity_shader::carve_dxbc(&stream) {
                            let program = &stream[pos..pos + info.total_size];
                            d3d_programs += 1;
                            *totals.entry("programs".to_string()).or_insert(0) += 1;
                            let base = format!(
                                "{}__pid{}__p{}s{}i{}",
                                sanitize(&display_name),
                                payload.path_id,
                                platform.platform_id,
                                seg_index,
                                program_rows.len(),
                            );
                            let mut program_row = json!({
                                "index": program_rows.len(),
                                "offset_in_stream": pos,
                                "stage": info.stage,
                                "model": info.model,
                                "bytes": info.total_size,
                                "sha256": sha256_hex(program),
                                "chunks": info.chunks,
                                "inputs": info.inputs,
                                "outputs": info.outputs,
                            });
                            if let Some(dir) = &out_dir {
                                let dxbc_name = format!("{base}.dxbc");
                                if std::fs::write(dir.join(&dxbc_name), program).is_ok() {
                                    program_row["file"] = json!(dxbc_name);
                                }
                            }
                            if programs_seen >= UNITY_SHADER_PROGRAMS_MAX {
                                programs_capped = true;
                                program_row["verdict"] = json!("skipped_cap");
                            } else if !want_decompile {
                                program_row["verdict"] = json!("extracted");
                            } else if !decompiler_available {
                                program_row["verdict"] = json!("extracted_decompiler_unavailable");
                            } else {
                                programs_seen += 1;
                                match crate::unity_shader::decompile_dxbc(
                                    program,
                                    info.model.as_deref(),
                                    &scratch,
                                ) {
                                    Ok(decompiled) => {
                                        resolved += 1;
                                        if decompiled.route() == "d3d-asm" {
                                            asm_only += 1;
                                        }
                                        *totals
                                            .entry(format!("route_{}", decompiled.route()))
                                            .or_insert(0) += 1;
                                        program_row["verdict"] = json!("resolved");
                                        program_row["route"] = json!(decompiled.route());
                                        program_row["decompiled_bytes"] =
                                            json!(decompiled.text().len());
                                        program_row["decompiled_sha256"] =
                                            json!(sha256_hex(decompiled.text().as_bytes()));
                                        if let Some(dir) = &out_dir {
                                            let out_name =
                                                format!("{base}.{}.txt", decompiled.route());
                                            if std::fs::write(
                                                dir.join(&out_name),
                                                decompiled.text(),
                                            )
                                            .is_ok()
                                            {
                                                program_row["decompiled_file"] = json!(out_name);
                                            }
                                        }
                                    }
                                    Err(error) => {
                                        program_failed += 1;
                                        program_row["verdict"] = json!("failed");
                                        program_row["error"] = json!(error);
                                    }
                                }
                            }
                            program_rows.push(program_row);
                        }
                        segment_row["programs"] = json!(program_rows);
                    }
                    segment_rows.push(segment_row);
                }
                platform_rows.push(json!({
                    "platform_id": platform.platform_id,
                    "platform": crate::unity_shader::platform_name(platform.platform_id),
                    "segments": segment_rows,
                }));
            }
            row["platforms"] = json!(platform_rows);
            let verdict = if !has_d3d {
                "extracted_no_d3d_programs"
            } else if !want_decompile {
                "extracted"
            } else if !decompiler_available {
                "extracted_decompiler_unavailable"
            } else if program_failed > 0 && resolved == 0 {
                "unresolved"
            } else if program_failed > 0 {
                "partially_resolved"
            } else if asm_only > 0 {
                "resolved_with_asm_fallback"
            } else {
                "resolved"
            };
            row["verdict"] = json!(verdict);
            row["d3d_programs"] = json!(d3d_programs);
            row["programs_resolved"] = json!(resolved);
            *totals.entry(verdict.to_string()).or_insert(0) += 1;
            shader_rows.push(row);
        }
        source.source.release();
        per_file.push(json!({
            "file": source.display,
            "object_count": summary.object_count,
            "shader_count": file_shaders,
            "unity_version": summary.unity_version,
        }));
    }
    let _ = std::fs::remove_dir_all(&scratch);
    let record = json!({
        "decompiler": versions,
        "files": per_file,
        "output_dir": out_dir.map(|dir| dir.display().to_string()),
        "shaders": shader_rows,
        "target": target.display().to_string(),
        "totals": totals,
    });
    let canonical = serde_json::to_string(&record).unwrap_or_default();
    let key = sha256_hex(canonical.as_bytes());
    let (digest, retention_note) =
        match proof::retain_export(config, &key, "unity_shader_resolution", &record) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    let mut facts = record.clone();
    facts["export_digest"] = match &digest {
        Some(digest) => json!(digest),
        None => Value::Null,
    };
    let mut evidence = Evidence::new("resolve_unity_shaders", "unity");
    evidence.add_finding(Finding::new(
        "unity_shader_resolution",
        Confidence::Observed,
        facts,
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!("resolution retention failed ({note}); the resolution facts stand, but no proof can bind this run"),
        );
    }
    if !failed.is_empty() {
        evidence.add_unknown(
            "sources",
            format!(
                "{} source(s) could not be resolved: {}",
                failed.len(),
                failed
                    .iter()
                    .map(|row| format!("{} ({})", row["source"], row["error"]))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        );
    }
    if programs_capped {
        evidence.add_unknown(
            "programs",
            format!(
                "decompilation stopped at UNITY_SHADER_PROGRAMS_MAX ({UNITY_SHADER_PROGRAMS_MAX}); further programs are recorded as skipped_cap, never dropped"
            ),
        );
    }
    evidence.coverage.examined = sources.len() as u64;
    evidence.coverage.total = sources.len() as u64;
    evidence.coverage.exhaustive = evidence.unknowns.is_empty();
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn be32(value: u32) -> [u8; 4] {
        value.to_be_bytes()
    }

    /// Build a SerializedFile (version 21, little-endian)
    /// with two types (one MonoBehaviour with a hash) and
    /// three objects. `with_trees` toggles enableTypeTree.
    fn build_sf(with_trees: bool) -> Vec<u8> {
        let mut body: Vec<u8> = Vec::new();
        // Metadata (little-endian after the header).
        body.extend_from_slice(b"2021.3.1f1\0"); // unity version
        body.extend_from_slice(&0_u32.to_le_bytes()); // script compat
        body.push(u8::from(with_trees)); // enableTypeTree
        body.extend_from_slice(&2_u32.to_le_bytes()); // type count
        for (class_id, script_index) in [(1_i32, -1_i16), (114, 0)] {
            body.extend_from_slice(&class_id.to_le_bytes());
            body.push(0); // is_stripped
            body.extend_from_slice(&script_index.to_le_bytes());
            if class_id == 114 {
                body.extend_from_slice(&[0x11; 16]); // script id
                body.extend_from_slice(&[0x22; 16]); // type hash
            } else {
                body.extend_from_slice(&[0x33; 16]); // type hash
            }
            if with_trees {
                // Blob tree: node count, string-buffer
                // size, fixed-size nodes, buffer bytes.
                let blob = b"GameObject\0Name\0";
                body.extend_from_slice(&1_u32.to_le_bytes()); // nodes
                body.extend_from_slice(&(blob.len() as u32).to_le_bytes());
                body.extend_from_slice(&1_u16.to_le_bytes()); // version
                body.push(0); // level
                body.push(0); // is_array
                body.extend_from_slice(&0_u32.to_le_bytes()); // type offset
                body.extend_from_slice(&5_u32.to_le_bytes()); // name offset
                // m_ByteSize is an i32 in the blob node
                // struct (hBBIIiii + Q ref hash = 32 bytes);
                // this fixture wrote it as an i64 until
                // 2026-11-03, which is what let the reader's
                // wrong 36-byte skip pass its own tests while
                // real tree-carrying files derailed.
                body.extend_from_slice(&(-1_i32).to_le_bytes()); // byte size
                body.extend_from_slice(&0_i32.to_le_bytes()); // index
                body.extend_from_slice(&0_i32.to_le_bytes()); // flags
                body.extend_from_slice(&0_u64.to_le_bytes()); // ref hash (v>=19)
                body.extend_from_slice(blob);
                body.extend_from_slice(&0_i32.to_le_bytes()); // type dependencies
            }
        }
        body.extend_from_slice(&3_u32.to_le_bytes()); // object count
        while !body.len().is_multiple_of(4) {
            body.push(0); // object rows start 4-aligned
        }
        for i in 0..3_i64 {
            body.extend_from_slice(&(1000 + i).to_le_bytes()); // path_id
            body.extend_from_slice(&(i as u32 * 16).to_le_bytes()); // byte_start
            body.extend_from_slice(&16_u32.to_le_bytes()); // byte_size
            body.extend_from_slice(&0_i32.to_le_bytes()); // type_index
        }
        let total = 16 + 4 + body.len();
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&0_u32.to_be_bytes()); // metadata size
        out.extend_from_slice(&(total as u32).to_be_bytes()); // file size
        out.extend_from_slice(&21_u32.to_be_bytes()); // version
        out.extend_from_slice(&0_u32.to_be_bytes()); // data offset
        out.push(0); // little-endian
        out.extend_from_slice(&[0; 3]);
        out.extend_from_slice(&body);
        assert_eq!(out.len(), total);
        out
    }

    struct BundleOptions {
        blocks_info_at_end: bool,
        blocks_info_compression: u32,
        blocks_need_padding: bool,
        bundle_size_override: Option<i64>,
        data_block_compression: u32,
        format: u32,
    }

    impl Default for BundleOptions {
        fn default() -> Self {
            BundleOptions {
                blocks_info_at_end: false,
                blocks_info_compression: 2,
                blocks_need_padding: false,
                bundle_size_override: None,
                data_block_compression: 2,
                format: 8,
            }
        }
    }

    /// Build a SerializedFile version 22 (little-endian)
    /// with three types and five objects.
    fn build_sf22() -> Vec<u8> {
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(b"2022.3.1f1\0");
        body.extend_from_slice(&0_u32.to_le_bytes());
        body.push(1); // enableTypeTree
        body.extend_from_slice(&3_u32.to_le_bytes());
        for (class_id, script_index) in [(1_i32, -1_i16), (4, -1), (114, 2)] {
            body.extend_from_slice(&class_id.to_le_bytes());
            body.push(0);
            body.extend_from_slice(&script_index.to_le_bytes());
            if class_id == 114 {
                body.extend_from_slice(&[0x33; 16]);
                body.extend_from_slice(&[0x44; 16]);
            } else {
                body.extend_from_slice(&[0x55; 16]); // type hash
            }
            body.extend_from_slice(&0_u32.to_le_bytes()); // tree nodes: 0
            body.extend_from_slice(&0_u32.to_le_bytes()); // tree blob: 0
            body.extend_from_slice(&0_i32.to_le_bytes()); // type dependencies
        }
        body.extend_from_slice(&5_u32.to_le_bytes());
        while !body.len().is_multiple_of(4) {
            body.push(0); // object rows start 4-aligned
        }
        for i in 0..5_i64 {
            body.extend_from_slice(&(2000 + i).to_le_bytes());
            body.extend_from_slice(&(i as u64 * 32).to_le_bytes()); // byte_start u64
            body.extend_from_slice(&32_u32.to_le_bytes());
            body.extend_from_slice(&0_i32.to_le_bytes());
        }
        // The real version-22 header (48 bytes): legacy
        // u32 fields, endianness byte + reserved, then the
        // extended tail (metadata size, file size, data
        // offset, unknown).
        let total = 48 + body.len();
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&0_u32.to_be_bytes()); // legacy metadata size
        out.extend_from_slice(&0_u32.to_be_bytes()); // legacy file size
        out.extend_from_slice(&22_u32.to_be_bytes()); // version
        out.extend_from_slice(&0_u32.to_be_bytes()); // legacy data offset
        out.push(0); // little-endian
        out.extend_from_slice(&[0; 3]); // reserved
        out.extend_from_slice(&(body.len() as u32).to_be_bytes()); // metadata size
        out.extend_from_slice(&(total as i64).to_be_bytes()); // file size
        out.extend_from_slice(&(total as i64).to_be_bytes()); // data offset
        out.extend_from_slice(&0_i64.to_be_bytes()); // unknown
        out.extend_from_slice(&body);
        assert_eq!(out.len(), total);
        out
    }

    /// Build a UnityFS bundle with one data block holding
    /// [serialized file][plain file] node contents.
    fn build_bundle(sf: &[u8], plain: &[u8], options: &BundleOptions) -> Vec<u8> {
        let mut plain_data = sf.to_vec();
        plain_data.extend_from_slice(plain);
        let (block_stored, block_compressed_size) = match options.data_block_compression {
            1 => {
                let compressed = crate::lzma1::encode_literals_unity_block(&plain_data);
                let len = compressed.len() as u32;
                (compressed, len)
            }
            2 | 3 => {
                let compressed = lz4_flex::block::compress(&plain_data);
                let len = compressed.len() as u32;
                (compressed, len)
            }
            _ => {
                let len = plain_data.len() as u32;
                (plain_data.clone(), len)
            }
        };
        // Blocks info (big-endian).
        let mut info: Vec<u8> = Vec::new();
        info.extend_from_slice(&[0xAB; 16]); // data hash
        info.extend_from_slice(&be32(1)); // block count
        info.extend_from_slice(&be32(plain_data.len() as u32));
        info.extend_from_slice(&be32(block_compressed_size));
        info.extend_from_slice(&(options.data_block_compression as u16).to_be_bytes());
        info.extend_from_slice(&be32(2)); // node count
        info.extend_from_slice(&0_i64.to_be_bytes()); // SF offset
        info.extend_from_slice(&(sf.len() as i64).to_be_bytes());
        info.extend_from_slice(&4_u32.to_be_bytes()); // serialized flag
        info.extend_from_slice(b"level0\0");
        info.extend_from_slice(&(sf.len() as i64).to_be_bytes()); // plain offset
        info.extend_from_slice(&(plain.len() as i64).to_be_bytes());
        info.extend_from_slice(&0_u32.to_be_bytes());
        info.extend_from_slice(b"readme.txt\0");
        let (info_stored, info_compressed_size) = match options.blocks_info_compression {
            1 => {
                let compressed = crate::lzma1::encode_literals_unity_block(&info);
                let len = compressed.len() as u32;
                (compressed, len)
            }
            2 | 3 => {
                let compressed = lz4_flex::block::compress(&info);
                let len = compressed.len() as u32;
                (compressed, len)
            }
            _ => {
                let len = info.len() as u32;
                (info.clone(), len)
            }
        };
        // Header.
        let mut header: Vec<u8> = Vec::new();
        header.extend_from_slice(b"UnityFS\0");
        header.extend_from_slice(&be32(options.format));
        header.extend_from_slice(b"5.x.x\0");
        header.extend_from_slice(b"2021.3.1f1\0");
        let header_len = header.len() + 8 + 4 + 4 + 4;
        let data_start = if options.format >= 7 {
            header_len.div_ceil(16) * 16
        } else {
            header_len
        };
        // With BlockInfoNeedPaddingAtStart, a combined
        // blocks-info blob is followed by zero padding up
        // to the next 16-byte boundary before the blocks.
        let pad = if !options.blocks_info_at_end && options.blocks_need_padding {
            (data_start + info_stored.len()).div_ceil(16) * 16 - (data_start + info_stored.len())
        } else {
            0
        };
        let total = if options.blocks_info_at_end {
            data_start + block_stored.len() + info_stored.len()
        } else {
            data_start + info_stored.len() + pad + block_stored.len()
        };
        let bundle_size = options.bundle_size_override.unwrap_or(total as i64);
        header.extend_from_slice(&bundle_size.to_be_bytes());
        header.extend_from_slice(&be32(info_compressed_size));
        header.extend_from_slice(&be32(info.len() as u32));
        // Unity ArchiveFlags: 0x80 = blocks info at the
        // end, 0x40 = blocks and directory info combined
        // (the blob right after the header).
        let mut flags = options.blocks_info_compression;
        if options.blocks_info_at_end {
            flags |= 0x80;
        } else {
            flags |= 0x40;
        }
        if options.blocks_need_padding {
            flags |= 0x200;
        }
        header.extend_from_slice(&be32(flags));
        header.resize(data_start, 0);
        let mut out = header;
        if options.blocks_info_at_end {
            out.extend_from_slice(&block_stored);
            out.extend_from_slice(&info_stored);
        } else {
            out.extend_from_slice(&info_stored);
            out.resize(out.len() + pad, 0);
            out.extend_from_slice(&block_stored);
        }
        out
    }

    fn run(test_name: &str, bytes: &[u8]) -> (PathBuf, Result<Value, FathomError>) {
        let root = std::env::temp_dir().join(format!(
            "fathom-native-test-{}-{test_name}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let target = root.join("game.bundle");
        fs::write(&target, bytes).unwrap();
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let args = json!({"target": target.display().to_string()});
        let result = inspect_unity_bundle(&Registry::new(), &config, &args);
        (root, result)
    }

    fn bundle_facts(value: &Value) -> &Value {
        value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|finding| finding["kind"] == "unity_bundle")
            .map(|finding| &finding["facts"])
            .unwrap()
    }

    fn node_rows(value: &Value) -> &Vec<Value> {
        value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|finding| finding["kind"] == "entries")
            .and_then(|finding| finding["facts"]["entries"].as_array())
            .unwrap()
    }

    #[test]
    fn validation_bundle_with_serialized_file_census() {
        let sf = build_sf(true);
        let bundle = build_bundle(&sf, b"plain text node", &BundleOptions::default());
        let (root, result) = run("unity-bundle", &bundle);
        let value = result.unwrap();
        let facts = bundle_facts(&value);
        assert_eq!(facts["format_version"], 8);
        assert_eq!(facts["blocks_info_compression"], "lz4");
        assert_eq!(facts["blocks_info_decoded"], true);
        assert_eq!(facts["data_hash"], "abababababababababababababababab");
        assert_eq!(facts["node_count"], 2);
        assert_eq!(facts["serialized_file_count"], 1);
        assert_eq!(facts["bundle_size_discrepancy"], false);
        let rows = node_rows(&value);
        assert_eq!(rows[0]["kind"], "serialized_file");
        assert_eq!(rows[0]["status"], "censused");
        let summary = &rows[0]["serialized"];
        assert_eq!(summary["version"], 21);
        assert_eq!(summary["endianness"], "little");
        assert_eq!(summary["type_count"], 2);
        assert_eq!(summary["types"][0]["class_id"], 1);
        assert_eq!(
            summary["types"][0]["type_hash"],
            "33333333333333333333333333333333"
        );
        assert_eq!(summary["types"][1]["class_id"], 114);
        assert_eq!(
            summary["types"][1]["type_hash"],
            "22222222222222222222222222222222"
        );
        assert_eq!(summary["object_count"], 3);
        assert_eq!(summary["objects"][2]["path_id"], 1002);
        assert_eq!(rows[1]["kind"], "file");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_type_trees_absent_also_parses() {
        let sf = build_sf(false);
        let bundle = build_bundle(&sf, b"x", &BundleOptions::default());
        let (root, result) = run("unity-no-trees", &bundle);
        let value = result.unwrap();
        let rows = node_rows(&value);
        assert_eq!(rows[0]["status"], "censused");
        assert_eq!(rows[0]["serialized"]["object_count"], 3);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_streaming_bundle_nodes_match_materialised() {
        // The R-4 streaming shape: the node directory,
        // the serialized-only materialisation, and ranged
        // resource reads must agree byte-for-byte with
        // the materialising shape on the same bundle.
        let sf = build_sf(true);
        let bundle = build_bundle(&sf, b"plain text node", &BundleOptions::default());
        let (root, target) = write_temp_bundle("unity-stream-nodes", &bundle);
        let rows = bundle_node_rows(&target).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].path, "level0");
        assert!(rows[0].serialized);
        assert_eq!(rows[1].path, "readme.txt");
        assert!(!rows[1].serialized);
        let nodes = bundle_serialized_nodes_streaming(&target).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].0, "level0");
        assert_eq!(nodes[0].1, sf);
        let all = bundle_all_nodes(&target).unwrap();
        let materialised: Vec<_> = all.iter().filter(|(_, _, s)| *s).collect();
        assert_eq!(materialised.len(), 1);
        assert_eq!(materialised[0].1, sf);
        // Ranged read of the non-serialized node: bytes
        // 6..10 of "plain text node" are "text".
        let range = bundle_read_node_range(&target, "readme.txt", 6, 4).unwrap();
        assert_eq!(range, b"text".to_vec());
        // A range past the node's end refuses, and so
        // does a node the bundle does not carry.
        assert!(bundle_read_node_range(&target, "readme.txt", 12, 4).is_err());
        assert!(bundle_read_node_range(&target, "nope", 0, 1).is_err());
        fs::remove_dir_all(&root).ok();
    }

    /// Write bytes to a fresh temp bundle path and
    /// return (root, target).
    fn write_temp_bundle(test_name: &str, bytes: &[u8]) -> (PathBuf, PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "fathom-native-test-{}-{test_name}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let target = root.join("game.bundle");
        fs::write(&target, bytes).unwrap();
        (root, target)
    }

    #[test]
    fn validation_streaming_node_source_matches_memory() {
        // The streaming node source must summarise a
        // serialized node exactly as the in-memory parse
        // of the same bytes does — parse, externals, and
        // payload reads alike, over both an LZ4 block and
        // a stored block.
        let sf = build_sf(true);
        for options in [
            BundleOptions::default(),
            BundleOptions {
                blocks_info_compression: 0,
                data_block_compression: 0,
                ..BundleOptions::default()
            },
        ] {
            let bundle = build_bundle(&sf, b"plain text node", &options);
            let (root, target) = write_temp_bundle("unity-stream-equiv", &bundle);
            let nodes = bundle_serialized_sources(&target).unwrap();
            assert_eq!(nodes.len(), 1);
            assert_eq!(nodes[0].0, "level0");
            let streamed = SfSource::BundleNode(nodes[0].1.clone());
            let memory = SfSource::Memory(Rc::new(sf.clone()));
            let streamed_summary = streamed.parse_capped(UNITY_OBJECTS_MAX).unwrap();
            let memory_summary = memory.parse_capped(UNITY_OBJECTS_MAX).unwrap();
            assert_eq!(streamed_summary.object_count, memory_summary.object_count);
            assert_eq!(streamed_summary.data_offset, memory_summary.data_offset);
            assert_eq!(
                streamed_summary.payloads.len(),
                memory_summary.payloads.len()
            );
            for (a, b) in streamed_summary
                .payloads
                .iter()
                .zip(&memory_summary.payloads)
            {
                assert_eq!(a.path_id, b.path_id);
                assert_eq!(
                    streamed.payload(&streamed_summary, a).unwrap(),
                    memory.payload(&memory_summary, b).unwrap()
                );
            }
            // Externals agree too — this fixture carries
            // no externals table, so both paths refuse it
            // with the same message; the equivalence is
            // the claim, not the outcome.
            assert_eq!(
                streamed.externals().map_err(|error| error.message),
                memory.externals().map_err(|error| error.message)
            );
            // The metadata prefix the streaming parse
            // reads is exactly the bytes before the data.
            let prefix = nodes[0].1.metadata_prefix().unwrap();
            assert_eq!(prefix.len() as u64, memory_summary.data_offset);
            assert_eq!(prefix, sf[..prefix.len()]);
            fs::remove_dir_all(&root).ok();
        }
    }

    #[test]
    fn validation_streaming_sf_parse_matches_memory() {
        // The standalone streaming parse (metadata prefix
        // over range reads) summarises exactly as the
        // whole-buffer parse does.
        let sf = build_sf22();
        let (root, target) = write_temp_bundle("unity-sf-stream", &sf);
        let file = File::open(&target).unwrap();
        let mut reader = RegionReader {
            file,
            len: sf.len() as u64,
        };
        let streamed = parse_serialized_file_streaming(&mut reader, UNITY_OBJECTS_MAX).unwrap();
        let memory = parse_serialized_file(&sf).unwrap();
        assert_eq!(streamed.object_count, memory.object_count);
        assert_eq!(streamed.payloads.len(), memory.payloads.len());
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_loose_file_source_reads_past_4gib() {
        // Positive control for the cap cure (2026-12-07):
        // a sparse SerializedFile whose first object row
        // declares its payload past the old whole-file
        // bound (ARCHIVE_TARGET_BYTES_MAX = 4_294_967_296).
        // The loose-file source must parse its metadata
        // from the prefix and serve the planted payload
        // bytes by range read; before the cure every loose
        // reader refused this file by name at the bound.
        const BIG_START: u64 = 4_300_000_000;
        let mut sf = build_sf22();
        let summary = parse_serialized_file(&sf).unwrap();
        let data_offset = summary.data_offset;
        // Object rows are the metadata tail: row 0's
        // byte_start sits 8 bytes (path_id) into the row.
        // build_sf22's rows are 24 bytes each (i64
        // path_id, u64 byte_start, u32 byte_size, i32
        // type index) and end the file, so row 0 starts
        // at len - 5*24.
        let row0 = sf.len() - 5 * 24;
        let planted: [u8; 32] = [0xC4; 32];
        sf[row0 + 8..row0 + 16].copy_from_slice(&BIG_START.to_le_bytes());
        let file_len = data_offset + BIG_START + 32;
        sf[24..32].copy_from_slice(&(file_len as i64).to_be_bytes());
        let (root, target) = write_temp_bundle("unity-loose-4gib", &sf);
        use std::io::Write as _;
        // Extend the written file in place to its sparse
        // length (a fresh create would truncate the
        // header this test depends on).
        let file = fs::OpenOptions::new().write(true).open(&target).unwrap();
        file.set_len(file_len).unwrap();
        drop(file);
        let mut file = fs::OpenOptions::new().write(true).open(&target).unwrap();
        file.seek(SeekFrom::Start(data_offset + BIG_START)).unwrap();
        file.write_all(&planted).unwrap();
        drop(file);
        assert!(fs::metadata(&target).unwrap().len() > 4_294_967_296);
        // The census source builder admits the file.
        let source = mb_source_sf(&MbSourceLoad::Loose(target.clone())).unwrap();
        let streamed = source.parse_capped(UNITY_OBJECTS_MAX).unwrap();
        assert_eq!(streamed.object_count, summary.object_count);
        assert_eq!(streamed.payloads.len(), summary.payloads.len());
        let payload = source.payload(&streamed, &streamed.payloads[0]).unwrap();
        assert_eq!(payload.as_deref(), Some(&planted[..]));
        // The stream-range helper reads the same planted
        // bytes out of the sparse file.
        let ranged = read_file_range(&target, data_offset + BIG_START, 32).unwrap();
        assert_eq!(ranged, planted);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_streaming_truncated_bundle_fails_closed() {
        // A bundle cut short inside its data block: the
        // streaming read refuses with the region overrun,
        // never a partial node.
        let sf = build_sf(true);
        let mut bundle = build_bundle(&sf, b"plain text node", &BundleOptions::default());
        bundle.truncate(bundle.len() - 8);
        let (root, target) = write_temp_bundle("unity-stream-truncated", &bundle);
        let (_header, mut reader) = BundleReader::open(&target).unwrap();
        let node = reader.info.nodes[0].clone();
        let error = reader.node_bytes(&node).unwrap_err();
        assert!(
            error.contains("overruns the file"),
            "unexpected refusal: {error}"
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_streaming_node_size_overrun_refused() {
        // A node declaring more bytes than the blocks
        // hold is refused by name, never partially read.
        let sf = build_sf(true);
        let plain = b"plain text node";
        let mut bundle = build_bundle(
            &sf,
            plain,
            &BundleOptions {
                blocks_info_compression: 0,
                data_block_compression: 0,
                ..BundleOptions::default()
            },
        );
        let name_at = bundle.windows(7).position(|w| w == b"level0\0").unwrap();
        let oversized = (sf.len() + plain.len() + 4096) as i64;
        bundle[name_at - 12..name_at - 4].copy_from_slice(&oversized.to_be_bytes());
        let (root, target) = write_temp_bundle("unity-stream-node-overrun", &bundle);
        let (_header, mut reader) = BundleReader::open(&target).unwrap();
        let node = reader.info.nodes[0].clone();
        let error = reader.node_bytes(&node).unwrap_err();
        assert_eq!(error, "node extends past the last data block");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_streaming_oversized_block_refused_by_name() {
        // A block declaring more uncompressed bytes than
        // UNITY_BLOCK_BYTES_MAX is refused by name before
        // any decode is attempted.
        let sf = build_sf(true);
        let mut bundle = build_bundle(
            &sf,
            b"plain text node",
            &BundleOptions {
                blocks_info_compression: 0,
                data_block_compression: 0,
                ..BundleOptions::default()
            },
        );
        let info_at = bundle.windows(16).position(|w| w == [0xAB; 16]).unwrap();
        let oversized = UNITY_BLOCK_BYTES_MAX + 1;
        bundle[info_at + 20..info_at + 24].copy_from_slice(&oversized.to_be_bytes());
        let (root, target) = write_temp_bundle("unity-stream-block-overrun", &bundle);
        let (_header, mut reader) = BundleReader::open(&target).unwrap();
        let node = reader.info.nodes[0].clone();
        let error = reader.node_bytes(&node).unwrap_err();
        assert!(
            error.contains("UNITY_BLOCK_BYTES_MAX"),
            "unexpected refusal: {error}"
        );
        fs::remove_dir_all(&root).ok();
    }

    /// Patch a `build_bundle` stored bundle into one
    /// whose single block declares `big` uncompressed
    /// bytes (stored size agreeing), with the serialized
    /// node moved to `pad` inside the block and the plain
    /// node moved to the block's end. Returns the patched
    /// header+info bytes and the block's file start; the
    /// caller writes the file sparsely.
    fn oversized_stored_template(sf: &[u8], plain: &[u8], big: u64, pad: u64) -> (Vec<u8>, u64) {
        let mut bundle = build_bundle(
            sf,
            plain,
            &BundleOptions {
                blocks_info_compression: 0,
                data_block_compression: 0,
                ..BundleOptions::default()
            },
        );
        let block_file_start = (bundle.len() - sf.len() - plain.len()) as u64;
        // Header bundle size (after signature, format and
        // the two version strings).
        let total = block_file_start + big;
        bundle[29..37].copy_from_slice(&total.to_be_bytes());
        // Block entry: data hash, block count, then the
        // uncompressed and compressed sizes.
        let info_at = bundle.windows(16).position(|w| w == [0xAB; 16]).unwrap();
        bundle[info_at + 20..info_at + 24].copy_from_slice(&(big as u32).to_be_bytes());
        bundle[info_at + 24..info_at + 28].copy_from_slice(&(big as u32).to_be_bytes());
        // Node entries: offset and size precede the name.
        let sf_name_at = bundle.windows(7).position(|w| w == b"level0\0").unwrap();
        bundle[sf_name_at - 20..sf_name_at - 12].copy_from_slice(&pad.to_be_bytes());
        let plain_name_at = bundle
            .windows(11)
            .position(|w| w == b"readme.txt\0")
            .unwrap();
        bundle[plain_name_at - 20..plain_name_at - 12]
            .copy_from_slice(&((big - plain.len() as u64) as i64).to_be_bytes());
        bundle.truncate(block_file_start as usize);
        (bundle, block_file_start)
    }

    fn write_sparse_bundle(
        test_name: &str,
        head: &[u8],
        block_file_start: u64,
        writes: &[(u64, &[u8])],
        total_len: u64,
    ) -> (PathBuf, PathBuf) {
        use std::io::Write as _;
        let root = std::env::temp_dir().join(format!(
            "fathom-native-test-{}-{test_name}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let target = root.join("game.bundle");
        let mut file = fs::File::create(&target).unwrap();
        file.write_all(head).unwrap();
        for (at, bytes) in writes {
            file.seek(SeekFrom::Start(block_file_start + at)).unwrap();
            file.write_all(bytes).unwrap();
        }
        file.set_len(total_len).unwrap();
        (root, target)
    }

    #[test]
    fn validation_streaming_oversized_stored_block_serves_ranges() {
        // A stored block over UNITY_BLOCK_BYTES_MAX whose
        // stored and uncompressed sizes agree is its own
        // byte range in the file: range reads seek it
        // directly, and a serialized node inside it parses
        // exactly as the in-memory parse of the same bytes.
        // (The #398 npcoutfititems shape: one 1.75 GB
        // stored block.)
        let sf = build_sf(true);
        let plain = b"plain text node";
        let big = u64::from(UNITY_BLOCK_BYTES_MAX) + 65_536;
        let pad: u64 = 1_048_576;
        let (head, block_file_start) = oversized_stored_template(&sf, plain, big, pad);
        let (root, target) = write_sparse_bundle(
            "unity-stream-big-stored",
            &head,
            block_file_start,
            &[(pad, &sf), (big - plain.len() as u64, plain)],
            block_file_start + big,
        );
        let (_header, mut reader) = BundleReader::open(&target).unwrap();
        let sf_node = reader.info.nodes[0].clone();
        assert_eq!(
            reader
                .read_node_range(&sf_node, 0, sf.len() as u64)
                .unwrap(),
            sf
        );
        let plain_node = reader.info.nodes[1].clone();
        assert_eq!(
            reader
                .read_node_range(&plain_node, 0, plain.len() as u64)
                .unwrap(),
            plain
        );
        let nodes = bundle_serialized_sources(&target).unwrap();
        assert_eq!(nodes.len(), 1);
        let streamed = SfSource::BundleNode(nodes[0].1.clone());
        let memory = SfSource::Memory(Rc::new(sf.clone()));
        let streamed_summary = streamed.parse_capped(UNITY_OBJECTS_MAX).unwrap();
        let memory_summary = memory.parse_capped(UNITY_OBJECTS_MAX).unwrap();
        assert_eq!(streamed_summary.object_count, memory_summary.object_count);
        assert_eq!(
            streamed_summary.payloads.len(),
            memory_summary.payloads.len()
        );
        for (a, b) in streamed_summary
            .payloads
            .iter()
            .zip(&memory_summary.payloads)
        {
            assert_eq!(
                streamed.payload(&streamed_summary, a).unwrap(),
                memory.payload(&memory_summary, b).unwrap()
            );
        }
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_streaming_oversized_stored_prefix_parse() {
        // A node larger than UNITY_NODE_BYTES_MAX inside
        // the oversized stored block parses from its
        // metadata prefix, served by the same direct
        // seeks. (The version-22 fixture carries a real
        // data offset in its extended header; the
        // version-21 fixture's legacy offset field is
        // zero, which no prefix parse can use.)
        let sf = build_sf22();
        let plain = b"plain text node";
        let big = u64::from(UNITY_BLOCK_BYTES_MAX) + UNITY_NODE_BYTES_MAX + 65_536;
        let pad: u64 = 1_048_576;
        let (mut head, block_file_start) = oversized_stored_template(&sf, plain, big, pad);
        // Grow the serialized node's declared size past
        // UNITY_NODE_BYTES_MAX so the parse takes the
        // prefix path; the node ends exactly at the
        // block's end.
        let sf_name_at = head.windows(7).position(|w| w == b"level0\0").unwrap();
        let node_size = big - pad;
        assert!(node_size > UNITY_NODE_BYTES_MAX);
        head[sf_name_at - 12..sf_name_at - 4].copy_from_slice(&(node_size as i64).to_be_bytes());
        let (root, target) = write_sparse_bundle(
            "unity-stream-big-prefix",
            &head,
            block_file_start,
            &[(pad, &sf)],
            block_file_start + big,
        );
        let nodes = bundle_serialized_sources(&target).unwrap();
        let streamed = SfSource::BundleNode(nodes[0].1.clone());
        let summary = streamed.parse_capped(UNITY_OBJECTS_MAX).unwrap();
        let memory = SfSource::Memory(Rc::new(sf.clone()));
        let memory_summary = memory.parse_capped(UNITY_OBJECTS_MAX).unwrap();
        assert_eq!(summary.object_count, memory_summary.object_count);
        assert_eq!(summary.data_offset, memory_summary.data_offset);
        let prefix = nodes[0].1.metadata_prefix().unwrap();
        assert_eq!(prefix.len() as u64, memory_summary.data_offset);
        assert_eq!(prefix, sf[..prefix.len()]);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_streaming_oversized_lz4_block_refused_by_name() {
        // An oversized compressed block is never decoded
        // whole: a range read refuses it by name, exactly
        // as the materialising path does.
        let sf = build_sf(true);
        let mut bundle = build_bundle(
            &sf,
            b"plain text node",
            &BundleOptions {
                blocks_info_compression: 0,
                data_block_compression: 3,
                ..BundleOptions::default()
            },
        );
        let info_at = bundle.windows(16).position(|w| w == [0xAB; 16]).unwrap();
        let oversized = UNITY_BLOCK_BYTES_MAX + 1;
        bundle[info_at + 20..info_at + 24].copy_from_slice(&oversized.to_be_bytes());
        let (root, target) = write_temp_bundle("unity-stream-lz4-overrun", &bundle);
        let (_header, mut reader) = BundleReader::open(&target).unwrap();
        let node = reader.info.nodes[0].clone();
        let error = reader.node_bytes(&node).unwrap_err();
        assert!(
            error.contains("UNITY_BLOCK_BYTES_MAX"),
            "unexpected refusal: {error}"
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_streaming_oversized_stored_node_overrun_refused() {
        // The stored serve does not widen the node
        // geometry checks: a node reaching past the last
        // data block is refused by name before any seek.
        let sf = build_sf(true);
        let plain = b"plain text node";
        let big = u64::from(UNITY_BLOCK_BYTES_MAX) + 65_536;
        let pad: u64 = 1_048_576;
        let (mut head, block_file_start) = oversized_stored_template(&sf, plain, big, pad);
        let sf_name_at = head.windows(7).position(|w| w == b"level0\0").unwrap();
        head[sf_name_at - 12..sf_name_at - 4]
            .copy_from_slice(&((big - pad + 4096) as i64).to_be_bytes());
        let (root, target) = write_sparse_bundle(
            "unity-stream-big-overrun",
            &head,
            block_file_start,
            &[(pad, &sf)],
            block_file_start + big,
        );
        let (_header, mut reader) = BundleReader::open(&target).unwrap();
        let node = reader.info.nodes[0].clone();
        let error = reader.node_bytes(&node).unwrap_err();
        assert_eq!(error, "node extends past the last data block");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_streaming_sf_data_offset_past_eof() {
        // A standalone SerializedFile whose header puts
        // its data past the file's end is refused as
        // truncated, by name.
        let sf = build_sf22();
        let cut = &sf[..sf.len() / 2];
        let (root, target) = write_temp_bundle("unity-sf-offset", cut);
        let file = File::open(&target).unwrap();
        let mut reader = RegionReader {
            file,
            len: cut.len() as u64,
        };
        let error = match parse_serialized_file_streaming(&mut reader, UNITY_OBJECTS_MAX) {
            Ok(_) => panic!("streaming parse unexpectedly succeeded"),
            Err(error) => error,
        };
        assert!(
            error.message.contains("data offset"),
            "unexpected refusal: {}",
            error.message
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_combined_blocks_info_with_padding() {
        // The Unity 6000-era Addressables shape (flags
        // 0x243 on the real corpus): LZ4HC blocks info
        // combined after the header, 0x200 padding before
        // the data blocks. Regression for the ArchiveFlags
        // bit correction of 2026-11-03 — before it, this
        // shape's blocks info was read from the file tail
        // and every such bundle failed to decompress.
        let sf = build_sf(true);
        let bundle = build_bundle(
            &sf,
            b"data",
            &BundleOptions {
                blocks_info_compression: 3,
                blocks_need_padding: true,
                data_block_compression: 3,
                ..BundleOptions::default()
            },
        );
        let (root, result) = run("unity-combined-padding", &bundle);
        let value = result.unwrap();
        let facts = bundle_facts(&value);
        assert_eq!(facts["blocks_info_combined"], true);
        assert_eq!(facts["blocks_info_at_end"], false);
        assert_eq!(facts["blocks_info_decoded"], true);
        assert_eq!(node_rows(&value)[0]["status"], "censused");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_standalone_serialized_file() {
        let sf = build_sf(true);
        let (root, result) = run("unity-standalone", &sf);
        let value = result.unwrap();
        let facts = bundle_facts(&value);
        assert_eq!(facts["container"], "serialized_file");
        assert_eq!(facts["serialized_file"]["object_count"], 3);
        assert_eq!(facts["serialized_file"]["type_count"], 2);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_blocks_info_at_end_and_format_6() {
        let sf = build_sf(true);
        let at_end = build_bundle(
            &sf,
            b"data",
            &BundleOptions {
                blocks_info_at_end: true,
                ..BundleOptions::default()
            },
        );
        let (root, result) = run("unity-at-end", &at_end);
        let value = result.unwrap();
        assert_eq!(node_rows(&value)[0]["status"], "censused");
        fs::remove_dir_all(&root).ok();
        let format6 = build_bundle(
            &sf,
            b"data",
            &BundleOptions {
                format: 6,
                ..BundleOptions::default()
            },
        );
        let (root, result) = run("unity-format6", &format6);
        let value = result.unwrap();
        assert_eq!(bundle_facts(&value)["format_version"], 6);
        assert_eq!(node_rows(&value)[0]["status"], "censused");
        fs::remove_dir_all(&root).ok();
    }

    // --------------------------------------------------------
    // Adversarial half.
    // --------------------------------------------------------

    #[test]
    fn lzma_blocks_info_decodes_and_censuses_nodes() {
        let sf = build_sf(true);
        let bundle = build_bundle(
            &sf,
            b"data",
            &BundleOptions {
                blocks_info_compression: 1,
                ..BundleOptions::default()
            },
        );
        let (root, result) = run("unity-lzma-info", &bundle);
        let value = result.unwrap();
        let facts = bundle_facts(&value);
        assert_eq!(facts["blocks_info_compression"], "lzma");
        assert_eq!(facts["blocks_info_decoded"], true);
        assert_eq!(facts["blocks"].as_array().unwrap().len(), 1);
        let rows = node_rows(&value);
        assert_eq!(rows[0]["status"], "censused");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_lzma_blocks_info_with_bad_properties_is_refused() {
        let sf = build_sf(true);
        let mut bundle = build_bundle(
            &sf,
            b"data",
            &BundleOptions {
                blocks_info_compression: 1,
                ..BundleOptions::default()
            },
        );
        // Find the blocks-info LZMA stream by its
        // properties + dictionary-size header (0x5D,
        // 1<<23 little-endian) and corrupt the properties
        // byte: 0xFF is out of range for an LZMA stream.
        let at = bundle
            .windows(5)
            .position(|w| w == [0x5D, 0x00, 0x00, 0x80, 0x00])
            .unwrap();
        bundle[at] = 0xFF;
        let (root, result) = run("unity-lzma-badprops", &bundle);
        let error = result.unwrap_err();
        assert!(error.message.contains("LZMA"), "{}", error.message);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn lzma_data_block_decodes_and_censuses_nodes() {
        let sf = build_sf(true);
        let bundle = build_bundle(
            &sf,
            b"data",
            &BundleOptions {
                data_block_compression: 1,
                ..BundleOptions::default()
            },
        );
        let (root, result) = run("unity-lzma-block", &bundle);
        let value = result.unwrap();
        let rows = node_rows(&value);
        assert_eq!(rows[0]["status"], "censused");
        assert_eq!(rows[1]["status"], "listed");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn video_clip_payload_parses_with_exact_consumption() {
        fn push_string(out: &mut Vec<u8>, text: &str) {
            out.extend_from_slice(&(text.len() as i32).to_le_bytes());
            out.extend_from_slice(text.as_bytes());
            while !out.len().is_multiple_of(4) {
                out.push(0);
            }
        }
        fn align(out: &mut Vec<u8>) {
            while !out.len().is_multiple_of(4) {
                out.push(0);
            }
        }
        let mut payload = Vec::new();
        push_string(&mut payload, "BlackScreenVideo");
        push_string(&mut payload, "Assets/Video/BlackScreenVideo.mp4");
        payload.extend_from_slice(&480_u32.to_le_bytes()); // proxy width
        payload.extend_from_slice(&360_u32.to_le_bytes()); // proxy height
        payload.extend_from_slice(&480_u32.to_le_bytes()); // width
        payload.extend_from_slice(&360_u32.to_le_bytes()); // height
        payload.extend_from_slice(&1_u32.to_le_bytes()); // PAR num
        payload.extend_from_slice(&1_u32.to_le_bytes()); // PAR den
        payload.extend_from_slice(&29.97_f64.to_le_bytes());
        payload.extend_from_slice(&20_u64.to_le_bytes()); // frame count
        payload.extend_from_slice(&0_i32.to_le_bytes()); // format
        align(&mut payload);
        payload.extend_from_slice(&1_i32.to_le_bytes()); // one audio channel entry
        payload.extend_from_slice(&2_u16.to_le_bytes());
        align(&mut payload);
        payload.extend_from_slice(&1_i32.to_le_bytes()); // one sample rate
        payload.extend_from_slice(&44_100_u32.to_le_bytes());
        align(&mut payload);
        payload.extend_from_slice(&0_i32.to_le_bytes()); // no languages
        align(&mut payload);
        payload.extend_from_slice(&0_i32.to_le_bytes()); // no shaders
        push_string(&mut payload, "archive:/CAB-test");
        payload.extend_from_slice(&1024_u64.to_le_bytes());
        payload.extend_from_slice(&2048_u64.to_le_bytes());
        payload.push(0); // has split alpha
        payload.push(1); // sRGB
        let parsed = parse_video_clip(&payload, true).unwrap();
        assert_eq!(parsed["name"], "BlackScreenVideo");
        assert_eq!(parsed["width"], 480);
        assert_eq!(parsed["frame_count"], 20);
        assert_eq!(parsed["audio_channel_count"], serde_json::json!([2]));
        assert_eq!(parsed["audio_sample_rate"], serde_json::json!([44100]));
        assert_eq!(parsed["stream"]["size"], 2048);
        let duration = parsed["duration_seconds"].as_f64().unwrap();
        assert!((duration - 20.0 / 29.97).abs() < 1e-9);
        // Truncation and an implausible width refuse.
        assert!(parse_video_clip(&payload[..payload.len() - 1], true).is_none());
        let mut corrupt = payload.clone();
        // Width sits at byte 68 (two aligned strings, then proxy dims).
        corrupt[68..72].copy_from_slice(&0_u32.to_le_bytes());
        assert!(parse_video_clip(&corrupt, true).is_none());
    }

    #[test]
    fn adversarial_format_5_is_refused_by_name() {
        let sf = build_sf(true);
        let bundle = build_bundle(
            &sf,
            b"data",
            &BundleOptions {
                format: 5,
                ..BundleOptions::default()
            },
        );
        let (root, result) = run("unity-format5", &bundle);
        let error = result.unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedTarget);
        assert!(error.message.contains("format 5"), "{}", error.message);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_declared_size_discrepancy_is_a_fact_not_a_refusal() {
        let sf = build_sf(true);
        let bundle = build_bundle(
            &sf,
            b"data",
            &BundleOptions {
                bundle_size_override: Some(123_456),
                ..BundleOptions::default()
            },
        );
        let (root, result) = run("unity-size-lie", &bundle);
        let value = result.unwrap();
        assert_eq!(bundle_facts(&value)["bundle_size_discrepancy"], true);
        assert_eq!(bundle_facts(&value)["bundle_size_declared"], 123_456);
        assert_eq!(node_rows(&value)[0]["status"], "censused");
        fs::remove_dir_all(&root).ok();
    }

    /// Build a SerializedFile version 23 (little-endian,
    /// 48-byte header, Unity 6000.6.4f1) with two types and
    /// three objects. `chunked` selects the version-23
    /// chunked type-tree variant measured on the #258
    /// Addressables CABs; otherwise the classic blob layout
    /// is written. One external row follows the objects so
    /// the externals walk can be exercised too.
    fn build_sf23(chunked: bool) -> Vec<u8> {
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(b"6000.6.4f1\0");
        body.extend_from_slice(&0_u32.to_le_bytes()); // script compat
        body.push(1); // enableTypeTree
        body.extend_from_slice(&2_u32.to_le_bytes()); // type count
        for (class_id, script_index) in [(142_i32, -1_i16), (114, 0)] {
            body.extend_from_slice(&class_id.to_le_bytes());
            body.push(0); // is_stripped
            body.extend_from_slice(&script_index.to_le_bytes());
            if class_id == 114 {
                body.extend_from_slice(&[0x11; 16]); // script id
            }
            body.extend_from_slice(&[0x22; 16]); // type hash
            // Blob: one node, an 18-byte string buffer.
            let blob = b"AssetBundle\0m_Name\0";
            let mut nodes: Vec<u8> = Vec::new();
            nodes.extend_from_slice(&1_u16.to_le_bytes()); // node version
            nodes.push(0); // level
            nodes.push(0); // type flags
            nodes.extend_from_slice(&0_u32.to_le_bytes()); // type offset
            nodes.extend_from_slice(&12_u32.to_le_bytes()); // name offset
            nodes.extend_from_slice(&(-1_i32).to_le_bytes()); // byte size
            nodes.extend_from_slice(&0_i32.to_le_bytes()); // index
            nodes.extend_from_slice(&0_i32.to_le_bytes()); // meta flag
            nodes.extend_from_slice(&0_u64.to_le_bytes()); // ref hash
            if chunked {
                body.extend_from_slice(&[0x33; 16]); // type-tree hash
                let chunk_size = (4 + 4 + 8 + nodes.len() + blob.len()) as u32;
                body.extend_from_slice(&chunk_size.to_le_bytes());
                body.extend_from_slice(b"mhtt"); // chunk tag
                body.extend_from_slice(&23_u32.to_le_bytes()); // format version
            }
            body.extend_from_slice(&1_u32.to_le_bytes()); // node count
            body.extend_from_slice(&(blob.len() as u32).to_le_bytes());
            body.extend_from_slice(&nodes);
            body.extend_from_slice(blob);
            body.extend_from_slice(&0_i32.to_le_bytes()); // type dependencies
        }
        body.extend_from_slice(&3_u32.to_le_bytes()); // object count
        while !body.len().is_multiple_of(4) {
            body.push(0);
        }
        for (i, type_index) in [0_i32, 1, 1].iter().enumerate() {
            body.extend_from_slice(&(3000 + i as i64).to_le_bytes()); // path_id
            body.extend_from_slice(&(i as u64 * 16).to_le_bytes()); // byte_start
            body.extend_from_slice(&16_u32.to_le_bytes()); // byte_size
            body.extend_from_slice(&type_index.to_le_bytes());
        }
        body.extend_from_slice(&0_i32.to_le_bytes()); // script-type count
        body.extend_from_slice(&1_i32.to_le_bytes()); // external count
        body.push(0); // temp_empty cstring
        body.extend_from_slice(&[0x44; 16]); // guid
        body.extend_from_slice(&2_i32.to_le_bytes()); // type
        body.extend_from_slice(b"archive:/CAB-x/CAB-x\0");
        let total = 48 + body.len();
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&0_u32.to_be_bytes()); // legacy metadata size
        out.extend_from_slice(&0_u32.to_be_bytes()); // legacy file size
        out.extend_from_slice(&23_u32.to_be_bytes()); // version
        out.extend_from_slice(&0_u32.to_be_bytes()); // legacy data offset
        out.push(0); // little-endian
        out.extend_from_slice(&[0; 3]); // reserved
        out.extend_from_slice(&(body.len() as u32).to_be_bytes()); // metadata size
        out.extend_from_slice(&(total as i64).to_be_bytes()); // file size
        out.extend_from_slice(&(total as i64).to_be_bytes()); // data offset
        out.extend_from_slice(&0_i64.to_be_bytes()); // unknown
        out.extend_from_slice(&body);
        assert_eq!(out.len(), total);
        out
    }

    #[test]
    fn validation_sf23_chunked_typetree_variant_census() {
        let summary = parse_serialized_file(&build_sf23(true)).unwrap();
        assert_eq!(summary.version, 23);
        assert_eq!(summary.type_count, 2);
        assert_eq!(summary.object_count, 3);
        assert_eq!(summary.objects_by_class["142"], 1);
        assert_eq!(summary.objects_by_class["114"], 2);
    }

    #[test]
    fn validation_sf23_chunked_variant_externals_walk() {
        let names = parse_sf_externals(&build_sf23(true)).unwrap();
        assert_eq!(names, vec!["CAB-x".to_string()]);
    }

    #[test]
    fn validation_sf23_chunked_variant_bundle_node_censused() {
        let bundle = build_bundle(&build_sf23(true), b"data", &BundleOptions::default());
        let (root, result) = run("unity-sf23-chunked", &bundle);
        let value = result.unwrap();
        assert_eq!(node_rows(&value)[0]["status"], "censused");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_sf23_classic_typetree_still_census() {
        // Planted control: a v23 file carrying the classic
        // blob layout (no chunk) must parse exactly as
        // before — the variant peek must not consume it.
        let summary = parse_serialized_file(&build_sf23(false)).unwrap();
        assert_eq!(summary.type_count, 2);
        assert_eq!(summary.object_count, 3);
    }

    #[test]
    fn adversarial_sf23_chunk_size_lie_refuses() {
        let mut sf = build_sf23(true);
        // Corrupt the first type's chunk size (+4): the tag
        // and version still match, so the reader must refuse
        // by name instead of resynchronising.
        let at = sf.windows(4).position(|w| w == b"mhtt").unwrap() - 4;
        let size = u32::from_le_bytes(sf[at..at + 4].try_into().unwrap());
        sf[at..at + 4].copy_from_slice(&(size + 4).to_le_bytes());
        let error = parse_serialized_file(&sf).err().unwrap();
        assert!(error.message.contains("chunk"), "{}", error.message);
    }

    #[test]
    fn adversarial_sf23_chunk_wrong_version_field_refuses() {
        let mut sf = build_sf23(true);
        let at = sf.windows(4).position(|w| w == b"mhtt").unwrap() + 4;
        sf[at..at + 4].copy_from_slice(&24_u32.to_le_bytes());
        assert!(parse_serialized_file(&sf).is_err());
    }

    #[test]
    fn adversarial_sf23_chunk_truncated_refuses() {
        let sf = build_sf23(true);
        let cut = sf.len() / 2;
        assert!(parse_serialized_file(&sf[..cut]).is_err());
    }

    #[test]
    fn adversarial_sf23_chunk_in_v22_file_refuses() {
        // The chunked layout is gated on version 23: the
        // same bytes under a version-22 header must not be
        // silently consumed as a variant.
        let mut sf = build_sf23(true);
        sf[8..12].copy_from_slice(&22_u32.to_be_bytes());
        assert!(parse_serialized_file(&sf).is_err());
    }

    #[test]
    fn adversarial_sf_version_24_standalone_refuses() {
        let mut sf = build_sf(true);
        sf[8..12].copy_from_slice(&24_u32.to_be_bytes());
        let (root, result) = run("unity-sf24", &sf);
        let error = result.unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedTarget);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_unknown_blocks_info_compression_refuses() {
        let sf = build_sf(true);
        let bundle = build_bundle(
            &sf,
            b"data",
            &BundleOptions {
                blocks_info_compression: 9,
                ..BundleOptions::default()
            },
        );
        let (root, result) = run("unity-bad-compression", &bundle);
        let error = result.unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedTarget);
        assert!(error.message.contains('9'), "{}", error.message);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_non_unity_file_is_unsupported() {
        let (root, result) = run("unity-junk", b"this is not a unity artifact at all");
        let error = result.unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedTarget);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_format7_uncompressed_info_and_directory_node() {
        // Hand-build: format 7, blocks-info compression 0,
        // three nodes (serialized, plain, directory).
        let sf = build_sf(true);
        let mut plain_data = sf.clone();
        plain_data.extend_from_slice(b"plain");
        let mut info: Vec<u8> = Vec::new();
        info.extend_from_slice(&[0xCD; 16]);
        info.extend_from_slice(&be32(1));
        info.extend_from_slice(&be32(plain_data.len() as u32));
        info.extend_from_slice(&be32(plain_data.len() as u32));
        info.extend_from_slice(&0_u16.to_be_bytes());
        info.extend_from_slice(&be32(3));
        info.extend_from_slice(&0_i64.to_be_bytes());
        info.extend_from_slice(&(sf.len() as i64).to_be_bytes());
        info.extend_from_slice(&4_u32.to_be_bytes());
        info.extend_from_slice(b"level0\0");
        info.extend_from_slice(&(sf.len() as i64).to_be_bytes());
        info.extend_from_slice(&5_i64.to_be_bytes());
        info.extend_from_slice(&0_u32.to_be_bytes());
        info.extend_from_slice(b"readme.txt\0");
        info.extend_from_slice(&0_i64.to_be_bytes());
        info.extend_from_slice(&0_i64.to_be_bytes());
        info.extend_from_slice(&1_u32.to_be_bytes()); // directory flag
        info.extend_from_slice(b"subdir/\0");
        let mut header: Vec<u8> = Vec::new();
        header.extend_from_slice(b"UnityFS\0");
        header.extend_from_slice(&be32(7));
        header.extend_from_slice(b"5.x.x\0");
        header.extend_from_slice(b"2021.3.1f1\0");
        let header_len = header.len() + 8 + 4 + 4 + 4;
        let data_start = header_len.div_ceil(16) * 16;
        let total = data_start + info.len() + plain_data.len();
        header.extend_from_slice(&(total as i64).to_be_bytes());
        header.extend_from_slice(&be32(info.len() as u32));
        header.extend_from_slice(&be32(info.len() as u32));
        header.extend_from_slice(&be32(0x40)); // combined blocks info
        header.resize(data_start, 0);
        let mut bundle = header;
        bundle.extend_from_slice(&info);
        bundle.extend_from_slice(&plain_data);
        let (root, result) = run("unity-format7", &bundle);
        let value = result.unwrap();
        assert_eq!(bundle_facts(&value)["format_version"], 7);
        assert_eq!(bundle_facts(&value)["blocks_info_compression"], "none");
        let rows = node_rows(&value);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["status"], "censused");
        assert_eq!(rows[2]["directory"], true);
        assert_eq!(rows[2]["kind"], "file");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_standalone_sf22_three_types_five_objects() {
        let sf = build_sf22();
        let (root, result) = run("unity-sf22", &sf);
        let value = result.unwrap();
        let facts = bundle_facts(&value);
        let summary = &facts["serialized_file"];
        assert_eq!(summary["version"], 22);
        assert_eq!(summary["type_count"], 3);
        assert_eq!(summary["object_count"], 5);
        assert_eq!(summary["objects"][4]["path_id"], 2004);
        assert_eq!(summary["objects_by_class"]["1"], 5);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_sf_version_8_node_is_a_per_node_unknown() {
        let mut sf8 = build_sf(true);
        sf8[8..12].copy_from_slice(&8_u32.to_be_bytes());
        let bundle = build_bundle(&sf8, b"data", &BundleOptions::default());
        let (root, result) = run("unity-sf8-node", &bundle);
        let value = result.unwrap();
        let rows = node_rows(&value);
        assert_eq!(rows[0]["status"], "unreadable");
        assert!(
            value["unknowns"]
                .as_array()
                .unwrap()
                .iter()
                .any(|u| u["aspect"] == "serialized files")
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_node_count_over_bound_refuses() {
        // Blocks info declaring UNITY_NODES_MAX + 1 nodes.
        let mut info: Vec<u8> = Vec::new();
        info.extend_from_slice(&[0xAB; 16]);
        info.extend_from_slice(&be32(0)); // no blocks
        info.extend_from_slice(&be32(100_001));
        let compressed = lz4_flex::block::compress(&info);
        let mut header: Vec<u8> = Vec::new();
        header.extend_from_slice(b"UnityFS\0");
        header.extend_from_slice(&be32(8));
        header.extend_from_slice(b"5.x.x\0");
        header.extend_from_slice(b"2021.3.1f1\0");
        let header_len = header.len() + 8 + 4 + 4 + 4;
        let data_start = header_len.div_ceil(16) * 16;
        let total = data_start + compressed.len();
        header.extend_from_slice(&(total as i64).to_be_bytes());
        header.extend_from_slice(&be32(compressed.len() as u32));
        header.extend_from_slice(&be32(info.len() as u32));
        header.extend_from_slice(&be32(2 | 0x40)); // LZ4 blocks info, combined
        header.resize(data_start, 0);
        let mut bundle = header;
        bundle.extend_from_slice(&compressed);
        let (root, result) = run("unity-node-cap", &bundle);
        let error = result.unwrap_err();
        assert_eq!(error.code, ErrorCode::ResourceConstraint);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_block_compression_7_names_the_code() {
        let sf = build_sf(true);
        let bundle = build_bundle(
            &sf,
            b"data",
            &BundleOptions {
                data_block_compression: 7,
                ..BundleOptions::default()
            },
        );
        let (root, result) = run("unity-comp7", &bundle);
        let value = result.unwrap();
        let rows = node_rows(&value);
        assert_eq!(rows[0]["status"], "unreadable");
        assert!(value["unknowns"].as_array().unwrap().iter().any(|u| {
            u["reason"]
                .as_str()
                .unwrap_or("")
                .contains("compression code 7")
        }));
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_truncated_node_table_fails_the_census() {
        let sf = build_sf(true);
        let mut bundle = build_bundle(
            &sf,
            b"data",
            &BundleOptions {
                blocks_info_at_end: true,
                ..BundleOptions::default()
            },
        );
        // Shrink the file by 3 bytes: the blocks-info region
        // sits at the physical end, so its bytes are cut and
        // the census cannot be established.
        bundle.truncate(bundle.len() - 3);
        let (root, result) = run("unity-truncated", &bundle);
        assert!(result.is_err());
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_bundle_size_lying_smaller_is_also_a_fact() {
        let sf = build_sf(true);
        let bundle = build_bundle(
            &sf,
            b"data",
            &BundleOptions {
                bundle_size_override: Some(10),
                ..BundleOptions::default()
            },
        );
        let (root, result) = run("unity-size-small", &bundle);
        let value = result.unwrap();
        assert_eq!(bundle_facts(&value)["bundle_size_discrepancy"], true);
        assert_eq!(bundle_facts(&value)["bundle_size_declared"], 10);
        fs::remove_dir_all(&root).ok();
    }

    /// SerializedFile (v21, little-endian) carrying three
    /// payload objects: a TextAsset whose script is a fake
    /// moc3, a Texture2D, and a MonoBehaviour embedding a
    /// moc3 behind an int32 length prefix.
    fn sf_with_payloads() -> Vec<u8> {
        let mut script = b"MOC3\x05".to_vec();
        script.extend(std::iter::repeat_n(0x11_u8, 100));
        let mut text_asset = Vec::new();
        text_asset.extend_from_slice(&9_i32.to_le_bytes());
        text_asset.extend_from_slice(b"Hero.moc3");
        text_asset.extend_from_slice(&[0, 0, 0]); // align 13 -> 16
        text_asset.extend_from_slice(&(script.len() as i32).to_le_bytes());
        text_asset.extend_from_slice(&script);
        while !text_asset.len().is_multiple_of(4) {
            text_asset.push(0);
        }
        let mut texture = Vec::new();
        texture.extend_from_slice(&7_i32.to_le_bytes());
        texture.extend_from_slice(b"HeroTex");
        texture.push(0); // align 11 -> 12
        for value in [64_i32, 32, 8192, 4, 1] {
            texture.extend_from_slice(&value.to_le_bytes());
        }
        texture.extend(std::iter::repeat_n(0x22_u8, 100));
        let mut moc3 = b"MOC3\x05".to_vec();
        moc3.extend(std::iter::repeat_n(0x33_u8, 1100));
        let mut mono = Vec::new();
        mono.extend_from_slice(&(moc3.len() as i32).to_le_bytes());
        mono.extend_from_slice(&moc3);
        let mut meta = Vec::new();
        meta.extend_from_slice(b"2022.3.0f1\0");
        meta.extend_from_slice(&0_u32.to_le_bytes()); // script compatibility
        meta.push(0); // type tree disabled
        meta.extend_from_slice(&3_u32.to_le_bytes()); // type count
        for class_id in [49_i32, 28] {
            meta.extend_from_slice(&class_id.to_le_bytes());
            meta.push(0); // is_stripped
            meta.extend_from_slice(&(-1_i16).to_le_bytes());
            meta.extend(std::iter::repeat_n(0xEF_u8, 16)); // type hash
        }
        meta.extend_from_slice(&114_i32.to_le_bytes());
        meta.push(0);
        meta.extend_from_slice(&(-1_i16).to_le_bytes());
        meta.extend(std::iter::repeat_n(0xAB_u8, 16)); // script id
        meta.extend(std::iter::repeat_n(0xCD_u8, 16)); // type hash
        meta.extend_from_slice(&3_u32.to_le_bytes()); // object count
        while !meta.len().is_multiple_of(4) {
            meta.push(0); // object rows start 4-aligned
        }
        let sizes = [text_asset.len(), texture.len(), mono.len()];
        let mut start = 0_u32;
        for (index, size) in sizes.iter().enumerate() {
            meta.extend_from_slice(&(index as i64 + 1).to_le_bytes()); // path_id
            meta.extend_from_slice(&start.to_le_bytes());
            meta.extend_from_slice(&(*size as u32).to_le_bytes());
            meta.extend_from_slice(&(index as i32).to_le_bytes()); // type_index
            start += *size as u32;
        }
        let data_offset = 20 + meta.len();
        let total = data_offset + sizes.iter().sum::<usize>();
        let mut out = Vec::new();
        out.extend_from_slice(&0_u32.to_be_bytes()); // metadata size
        out.extend_from_slice(&(total as u32).to_be_bytes());
        out.extend_from_slice(&21_u32.to_be_bytes());
        out.extend_from_slice(&(data_offset as u32).to_be_bytes());
        out.push(0); // little-endian
        out.extend_from_slice(&[0, 0, 0]); // reserved
        out.extend_from_slice(&meta);
        out.extend_from_slice(&text_asset);
        out.extend_from_slice(&texture);
        out.extend_from_slice(&mono);
        out
    }

    fn run_extract(
        test_name: &str,
        bytes: &[u8],
    ) -> (PathBuf, PathBuf, Result<Value, FathomError>) {
        let root = std::env::temp_dir().join(format!(
            "fathom-native-test-{}-{test_name}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let target = root.join("game.assets");
        fs::write(&target, bytes).unwrap();
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let out_dir = root.join("out");
        let args = json!({
            "output_dir": out_dir.display().to_string(),
            "target": target.display().to_string(),
        });
        let result = extract_unity_bundle(&Registry::new(), &config, &args);
        (root, out_dir, result)
    }

    #[test]
    fn extract_writes_text_asset_texture_and_carved_moc3() {
        let (root, out_dir, result) = run_extract("extract-payloads", &sf_with_payloads());
        let value = result.unwrap();
        let facts = value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|finding| finding["kind"] == "unity_extract")
            .map(|finding| finding["facts"].clone())
            .unwrap();
        assert_eq!(facts["totals"]["extracted"], 4);
        assert_eq!(facts["totals"]["carves"], 1);
        let manifest: Value =
            serde_json::from_slice(&fs::read(out_dir.join("manifest.json")).unwrap()).unwrap();
        let entries = manifest["entries"].as_array().unwrap();
        let text = entries
            .iter()
            .find(|entry| entry["class"] == "TextAsset")
            .unwrap();
        assert_eq!(text["detected"], "moc3_magic");
        assert_eq!(text["file"], "standalone/Hero.moc3");
        let written = fs::read(out_dir.join("standalone/Hero.moc3")).unwrap();
        assert!(written.starts_with(b"MOC3\x05"));
        assert_eq!(written.len(), 105);
        let texture = entries
            .iter()
            .find(|entry| entry["class"] == "Texture2D")
            .unwrap();
        assert_eq!(texture["texture"]["width"], 64);
        assert_eq!(texture["texture"]["format_name"], "RGBA32");
        let mono = entries
            .iter()
            .find(|entry| entry["class"] == "MonoBehaviour")
            .unwrap();
        assert_eq!(mono["type_hash"], "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd");
        let carve = entries
            .iter()
            .find(|entry| entry["kind"] == "moc3_carve")
            .unwrap();
        assert_eq!(carve["length_source"], "int32_at_minus_4");
        assert_eq!(carve["moc3_version"], 5);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_texture_prefix_modern_layout() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&9_i32.to_le_bytes());
        payload.extend_from_slice(b"HeroAtlas");
        payload.extend_from_slice(&[0, 0, 0]); // align 13 -> 16
        payload.extend_from_slice(&4_i32.to_le_bytes()); // forced fallback format
        payload.extend_from_slice(&[0, 1, 0, 0]); // flag bytes + padding
        for value in [8192_i32, 8192, 21845, 0, 25, 14] {
            payload.extend_from_slice(&value.to_le_bytes());
        }
        let meta = parse_texture_prefix(&payload, true).unwrap();
        assert_eq!(meta["layout"], "modern");
        assert_eq!(meta["width"], 8192);
        assert_eq!(meta["height"], 8192);
        assert_eq!(meta["format_name"], "BC7");
        assert_eq!(meta["mip_count"], 14);
    }

    #[test]
    fn validation_texture_prefix_unity6_layout_and_empty_font() {
        // The Unity 6000 shape (flag word, then fields
        // with mips-stripped), taken from a shipped file.
        let mut payload = Vec::new();
        payload.extend_from_slice(&4_i32.to_le_bytes());
        payload.extend_from_slice(b"Knob");
        payload.extend_from_slice(&0_i32.to_le_bytes()); // alpha-optional + padding
        for value in [64_i32, 64, 21844, 0, 4, 7] {
            payload.extend_from_slice(&value.to_le_bytes());
        }
        let meta = parse_texture_prefix(&payload, true).unwrap();
        assert_eq!(meta["layout"], "unity6");
        assert_eq!(meta["width"], 64);
        assert_eq!(meta["format_name"], "RGBA32");
        assert_eq!(meta["mip_count"], 7);
        // A runtime-generated font atlas serializes as a
        // consistent empty texture (0x0, no image data).
        let mut payload = Vec::new();
        payload.extend_from_slice(&12_i32.to_le_bytes());
        payload.extend_from_slice(b"Font Texture");
        payload.extend_from_slice(&0_i32.to_le_bytes()); // alpha-optional + padding
        for value in [0_i32, 0, 0, 0, 4, 1] {
            payload.extend_from_slice(&value.to_le_bytes());
        }
        let meta = parse_texture_prefix(&payload, true).unwrap();
        assert_eq!(meta["width"], 0);
        assert_eq!(meta["height"], 0);
    }

    #[test]
    fn adversarial_texture_prefix_rejects_absurd_fields() {
        // Mirrors a shipped-file trap seen in the corpus:
        // fields that line up as a plausible legacy read
        // but carry an impossible format/mip combination.
        let mut payload = Vec::new();
        payload.extend_from_slice(&9_i32.to_le_bytes());
        payload.extend_from_slice(b"blowImage");
        payload.extend_from_slice(&[0, 0, 0]);
        for value in [4_i32, 256, 794, 794, 1891308] {
            payload.extend_from_slice(&value.to_le_bytes());
        }
        assert!(parse_texture_prefix(&payload, true).is_none());
    }

    #[test]
    fn extract_refuses_output_dir_outside_roots() {
        let root = std::env::temp_dir().join(format!(
            "fathom-native-test-{}-extract-outside",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let target = root.join("game.assets");
        fs::write(&target, sf_with_payloads()).unwrap();
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let outside =
            std::env::temp_dir().join(format!("fathom-extract-outside-{}", std::process::id()));
        let args = json!({
            "output_dir": outside.display().to_string(),
            "target": target.display().to_string(),
        });
        let result = extract_unity_bundle(&Registry::new(), &config, &args);
        assert!(result.is_err());
        assert!(!outside.exists());
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn extract_truncated_serialized_file_fails_closed() {
        let bytes = sf_with_payloads();
        let (root, out_dir, result) = run_extract("extract-truncated", &bytes[..40]);
        assert!(result.is_err());
        assert!(!out_dir.join("manifest.json").exists());
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn carve_falls_back_when_length_prefix_lies() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&9_999_999_i32.to_le_bytes());
        payload.extend_from_slice(b"MOC3\x05");
        payload.extend(std::iter::repeat_n(0x44_u8, 50));
        let spans = carve_moc3_spans(&payload, true);
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].0, 4);
        assert_eq!(spans[0].2, "to_end_of_payload");
    }

    #[test]
    fn serialized_bytes_reject_negative_length() {
        let bytes = (-3_i32).to_le_bytes();
        let mut position = 0;
        assert!(read_serialized_bytes(&bytes, &mut position, true).is_none());
    }

    #[test]
    fn safe_file_name_flattens_paths() {
        assert_eq!(safe_file_name("a/b\\c:d", "x"), "a_b_c_d");
        assert_eq!(safe_file_name("..", "fallback"), "fallback");
        assert_eq!(safe_file_name("Hero.moc3", "x"), "Hero.moc3");
    }

    // ---------------------------------------------------------
    // MonoBehaviour census (BQ-2)
    // ---------------------------------------------------------

    fn mb_i16(out: &mut Vec<u8>, value: i16, little: bool) {
        if little {
            out.extend_from_slice(&value.to_le_bytes());
        } else {
            out.extend_from_slice(&value.to_be_bytes());
        }
    }

    fn mb_i32(out: &mut Vec<u8>, value: i32, little: bool) {
        if little {
            out.extend_from_slice(&value.to_le_bytes());
        } else {
            out.extend_from_slice(&value.to_be_bytes());
        }
    }

    fn mb_i64(out: &mut Vec<u8>, value: i64, little: bool) {
        if little {
            out.extend_from_slice(&value.to_le_bytes());
        } else {
            out.extend_from_slice(&value.to_be_bytes());
        }
    }

    fn mb_u32(out: &mut Vec<u8>, value: u32, little: bool) {
        if little {
            out.extend_from_slice(&value.to_le_bytes());
        } else {
            out.extend_from_slice(&value.to_be_bytes());
        }
    }

    fn mb_aligned_string(out: &mut Vec<u8>, text: &str, little: bool) {
        mb_i32(out, text.len() as i32, little);
        out.extend_from_slice(text.as_bytes());
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }

    /// One object row of the census fixture: (path id,
    /// class id, payload). Class 114 rows are type index 0
    /// and 115 rows type index 1, matching the fixed type
    /// table the builder writes.
    struct MbFixtureObject {
        class_id: i64,
        path_id: i64,
        payload: Vec<u8>,
    }

    /// A version-22 SerializedFile with type trees disabled
    /// (the shipped-build shape): types 114 + 115, the given
    /// objects, an empty script-types section, and the given
    /// externals (full paths; the parser keeps base names).
    fn mb_build_sf(little: bool, objects: &[MbFixtureObject], externals: &[&str]) -> Vec<u8> {
        let mut meta: Vec<u8> = Vec::new();
        meta.extend_from_slice(b"2022.3.0f1\0"); // unity version
        mb_u32(&mut meta, 0, little); // script compatibility
        meta.push(0); // type trees disabled
        mb_u32(&mut meta, 2, little); // type count
        for (index, class_id) in [CLASS_MONO_BEHAVIOUR, CLASS_MONO_SCRIPT].iter().enumerate() {
            mb_i32(&mut meta, *class_id as i32, little);
            meta.push(0); // is_stripped
            mb_i16(&mut meta, index as i16, little); // script type index
            if *class_id == CLASS_MONO_BEHAVIOUR {
                meta.extend_from_slice(&[0x51; 16]); // script id
            }
            meta.extend_from_slice(&[0x52; 16]); // type hash
        }
        mb_u32(&mut meta, objects.len() as u32, little);
        let mut start: u64 = 0;
        for object in objects {
            while !meta.len().is_multiple_of(4) {
                meta.push(0);
            }
            mb_i64(&mut meta, object.path_id, little);
            // byte_start is a u64 in the file's endianness.
            if little {
                mb_u32(&mut meta, start as u32, little);
                mb_u32(&mut meta, 0, little);
            } else {
                mb_u32(&mut meta, 0, little);
                mb_u32(&mut meta, start as u32, little);
            }
            start += object.payload.len() as u64;
            mb_u32(&mut meta, object.payload.len() as u32, little);
            mb_i32(
                &mut meta,
                if object.class_id == CLASS_MONO_SCRIPT {
                    1
                } else {
                    0
                },
                little,
            );
        }
        mb_i32(&mut meta, 0, little); // script types: none
        mb_i32(&mut meta, externals.len() as i32, little);
        for path in externals {
            meta.extend_from_slice(b"\0"); // temp_empty
            meta.extend_from_slice(&[0x53; 16]); // guid
            mb_i32(&mut meta, 0, little); // type
            meta.extend_from_slice(path.as_bytes());
            meta.push(0);
        }
        let data_offset = 48 + meta.len() as u64;
        let file_size = data_offset + start;
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&(meta.len() as u32).to_be_bytes());
        out.extend_from_slice(&(file_size as u32).to_be_bytes());
        out.extend_from_slice(&22_u32.to_be_bytes());
        out.extend_from_slice(&(data_offset as u32).to_be_bytes());
        out.push(if little { 0 } else { 1 });
        out.extend_from_slice(&[0; 3]);
        // Extended tail (the layout parse_serialized_file
        // verifies): u32 metadata size at 20, i64 file size
        // at 24, i64 data offset at 32, i64 unknown at 40.
        out.extend_from_slice(&(meta.len() as u32).to_be_bytes());
        out.extend_from_slice(&file_size.to_be_bytes());
        out.extend_from_slice(&data_offset.to_be_bytes());
        out.extend_from_slice(&0_i64.to_be_bytes());
        out.extend_from_slice(&meta);
        for object in objects {
            out.extend_from_slice(&object.payload);
        }
        out
    }

    fn mb_script_payload(class: &str, namespace: &str, assembly: &str, little: bool) -> Vec<u8> {
        let mut out = Vec::new();
        mb_aligned_string(&mut out, class, little); // m_Name mirrors the class in fixtures
        mb_i32(&mut out, 0, little); // m_ExecutionOrder
        out.extend_from_slice(&[0; 16]); // m_PropertiesHash
        mb_aligned_string(&mut out, class, little);
        mb_aligned_string(&mut out, namespace, little);
        mb_aligned_string(&mut out, assembly, little);
        out.push(0); // m_IsEditorScript
        out
    }

    fn mb_behaviour_payload(
        script_file: i32,
        script_path: i64,
        extra: &[u8],
        little: bool,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        mb_i32(&mut out, 0, little); // m_GameObject file index
        mb_i64(&mut out, 4242, little); // m_GameObject path id
        out.push(1); // m_Enabled
        out.extend_from_slice(&[0; 3]); // alignment to offset 16
        mb_i32(&mut out, script_file, little);
        mb_i64(&mut out, script_path, little);
        mb_aligned_string(&mut out, "", little); // m_Name
        out.extend_from_slice(extra);
        out
    }

    fn mb_run_census(dir: &Path) -> Value {
        let cfg = format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            dir.join("state"),
            dir
        );
        let config = Config::from_toml_str(&cfg).unwrap();
        census_unity_monobehaviours(
            &Registry::new(),
            &config,
            &json!({"target": dir.to_string_lossy()}),
        )
        .unwrap()
    }

    fn mb_record(value: &Value) -> &Value {
        &value["findings"][0]["facts"]
    }

    fn mb_temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fathom-mb-{tag}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn mb_census_resolves_same_file_scripts() {
        let root = mb_temp_dir("same-file");
        let objects = vec![
            MbFixtureObject {
                class_id: CLASS_MONO_SCRIPT,
                path_id: 100,
                payload: mb_script_payload("Widget", "Game", "Assembly-CSharp", true),
            },
            MbFixtureObject {
                class_id: CLASS_MONO_BEHAVIOUR,
                path_id: 1,
                payload: mb_behaviour_payload(0, 100, &[7; 7], true),
            },
            MbFixtureObject {
                class_id: CLASS_MONO_BEHAVIOUR,
                path_id: 2,
                payload: mb_behaviour_payload(0, 100, &[7; 7], true),
            },
            MbFixtureObject {
                class_id: CLASS_MONO_BEHAVIOUR,
                path_id: 3,
                payload: mb_behaviour_payload(0, 0, &[7; 3], true),
            },
        ];
        fs::write(
            root.join("resources.assets"),
            mb_build_sf(true, &objects, &[]),
        )
        .unwrap();
        let value = mb_run_census(&root);
        let record = mb_record(&value);
        assert_eq!(record["totals"]["monobehaviours"], 3);
        assert_eq!(record["totals"]["monoscripts"], 1);
        assert_eq!(record["totals"]["null_script_references"], 1);
        assert_eq!(record["totals"]["unresolved_script_references"], 0);
        // All three headers parse, so all three payloads
        // count — including the null-script behaviour's 3.
        assert_eq!(record["totals"]["payload_bytes_after_header"], 17);
        assert_eq!(record["header_anomaly_count"], 0);
        assert_eq!(record["distinct_script_classes"], 1);
        assert_eq!(record["counts_by_script_class"][0]["class"], "Widget");
        assert_eq!(record["counts_by_script_class"][0]["count"], 2);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn mb_census_resolves_cross_file_scripts() {
        let root = mb_temp_dir("cross-file");
        let level = vec![MbFixtureObject {
            class_id: CLASS_MONO_BEHAVIOUR,
            path_id: 9,
            payload: mb_behaviour_payload(1, 55, &[1; 4], true),
        }];
        fs::write(
            root.join("level0"),
            mb_build_sf(true, &level, &["resources.assets"]),
        )
        .unwrap();
        let resources = vec![MbFixtureObject {
            class_id: CLASS_MONO_SCRIPT,
            path_id: 55,
            payload: mb_script_payload("Hud", "", "Assembly-CSharp", true),
        }];
        fs::write(
            root.join("resources.assets"),
            mb_build_sf(true, &resources, &[]),
        )
        .unwrap();
        let value = mb_run_census(&root);
        let record = mb_record(&value);
        assert_eq!(record["totals"]["monobehaviours"], 1);
        assert_eq!(record["totals"]["unresolved_script_references"], 0);
        assert_eq!(record["counts_by_script_class"][0]["class"], "Hud");
        assert_eq!(record["counts_by_script_class"][0]["count"], 1);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn mb_census_reads_big_endian_files() {
        let root = mb_temp_dir("big-endian");
        let objects = vec![
            MbFixtureObject {
                class_id: CLASS_MONO_SCRIPT,
                path_id: 7,
                payload: mb_script_payload("Dial", "Ui", "Game", false),
            },
            MbFixtureObject {
                class_id: CLASS_MONO_BEHAVIOUR,
                path_id: 8,
                payload: mb_behaviour_payload(0, 7, &[3; 5], false),
            },
        ];
        fs::write(
            root.join("resources.assets"),
            mb_build_sf(false, &objects, &[]),
        )
        .unwrap();
        let value = mb_run_census(&root);
        let record = mb_record(&value);
        assert_eq!(record["totals"]["monobehaviours"], 1);
        assert_eq!(record["counts_by_script_class"][0]["class"], "Dial");
        assert_eq!(record["totals"]["payload_bytes_after_header"], 5);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn mb_census_names_a_truncated_header() {
        let root = mb_temp_dir("truncated");
        let objects = vec![MbFixtureObject {
            class_id: CLASS_MONO_BEHAVIOUR,
            path_id: 1,
            payload: vec![0; 10],
        }];
        fs::write(
            root.join("resources.assets"),
            mb_build_sf(true, &objects, &[]),
        )
        .unwrap();
        let value = mb_run_census(&root);
        let record = mb_record(&value);
        assert_eq!(record["totals"]["monobehaviours"], 1);
        assert_eq!(record["header_anomaly_count"], 1);
        assert_eq!(record["distinct_script_classes"], 0);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn mb_census_counts_dangling_script_references() {
        let root = mb_temp_dir("dangling");
        let objects = vec![MbFixtureObject {
            class_id: CLASS_MONO_BEHAVIOUR,
            path_id: 1,
            payload: mb_behaviour_payload(0, 999, &[0; 2], true),
        }];
        fs::write(
            root.join("resources.assets"),
            mb_build_sf(true, &objects, &[]),
        )
        .unwrap();
        let value = mb_run_census(&root);
        let record = mb_record(&value);
        assert_eq!(record["totals"]["unresolved_script_references"], 1);
        assert_eq!(
            record["unresolved_script_references"][0]["target"],
            "resources.assets:999"
        );
        fs::remove_dir_all(&root).ok();
    }

    /// A version-22 SerializedFile with type trees ENABLED
    /// and a non-empty blob on the first type (2 nodes x
    /// 32 bytes + an 8-byte string buffer), a second type
    /// after it, and one object — the shape whose walk the
    /// 2026-11-03 node-size correction repaired.
    fn mb_build_sf_treed() -> Vec<u8> {
        let mut meta: Vec<u8> = Vec::new();
        meta.extend_from_slice(b"6000.0.32f1\0");
        mb_u32(&mut meta, 0, true);
        meta.push(1); // type trees enabled
        mb_u32(&mut meta, 2, true); // type count
        // Type A: class 1, with a tree blob and (v>=21) an
        // empty dependency array.
        mb_i32(&mut meta, 1, true);
        meta.push(0);
        mb_i16(&mut meta, -1, true);
        meta.extend_from_slice(&[0x61; 16]); // type hash
        mb_u32(&mut meta, 2, true); // blob node count
        mb_u32(&mut meta, 8, true); // blob string-buffer size
        meta.extend_from_slice(&[0; 64]); // 2 nodes x 32 bytes
        meta.extend_from_slice(b"GameObj\0"); // string buffer
        mb_i32(&mut meta, 0, true); // type dependencies: none
        // Type B: class 114 (MonoBehaviour), empty blob.
        mb_i32(&mut meta, CLASS_MONO_BEHAVIOUR as i32, true);
        meta.push(0);
        mb_i16(&mut meta, 0, true);
        meta.extend_from_slice(&[0x62; 16]); // script id
        meta.extend_from_slice(&[0x63; 16]); // type hash
        mb_u32(&mut meta, 0, true);
        mb_u32(&mut meta, 0, true);
        mb_i32(&mut meta, 0, true);
        // Objects: one class-1 object, 4 payload bytes.
        // Object rows start 4-aligned in the metadata.
        mb_u32(&mut meta, 1, true);
        while !meta.len().is_multiple_of(4) {
            meta.push(0);
        }
        mb_i64(&mut meta, 5, true);
        mb_u32(&mut meta, 0, true);
        mb_u32(&mut meta, 0, true);
        mb_u32(&mut meta, 4, true);
        mb_i32(&mut meta, 0, true);
        mb_i32(&mut meta, 0, true); // script types: none
        mb_i32(&mut meta, 0, true); // externals: none
        let data_offset = 48 + meta.len() as u64;
        let file_size = data_offset + 4;
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&(meta.len() as u32).to_be_bytes());
        out.extend_from_slice(&(file_size as u32).to_be_bytes());
        out.extend_from_slice(&22_u32.to_be_bytes());
        out.extend_from_slice(&(data_offset as u32).to_be_bytes());
        out.push(0);
        out.extend_from_slice(&[0; 3]);
        out.extend_from_slice(&(meta.len() as u32).to_be_bytes());
        out.extend_from_slice(&file_size.to_be_bytes());
        out.extend_from_slice(&data_offset.to_be_bytes());
        out.extend_from_slice(&0_i64.to_be_bytes());
        out.extend_from_slice(&meta);
        out.extend_from_slice(&[1, 2, 3, 4]);
        out
    }

    #[test]
    fn mb_census_walks_files_with_type_trees() {
        let root = mb_temp_dir("treed");
        fs::write(root.join("resources.assets"), mb_build_sf_treed()).unwrap();
        let value = mb_run_census(&root);
        let record = mb_record(&value);
        assert_eq!(record["files_examined"], 1);
        assert_eq!(record["files_failed"].as_array().unwrap().len(), 0);
        assert_eq!(record["totals"]["monobehaviours"], 0);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn mb_externals_walk_returns_base_names() {
        let objects = vec![MbFixtureObject {
            class_id: CLASS_MONO_SCRIPT,
            path_id: 1,
            payload: mb_script_payload("A", "", "B", true),
        }];
        let bytes = mb_build_sf(
            true,
            &objects,
            &["Assets/first.assets", "C:\\x\\second.assets"],
        );
        let names = parse_sf_externals(&bytes).unwrap();
        assert_eq!(
            names,
            vec!["first.assets".to_string(), "second.assets".to_string()]
        );
    }

    // ---------------------------------------------------------
    // Media-object census + extraction (commission ③)
    // ---------------------------------------------------------

    fn media_i32(out: &mut Vec<u8>, value: i32, little: bool) {
        if little {
            out.extend_from_slice(&value.to_le_bytes());
        } else {
            out.extend_from_slice(&value.to_be_bytes());
        }
    }

    fn media_u32(out: &mut Vec<u8>, value: u32, little: bool) {
        media_i32(out, value as i32, little);
    }

    fn media_i64(out: &mut Vec<u8>, value: i64, little: bool) {
        media_u64(out, value as u64, little);
    }

    fn media_u64(out: &mut Vec<u8>, value: u64, little: bool) {
        if little {
            out.extend_from_slice(&value.to_le_bytes());
        } else {
            out.extend_from_slice(&value.to_be_bytes());
        }
    }

    fn media_f32(out: &mut Vec<u8>, value: f32, little: bool) {
        media_u32(out, value.to_bits(), little);
    }

    fn media_align(out: &mut Vec<u8>) {
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }

    fn media_string(out: &mut Vec<u8>, text: &str, little: bool) {
        media_i32(out, text.len() as i32, little);
        out.extend_from_slice(text.as_bytes());
        media_align(out);
    }

    fn media_bool(out: &mut Vec<u8>, value: bool) {
        out.push(u8::from(value));
    }

    /// A version-22 SerializedFile with type trees
    /// disabled and an arbitrary type table (the
    /// `mb_build_sf` shape, generalised past 114/115).
    fn media_build_sf(little: bool, types: &[i32], objects: &[(i64, i32, Vec<u8>)]) -> Vec<u8> {
        let mut meta: Vec<u8> = Vec::new();
        meta.extend_from_slice(b"2022.3.62f3\0");
        media_u32(&mut meta, 0, little);
        meta.push(0); // type trees disabled
        media_u32(&mut meta, types.len() as u32, little);
        for (index, class_id) in types.iter().enumerate() {
            media_i32(&mut meta, *class_id, little);
            meta.push(0); // is_stripped
            if little {
                meta.extend_from_slice(&(index as i16).to_le_bytes());
            } else {
                meta.extend_from_slice(&(index as i16).to_be_bytes());
            }
            meta.extend_from_slice(&[0x52; 16]); // type hash
        }
        media_u32(&mut meta, objects.len() as u32, little);
        let mut start: u64 = 0;
        for (path_id, type_index, payload) in objects {
            while !meta.len().is_multiple_of(4) {
                meta.push(0);
            }
            if little {
                meta.extend_from_slice(&path_id.to_le_bytes());
                meta.extend_from_slice(&start.to_le_bytes());
            } else {
                meta.extend_from_slice(&path_id.to_be_bytes());
                meta.extend_from_slice(&start.to_be_bytes());
            }
            start += payload.len() as u64;
            media_u32(&mut meta, payload.len() as u32, little);
            media_i32(&mut meta, *type_index, little);
        }
        media_i32(&mut meta, 0, little); // script types: none
        media_i32(&mut meta, 0, little); // externals: none
        let data_offset = 48 + meta.len() as u64;
        let file_size = data_offset + start;
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&(meta.len() as u32).to_be_bytes());
        out.extend_from_slice(&(file_size as u32).to_be_bytes());
        out.extend_from_slice(&22_u32.to_be_bytes());
        out.extend_from_slice(&(data_offset as u32).to_be_bytes());
        out.push(if little { 0 } else { 1 });
        out.extend_from_slice(&[0; 3]);
        out.extend_from_slice(&(meta.len() as u32).to_be_bytes());
        out.extend_from_slice(&file_size.to_be_bytes());
        out.extend_from_slice(&data_offset.to_be_bytes());
        out.extend_from_slice(&0_i64.to_be_bytes());
        out.extend_from_slice(&meta);
        for (_, _, payload) in objects {
            out.extend_from_slice(payload);
        }
        out
    }

    fn media_audio_payload(little: bool) -> Vec<u8> {
        let mut out = Vec::new();
        media_string(&mut out, "SE_test", little);
        media_i32(&mut out, 0, little); // m_LoadType
        media_i32(&mut out, 2, little); // m_Channels
        media_i32(&mut out, 44_100, little); // m_Frequency
        media_i32(&mut out, 16, little); // m_BitsPerSample
        media_f32(&mut out, 1.5, little); // m_Length
        media_bool(&mut out, false); // m_IsTrackerFormat
        media_bool(&mut out, false); // m_Ambisonic
        media_i32(&mut out, 0, little); // m_SubsoundIndex
        media_bool(&mut out, true); // m_PreloadAudioData
        media_bool(&mut out, false); // m_LoadInBackground
        media_bool(&mut out, true); // m_Legacy3D
        media_align(&mut out);
        media_string(&mut out, "sharedassets0.resource", little);
        media_u64(&mut out, 128, little); // m_Offset
        media_u64(&mut out, 4096, little); // m_Size
        media_i32(&mut out, 1, little); // m_CompressionFormat (Vorbis)
        out
    }

    fn media_keyframes(out: &mut Vec<u8>, components: usize, times: &[f32], little: bool) {
        media_i32(out, times.len() as i32, little);
        for time in times {
            media_f32(out, *time, little);
            for _ in 0..(components * 3) {
                media_f32(out, 0.0, little);
            }
            media_i32(out, 0, little); // weighted mode
            for _ in 0..(components * 2) {
                media_f32(out, 0.0, little);
            }
        }
        media_i32(out, 1, little); // m_PreInfinity
        media_i32(out, 2, little); // m_PostInfinity
        media_i32(out, 0, little); // m_RotationOrder
    }

    fn media_muscle_clip(little: bool) -> Vec<u8> {
        let mut out = Vec::new();
        // HumanPose: RootX xform (10 floats), look-at
        // position (3) + weight (4), no goals, two hand
        // poses (xform + empty DoF + 4 floats), empty
        // DoF and TDoF arrays.
        for _ in 0..17 {
            media_f32(&mut out, 0.0, little);
        }
        media_i32(&mut out, 0, little); // goals
        for _ in 0..2 {
            for _ in 0..10 {
                media_f32(&mut out, 0.0, little);
            }
            media_i32(&mut out, 0, little); // hand DoF
            for _ in 0..4 {
                media_f32(&mut out, 0.0, little);
            }
        }
        media_i32(&mut out, 0, little); // DoF array
        media_i32(&mut out, 0, little); // TDoF array
        for _ in 0..43 {
            media_f32(&mut out, 0.0, little);
        }
        // StreamedClip: no words, curve counts 0.
        media_i32(&mut out, 0, little);
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        // DenseClip: 10 frames, 3 curves, 30 Hz, 30 samples.
        media_i32(&mut out, 10, little);
        media_u32(&mut out, 3, little);
        media_f32(&mut out, 30.0, little);
        media_f32(&mut out, 0.0, little);
        media_i32(&mut out, 30, little);
        for _ in 0..30 {
            media_f32(&mut out, 0.0, little);
        }
        media_i32(&mut out, 0, little); // ConstantClip words
        media_f32(&mut out, 0.0, little); // m_StartTime
        media_f32(&mut out, 0.5, little); // m_StopTime
        for _ in 0..4 {
            media_f32(&mut out, 0.0, little);
        }
        media_i32(&mut out, 0, little); // m_IndexArray
        media_i32(&mut out, 0, little); // m_ValueArrayDelta
        media_i32(&mut out, 0, little); // m_ValueArrayReferencePose
        for index in 0..11 {
            media_bool(&mut out, index == 1); // m_LoopTime set
        }
        media_align(&mut out);
        out
    }

    fn media_animation_payload(little: bool) -> Vec<u8> {
        let mut out = Vec::new();
        media_string(&mut out, "Clip1", little);
        media_bool(&mut out, false); // m_Legacy
        media_bool(&mut out, false); // m_Compressed
        media_bool(&mut out, true); // m_UseHighQualityCurve
        media_align(&mut out);
        // Rotation curves: one curve, two keyframes.
        media_i32(&mut out, 1, little);
        media_keyframes(&mut out, 4, &[0.0, 0.5], little);
        media_string(&mut out, "root", little);
        media_i32(&mut out, 0, little); // compressed rotation
        media_i32(&mut out, 0, little); // euler
        media_i32(&mut out, 0, little); // position
        media_i32(&mut out, 0, little); // scale
        // Float curves: one curve, one keyframe.
        media_i32(&mut out, 1, little);
        media_keyframes(&mut out, 1, &[0.25], little);
        media_string(&mut out, "blend", little);
        media_string(&mut out, "root", little);
        media_i32(&mut out, 114, little); // class id
        media_i32(&mut out, 0, little); // script file
        media_i64(&mut out, 123, little); // script path
        media_i32(&mut out, 0, little); // flags
        media_i32(&mut out, 0, little); // pptr curves
        media_f32(&mut out, 30.0, little); // m_SampleRate
        media_i32(&mut out, 1, little); // m_WrapMode
        for _ in 0..6 {
            media_f32(&mut out, 0.0, little); // m_Bounds
        }
        let muscle = media_muscle_clip(little);
        media_u32(&mut out, muscle.len() as u32, little);
        out.extend_from_slice(&muscle);
        // Binding constant: one generic binding.
        media_i32(&mut out, 1, little);
        media_u32(&mut out, 7, little); // path
        media_u32(&mut out, 2, little); // attribute
        media_i32(&mut out, 0, little); // script file
        media_i64(&mut out, 0, little); // script path
        media_i32(&mut out, 4, little); // type id
        out.extend_from_slice(&[0; 4]); // custom type + flags
        media_i32(&mut out, 0, little); // pptr curve mapping
        media_bool(&mut out, false); // m_HasGenericRootTransform
        media_bool(&mut out, false); // m_HasMotionFloatCurves
        media_align(&mut out);
        // Events: one.
        media_i32(&mut out, 1, little);
        media_f32(&mut out, 0.25, little);
        media_string(&mut out, "Hit", little);
        media_string(&mut out, "", little);
        media_i32(&mut out, 0, little);
        media_i64(&mut out, 0, little);
        media_f32(&mut out, 1.5, little);
        media_i32(&mut out, 3, little);
        media_i32(&mut out, 0, little);
        out
    }

    fn media_texture_payload(little: bool) -> Vec<u8> {
        let mut out = Vec::new();
        media_string(&mut out, "Tex", little);
        media_i32(&mut out, 0, little); // m_ForcedFallbackFormat
        media_bool(&mut out, false); // m_DownscaleFallback
        media_bool(&mut out, false); // m_IsAlphaChannelOptional
        out.extend_from_slice(&[0; 2]); // prefix pad (skip-8 layout)
        media_i32(&mut out, 64, little); // m_Width
        media_i32(&mut out, 32, little); // m_Height
        media_i32(&mut out, 8192, little); // m_CompleteImageSize
        media_i32(&mut out, 0, little); // m_MipsStripped
        media_i32(&mut out, 4, little); // m_TextureFormat (RGBA32)
        media_i32(&mut out, 1, little); // m_MipCount
        media_bool(&mut out, false); // m_IsReadable
        media_bool(&mut out, false); // m_IsPreProcessed
        media_bool(&mut out, false); // m_IgnoreMipmapLimit
        media_align(&mut out);
        media_string(&mut out, "", little); // m_MipmapLimitGroupName
        media_bool(&mut out, true); // m_StreamingMipmaps
        media_i32(&mut out, 0, little); // priority
        media_i32(&mut out, 1, little); // m_ImageCount
        media_i32(&mut out, 2, little); // m_TextureDimension
        for _ in 0..6 {
            media_i32(&mut out, 0, little); // GLTextureSettings
        }
        media_i32(&mut out, 0, little); // m_LightmapFormat
        media_i32(&mut out, 0, little); // m_ColorSpace
        media_align(&mut out);
        media_i32(&mut out, 0, little); // m_PlatformBlob (empty)
        media_i32(&mut out, 0, little); // image data (empty: streamed)
        media_u64(&mut out, 16, little); // stream offset
        media_u32(&mut out, 8192, little); // stream size
        media_string(&mut out, "sharedassets0.assets.resS", little);
        out
    }

    fn media_fixture_dir(tag: &str) -> PathBuf {
        let dir = mb_temp_dir(tag);
        let objects = vec![
            (11_i64, 0_i32, media_audio_payload(true)),
            (12_i64, 1_i32, media_animation_payload(true)),
            (13_i64, 2_i32, media_texture_payload(true)),
        ];
        fs::write(
            dir.join("sharedassets0.assets"),
            media_build_sf(true, &[83, 74, 28], &objects),
        )
        .unwrap();
        // Stream file: 128 filler bytes, then 4,096 bytes
        // starting with the FSB5 magic, plus a second
        // magic for the census count.
        let mut stream = vec![0_u8; 128];
        let mut bank = b"FSB5".to_vec();
        bank.resize(4096, 0);
        stream.extend_from_slice(&bank);
        stream.extend_from_slice(b"FSB5");
        fs::write(dir.join("sharedassets0.resource"), stream).unwrap();
        dir
    }

    fn media_run(dir: &Path, tool: &str) -> Value {
        let cfg = format!(
            "state_dir = {:?}
target_roots = [{:?}]
",
            dir.join("state"),
            dir
        );
        let config = Config::from_toml_str(&cfg).unwrap();
        let args = if tool == "census_unity_media_objects" {
            json!({"target": dir.to_string_lossy()})
        } else {
            json!({
                "output_dir": dir.join("out").to_string_lossy(),
                "target": dir.to_string_lossy(),
            })
        };
        match tool {
            "census_unity_media_objects" => {
                census_unity_media_objects(&Registry::new(), &config, &args).unwrap()
            }
            "extract_unity_audio_clips" => {
                extract_unity_audio_clips(&Registry::new(), &config, &args).unwrap()
            }
            _ => extract_unity_media_objects(&Registry::new(), &config, &args).unwrap(),
        }
    }

    #[test]
    fn media_census_counts_and_facts() {
        let dir = media_fixture_dir("media-census");
        let value = media_run(&dir, "census_unity_media_objects");
        let record = mb_record(&value);
        assert_eq!(record["totals"]["audio_clips"], 1);
        assert_eq!(record["totals"]["animation_clips"], 1);
        assert_eq!(record["totals"]["textures"], 1);
        assert_eq!(record["totals"]["parsed"], 3);
        assert_eq!(record["totals"]["unparsed"], 0);
        assert_eq!(record["fsb5_magics_total"], 2);
        let objects = record["objects"].as_array().unwrap();
        let audio = objects.iter().find(|o| o["class"] == "AudioClip").unwrap();
        assert_eq!(audio["media"]["frequency"], 44_100);
        assert_eq!(audio["media"]["channels"], 2);
        assert_eq!(audio["media"]["compression_format_name"], "Vorbis");
        assert_eq!(audio["media"]["stream"]["source"], "sharedassets0.resource");
        assert_eq!(audio["media"]["stream"]["offset"], 128);
        assert_eq!(audio["media"]["stream"]["size"], 4096);
        let anim = objects
            .iter()
            .find(|o| o["class"] == "AnimationClip")
            .unwrap();
        assert_eq!(anim["media"]["curve_counts"]["rotation"], 1);
        assert_eq!(anim["media"]["curve_counts"]["float"], 1);
        assert_eq!(anim["media"]["keyframes_total"], 3);
        assert_eq!(anim["media"]["events"], 1);
        assert_eq!(
            anim["media"]["muscle_clip"]["dense_clip"]["frame_count"],
            10
        );
        let duration = anim["media"]["duration_seconds"].as_f64().unwrap();
        assert!((duration - 0.5).abs() < 1e-6, "duration {duration}");
        let tex = objects.iter().find(|o| o["class"] == "Texture2D").unwrap();
        assert_eq!(tex["media"]["width"], 64);
        assert_eq!(tex["media"]["height"], 32);
        assert_eq!(tex["media"]["format_name"], "RGBA32");
        assert_eq!(tex["media"]["stream"]["path"], "sharedassets0.assets.resS");
        assert_eq!(tex["media"]["stream"]["offset"], 16);
        assert_eq!(tex["media"]["stream"]["size"], 8192);
    }

    #[test]
    fn media_census_truncated_payload_is_named_unparsed() {
        let dir = mb_temp_dir("media-corrupt");
        let mut payload = media_audio_payload(true);
        payload.truncate(payload.len() - 8);
        let objects = vec![(11_i64, 0_i32, payload)];
        fs::write(
            dir.join("sharedassets0.assets"),
            media_build_sf(true, &[83], &objects),
        )
        .unwrap();
        let value = media_run(&dir, "census_unity_media_objects");
        let record = mb_record(&value);
        assert_eq!(record["totals"]["audio_clips"], 1);
        assert_eq!(record["totals"]["parsed"], 0);
        assert_eq!(record["totals"]["unparsed"], 1);
        assert_eq!(record["unparsed"][0]["path_id"], 11);
    }

    #[test]
    fn media_extract_writes_audio_stream_and_animation_json() {
        let dir = media_fixture_dir("media-extract");
        let value = media_run(&dir, "extract_unity_media_objects");
        let facts = mb_record(&value);
        assert_eq!(facts["extracted"], 2);
        let manifest: Value = serde_json::from_str(
            &fs::read_to_string(dir.join("out").join("manifest.json")).unwrap(),
        )
        .unwrap();
        let entries = manifest["entries"].as_array().unwrap();
        let audio = entries.iter().find(|e| e["class"] == "AudioClip").unwrap();
        assert_eq!(audio["status"], "extracted");
        let written = dir
            .join("out")
            .join(audio["file_written"].as_str().unwrap());
        let bytes = fs::read(&written).unwrap();
        assert_eq!(bytes.len(), 4096);
        assert!(bytes.starts_with(b"FSB5"));
        let anim = entries
            .iter()
            .find(|e| e["class"] == "AnimationClip")
            .unwrap();
        assert_eq!(anim["status"], "extracted");
        let document: Value = serde_json::from_str(
            &fs::read_to_string(dir.join("out").join(anim["file_written"].as_str().unwrap()))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(document["name"], "Clip1");
        // The dense sample array is retained as values,
        // and the raw payload rides along byte-exact.
        assert_eq!(
            document["muscle_clip"]["dense_clip"]["sample_array"]
                .as_array()
                .unwrap()
                .len(),
            30
        );
        let raw = dir.join("out").join(anim["raw_file"].as_str().unwrap());
        assert!(fs::read(&raw).unwrap().len() > 100);
        assert_eq!(document["curves"]["rotation"][0]["path"], "root");
        assert_eq!(
            document["curves"]["rotation"][0]["keyframes"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        let tex = entries.iter().find(|e| e["class"] == "Texture2D").unwrap();
        assert_eq!(tex["status"], "not_extracted");
    }

    /// One AudioClip in a SerializedFile named
    /// `resources.assets` whose stream locator names
    /// `source` -- the Project-exhibitionist seat shape.
    /// `resource` is written as `resources.resource` when
    /// present; `decoy_ress` adds a same-directory
    /// `resources.assets.resS` filled with 0xEE bytes.
    fn resources_audio_fixture(
        tag: &str,
        source: &str,
        offset: u64,
        resource: Option<&[u8]>,
        decoy_ress: bool,
    ) -> (PathBuf, Vec<u8>) {
        let dir = mb_temp_dir(tag);
        let bank = fsb5_fixture_bank(2, 4, &[100, 0, 156, 255, 200, 0, 56, 255]);
        let mut payload = Vec::new();
        media_string(&mut payload, "SE_resources", true);
        media_i32(&mut payload, 0, true);
        media_i32(&mut payload, 1, true);
        media_i32(&mut payload, 44_100, true);
        media_i32(&mut payload, 16, true);
        media_f32(&mut payload, 0.0000907, true);
        media_bool(&mut payload, false);
        media_bool(&mut payload, false);
        media_i32(&mut payload, 0, true);
        media_bool(&mut payload, true);
        media_bool(&mut payload, false);
        media_bool(&mut payload, true);
        media_align(&mut payload);
        media_string(&mut payload, source, true);
        media_u64(&mut payload, offset, true);
        media_u64(&mut payload, bank.len() as u64, true);
        media_i32(&mut payload, 0, true);
        let objects = vec![(31_i64, 0_i32, payload)];
        fs::write(
            dir.join("resources.assets"),
            media_build_sf(true, &[83], &objects),
        )
        .unwrap();
        if let Some(bytes) = resource {
            fs::write(dir.join("resources.resource"), bytes).unwrap();
        }
        if decoy_ress {
            fs::write(dir.join("resources.assets.resS"), vec![0xEE_u8; 8192]).unwrap();
        }
        (dir, bank)
    }

    #[test]
    fn resources_resource_sibling_resolves_and_ress_decoy_is_never_substituted() {
        // Validation: the named `.resource` sibling is
        // present (the title's real layout); a same-size
        // `.resS` decoy sits beside it. Both extraction
        // surfaces must extract the `.resource` range
        // byte-exact, never the decoy.
        let bank = fsb5_fixture_bank(2, 4, &[100, 0, 156, 255, 200, 0, 56, 255]);
        let (dir, _) = resources_audio_fixture(
            "ress-cure-named-sibling",
            "resources.resource",
            0,
            Some(&bank),
            true,
        );
        let value = audio_clip_run(&dir);
        let facts = mb_record(&value);
        assert_eq!(facts["extracted"], 1);
        assert_eq!(facts["subsounds_decoded"], 1);
        let manifest = audio_clip_manifest(&dir);
        let entry = &manifest["entries"][0];
        assert_eq!(entry["status"], "extracted");
        let written = dir
            .join("out")
            .join(entry["file_written"].as_str().unwrap());
        assert_eq!(fs::read(&written).unwrap(), bank);
        let value = media_run(&dir, "extract_unity_media_objects");
        let facts = mb_record(&value);
        assert_eq!(facts["extracted"], 1);
    }

    #[test]
    fn resources_resource_range_read_at_large_offset_in_sparse_sibling() {
        // Validation: the audio leg reads the declared
        // range by seek in a large sparse sibling (the
        // ranged shape), at an offset past 255 MiB.
        use std::io::Write as _;
        let bank = fsb5_fixture_bank(2, 4, &[100, 0, 156, 255, 200, 0, 56, 255]);
        let offset = 255 * 1024 * 1024_u64;
        let dir = mb_temp_dir("ress-cure-sparse");
        let file = fs::File::create(dir.join("resources.resource")).unwrap();
        file.set_len(offset + bank.len() as u64).unwrap();
        drop(file);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .open(dir.join("resources.resource"))
            .unwrap();
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(&bank).unwrap();
        drop(file);
        // Rebuild the fixture's SerializedFile with the
        // large offset, reusing the builder by writing
        // the sibling first is not possible (the builder
        // writes its own), so construct the SF directly.
        let mut payload = Vec::new();
        media_string(&mut payload, "SE_sparse", true);
        media_i32(&mut payload, 0, true);
        media_i32(&mut payload, 1, true);
        media_i32(&mut payload, 44_100, true);
        media_i32(&mut payload, 16, true);
        media_f32(&mut payload, 0.0000907, true);
        media_bool(&mut payload, false);
        media_bool(&mut payload, false);
        media_i32(&mut payload, 0, true);
        media_bool(&mut payload, true);
        media_bool(&mut payload, false);
        media_bool(&mut payload, true);
        media_align(&mut payload);
        media_string(&mut payload, "resources.resource", true);
        media_u64(&mut payload, offset, true);
        media_u64(&mut payload, bank.len() as u64, true);
        media_i32(&mut payload, 0, true);
        let objects = vec![(31_i64, 0_i32, payload)];
        fs::write(
            dir.join("resources.assets"),
            media_build_sf(true, &[83], &objects),
        )
        .unwrap();
        let value = audio_clip_run(&dir);
        let facts = mb_record(&value);
        assert_eq!(facts["extracted"], 1);
        let manifest = audio_clip_manifest(&dir);
        let entry = &manifest["entries"][0];
        let written = dir
            .join("out")
            .join(entry["file_written"].as_str().unwrap());
        assert_eq!(fs::read(&written).unwrap(), bank);
    }

    #[test]
    fn missing_resources_resource_refuses_and_names_present_ress_sibling() {
        // Adversarial -- the Project-exhibitionist R-6
        // reproduction: the seat holds only
        // `resources.assets` + `resources.assets.resS`.
        // The clip must refuse (the `.resS` bytes are a
        // different stream and are never substituted),
        // and the reason must name the missing locator
        // AND the sibling that is present.
        let (dir, _bank) =
            resources_audio_fixture("ress-cure-missing", "resources.resource", 0, None, true);
        let value = audio_clip_run(&dir);
        let facts = mb_record(&value);
        assert_eq!(facts["extracted"], 0);
        let manifest = audio_clip_manifest(&dir);
        let entry = &manifest["entries"][0];
        assert_eq!(entry["status"], "not_extracted");
        let reason = entry["reason"].as_str().unwrap();
        assert!(reason.contains("resources.resource"), "{reason}");
        assert!(
            reason.contains("sibling stream files present: resources.assets.resS"),
            "{reason}"
        );
        assert!(!dir.join("out").join("audio").exists());
        let value = media_run(&dir, "extract_unity_media_objects");
        let facts = mb_record(&value);
        assert_eq!(facts["extracted"], 0);
    }

    #[test]
    fn stream_range_past_sibling_eof_is_refused() {
        // Adversarial: the named sibling exists but is
        // shorter than the declared range.
        let bank = fsb5_fixture_bank(2, 4, &[100, 0, 156, 255, 200, 0, 56, 255]);
        let truncated = &bank[..bank.len() - 10];
        let (dir, _) = resources_audio_fixture(
            "ress-cure-past-eof",
            "resources.resource",
            0,
            Some(truncated),
            false,
        );
        let value = audio_clip_run(&dir);
        let facts = mb_record(&value);
        assert_eq!(facts["extracted"], 0);
        let manifest = audio_clip_manifest(&dir);
        assert_eq!(manifest["entries"][0]["status"], "not_extracted");
    }

    #[test]
    fn stream_locator_traversal_never_reads_outside_sibling_dir() {
        // Adversarial: a locator naming a parent-relative
        // path reduces to its leaf; the parent file is
        // never read and nothing is extracted.
        let bank = fsb5_fixture_bank(2, 4, &[100, 0, 156, 255, 200, 0, 56, 255]);
        let (dir, _) =
            resources_audio_fixture("ress-cure-traversal", "../secret.resource", 0, None, false);
        let parent = dir.parent().unwrap().to_path_buf();
        fs::write(parent.join("secret.resource"), &bank).unwrap();
        let value = audio_clip_run(&dir);
        let facts = mb_record(&value);
        assert_eq!(facts["extracted"], 0);
        let manifest = audio_clip_manifest(&dir);
        assert_eq!(manifest["entries"][0]["status"], "not_extracted");
        let _ = fs::remove_file(parent.join("secret.resource"));
    }

    /// A minimal valid FSB5 bank (version 1 layout):
    /// one subsound, no name table, `data` as the
    /// data section. Mode word: no extra-flag chain,
    /// frequency index 8 (44 100 Hz), mono, data
    /// offset 0, `num_samples` in bits 34+.
    fn fsb5_fixture_bank(codec: u32, num_samples: u64, data: &[u8]) -> Vec<u8> {
        let mut bank = Vec::new();
        bank.extend_from_slice(b"FSB5");
        bank.extend_from_slice(&1_u32.to_le_bytes()); // version
        bank.extend_from_slice(&1_u32.to_le_bytes()); // subsounds
        bank.extend_from_slice(&8_u32.to_le_bytes()); // sample headers size
        bank.extend_from_slice(&0_u32.to_le_bytes()); // name table size
        bank.extend_from_slice(&(data.len() as u32).to_le_bytes());
        bank.extend_from_slice(&codec.to_le_bytes());
        bank.resize(0x3C, 0); // base header (v1)
        let mode: u64 = (num_samples << 34) | (8_u64 << 1);
        bank.extend_from_slice(&mode.to_le_bytes());
        bank.extend_from_slice(data);
        bank
    }

    fn audio_clip_fixture_dir(tag: &str, codec: u32, compression: i32) -> PathBuf {
        let dir = mb_temp_dir(tag);
        // Four PCM16 samples (8 bytes) in the bank data.
        let bank = fsb5_fixture_bank(codec, 4, &[100, 0, 156, 255, 200, 0, 56, 255]);
        let mut payload = Vec::new();
        media_string(&mut payload, "SE_fixture", true);
        media_i32(&mut payload, 0, true); // m_LoadType
        media_i32(&mut payload, 1, true); // m_Channels
        media_i32(&mut payload, 44_100, true); // m_Frequency
        media_i32(&mut payload, 16, true); // m_BitsPerSample
        media_f32(&mut payload, 0.0000907, true); // m_Length
        media_bool(&mut payload, false); // m_IsTrackerFormat
        media_bool(&mut payload, false); // m_Ambisonic
        media_i32(&mut payload, 0, true); // m_SubsoundIndex
        media_bool(&mut payload, true); // m_PreloadAudioData
        media_bool(&mut payload, false); // m_LoadInBackground
        media_bool(&mut payload, true); // m_Legacy3D
        media_align(&mut payload);
        media_string(&mut payload, "sharedassets0.resource", true);
        media_u64(&mut payload, 0, true); // m_Offset
        media_u64(&mut payload, bank.len() as u64, true); // m_Size
        media_i32(&mut payload, compression, true); // m_CompressionFormat
        let objects = vec![(21_i64, 0_i32, payload)];
        fs::write(
            dir.join("sharedassets0.assets"),
            media_build_sf(true, &[83], &objects),
        )
        .unwrap();
        fs::write(dir.join("sharedassets0.resource"), bank).unwrap();
        dir
    }

    fn audio_clip_run(dir: &Path) -> Value {
        let cfg = format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            dir.join("state"),
            dir
        );
        let config = Config::from_toml_str(&cfg).unwrap();
        let args = json!({
            "output_dir": dir.join("out").to_string_lossy(),
            "target": dir.to_string_lossy(),
        });
        extract_unity_audio_clips(&Registry::new(), &config, &args).unwrap()
    }

    fn audio_clip_manifest(dir: &Path) -> Value {
        serde_json::from_str(&fs::read_to_string(dir.join("out").join("manifest.json")).unwrap())
            .unwrap()
    }

    #[test]
    fn audio_clip_rung_decodes_pcm_subsound_to_verified_wav() {
        let dir = audio_clip_fixture_dir("audio-clip-pcm", 2, 0);
        let value = audio_clip_run(&dir);
        let facts = mb_record(&value);
        assert_eq!(facts["entries"], 1);
        assert_eq!(facts["extracted"], 1);
        assert_eq!(facts["subsounds"], 1);
        assert_eq!(facts["subsounds_decoded"], 1);
        let manifest = audio_clip_manifest(&dir);
        let entry = &manifest["entries"][0];
        assert_eq!(entry["status"], "extracted");
        assert_eq!(entry["media"]["name"], "SE_fixture");
        assert_eq!(entry["fsb_banks"], 1);
        let sub = &entry["subsounds"][0];
        assert_eq!(sub["codec"], "pcm16");
        assert_eq!(sub["num_samples"], 4);
        assert_eq!(sub["decode_status"], "decoded");
        assert_eq!(sub["decoded_artifact"]["kind"], "decoded-pcm");
        assert_eq!(sub["decoded_artifact"]["wav"]["samples_per_channel"], 4);
        assert_eq!(sub["decoded_artifact"]["wav"]["sample_rate"], 44_100);
        let wav = dir
            .join("out")
            .join(sub["decoded_artifact"]["path"].as_str().unwrap());
        let bytes = fs::read(&wav).unwrap();
        assert_eq!(bytes.len(), 44 + 8);
        assert!(bytes.starts_with(b"RIFF"));
    }

    #[test]
    fn audio_clip_rung_records_vorbis_not_attempted_without_decoder_allowlist() {
        let dir = audio_clip_fixture_dir("audio-clip-vorbis", 15, 1);
        let value = audio_clip_run(&dir);
        let facts = mb_record(&value);
        assert_eq!(facts["extracted"], 1);
        assert_eq!(facts["subsounds"], 1);
        assert_eq!(facts["subsounds_decoded"], 0);
        let manifest = audio_clip_manifest(&dir);
        let sub = &manifest["entries"][0]["subsounds"][0];
        assert_eq!(sub["codec"], "vorbis");
        assert_eq!(sub["decode_status"], "not_attempted");
        // The raw FSB artifact still landed, byte-exact.
        let raw = dir
            .join("out")
            .join(manifest["entries"][0]["file_written"].as_str().unwrap());
        assert!(fs::read(&raw).unwrap().starts_with(b"FSB5"));
    }
}
