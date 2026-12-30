//! Mesh-format censuses (R8): FBX binary and glTF.
//!
//! FBX binary: the census reads the file header and
//! walks the node tree, recording node names and counts
//! only — property payloads are skipped by their
//! declared list length, never interpreted, and full
//! FBX geometry parsing is out of scope by design. Both
//! node-record widths are handled (32-bit offsets before
//! format version 7500, 64-bit from 7500). The walk is
//! depth- and count-bounded and fails closed on any
//! offset that does not advance or leaves the parent.
//!
//! glTF: `.gltf` is JSON and `.glb` carries the same
//! JSON in its first chunk; the census reports nodes,
//! meshes with per-primitive morph-target counts (the
//! facial-expression channel of the format), skins and
//! joint counts, animations, and materials — structure
//! as data, no geometry decoding.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::{
    ARCHIVE_TARGET_BYTES_MAX, FBX_DEPTH_MAX, FBX_NODES_MAX, GLTF_BYTES_MAX, GLTF_ITEMS_MAX,
    NAVMESH_TILES_MAX,
};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, FathomError>;

const FBX_MAGIC: &[u8; 23] = b"Kaydara FBX Binary  \x00\x1a\x00";
/// Format version at which node records widen to u64.
const FBX_WIDE_FROM: u32 = 7500;

fn mismatch(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

fn read_at(file: &mut File, offset: u64, count: usize) -> Result<Vec<u8>> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|error| mismatch(format!("cannot seek mesh file: {error}")))?;
    let mut buffer = vec![0u8; count];
    file.read_exact(&mut buffer)
        .map_err(|error| mismatch(format!("cannot read mesh file: {error}")))?;
    Ok(buffer)
}

// ---------------------------------------------------------------- FBX

/// Accumulates the FBX node census.
#[derive(Default)]
struct FbxWalk {
    /// Total nodes visited (excluding null sentinels).
    nodes: u64,
    /// Node-name histogram.
    names: std::collections::BTreeMap<String, u64>,
    /// Deepest nesting seen.
    max_depth: usize,
}

/// Read one node record at `pos` in `bytes` (the whole
/// file, bounded by the archive target bound); returns
/// the offset just past the node and whether it was the
/// null sentinel. `wide` selects the u64 record form.
fn fbx_node(
    bytes: &[u8],
    pos: usize,
    parent_end: usize,
    wide: bool,
    depth: usize,
    walk: &mut FbxWalk,
) -> Result<(usize, bool)> {
    let word = if wide { 8 } else { 4 };
    let header_len = word * 3 + 1;
    let header = bytes
        .get(pos..pos + header_len)
        .ok_or_else(|| mismatch("fbx node header is truncated".into()))?;
    let read_word = |at: usize| -> u64 {
        if wide {
            u64::from_le_bytes(header[at..at + 8].try_into().unwrap_or([0; 8]))
        } else {
            u32::from_le_bytes(header[at..at + 4].try_into().unwrap_or([0; 4])) as u64
        }
    };
    let end = read_word(0) as usize;
    if end == 0 {
        // Null sentinel record.
        return Ok((pos + header_len, true));
    }
    if end <= pos || end > parent_end || end > bytes.len() {
        return Err(mismatch("fbx node end offset leaves its parent".into()));
    }
    let property_len = read_word(word * 2) as usize;
    let name_len = header[word * 3] as usize;
    let name_at = pos + header_len;
    let name_bytes = bytes
        .get(name_at..name_at + name_len)
        .ok_or_else(|| mismatch("fbx node name is truncated".into()))?;
    let name = String::from_utf8(name_bytes.to_vec())
        .map_err(|_| mismatch("fbx node name is not UTF-8".into()))?;
    walk.nodes += 1;
    if walk.nodes > FBX_NODES_MAX as u64 {
        return Err(mismatch("fbx node count exceeds the census bound".into()));
    }
    *walk.names.entry(name).or_insert(0) += 1;
    walk.max_depth = walk.max_depth.max(depth);
    let children_at = name_at + name_len + property_len;
    if children_at > end {
        return Err(mismatch("fbx node properties overrun the node".into()));
    }
    // Children live between the property block and the
    // end offset; a node whose remaining room equals one
    // sentinel has no children (leaf data nodes carry no
    // trailing sentinel when the space is exact).
    if depth + 1 > FBX_DEPTH_MAX {
        return Err(mismatch("fbx nesting exceeds the census bound".into()));
    }
    let sentinel = header_len;
    let mut cursor = children_at;
    while cursor + sentinel <= end {
        let (next, was_null) = fbx_node(bytes, cursor, end, wide, depth + 1, walk)?;
        if next <= cursor {
            return Err(mismatch("fbx node walk does not advance".into()));
        }
        cursor = next;
        if was_null {
            break;
        }
    }
    if cursor != end {
        return Err(mismatch(
            "fbx node children do not tile the node exactly".into(),
        ));
    }
    Ok((end, false))
}

pub fn inspect_fbx_binary(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, ARCHIVE_TARGET_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let file_len = subject.size_bytes;
    let mut evidence = Evidence::new("inspect_fbx_binary", "mesh");
    evidence.subject = Some(subject);
    let mut file =
        File::open(&path).map_err(|error| mismatch(format!("cannot open fbx file: {error}")))?;
    let bytes = read_at(&mut file, 0, file_len as usize)?;
    if bytes.len() < 27 || &bytes[0..23] != FBX_MAGIC {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            "target lacks the FBX binary magic (Kaydara FBX Binary)",
        ));
    }
    let version = u32::from_le_bytes(bytes[23..27].try_into().unwrap_or([0; 4]));
    let wide = version >= FBX_WIDE_FROM;
    let mut walk = FbxWalk::default();
    let mut pos = 27usize;
    while pos < bytes.len() {
        let (next, was_null) = fbx_node(&bytes, pos, bytes.len(), wide, 0, &mut walk)?;
        if next <= pos {
            return Err(mismatch("fbx top-level walk does not advance".into()));
        }
        pos = next;
        if was_null {
            break;
        }
    }
    let histogram: Vec<Value> = walk
        .names
        .iter()
        .map(|(name, count)| json!({"count": count, "name": name}))
        .collect();
    let document = json!({
        "node_names": histogram,
        "nodes": walk.nodes,
        "version": version,
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "fbx_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    let count_of = |name: &str| walk.names.get(name).copied().unwrap_or(0);
    evidence.add_finding(Finding::new(
        "fbx_binary",
        Confidence::Observed,
        json!({
            "counts": {
                "deformers": count_of("Deformer"),
                "geometries": count_of("Geometry"),
                "materials": count_of("Material"),
                "models": count_of("Model"),
                "textures": count_of("Texture"),
            },
            "export_digest": digest,
            "format": "FBX binary (node-tree census; properties not interpreted)",
            "max_depth": walk.max_depth,
            "nodes": walk.nodes,
            "target_sha256": sha256,
            "version": version,
        }),
    ));
    evidence.add_finding(Finding::new(
        "node_names",
        Confidence::Observed,
        json!({
            "entries": document["node_names"],
            "returned": walk.names.len(),
            "total": walk.names.len(),
        }),
    ));
    evidence.add_unknown(
        "geometry",
        "FBX property payloads (vertices, indices, skin weights) are skipped by declared length, not parsed",
    );
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

// ----------------------------------------------------------------
// Detour navmesh tile census: recognise Detour (Recast
// runtime) tile data — a stream of dtMeshHeader-framed tile
// blobs as a game artefact carries them — and report the
// tile structure: tile/polygon/detail/vertex/link/BV counts,
// off-mesh connections, the polyref width the stream was
// built with, and the union bounds. Census only: nothing is
// generated, linked, or queried — fathom censuses, engines
// navigate.
//
// Format facts (dtMeshHeader and the tile payload layout,
// read as text from the upstream Detour headers for this
// census; the implementation is clean-room):
//   header, 100 bytes, little-endian fields in order:
//     magic i32 ('D'<<24|'N'<<16|'A'<<8|'V'), version i32
//     (7), x/y/layer i32, userId u32, polyCount, vertCount,
//     maxLinkCount, detailMeshCount, detailVertCount,
//     detailTriCount, bvNodeCount, offMeshConCount,
//     offMeshBase (all i32), walkableHeight/Radius/Climb
//     f32, bmin[3] f32, bmax[3] f32, bvQuantFactor f32.
//   payload sections, in order, each sized by its header
//   count: verts (vertCount * 3 f32), polys (polyCount *
//   32-byte dtPoly), links (maxLinkCount * dtLink),
//   detail meshes (detailMeshCount * 12-byte dtPolyDetail),
//   detail verts (detailVertCount * 3 f32), detail tris
//   (detailTriCount * 4 bytes), BV nodes (bvNodeCount *
//   16-byte dtBVNode), off-mesh connections
//   (offMeshConCount * 36-byte dtOffMeshConnection).
//   dtLink is the one width-dependent section: its leading
//   polyref is 4 bytes in a 32-bit-polyref build (dtLink 12
//   bytes) and 8 bytes in a 64-bit build (dtLink 16 bytes).
//   The width is therefore resolved by exact fit: the stream
//   must tile the file exactly under one width; when both
//   widths fit (only possible with no links anywhere) the
//   width is reported as undetermined, never guessed.

/// Detour tile magic, as the little-endian u32 on disk.
const NAVMESH_MAGIC: u32 = 0x444e_4156;
/// The tile data format version this census recognises.
const NAVMESH_VERSION: i32 = 7;
/// Byte length of the Detour tile header.
const NAVMESH_HEADER_BYTES: usize = 100;

/// One tile's census row.
struct NavmeshTile {
    /// Tile grid x.
    x: i32,
    /// Tile grid y.
    y: i32,
    /// Tile layer.
    layer: i32,
    /// Polygons in the tile.
    polys: u64,
    /// Vertices in the tile.
    verts: u64,
    /// Allocated links in the tile.
    links: u64,
    /// Detail sub-meshes in the tile.
    detail_meshes: u64,
    /// Detail-mesh unique vertices.
    detail_verts: u64,
    /// Detail-mesh triangles.
    detail_tris: u64,
    /// Bounding-volume nodes.
    bv_nodes: u64,
    /// Off-mesh connections.
    off_mesh_cons: u64,
    /// Byte length of the tile blob.
    data_bytes: u64,
    /// Tile AABB minimum.
    bmin: [f32; 3],
    /// Tile AABB maximum.
    bmax: [f32; 3],
}

/// A whole-stream Detour navmesh census.
struct NavmeshCensus {
    /// Polyref width in bits: 32 or 64, or 0 when the stream
    /// carries no links and the width cannot be determined.
    polyref_bits: u32,
    /// Tiles in file order.
    tiles: Vec<NavmeshTile>,
    /// Union bounds over all tiles.
    bmin: [f32; 3],
    /// Union bounds over all tiles.
    bmax: [f32; 3],
}

fn navmesh_i32(bytes: &[u8], at: usize) -> i32 {
    i32::from_le_bytes(bytes[at..at + 4].try_into().unwrap_or([0; 4]))
}

fn navmesh_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap_or([0; 4]))
}

fn navmesh_f32(bytes: &[u8], at: usize) -> f32 {
    f32::from_le_bytes(bytes[at..at + 4].try_into().unwrap_or([0; 4]))
}

/// A header count field: negative counts are corrupt data,
/// never a size.
fn navmesh_count(bytes: &[u8], at: usize, field: &str) -> Result<u64> {
    let value = navmesh_i32(bytes, at);
    if value < 0 {
        return Err(mismatch(format!(
            "detour tile header {field} is negative ({value})"
        )));
    }
    Ok(value as u64)
}

/// Parse the tile stream under one polyref width hypothesis
/// (`link_bytes` 12 for 32-bit refs, 16 for 64-bit). Every
/// tile must start with the magic and tile the stream
/// exactly; any deviation is a typed refusal.
fn navmesh_parse(bytes: &[u8], link_bytes: u64) -> Result<Vec<NavmeshTile>> {
    let mut tiles: Vec<NavmeshTile> = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        if tiles.len() >= NAVMESH_TILES_MAX {
            return Err(mismatch(
                "detour tile count exceeds the census bound".into(),
            ));
        }
        let header = bytes
            .get(pos..pos + NAVMESH_HEADER_BYTES)
            .ok_or_else(|| mismatch("detour tile header is truncated".into()))?;
        if navmesh_u32(header, 0) != NAVMESH_MAGIC {
            return Err(FathomError::new(
                ErrorCode::UnsupportedTarget,
                "target lacks the Detour navmesh tile magic (DNAV)",
            ));
        }
        let version = navmesh_i32(header, 4);
        if version != NAVMESH_VERSION {
            return Err(FathomError::new(
                ErrorCode::UnsupportedTarget,
                format!("Detour navmesh tile version {version} is not supported (7 only)"),
            ));
        }
        let polys = navmesh_count(header, 24, "polyCount")?;
        let verts = navmesh_count(header, 28, "vertCount")?;
        let links = navmesh_count(header, 32, "maxLinkCount")?;
        let detail_meshes = navmesh_count(header, 36, "detailMeshCount")?;
        let detail_verts = navmesh_count(header, 40, "detailVertCount")?;
        let detail_tris = navmesh_count(header, 44, "detailTriCount")?;
        let bv_nodes = navmesh_count(header, 48, "bvNodeCount")?;
        let off_mesh_cons = navmesh_count(header, 52, "offMeshConCount")?;
        let off_mesh_base = navmesh_count(header, 56, "offMeshBase")?;
        if off_mesh_base > polys {
            return Err(mismatch(
                "detour tile offMeshBase lies past the polygon array".into(),
            ));
        }
        // Section sizes in payload order; every term is a
        // header count times a fixed record size, summed
        // with checked arithmetic so a hostile count refuses
        // instead of wrapping.
        let sections: [u64; 8] = [
            verts
                .checked_mul(12)
                .ok_or_else(|| mismatch("detour vert section overflows".into()))?,
            polys
                .checked_mul(32)
                .ok_or_else(|| mismatch("detour poly section overflows".into()))?,
            links
                .checked_mul(link_bytes)
                .ok_or_else(|| mismatch("detour link section overflows".into()))?,
            detail_meshes
                .checked_mul(12)
                .ok_or_else(|| mismatch("detour detail mesh section overflows".into()))?,
            detail_verts
                .checked_mul(12)
                .ok_or_else(|| mismatch("detour detail vert section overflows".into()))?,
            detail_tris
                .checked_mul(4)
                .ok_or_else(|| mismatch("detour detail tri section overflows".into()))?,
            bv_nodes
                .checked_mul(16)
                .ok_or_else(|| mismatch("detour bv section overflows".into()))?,
            off_mesh_cons
                .checked_mul(36)
                .ok_or_else(|| mismatch("detour off-mesh section overflows".into()))?,
        ];
        let mut data_bytes = NAVMESH_HEADER_BYTES as u64;
        for section in sections {
            data_bytes = data_bytes
                .checked_add(section)
                .ok_or_else(|| mismatch("detour tile size overflows".into()))?;
        }
        let end = (pos as u64)
            .checked_add(data_bytes)
            .filter(|end| *end <= bytes.len() as u64)
            .ok_or_else(|| mismatch("detour tile sections overrun the file".into()))?;
        let mut bmin = [0f32; 3];
        let mut bmax = [0f32; 3];
        for axis in 0..3 {
            bmin[axis] = navmesh_f32(header, 72 + axis * 4);
            bmax[axis] = navmesh_f32(header, 84 + axis * 4);
            if !bmin[axis].is_finite() || !bmax[axis].is_finite() || bmin[axis] > bmax[axis] {
                return Err(mismatch("detour tile bounds are not a finite AABB".into()));
            }
        }
        tiles.push(NavmeshTile {
            x: navmesh_i32(header, 8),
            y: navmesh_i32(header, 12),
            layer: navmesh_i32(header, 16),
            polys,
            verts,
            links,
            detail_meshes,
            detail_verts,
            detail_tris,
            bv_nodes,
            off_mesh_cons,
            data_bytes,
            bmin,
            bmax,
        });
        pos = end as usize;
    }
    if tiles.is_empty() {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            "target lacks the Detour navmesh tile magic (DNAV)",
        ));
    }
    Ok(tiles)
}

/// Census a whole Detour tile stream, resolving the polyref
/// width by exact fit (see the section note above).
fn navmesh_census(bytes: &[u8]) -> Result<NavmeshCensus> {
    let narrow = navmesh_parse(bytes, 12);
    let wide = navmesh_parse(bytes, 16);
    let (polyref_bits, tiles) = match (narrow, wide) {
        (Ok(tiles), Err(_)) => (32, tiles),
        (Err(_), Ok(tiles)) => (64, tiles),
        (Ok(tiles), Ok(_)) => (0, tiles),
        (Err(error), Err(_)) => return Err(error),
    };
    let mut bmin = [f32::INFINITY; 3];
    let mut bmax = [f32::NEG_INFINITY; 3];
    for tile in &tiles {
        for axis in 0..3 {
            bmin[axis] = bmin[axis].min(tile.bmin[axis]);
            bmax[axis] = bmax[axis].max(tile.bmax[axis]);
        }
    }
    Ok(NavmeshCensus {
        polyref_bits,
        tiles,
        bmin,
        bmax,
    })
}

pub fn census_detour_navmesh(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, ARCHIVE_TARGET_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let file_len = subject.size_bytes;
    let mut evidence = Evidence::new("census_detour_navmesh", "mesh");
    evidence.subject = Some(subject);
    let mut file = File::open(&path)
        .map_err(|error| mismatch(format!("cannot open navmesh file: {error}")))?;
    let bytes = read_at(&mut file, 0, file_len as usize)?;
    let census = navmesh_census(&bytes)?;
    let total = |pick: fn(&NavmeshTile) -> u64| census.tiles.iter().map(pick).sum::<u64>();
    let document = json!({
        "bounds": {"max": census.bmax, "min": census.bmin},
        "polyref_bits": census.polyref_bits,
        "tiles": census.tiles.iter().map(|tile| json!({
            "bounds": {"max": tile.bmax, "min": tile.bmin},
            "bv_nodes": tile.bv_nodes,
            "data_bytes": tile.data_bytes,
            "detail_meshes": tile.detail_meshes,
            "detail_tris": tile.detail_tris,
            "detail_verts": tile.detail_verts,
            "layer": tile.layer,
            "links": tile.links,
            "off_mesh_cons": tile.off_mesh_cons,
            "polys": tile.polys,
            "verts": tile.verts,
            "x": tile.x,
            "y": tile.y,
        })).collect::<Vec<Value>>(),
        "totals": {
            "bv_nodes": total(|tile| tile.bv_nodes),
            "detail_meshes": total(|tile| tile.detail_meshes),
            "detail_tris": total(|tile| tile.detail_tris),
            "detail_verts": total(|tile| tile.detail_verts),
            "links": total(|tile| tile.links),
            "off_mesh_cons": total(|tile| tile.off_mesh_cons),
            "polys": total(|tile| tile.polys),
            "tiles": census.tiles.len(),
            "verts": total(|tile| tile.verts),
        },
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "detour_navmesh_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.add_finding(Finding::new(
        "detour_navmesh",
        Confidence::Observed,
        json!({
            "bounds": document["bounds"],
            "counts": document["totals"],
            "export_digest": digest,
            "format": "Detour navmesh tile data (dtMeshHeader stream, version 7)",
            "polyref_bits": census.polyref_bits,
            "target_sha256": sha256,
        }),
    ));
    evidence.add_finding(Finding::new(
        "tiles",
        Confidence::Observed,
        json!({
            "entries": document["tiles"],
            "returned": census.tiles.len(),
            "total": census.tiles.len(),
        }),
    ));
    if census.polyref_bits == 0 {
        evidence.add_unknown(
            "polyref_width",
            "the stream carries no links, so the 32/64-bit polyref width cannot be determined from tile sizes",
        );
    }
    evidence.add_unknown(
        "tile_payloads",
        "tile payload sections are sized and skipped by header counts, not interpreted (no links are followed, no path is queried)",
    );
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

// ---------------------------------------------------------------- glTF

/// Extract the JSON document of a .gltf or .glb file.
fn gltf_document(bytes: &[u8]) -> Result<Value> {
    if bytes.starts_with(b"glTF") {
        // GLB: 12-byte header, then the JSON chunk
        // (length + "JSON" + payload).
        let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap_or([0; 4]));
        if version != 2 {
            return Err(FathomError::new(
                ErrorCode::UnsupportedTarget,
                format!("GLB version {version} is not supported (2 only)"),
            ));
        }
        let json_len = u32::from_le_bytes(bytes[12..16].try_into().unwrap_or([0; 4])) as usize;
        if bytes.get(16..20) != Some(b"JSON") {
            return Err(mismatch("glb first chunk is not JSON".into()));
        }
        let json_bytes = bytes
            .get(20..20 + json_len)
            .ok_or_else(|| mismatch("glb JSON chunk is truncated".into()))?;
        serde_json::from_slice(json_bytes)
            .map_err(|error| mismatch(format!("glb JSON does not parse: {error}")))
    } else {
        serde_json::from_slice(bytes)
            .map_err(|error| mismatch(format!("gltf JSON does not parse: {error}")))
    }
}

fn array_len(document: &Value, key: &str) -> usize {
    document[key].as_array().map_or(0, Vec::len)
}

pub fn inspect_gltf_model(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, ARCHIVE_TARGET_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let file_len = subject.size_bytes;
    if file_len > GLTF_BYTES_MAX {
        return Err(FathomError::new(
            ErrorCode::ResourceConstraint,
            "gltf file exceeds the census read bound",
        ));
    }
    let mut evidence = Evidence::new("inspect_gltf_model", "mesh");
    evidence.subject = Some(subject);
    let mut file =
        File::open(&path).map_err(|error| mismatch(format!("cannot open gltf file: {error}")))?;
    let bytes = read_at(&mut file, 0, file_len as usize)?;
    let document = gltf_document(&bytes)?;
    if array_len(&document, "nodes") > GLTF_ITEMS_MAX
        || array_len(&document, "meshes") > GLTF_ITEMS_MAX
    {
        return Err(mismatch("gltf item counts exceed the census bound".into()));
    }
    let node_names: Vec<Value> = document["nodes"]
        .as_array()
        .map(|nodes| {
            nodes
                .iter()
                .map(|node| json!({"mesh": node["mesh"], "name": node["name"], "skin": node["skin"]}))
                .collect()
        })
        .unwrap_or_default();
    let meshes: Vec<Value> = document["meshes"]
        .as_array()
        .map(|meshes| {
            meshes
                .iter()
                .map(|mesh| {
                    let primitives = mesh["primitives"].as_array();
                    let morph_targets: Vec<usize> = primitives
                        .map(|rows| {
                            rows.iter()
                                .map(|prim| prim["targets"].as_array().map_or(0, Vec::len))
                                .collect()
                        })
                        .unwrap_or_default();
                    json!({
                        "morph_targets": morph_targets,
                        "name": mesh["name"],
                        "primitives": primitives.map_or(0, Vec::len),
                        "target_names": mesh["extras"]["targetNames"],
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let skins: Vec<Value> = document["skins"]
        .as_array()
        .map(|skins| {
            skins
                .iter()
                .map(|skin| {
                    json!({
                        "joints": skin["joints"].as_array().map_or(0, Vec::len),
                        "name": skin["name"],
                        "skeleton": skin["skeleton"],
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let animations: Vec<Value> = document["animations"]
        .as_array()
        .map(|animations| {
            animations
                .iter()
                .map(|anim| {
                    json!({
                        "channels": anim["channels"].as_array().map_or(0, Vec::len),
                        "name": anim["name"],
                        "samplers": anim["samplers"].as_array().map_or(0, Vec::len),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let facts = json!({
        "animations": animations,
        "asset_version": document["asset"]["version"],
        "counts": {
            "accessors": array_len(&document, "accessors"),
            "animations": array_len(&document, "animations"),
            "images": array_len(&document, "images"),
            "materials": array_len(&document, "materials"),
            "meshes": array_len(&document, "meshes"),
            "nodes": array_len(&document, "nodes"),
            "scenes": array_len(&document, "scenes"),
            "skins": array_len(&document, "skins"),
            "textures": array_len(&document, "textures"),
        },
        "format": "glTF (JSON structure census; buffers not decoded)",
        "meshes": meshes,
        "nodes": node_names,
        "skins": skins,
        "target_sha256": sha256,
    });
    let retained = json!({
        "animations": facts["animations"],
        "counts": facts["counts"],
        "meshes": facts["meshes"],
        "nodes": facts["nodes"],
        "skins": facts["skins"],
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "gltf_census", &retained) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    let mut facts = facts;
    facts["export_digest"] = json!(digest);
    evidence.add_finding(Finding::new("gltf_model", Confidence::Observed, facts));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal wide-format (v7500) FBX with one
    /// top-level "Objects" node holding one "Geometry"
    /// leaf with a 4-byte property block and a sentinel.
    /// Node end offsets are absolute file offsets, as in
    /// the format.
    fn build_fbx() -> Vec<u8> {
        fn node(start: usize, name: &str, props: &[u8], children: &[u8]) -> Vec<u8> {
            let header = 8 * 3 + 1;
            let total = header + name.len() + props.len() + children.len();
            let mut out = Vec::new();
            out.extend_from_slice(&((start + total) as u64).to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes());
            out.extend_from_slice(&(props.len() as u64).to_le_bytes());
            out.push(name.len() as u8);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(props);
            out.extend_from_slice(children);
            out
        }
        let sentinel_len = 8 * 3 + 1;
        // Objects starts at 27; its header+name is 32
        // bytes, so Geometry starts at 59.
        let geometry = node(59, "Geometry", &[1, 2, 3, 4], &vec![0u8; sentinel_len]);
        let objects = node(27, "Objects", &[], &geometry);
        let mut out = Vec::new();
        out.extend_from_slice(FBX_MAGIC);
        out.extend_from_slice(&7500u32.to_le_bytes());
        out.extend_from_slice(&objects);
        out.extend_from_slice(&vec![0u8; sentinel_len]);
        out
    }

    #[test]
    fn validation_fbx_walk_counts_nodes() {
        let bytes = build_fbx();
        let mut walk = FbxWalk::default();
        let mut pos = 27usize;
        while pos < bytes.len() {
            let (next, was_null) =
                fbx_node(&bytes, pos, bytes.len(), true, 0, &mut walk).expect("walk");
            pos = next;
            if was_null {
                break;
            }
        }
        assert_eq!(pos, bytes.len());
        assert_eq!(walk.nodes, 2);
        assert_eq!(walk.names.get("Geometry"), Some(&1));
        assert_eq!(walk.names.get("Objects"), Some(&1));
    }

    #[test]
    fn adversarial_fbx_node_end_out_of_parent_is_refused() {
        let mut bytes = build_fbx();
        // Corrupt the Objects node end offset (at 27).
        bytes[27..35].copy_from_slice(&u64::MAX.to_le_bytes());
        let mut walk = FbxWalk::default();
        let result = fbx_node(&bytes, 27, bytes.len(), true, 0, &mut walk);
        assert!(result.is_err());
    }

    // ------------------------------------------------------------
    // Detour navmesh fixtures: synthetic dtMeshHeader tiles
    // built from the format facts in the census note above.
    // Payload sections are zero-filled at their exact sizes;
    // the census sizes and skips them, never interprets them.

    struct TileSpec {
        x: i32,
        polys: i32,
        verts: i32,
        links: i32,
        detail_meshes: i32,
        detail_verts: i32,
        detail_tris: i32,
        bv_nodes: i32,
        off_mesh_cons: i32,
        off_mesh_base: i32,
    }

    fn build_tile(spec: &TileSpec, link_bytes: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let put_i32 = |out: &mut Vec<u8>, value: i32| {
            out.extend_from_slice(&value.to_le_bytes());
        };
        put_i32(&mut out, NAVMESH_MAGIC as i32);
        put_i32(&mut out, NAVMESH_VERSION);
        put_i32(&mut out, spec.x);
        put_i32(&mut out, 0); // y
        put_i32(&mut out, 0); // layer
        put_i32(&mut out, 0); // userId
        put_i32(&mut out, spec.polys);
        put_i32(&mut out, spec.verts);
        put_i32(&mut out, spec.links);
        put_i32(&mut out, spec.detail_meshes);
        put_i32(&mut out, spec.detail_verts);
        put_i32(&mut out, spec.detail_tris);
        put_i32(&mut out, spec.bv_nodes);
        put_i32(&mut out, spec.off_mesh_cons);
        put_i32(&mut out, spec.off_mesh_base);
        for value in [1.8f32, 0.35, 0.9] {
            out.extend_from_slice(&value.to_le_bytes());
        }
        for value in [-10.0f32, 0.0, -10.0] {
            out.extend_from_slice(&value.to_le_bytes());
        }
        for value in [10.0f32, 3.0, 10.0] {
            out.extend_from_slice(&value.to_le_bytes());
        }
        out.extend_from_slice(&1.0f32.to_le_bytes()); // bvQuantFactor
        assert_eq!(out.len(), NAVMESH_HEADER_BYTES);
        let payload = spec.verts as usize * 12
            + spec.polys as usize * 32
            + spec.links as usize * link_bytes
            + spec.detail_meshes as usize * 12
            + spec.detail_verts as usize * 12
            + spec.detail_tris as usize * 4
            + spec.bv_nodes as usize * 16
            + spec.off_mesh_cons as usize * 36;
        out.resize(out.len() + payload, 0);
        out
    }

    fn spec_single() -> TileSpec {
        TileSpec {
            x: 3,
            polys: 2,
            verts: 4,
            links: 3,
            detail_meshes: 2,
            detail_verts: 5,
            detail_tris: 4,
            bv_nodes: 3,
            off_mesh_cons: 1,
            off_mesh_base: 1,
        }
    }

    #[test]
    fn validation_navmesh_single_tile_32bit() {
        let bytes = build_tile(&spec_single(), 12);
        assert_eq!(bytes.len(), 432);
        let census = navmesh_census(&bytes).expect("census");
        assert_eq!(census.polyref_bits, 32);
        assert_eq!(census.tiles.len(), 1);
        let tile = &census.tiles[0];
        assert_eq!(tile.x, 3);
        assert_eq!(tile.polys, 2);
        assert_eq!(tile.verts, 4);
        assert_eq!(tile.links, 3);
        assert_eq!(tile.detail_meshes, 2);
        assert_eq!(tile.detail_verts, 5);
        assert_eq!(tile.detail_tris, 4);
        assert_eq!(tile.bv_nodes, 3);
        assert_eq!(tile.off_mesh_cons, 1);
        assert_eq!(tile.data_bytes, 432);
        assert_eq!(census.bmin, [-10.0, 0.0, -10.0]);
        assert_eq!(census.bmax, [10.0, 3.0, 10.0]);
    }

    #[test]
    fn validation_navmesh_multi_tile() {
        let mut bytes = build_tile(&spec_single(), 12);
        let second = TileSpec {
            x: 4,
            polys: 1,
            verts: 3,
            links: 1,
            detail_meshes: 1,
            detail_verts: 0,
            detail_tris: 1,
            bv_nodes: 1,
            off_mesh_cons: 0,
            off_mesh_base: 1,
        };
        bytes.extend_from_slice(&build_tile(&second, 12));
        let census = navmesh_census(&bytes).expect("census");
        assert_eq!(census.polyref_bits, 32);
        assert_eq!(census.tiles.len(), 2);
        assert_eq!(census.tiles.iter().map(|tile| tile.polys).sum::<u64>(), 3);
        assert_eq!(
            census
                .tiles
                .iter()
                .map(|tile| tile.off_mesh_cons)
                .sum::<u64>(),
            1
        );
    }

    #[test]
    fn validation_navmesh_64bit_polyref() {
        let bytes = build_tile(&spec_single(), 16);
        let census = navmesh_census(&bytes).expect("census");
        assert_eq!(census.polyref_bits, 64);
        assert_eq!(census.tiles[0].data_bytes, bytes.len() as u64);
    }

    #[test]
    fn adversarial_navmesh_truncated_header_is_refused() {
        let bytes = build_tile(&spec_single(), 12);
        assert!(navmesh_census(&bytes[..50]).is_err());
    }

    #[test]
    fn adversarial_navmesh_bad_magic_is_refused() {
        let mut bytes = build_tile(&spec_single(), 12);
        bytes[0] = b'X';
        assert!(navmesh_census(&bytes).is_err());
    }

    #[test]
    fn adversarial_navmesh_bad_version_is_refused() {
        let mut bytes = build_tile(&spec_single(), 12);
        bytes[4..8].copy_from_slice(&6i32.to_le_bytes());
        assert!(navmesh_census(&bytes).is_err());
    }

    #[test]
    fn adversarial_navmesh_overflowing_counts_are_refused() {
        let mut bytes = build_tile(&spec_single(), 12);
        bytes[24..28].copy_from_slice(&i32::MAX.to_le_bytes());
        assert!(navmesh_census(&bytes).is_err());
    }

    #[test]
    fn adversarial_navmesh_random_bytes_are_refused() {
        // Deterministic pseudo-random bytes (xorshift), no
        // valid magic at the start.
        let mut state = 0x2545_f491u32;
        let bytes: Vec<u8> = (0..512)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                (state >> 24) as u8
            })
            .collect();
        assert!(navmesh_census(&bytes).is_err());
    }

    #[test]
    fn adversarial_navmesh_non_navmesh_file_is_refused() {
        let bytes = build_fbx();
        assert!(navmesh_census(&bytes).is_err());
    }

    #[test]
    fn validation_gltf_json_census() {
        let document = json!({
            "asset": {"version": "2.0"},
            "meshes": [{
                "name": "face",
                "primitives": [{"targets": [{"POSITION": 1}, {"POSITION": 2}]}],
                "extras": {"targetNames": ["smile", "blink"]}
            }],
            "nodes": [{"name": "root", "mesh": 0, "skin": 0}],
            "skins": [{"name": "armature", "joints": [0, 1, 2]}],
            "animations": [{"name": "idle", "channels": [{}], "samplers": [{}]}],
            "scenes": [{}],
        });
        let bytes = serde_json::to_vec(&document).unwrap();
        let parsed = gltf_document(&bytes).expect("parse");
        assert_eq!(array_len(&parsed, "meshes"), 1);
        assert_eq!(
            parsed["meshes"][0]["primitives"][0]["targets"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn adversarial_glb_bad_version_is_refused() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"glTF");
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&20u32.to_le_bytes());
        let result = gltf_document(&bytes);
        assert!(result.is_err());
    }
}

// ----------------------------------------------------------------
// glTF geometry census: decode POSITION/index accessors and
// measure the geometry itself (counts, bounds, topology).
// The structure census above deliberately stops at the JSON;
// this rung is the geometry layer beneath it. Fail-closed:
// external or data-URI buffers, normalised or non-float
// positions, and non-triangle primitives are named, never
// silently absorbed (non-triangle primitives are counted as
// skipped, with their mode recorded).
// ----------------------------------------------------------------

/// Component byte sizes for the glTF component types the
/// geometry census decodes.
fn component_size(component_type: u64) -> Option<usize> {
    match component_type {
        5120 | 5121 => Some(1),
        5122 | 5123 => Some(2),
        5125 | 5126 => Some(4),
        _ => None,
    }
}

/// Components per element for a glTF accessor type string.
fn type_components(accessor_type: &str) -> Option<usize> {
    match accessor_type {
        "SCALAR" => Some(1),
        "VEC2" => Some(2),
        "VEC3" => Some(3),
        "VEC4" => Some(4),
        "MAT2" => Some(4),
        "MAT3" => Some(9),
        "MAT4" => Some(16),
        _ => None,
    }
}

/// The single geometry buffer's bytes: the GLB BIN chunk, or
/// nothing (a `.gltf` whose buffer is external or a data URI
/// is refused by name — the census reads one file only).
fn geometry_buffer(bytes: &[u8], document: &Value) -> Result<Vec<u8>> {
    let buffers = document["buffers"].as_array().cloned().unwrap_or_default();
    if buffers.len() != 1 {
        return Err(mismatch(format!(
            "geometry census expects exactly one buffer, found {}",
            buffers.len()
        )));
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"glTF" {
        // Walk chunks to the BIN chunk.
        let mut pos = 12usize;
        while pos + 8 <= bytes.len() {
            let len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap_or([0; 4])) as usize;
            let kind = &bytes[pos + 4..pos + 8];
            let start = pos + 8;
            let end = start
                .checked_add(len)
                .filter(|end| *end <= bytes.len())
                .ok_or_else(|| mismatch("glb chunk overruns the file".into()))?;
            if kind == b"BIN\0" {
                return Ok(bytes[start..end].to_vec());
            }
            pos = end;
        }
        return Err(mismatch("glb carries no BIN chunk".into()));
    }
    match buffers[0]["uri"].as_str() {
        None => Err(mismatch(
            "gltf buffer has no uri and the file is not a GLB".into(),
        )),
        Some(uri) if uri.starts_with("data:") => Err(mismatch(
            "data-URI buffers are not decoded by the geometry census".into(),
        )),
        Some(uri) => Err(mismatch(format!(
            "external buffer files are not read by the geometry census ({uri})"
        ))),
    }
}

/// Raw element bytes of one accessor, honouring the
/// bufferView stride (tight packing when no stride is set).
fn accessor_elements<'a>(
    document: &Value,
    bin: &'a [u8],
    accessor_index: usize,
) -> Result<(u64, usize, Vec<&'a [u8]>)> {
    let accessors = document["accessors"]
        .as_array()
        .ok_or_else(|| mismatch("gltf document has no accessors array".into()))?;
    let accessor = accessors
        .get(accessor_index)
        .ok_or_else(|| mismatch(format!("accessor {accessor_index} is out of range")))?;
    let component_type = accessor["componentType"]
        .as_u64()
        .ok_or_else(|| mismatch(format!("accessor {accessor_index} has no componentType")))?;
    let comp_size = component_size(component_type).ok_or_else(|| {
        mismatch(format!(
            "accessor {accessor_index} componentType {component_type} is not decodable"
        ))
    })?;
    let n_comp = type_components(accessor["type"].as_str().unwrap_or(""))
        .ok_or_else(|| mismatch(format!("accessor {accessor_index} has an unknown type")))?;
    let count = accessor["count"].as_u64().unwrap_or(0) as usize;
    let view_index = accessor["bufferView"]
        .as_u64()
        .ok_or_else(|| mismatch(format!("accessor {accessor_index} has no bufferView")))?
        as usize;
    let views = document["bufferViews"]
        .as_array()
        .ok_or_else(|| mismatch("gltf document has no bufferViews array".into()))?;
    let view = views
        .get(view_index)
        .ok_or_else(|| mismatch(format!("bufferView {view_index} is out of range")))?;
    let view_offset = view["byteOffset"].as_u64().unwrap_or(0) as usize;
    let elem_size = comp_size * n_comp;
    let stride = view["byteStride"]
        .as_u64()
        .map_or(elem_size, |s| s as usize);
    if stride < elem_size {
        return Err(mismatch(format!(
            "bufferView {view_index} stride {stride} is smaller than its element size {elem_size}"
        )));
    }
    let base = view_offset + accessor["byteOffset"].as_u64().unwrap_or(0) as usize;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let at = base + i * stride;
        let slice = bin.get(at..at + elem_size).ok_or_else(|| {
            mismatch(format!(
                "accessor {accessor_index} element {i} overruns the buffer"
            ))
        })?;
        out.push(slice);
    }
    Ok((component_type, n_comp, out))
}

/// Decode a POSITION accessor: float VEC3 only.
fn decode_positions(document: &Value, bin: &[u8], accessor_index: usize) -> Result<Vec<[f32; 3]>> {
    let accessor = &document["accessors"][accessor_index];
    if accessor["normalized"].as_bool() == Some(true) {
        return Err(mismatch(format!(
            "accessor {accessor_index} is normalized; positions must be plain float"
        )));
    }
    let (component_type, n_comp, elements) = accessor_elements(document, bin, accessor_index)?;
    if component_type != 5126 || n_comp != 3 {
        return Err(mismatch(format!(
            "accessor {accessor_index} is not a float VEC3 position accessor"
        )));
    }
    Ok(elements
        .iter()
        .map(|e| {
            [
                f32::from_le_bytes(e[0..4].try_into().unwrap_or([0; 4])),
                f32::from_le_bytes(e[4..8].try_into().unwrap_or([0; 4])),
                f32::from_le_bytes(e[8..12].try_into().unwrap_or([0; 4])),
            ]
        })
        .collect())
}

/// Decode an index accessor: integer SCALAR only, widened
/// to u32.
fn decode_indices(document: &Value, bin: &[u8], accessor_index: usize) -> Result<Vec<u32>> {
    let (component_type, n_comp, elements) = accessor_elements(document, bin, accessor_index)?;
    if n_comp != 1 {
        return Err(mismatch(format!(
            "accessor {accessor_index} is not a scalar index accessor"
        )));
    }
    let mut out = Vec::with_capacity(elements.len());
    for e in elements {
        let v = match component_type {
            5121 => e[0] as u32,
            5123 => u16::from_le_bytes(e[0..2].try_into().unwrap_or([0; 2])) as u32,
            5125 => u32::from_le_bytes(e[0..4].try_into().unwrap_or([0; 4])),
            other => {
                return Err(mismatch(format!(
                    "accessor {accessor_index} componentType {other} cannot index"
                )));
            }
        };
        out.push(v);
    }
    Ok(out)
}

/// 4x4 matrix helpers (column-major, glTF order) for node
/// world transforms.
type Mat4 = [f64; 16];

const MAT4_IDENTITY: Mat4 = [
    1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0,
];

fn mat4_mul(a: &Mat4, b: &Mat4) -> Mat4 {
    let mut out = [0.0f64; 16];
    for col in 0..4 {
        for row in 0..4 {
            out[col * 4 + row] = (0..4).map(|k| a[k * 4 + row] * b[col * 4 + k]).sum();
        }
    }
    out
}

fn mat4_point(m: &Mat4, p: [f32; 3]) -> [f64; 3] {
    let (x, y, z) = (p[0] as f64, p[1] as f64, p[2] as f64);
    [
        m[0] * x + m[4] * y + m[8] * z + m[12],
        m[1] * x + m[5] * y + m[9] * z + m[13],
        m[2] * x + m[6] * y + m[10] * z + m[14],
    ]
}

/// A node's local matrix from its `matrix` or TRS fields.
fn node_local_matrix(node: &Value) -> Mat4 {
    if let Some(m) = node["matrix"].as_array().filter(|m| m.len() == 16) {
        let mut out = [0.0f64; 16];
        for (i, v) in m.iter().enumerate() {
            out[i] = v.as_f64().unwrap_or(0.0);
        }
        return out;
    }
    let t = node["translation"].as_array();
    let (tx, ty, tz) = (
        t.map_or(0.0, |a| a.first().and_then(Value::as_f64).unwrap_or(0.0)),
        t.map_or(0.0, |a| a.get(1).and_then(Value::as_f64).unwrap_or(0.0)),
        t.map_or(0.0, |a| a.get(2).and_then(Value::as_f64).unwrap_or(0.0)),
    );
    let r = node["rotation"].as_array();
    let (qx, qy, qz, qw) = (
        r.map_or(0.0, |a| a.first().and_then(Value::as_f64).unwrap_or(0.0)),
        r.map_or(0.0, |a| a.get(1).and_then(Value::as_f64).unwrap_or(0.0)),
        r.map_or(0.0, |a| a.get(2).and_then(Value::as_f64).unwrap_or(0.0)),
        r.map_or(1.0, |a| a.get(3).and_then(Value::as_f64).unwrap_or(1.0)),
    );
    let s = node["scale"].as_array();
    let (sx, sy, sz) = (
        s.map_or(1.0, |a| a.first().and_then(Value::as_f64).unwrap_or(1.0)),
        s.map_or(1.0, |a| a.get(1).and_then(Value::as_f64).unwrap_or(1.0)),
        s.map_or(1.0, |a| a.get(2).and_then(Value::as_f64).unwrap_or(1.0)),
    );
    // Rotation matrix from the quaternion (glTF convention).
    let rot: Mat4 = [
        1.0 - 2.0 * (qy * qy + qz * qz),
        2.0 * (qx * qy + qz * qw),
        2.0 * (qx * qz - qy * qw),
        0.0,
        2.0 * (qx * qy - qz * qw),
        1.0 - 2.0 * (qx * qx + qz * qz),
        2.0 * (qy * qz + qx * qw),
        0.0,
        2.0 * (qx * qz + qy * qw),
        2.0 * (qy * qz - qx * qw),
        1.0 - 2.0 * (qx * qx + qy * qy),
        0.0,
        0.0,
        0.0,
        0.0,
        1.0,
    ];
    let scale: Mat4 = [
        sx, 0.0, 0.0, 0.0, 0.0, sy, 0.0, 0.0, 0.0, 0.0, sz, 0.0, 0.0, 0.0, 0.0, 1.0,
    ];
    let trans: Mat4 = [
        1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, tx, ty, tz, 1.0,
    ];
    mat4_mul(&mat4_mul(&trans, &rot), &scale)
}

/// Union-find over the concatenated vertex space.
struct UnionFind {
    parent: Vec<u32>,
}

impl UnionFind {
    fn new(n: usize) -> Self {
        UnionFind {
            parent: (0..n as u32).collect(),
        }
    }
    fn find(&mut self, mut x: u32) -> u32 {
        while self.parent[x as usize] != x {
            let next = self.parent[self.parent[x as usize] as usize];
            self.parent[x as usize] = next;
            x = next;
        }
        x
    }
    fn union(&mut self, a: u32, b: u32) {
        let (ra, rb) = (self.find(a), self.find(b));
        if ra != rb {
            self.parent[rb as usize] = ra;
        }
    }
}

/// The pure geometry measurement: file bytes in, facts out.
/// Kept separate from the tool wrapper so tests need no
/// filesystem or config.
fn gltf_geometry_facts(bytes: &[u8]) -> Result<Value> {
    let document = gltf_document(bytes)?;
    let bin = geometry_buffer(bytes, &document)?;
    let nodes = document["nodes"].as_array().cloned().unwrap_or_default();
    let meshes = document["meshes"].as_array().cloned().unwrap_or_default();

    // World matrix per node, walked from the default scene.
    let mut world: Vec<Option<Mat4>> = vec![None; nodes.len()];
    fn walk(
        nodes: &[Value],
        world: &mut [Option<Mat4>],
        index: usize,
        parent: &Mat4,
        depth: usize,
    ) -> Result<()> {
        if depth > 256 {
            return Err(mismatch("gltf node tree exceeds the depth bound".into()));
        }
        let node = &nodes[index];
        let local = node_local_matrix(node);
        let mine = mat4_mul(parent, &local);
        world[index] = Some(mine);
        if let Some(children) = node["children"].as_array() {
            for child in children {
                let child = child.as_u64().unwrap_or(0) as usize;
                if child >= nodes.len() {
                    return Err(mismatch(format!("node child {child} is out of range")));
                }
                walk(nodes, world, child, &mine, depth + 1)?;
            }
        }
        Ok(())
    }
    let scene_index = document["scene"].as_u64().unwrap_or(0) as usize;
    let roots: Vec<usize> = document["scenes"]
        .as_array()
        .and_then(|scenes| scenes.get(scene_index))
        .and_then(|scene| scene["nodes"].as_array())
        .map(|roots| {
            roots
                .iter()
                .filter_map(Value::as_u64)
                .map(|v| v as usize)
                .collect()
        })
        .unwrap_or_default();
    for root in &roots {
        if *root >= nodes.len() {
            return Err(mismatch(format!("scene root node {root} is out of range")));
        }
        walk(&nodes, &mut world, *root, &MAT4_IDENTITY, 0)?;
    }

    let mut total_vertices: u64 = 0;
    let mut total_triangles: u64 = 0;
    let mut mesh_instances: u64 = 0;
    let mut primitives_seen: u64 = 0;
    let mut skipped_primitives: u64 = 0;
    let mut degenerate: u64 = 0;
    let mut unique_positions: std::collections::HashSet<(i64, i64, i64)> =
        std::collections::HashSet::new();
    let mut edges: std::collections::HashMap<(u32, u32), u32> = std::collections::HashMap::new();
    let mut union_find = UnionFind::new(0);
    let mut vertex_base: u32 = 0;
    let mut local_min = [f64::INFINITY; 3];
    let mut local_max = [f64::NEG_INFINITY; 3];
    let mut world_min = [f64::INFINITY; 3];
    let mut world_max = [f64::NEG_INFINITY; 3];

    for (node_index, node) in nodes.iter().enumerate() {
        let Some(mesh_index) = node["mesh"].as_u64() else {
            continue;
        };
        let mesh = meshes.get(mesh_index as usize).ok_or_else(|| {
            mismatch(format!(
                "node {node_index} mesh {mesh_index} is out of range"
            ))
        })?;
        let matrix = world[node_index].unwrap_or(MAT4_IDENTITY);
        mesh_instances += 1;
        let primitives = mesh["primitives"].as_array().cloned().unwrap_or_default();
        for prim in &primitives {
            primitives_seen += 1;
            let mode = prim["mode"].as_u64().unwrap_or(4);
            if mode != 4 {
                skipped_primitives += 1;
                continue;
            }
            let pos_index = prim["attributes"]["POSITION"]
                .as_u64()
                .ok_or_else(|| mismatch("a triangle primitive has no POSITION attribute".into()))?
                as usize;
            let positions = decode_positions(&document, &bin, pos_index)?;
            let indices: Vec<u32> = match prim["indices"].as_u64() {
                Some(idx) => decode_indices(&document, &bin, idx as usize)?,
                None => (0..positions.len() as u32).collect(),
            };
            if !indices.len().is_multiple_of(3) {
                return Err(mismatch(
                    "triangle index count is not a multiple of three".into(),
                ));
            }
            let n = positions.len();
            // Grow the union-find to cover this primitive.
            let need = vertex_base as usize + n;
            if union_find.parent.len() < need {
                let start = union_find.parent.len();
                union_find.parent.extend((start..need).map(|i| i as u32));
            }
            for p in &positions {
                for axis in 0..3 {
                    let v = p[axis] as f64;
                    if v < local_min[axis] {
                        local_min[axis] = v;
                    }
                    if v > local_max[axis] {
                        local_max[axis] = v;
                    }
                }
                let w = mat4_point(&matrix, *p);
                for axis in 0..3 {
                    if w[axis] < world_min[axis] {
                        world_min[axis] = w[axis];
                    }
                    if w[axis] > world_max[axis] {
                        world_max[axis] = w[axis];
                    }
                }
                unique_positions.insert((
                    (p[0] as f64 * 1e6).round() as i64,
                    (p[1] as f64 * 1e6).round() as i64,
                    (p[2] as f64 * 1e6).round() as i64,
                ));
            }
            for tri in indices.as_chunks::<3>().0 {
                let (a, b, c) = (tri[0], tri[1], tri[2]);
                if a as usize >= n || b as usize >= n || c as usize >= n {
                    return Err(mismatch(
                        "triangle index leaves its primitive's vertex range".into(),
                    ));
                }
                total_triangles += 1;
                let (ga, gb, gc) = (vertex_base + a, vertex_base + b, vertex_base + c);
                union_find.union(ga, gb);
                union_find.union(gb, gc);
                for (e0, e1) in [(ga, gb), (gb, gc), (gc, ga)] {
                    let key = if e0 < e1 { (e0, e1) } else { (e1, e0) };
                    *edges.entry(key).or_insert(0) += 1;
                }
                let (pa, pb, pc) = (
                    positions[a as usize],
                    positions[b as usize],
                    positions[c as usize],
                );
                let u = [
                    (pb[0] - pa[0]) as f64,
                    (pb[1] - pa[1]) as f64,
                    (pb[2] - pa[2]) as f64,
                ];
                let v = [
                    (pc[0] - pa[0]) as f64,
                    (pc[1] - pa[1]) as f64,
                    (pc[2] - pa[2]) as f64,
                ];
                let cross = [
                    u[1] * v[2] - u[2] * v[1],
                    u[2] * v[0] - u[0] * v[2],
                    u[0] * v[1] - u[1] * v[0],
                ];
                if cross == [0.0, 0.0, 0.0] {
                    degenerate += 1;
                }
            }
            total_vertices += n as u64;
            vertex_base += n as u32;
        }
    }

    let mut roots_set: std::collections::HashSet<u32> = std::collections::HashSet::new();
    for i in 0..vertex_base {
        roots_set.insert(union_find.find(i));
    }
    let (mut boundary, mut manifold, mut nonmanifold) = (0u64, 0u64, 0u64);
    for count in edges.values() {
        match count {
            1 => boundary += 1,
            2 => manifold += 1,
            _ => nonmanifold += 1,
        }
    }
    let bounds = |min: [f64; 3], max: [f64; 3]| -> Value {
        if total_vertices == 0 {
            json!(null)
        } else {
            json!({"min": [min[0], min[1], min[2]], "max": [max[0], max[1], max[2]]})
        }
    };
    Ok(json!({
        "bounds_local": bounds(local_min, local_max),
        "bounds_world": bounds(world_min, world_max),
        "counts": {
            "boundary_edges": boundary,
            "components": roots_set.len(),
            "degenerate_triangles": degenerate,
            "manifold_edges": manifold,
            "mesh_instances": mesh_instances,
            "nonmanifold_edges": nonmanifold,
            "primitives": primitives_seen,
            "skipped_primitives": skipped_primitives,
            "triangles": total_triangles,
            "unique_positions": unique_positions.len(),
            "vertices": total_vertices,
        },
        "format": "glTF geometry census (buffers decoded; positions quantised to 1e-6 for the unique count; components over the concatenated per-instance vertex space)",
    }))
}

pub fn census_gltf_geometry(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, ARCHIVE_TARGET_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let file_len = subject.size_bytes;
    if file_len > GLTF_BYTES_MAX {
        return Err(FathomError::new(
            ErrorCode::ResourceConstraint,
            "gltf file exceeds the census read bound",
        ));
    }
    let mut evidence = Evidence::new("census_gltf_geometry", "mesh");
    evidence.subject = Some(subject);
    let mut file =
        File::open(&path).map_err(|error| mismatch(format!("cannot open gltf file: {error}")))?;
    let bytes = read_at(&mut file, 0, file_len as usize)?;
    let mut facts = gltf_geometry_facts(&bytes)?;
    facts["target_sha256"] = json!(sha256);
    let retained = json!({
        "bounds_world": facts["bounds_world"],
        "counts": facts["counts"],
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "gltf_geometry_census", &retained) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    facts["export_digest"] = json!(digest);
    evidence.add_finding(Finding::new("gltf_geometry", Confidence::Observed, facts));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

#[cfg(test)]
mod geometry_tests {
    use super::*;

    /// Build a tiny GLB: two triangles sharing an edge plus
    /// one disjoint triangle (7 vertices, 3 triangles,
    /// 2 components, 1 manifold edge, 7 boundary edges).
    fn build_glb() -> Vec<u8> {
        let positions: Vec<[f32; 3]> = vec![
            [0.0, 0.0, 0.0],
            [1.0, 0.0, 0.0],
            [0.0, 1.0, 0.0],
            [1.0, 1.0, 0.0],
            [5.0, 0.0, 0.0],
            [6.0, 0.0, 0.0],
            [5.0, 1.0, 0.0],
        ];
        let indices: Vec<u32> = vec![0, 1, 2, 2, 1, 3, 4, 5, 6];
        let mut bin: Vec<u8> = Vec::new();
        for p in &positions {
            for v in p {
                bin.extend_from_slice(&v.to_le_bytes());
            }
        }
        let index_offset = bin.len();
        for i in &indices {
            bin.extend_from_slice(&i.to_le_bytes());
        }
        let doc = json!({
            "asset": {"version": "2.0"},
            "scene": 0,
            "scenes": [{"nodes": [0]}],
            "nodes": [{"mesh": 0, "name": "n0"}],
            "meshes": [{"name": "m0", "primitives": [{"attributes": {"POSITION": 0}, "indices": 1}]}],
            "accessors": [
                {"bufferView": 0, "componentType": 5126, "count": 7, "type": "VEC3"},
                {"bufferView": 1, "componentType": 5125, "count": 9, "type": "SCALAR"}
            ],
            "bufferViews": [
                {"buffer": 0, "byteOffset": 0, "byteLength": 84},
                {"buffer": 0, "byteOffset": index_offset, "byteLength": 36}
            ],
            "buffers": [{"byteLength": bin.len()}]
        });
        let mut json_bytes = serde_json::to_vec(&doc).unwrap();
        while !json_bytes.len().is_multiple_of(4) {
            json_bytes.push(b' ');
        }
        while !bin.len().is_multiple_of(4) {
            bin.push(0);
        }
        let total = 12 + 8 + json_bytes.len() + 8 + bin.len();
        let mut out = Vec::new();
        out.extend_from_slice(b"glTF");
        out.extend_from_slice(&2u32.to_le_bytes());
        out.extend_from_slice(&(total as u32).to_le_bytes());
        out.extend_from_slice(&(json_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(b"JSON");
        out.extend_from_slice(&json_bytes);
        out.extend_from_slice(&(bin.len() as u32).to_le_bytes());
        out.extend_from_slice(b"BIN\0");
        out.extend_from_slice(&bin);
        out
    }

    #[test]
    fn geometry_census_counts_a_known_mesh() {
        let facts = gltf_geometry_facts(&build_glb()).expect("census runs");
        let counts = &facts["counts"];
        assert_eq!(counts["vertices"], 7);
        assert_eq!(counts["triangles"], 3);
        assert_eq!(counts["components"], 2);
        assert_eq!(counts["manifold_edges"], 1);
        assert_eq!(counts["boundary_edges"], 7);
        assert_eq!(counts["nonmanifold_edges"], 0);
        assert_eq!(counts["degenerate_triangles"], 0);
        assert_eq!(counts["unique_positions"], 7);
        assert_eq!(facts["bounds_world"]["max"][0], 6.0);
    }

    #[test]
    fn geometry_census_refuses_a_truncated_glb() {
        let bytes = build_glb();
        let cut = &bytes[..bytes.len() / 2];
        assert!(gltf_geometry_facts(cut).is_err());
    }

    #[test]
    fn geometry_census_refuses_an_external_buffer() {
        let doc = json!({
            "asset": {"version": "2.0"},
            "buffers": [{"uri": "elsewhere.bin", "byteLength": 4}]
        });
        let bytes = serde_json::to_vec(&doc).unwrap();
        let error = gltf_geometry_facts(&bytes).expect_err("external buffer refused");
        assert!(error.message.contains("external buffer"));
    }
}
