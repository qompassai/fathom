//! Native MDL decompile: MDL + VVD + VTX -> QC + SMD +
//! VTA (Source rung, commissioned 2026-11-30).
//!
//! Clean-room basis: written from Valve's published format
//! definitions (the public Source SDK `studio.h`,
//! `optimize.h`, `compressed_vector.h`) and the documented
//! SMD/VTA/QC text formats, never from any decompiler's
//! source.
//!
//! Format notes that shape the output:
//! - VVD vertex data is `mstudiovertex_t` (48 bytes);
//!   a model's slice starts at the byte offset its MDL
//!   record carries. Tangents are `Vector4D` (16 bytes).
//! - VTX is `#pragma pack(1)`: file header 36, bodypart 8,
//!   model 8, LOD 12, mesh 9, strip group 25, strip 27,
//!   vertex 9.
//! - Animation values follow the documented engine rules:
//!   ANIMPOS/ANIMROT stream RLE spans of
//!   `mstudioanimvalue_t` ({valid, total} + values); a
//!   frame inside a span past `valid` interpolates toward
//!   the next span's first value. RAWPOS is a Vector48
//!   (3x float16); RAWROT a Quaternion48; RAWROT2 a
//!   Quaternion64 (21-bit fields + w-negation bit).
//! - SMD stores bone rotations as Euler degrees; raw
//!   quaternions are converted through the rotation matrix
//!   (Source Z-Y-X angle extraction).

use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::{MDL_BYTES_MAX, SOURCE_SECTIONS_MAX};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};

use crate::source::{
    Cursor, MdlAnimDesc, MdlFile, MdlFlex, MdlMesh, count_guard, f16_to_f32, flex_op_name,
    flex_rule_expression, parse_mdl, safe_entry_relpath, write_atomic,
};

type Result<T> = std::result::Result<T, FathomError>;

fn mismatch(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

fn unsupported(message: String) -> FathomError {
    FathomError::new(ErrorCode::UnsupportedTarget, message)
}

// ---------------------------------------------------------------------
// VVD
// ---------------------------------------------------------------------

const VVD_MAGIC: u32 = 0x5653_4449; // "IDSV" fourcc as a little-endian u32

#[derive(Debug, Clone, Copy)]
pub struct VvdVertex {
    pub weights: [f32; 3],
    pub bones: [i8; 3],
    pub num_bones: u8,
    pub pos: [f32; 3],
    pub normal: [f32; 3],
    pub uv: [f32; 2],
}

#[derive(Debug)]
pub struct VvdFile {
    pub checksum: i32,
    pub num_lods: i32,
    pub num_lod_vertexes: [i32; 8],
    pub num_fixups: i32,
    pub vertices: Vec<VvdVertex>,
    pub tangents: Vec<[f32; 4]>,
    /// False when the tangent block is absent (start 0 or
    /// at/past EOF): SMD output carries no tangents, so
    /// this is an unknown, not a refusal.
    pub has_tangents: bool,
}

pub fn parse_vvd(bytes: &[u8]) -> Result<VvdFile> {
    if bytes.len() < 64 {
        return Err(unsupported(
            "VVD is too small for its 64-byte header".to_string(),
        ));
    }
    let mut cur = Cursor::new(bytes);
    let magic = cur.u32("vvd magic")?;
    if magic != VVD_MAGIC {
        return Err(unsupported(
            "companion lacks the VVD signature (IDSV)".to_string(),
        ));
    }
    let version = cur.i32("vvd version")?;
    if version != 4 {
        return Err(mismatch(format!(
            "VVD version {version} is unsupported (expected 4)"
        )));
    }
    let checksum = cur.i32("vvd checksum")?;
    let num_lods = cur.i32("vvd lod count")?;
    let mut num_lod_vertexes = [0i32; 8];
    for slot in &mut num_lod_vertexes {
        *slot = cur.i32("vvd lod vertex count")?;
    }
    let num_fixups = cur.i32("vvd fixup count")?;
    let fixup_start = cur.i32("vvd fixup table start")?;
    let vertex_start = cur.i32("vvd vertex data start")?;
    let tangent_start = cur.i32("vvd tangent data start")?;
    let _ = fixup_start;
    if !(1..=8).contains(&num_lods) {
        return Err(mismatch(format!(
            "VVD lod count {num_lods} is outside 1..=8"
        )));
    }
    let total_verts = num_lod_vertexes[0];
    if total_verts < 0 || total_verts as usize > 4_000_000 {
        return Err(mismatch(format!(
            "VVD lod-0 vertex count {total_verts} is outside the bound"
        )));
    }
    let mut vertices = Vec::with_capacity(total_verts as usize);
    for i in 0..total_verts as usize {
        let mut vcur = Cursor::at(bytes, vertex_start as usize + i * 48);
        let mut weights = [0f32; 3];
        let mut bones = [0i8; 3];
        for slot in &mut weights {
            *slot = vcur.f32("vvd bone weight")?;
        }
        for slot in &mut bones {
            *slot = vcur.i8("vvd bone index")?;
        }
        let num_bones = vcur.u8("vvd bone count")?;
        let pos = vcur.vec3("vvd vertex pos")?;
        let normal = vcur.vec3("vvd vertex normal")?;
        let uv = [vcur.f32("vvd uv u")?, vcur.f32("vvd uv v")?];
        vertices.push(VvdVertex {
            weights,
            bones,
            num_bones,
            pos,
            normal,
            uv,
        });
    }
    let mut tangents = Vec::with_capacity(total_verts as usize);
    // Tangents feed no SMD field; a tangent block that is
    // absent (start 0, or at/past EOF) is an unknown, not a
    // refusal. A block that starts in-bounds but truncates
    // mid-vertex still refuses in the read below.
    let has_tangents = tangent_start != 0 && (tangent_start as usize) < bytes.len();
    if has_tangents {
        for i in 0..total_verts as usize {
            let mut tcur = Cursor::at(bytes, tangent_start as usize + i * 16);
            tangents.push([
                tcur.f32("vvd tangent x")?,
                tcur.f32("vvd tangent y")?,
                tcur.f32("vvd tangent z")?,
                tcur.f32("vvd tangent w")?,
            ]);
        }
    }
    Ok(VvdFile {
        checksum,
        num_lods,
        num_lod_vertexes,
        num_fixups,
        vertices,
        tangents,
        has_tangents,
    })
}

// ---------------------------------------------------------------------
// VTX
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
pub struct VtxVertex {
    pub bone_weight_index: [u8; 3],
    pub num_bones: u8,
    pub orig_vert_id: u16,
    pub bone_id: [i8; 3],
}

#[derive(Debug, Clone, Copy)]
pub struct VtxStrip {
    pub num_indices: i32,
    pub index_offset: i32,
    pub num_verts: i32,
    pub vert_offset: i32,
    pub num_bones: i16,
    pub flags: u8,
}

#[derive(Debug)]
pub struct VtxStripGroup {
    pub verts: Vec<VtxVertex>,
    pub indices: Vec<u16>,
    pub strips: Vec<VtxStrip>,
    pub flags: u8,
}

#[derive(Debug)]
pub struct VtxMesh {
    pub strip_groups: Vec<VtxStripGroup>,
    pub flags: u8,
}

#[derive(Debug)]
pub struct VtxLod {
    pub meshes: Vec<VtxMesh>,
    pub switch_point: f32,
}

/// bodyparts -> models -> lods, mirroring the MDL nesting.
pub type VtxTree = Vec<Vec<Vec<VtxLod>>>;

pub fn parse_vtx(bytes: &[u8]) -> Result<(i32, VtxTree)> {
    if bytes.len() < 36 {
        return Err(unsupported(
            "VTX is too small for its 36-byte header".to_string(),
        ));
    }
    let mut cur = Cursor::new(bytes);
    let version = cur.i32("vtx version")?;
    if version != 7 {
        return Err(mismatch(format!(
            "VTX version {version} is unsupported (expected 7)"
        )));
    }
    cur.take(8, "vtx cache + bone maxima")?;
    cur.take(4, "vtx max bones per vert")?;
    let checksum = cur.i32("vtx checksum")?;
    let num_lods = cur.i32("vtx lod count")?;
    cur.take(4, "vtx material replacement offset")?;
    let num_body_parts = cur.i32("vtx bodypart count")?;
    let body_part_offset = cur.i32("vtx bodypart offset")?;
    if !(1..=8).contains(&num_lods) {
        return Err(mismatch(format!(
            "VTX lod count {num_lods} is outside 1..=8"
        )));
    }
    let nbp = count_guard(num_body_parts, SOURCE_SECTIONS_MAX, "vtx bodypart")?;
    let mut tree: VtxTree = Vec::with_capacity(nbp);
    for bp in 0..nbp {
        let bp_start = body_part_offset as usize + bp * 8;
        let mut bcur = Cursor::at(bytes, bp_start);
        let num_models = bcur.i32("vtx model count")?;
        let model_offset = bcur.i32("vtx model offset")?;
        let nmodels = count_guard(num_models, SOURCE_SECTIONS_MAX, "vtx model")?;
        let mut models = Vec::with_capacity(nmodels);
        for m in 0..nmodels {
            let m_start = bp_start + model_offset as usize + m * 8;
            let mut mcur = Cursor::at(bytes, m_start);
            let m_num_lods = mcur.i32("vtx model lod count")?;
            let lod_offset = mcur.i32("vtx model lod offset")?;
            let nlods = count_guard(m_num_lods, 8, "vtx lod")?;
            let mut lods = Vec::with_capacity(nlods);
            for l in 0..nlods {
                let l_start = m_start + lod_offset as usize + l * 12;
                let mut lcur = Cursor::at(bytes, l_start);
                let num_meshes = lcur.i32("vtx mesh count")?;
                let mesh_offset = lcur.i32("vtx mesh offset")?;
                let switch_point = lcur.f32("vtx switch point")?;
                let nmesh = count_guard(num_meshes, SOURCE_SECTIONS_MAX, "vtx mesh")?;
                let mut meshes = Vec::with_capacity(nmesh);
                for mesh_i in 0..nmesh {
                    let mesh_start = l_start + mesh_offset as usize + mesh_i * 9;
                    let mut hcur = Cursor::at(bytes, mesh_start);
                    let num_groups = hcur.i32("vtx strip group count")?;
                    let group_offset = hcur.i32("vtx strip group offset")?;
                    let mesh_flags = hcur.u8("vtx mesh flags")?;
                    let ngroups = count_guard(num_groups, SOURCE_SECTIONS_MAX, "vtx strip group")?;
                    let mut groups = Vec::with_capacity(ngroups);
                    for g in 0..ngroups {
                        let g_start = mesh_start + group_offset as usize + g * 25;
                        let mut gcur = Cursor::at(bytes, g_start);
                        let num_verts = gcur.i32("vtx group vert count")?;
                        let vert_offset = gcur.i32("vtx group vert offset")?;
                        let num_indices = gcur.i32("vtx group index count")?;
                        let index_offset = gcur.i32("vtx group index offset")?;
                        let num_strips = gcur.i32("vtx group strip count")?;
                        let strip_offset = gcur.i32("vtx group strip offset")?;
                        let group_flags = gcur.u8("vtx group flags")?;
                        let nv = count_guard(num_verts, 4_000_000, "vtx vertex")?;
                        let mut verts = Vec::with_capacity(nv);
                        for v in 0..nv {
                            let mut vcur =
                                Cursor::at(bytes, g_start + vert_offset as usize + v * 9);
                            let mut bwi = [0u8; 3];
                            let mut bid = [0i8; 3];
                            for slot in &mut bwi {
                                *slot = vcur.u8("vtx bone weight index")?;
                            }
                            let nb = vcur.u8("vtx bone count")?;
                            let orig = vcur.u16("vtx original vert id")?;
                            for slot in &mut bid {
                                *slot = vcur.i8("vtx bone id")?;
                            }
                            verts.push(VtxVertex {
                                bone_weight_index: bwi,
                                num_bones: nb,
                                orig_vert_id: orig,
                                bone_id: bid,
                            });
                        }
                        let ni = count_guard(num_indices, 12_000_000, "vtx index")?;
                        let mut indices = Vec::with_capacity(ni);
                        for v in 0..ni {
                            let mut icur =
                                Cursor::at(bytes, g_start + index_offset as usize + v * 2);
                            indices.push(icur.u16("vtx index")?);
                        }
                        let ns = count_guard(num_strips, SOURCE_SECTIONS_MAX, "vtx strip")?;
                        let mut strips = Vec::with_capacity(ns);
                        for s in 0..ns {
                            let mut scur =
                                Cursor::at(bytes, g_start + strip_offset as usize + s * 27);
                            strips.push(VtxStrip {
                                num_indices: scur.i32("vtx strip index count")?,
                                index_offset: scur.i32("vtx strip index offset")?,
                                num_verts: scur.i32("vtx strip vert count")?,
                                vert_offset: scur.i32("vtx strip vert offset")?,
                                num_bones: scur.i16("vtx strip bone count")?,
                                flags: scur.u8("vtx strip flags")?,
                            });
                        }
                        groups.push(VtxStripGroup {
                            verts,
                            indices,
                            strips,
                            flags: group_flags,
                        });
                    }
                    meshes.push(VtxMesh {
                        strip_groups: groups,
                        flags: mesh_flags,
                    });
                }
                lods.push(VtxLod {
                    meshes,
                    switch_point,
                });
            }
            models.push(lods);
        }
        tree.push(models);
    }
    Ok((checksum, tree))
}

// ---------------------------------------------------------------------
// Animation decoding
// ---------------------------------------------------------------------

pub const ANIM_RAWPOS: i32 = 0x01;
pub const ANIM_RAWROT: i32 = 0x02;
pub const ANIM_ANIMPOS: i32 = 0x04;
pub const ANIM_ANIMROT: i32 = 0x08;
pub const ANIM_DELTA: i32 = 0x10;
pub const ANIM_RAWROT2: i32 = 0x20;

/// One bone's decoded track: local pos + Euler rotation
/// (radians) per frame.
#[derive(Debug, Clone)]
pub struct BoneTrack {
    pub bone: usize,
    pub pos: Vec<[f32; 3]>,
    pub rot: Vec<[f32; 3]>,
}

/// Decode an RLE anim-value stream at `offset` for one
/// frame: returns the (possibly interpolated) value.
fn anim_value_at(bytes: &[u8], offset: usize, frame: usize) -> Result<Option<f32>> {
    let mut cur = Cursor::at(bytes, offset);
    let mut frame = frame;
    loop {
        let valid = cur.u8("anim value valid count")? as usize;
        let total = cur.u8("anim value total count")? as usize;
        if total == 0 {
            return Ok(None);
        }
        if valid == 0 {
            // A span with no valid values carries no data
            // to read or interpolate from.
            return Ok(None);
        }
        if frame < total {
            if frame < valid {
                let mut vcur = Cursor::at(bytes, cur.pos + frame * 2);
                return Ok(Some(f32::from(vcur.i16("anim value")?)));
            }
            // Interpolate between this span's last valid
            // value and the next span's first value.
            let mut last_cur = Cursor::at(bytes, cur.pos + (valid - 1) * 2);
            let last = f32::from(last_cur.i16("anim value last")?);
            let next_span = cur.pos + valid * 2;
            let mut next_cur = Cursor::at(bytes, next_span);
            let n_valid = next_cur.u8("anim value next valid")?;
            let _n_total = next_cur.u8("anim value next total")?;
            if n_valid == 0 {
                return Ok(Some(last));
            }
            let next = f32::from(next_cur.i16("anim value next first")?);
            let t = (frame - valid + 1) as f32 / (total - valid) as f32;
            return Ok(Some(last + (next - last) * t));
        }
        frame -= total;
        // The cursor already sits past this span's
        // {valid, total} header; skip only its values.
        cur.pos += valid * 2;
        if cur.pos >= bytes.len() {
            return Ok(None);
        }
    }
}

/// Quaternion48 decode (published `compressed_vector.h`):
/// x/y are 16-bit fields in their own words; z is 15 bits
/// with the w-negation flag in bit 15 of the third word.
fn quat48_decode(b: &[u8]) -> [f32; 4] {
    let x = u16::from_le_bytes([b[0], b[1]]);
    let y = u16::from_le_bytes([b[2], b[3]]);
    let zw = u16::from_le_bytes([b[4], b[5]]);
    let z = zw & 0x7FFF;
    let wneg = zw & 0x8000 != 0;
    let fx = (f32::from(x) - 32768.0) / 32768.0;
    let fy = (f32::from(y) - 32768.0) / 32768.0;
    let fz = (f32::from(z) - 16384.0) / 16384.0;
    let mut w = (1.0 - fx * fx - fy * fy - fz * fz).max(0.0).sqrt();
    if wneg {
        w = -w;
    }
    [fx, fy, fz, w]
}

/// Quaternion64 decode: 21-bit fields packed LSB-first
/// into a u64, plus the w-negation bit at bit 63.
fn quat64_decode(b: &[u8]) -> [f32; 4] {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&b[..8]);
    let v = u64::from_le_bytes(raw);
    let mask = (1u64 << 21) - 1;
    let x = (v & mask) as f32;
    let y = ((v >> 21) & mask) as f32;
    let z = ((v >> 42) & mask) as f32;
    let wneg = (v >> 63) & 1 != 0;
    let fx = (x - 1_048_576.0) * (1.0 / 1_048_576.5);
    let fy = (y - 1_048_576.0) * (1.0 / 1_048_576.5);
    let fz = (z - 1_048_576.0) * (1.0 / 1_048_576.5);
    let mut w = (1.0 - fx * fx - fy * fy - fz * fz).max(0.0).sqrt();
    if wneg {
        w = -w;
    }
    [fx, fy, fz, w]
}

/// Vector48 decode: three float16 components.
fn vec48_decode(b: &[u8]) -> [f32; 3] {
    [
        f16_to_f32(u16::from_le_bytes([b[0], b[1]])),
        f16_to_f32(u16::from_le_bytes([b[2], b[3]])),
        f16_to_f32(u16::from_le_bytes([b[4], b[5]])),
    ]
}

/// Quaternion -> Source Euler angles (radians), via the
/// rotation matrix with Z-Y-X extraction (the engine's
/// MatrixAngles convention: yaw about Z, pitch about Y,
/// roll about X).
pub fn quat_to_euler(q: [f32; 4]) -> [f32; 3] {
    let [x, y, z, w] = q;
    // Matrix rows (Source basis).
    let m00 = 1.0 - 2.0 * (y * y + z * z);
    let m01 = 2.0 * (x * y - w * z);
    let m10 = 2.0 * (x * y + w * z);
    let m11 = 1.0 - 2.0 * (x * x + z * z);
    let m20 = 2.0 * (x * z - w * y);
    let m21 = 2.0 * (y * z + w * x);
    let m22 = 1.0 - 2.0 * (x * x + y * y);
    let _ = (m01, m11);
    let yaw = m10.atan2(m00);
    let pitch = (-m20).clamp(-1.0, 1.0).asin();
    let roll = m21.atan2(m22);
    [pitch, yaw, roll]
}

/// Decode one animation descriptor into per-bone tracks.
/// `mdl_bytes` is the MDL; `ani_bytes` the external ANI
/// file when the descriptor's block lives there.
pub fn decode_anim(
    mdl: &MdlFile,
    mdl_bytes: &[u8],
    ani_bytes: Option<&[u8]>,
    desc: &MdlAnimDesc,
) -> Result<Vec<BoneTrack>> {
    let num_frames = count_guard(desc.num_frames, 1_000_000, "anim frame")?;
    // Resolve the byte source + base offset for a block.
    let block_source = |block: i32| -> Result<(&[u8], usize)> {
        if block == 0 {
            Ok((mdl_bytes, 0usize))
        } else {
            let ani = ani_bytes.ok_or_else(|| {
                mismatch(format!(
                    "animation {} lives in external block {block} but no ANI file is present",
                    desc.name
                ))
            })?;
            // The MDL's anim block table gives each block's
            // data range inside the ANI file.
            let (num_blocks, block_index) = {
                let mut c = Cursor::at(mdl_bytes, 352);
                (c.i32("anim block count")?, c.i32("anim block index")?)
            };
            if block < 0 || block >= num_blocks {
                return Err(mismatch(format!(
                    "anim block {block} is outside the block table ({num_blocks})"
                )));
            }
            let mut bcur = Cursor::at(mdl_bytes, block_index as usize + block as usize * 8);
            let data_start = bcur.i32("anim block data start")?;
            Ok((ani, data_start as usize))
        }
    };

    // Sections: (source bytes, chain offset) per section.
    let mut sections: Vec<(&[u8], usize)> = Vec::new();
    if desc.section_index != 0 {
        let section_frames = if desc.section_frames > 0 {
            desc.section_frames as usize
        } else {
            num_frames
        };
        let n_sections = num_frames.div_ceil(section_frames.max(1));
        if n_sections > SOURCE_SECTIONS_MAX {
            return Err(mismatch(format!(
                "animation {} has {n_sections} sections, over the bound",
                desc.name
            )));
        }
        // The section table index is relative to the
        // descriptor (the header family's convention).
        let mut scur = Cursor::at(mdl_bytes, (desc.file_offset + desc.section_index) as usize);
        for _ in 0..n_sections {
            let block = scur.i32("anim section block")?;
            let index = scur.i32("anim section index")?;
            let (src, base) = block_source(block)?;
            sections.push((src, base + index as usize));
        }
    } else {
        let (src, base) = block_source(desc.anim_block)?;
        // For block 0 the descriptor's animindex is
        // relative to the descriptor itself (the header
        // family's self-relative index convention); for
        // external blocks it is relative to the block's
        // data start in the ANI file.
        let chain = if desc.anim_block == 0 {
            desc.file_offset as usize + desc.anim_index as usize
        } else {
            base + desc.anim_index as usize
        };
        sections.push((src, chain));
    }
    let section_frames = if desc.section_index != 0 && desc.section_frames > 0 {
        desc.section_frames as usize
    } else {
        num_frames
    };

    // Per-bone accumulators, initialised to the reference
    // pose so bones absent from a chain hold it.
    let mut tracks: Vec<BoneTrack> = mdl
        .bones
        .iter()
        .enumerate()
        .map(|(i, b)| BoneTrack {
            bone: i,
            pos: vec![b.pos; num_frames],
            rot: vec![b.rot; num_frames],
        })
        .collect();

    for (section_i, (src, chain_start)) in sections.iter().enumerate() {
        let frame_base = section_i * section_frames;
        let frames_here = (num_frames - frame_base).min(section_frames);
        let mut offset = *chain_start;
        loop {
            let mut cur = Cursor::at(src, offset);
            let bone = cur.u8("anim bone")? as usize;
            let aflags = i32::from(cur.u8("anim flags")?);
            let next_offset = cur.i16("anim next offset")?;
            let data = cur.pos;
            if bone < tracks.len() {
                let bone_def = &mdl.bones[bone];
                // Value-pointer streams come first, in
                // ANIMROT-then-ANIMPOS order.
                let mut stream = data;
                let rot_ptr = if aflags & ANIM_ANIMROT != 0 {
                    let p = stream;
                    stream += 6;
                    Some(p)
                } else {
                    None
                };
                let pos_ptr = if aflags & ANIM_ANIMPOS != 0 {
                    let p = stream;
                    stream += 6;
                    Some(p)
                } else {
                    None
                };
                let raw_rot = if aflags & ANIM_RAWROT != 0 {
                    Some((stream, 6usize))
                } else if aflags & ANIM_RAWROT2 != 0 {
                    Some((stream, 8usize))
                } else {
                    None
                };
                let raw_pos = if aflags & ANIM_RAWPOS != 0 {
                    let after_rot = raw_rot.map(|(_, n)| stream + n).unwrap_or(stream);
                    Some(after_rot)
                } else {
                    None
                };
                for f in 0..frames_here {
                    let frame = frame_base + f;
                    // Rotation.
                    if let Some(p) = rot_ptr {
                        let mut euler = bone_def.rot;
                        for axis in 0..3 {
                            let mut pcur = Cursor::at(src, p + axis * 2);
                            let rel = pcur.i16("anim rot value ptr")?;
                            if rel != 0 {
                                let stream_at = p + axis * 2 + rel as usize;
                                if let Some(v) = anim_value_at(src, stream_at, f)? {
                                    euler[axis] = v * bone_def.rot_scale[axis];
                                }
                            }
                        }
                        tracks[bone].rot[frame] = euler;
                    } else if let Some((at, size)) = raw_rot {
                        let raw = &src[at..at + size];
                        let q = if size == 6 {
                            quat48_decode(raw)
                        } else {
                            quat64_decode(raw)
                        };
                        tracks[bone].rot[frame] = quat_to_euler(q);
                    }
                    // Position.
                    if let Some(p) = pos_ptr {
                        let mut pos = if aflags & ANIM_DELTA != 0 {
                            [0.0; 3]
                        } else {
                            bone_def.pos
                        };
                        for axis in 0..3 {
                            let mut pcur = Cursor::at(src, p + axis * 2);
                            let rel = pcur.i16("anim pos value ptr")?;
                            if rel != 0 {
                                let stream_at = p + axis * 2 + rel as usize;
                                if let Some(v) = anim_value_at(src, stream_at, f)? {
                                    pos[axis] += v * bone_def.pos_scale[axis];
                                }
                            }
                        }
                        tracks[bone].pos[frame] = pos;
                    } else if let Some(at) = raw_pos {
                        tracks[bone].pos[frame] = vec48_decode(&src[at..at + 6]);
                    }
                }
            }
            if next_offset == 0 {
                break;
            }
            offset += next_offset as usize;
        }
    }
    Ok(tracks)
}

// ---------------------------------------------------------------------
// Geometry assembly: VTX strips -> triangle lists over the
// model's VVD vertex array.
// ---------------------------------------------------------------------

const STRIP_IS_TRILIST: u8 = 0x01;
const STRIP_IS_TRISTRIP: u8 = 0x02;

/// Triangles for one strip group, as model-global vertex
/// indexes (`mesh_vertex_offset + origMeshVertID`).
pub fn strip_group_triangles(
    group: &VtxStripGroup,
    mesh_vertex_offset: i32,
    model_num_vertices: i32,
) -> Result<Vec<[usize; 3]>> {
    let mut out = Vec::new();
    for strip in &group.strips {
        let start = strip.index_offset.max(0) as usize;
        let count = strip.num_indices.max(0) as usize;
        if start + count > group.indices.len() {
            return Err(mismatch(
                "vtx strip index range overruns its strip group".to_string(),
            ));
        }
        let seq: Vec<usize> = group.indices[start..start + count]
            .iter()
            .map(|&idx| {
                let vert = &group.verts[strip.vert_offset.max(0) as usize + idx as usize];
                let global = mesh_vertex_offset + i32::from(vert.orig_vert_id);
                if global < 0 || global >= model_num_vertices {
                    return Err(mismatch(format!(
                        "vtx vertex id {global} is outside the model's {model_num_vertices} vertices"
                    )));
                }
                Ok(global as usize)
            })
            .collect::<Result<Vec<_>>>()?;
        if strip.flags & STRIP_IS_TRILIST != 0 {
            for tri in seq.as_chunks::<3>().0 {
                if tri[0] != tri[1] && tri[1] != tri[2] && tri[0] != tri[2] {
                    out.push([tri[0], tri[1], tri[2]]);
                }
            }
        } else if strip.flags & STRIP_IS_TRISTRIP != 0 {
            for k in 0..seq.len().saturating_sub(2) {
                let (a, b, c) = if k % 2 == 0 {
                    (seq[k], seq[k + 1], seq[k + 2])
                } else {
                    (seq[k + 1], seq[k], seq[k + 2])
                };
                if a != b && b != c && a != c {
                    out.push([a, b, c]);
                }
            }
        } else {
            return Err(mismatch(format!(
                "vtx strip has unknown type flags 0x{:02x}",
                strip.flags
            )));
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------
// SMD / VTA / QC writers. Floats print with a fixed
// 6-decimal format so output is byte-deterministic.
// ---------------------------------------------------------------------

fn f6(v: f32) -> String {
    format!("{v:.6}")
}

fn vec3s(v: &[f32; 3]) -> String {
    format!("{} {} {}", f6(v[0]), f6(v[1]), f6(v[2]))
}

fn rot_degs(rad: &[f32; 3]) -> String {
    format!(
        "{} {} {}",
        f6(rad[0].to_degrees()),
        f6(rad[1].to_degrees()),
        f6(rad[2].to_degrees())
    )
}

fn smd_nodes(mdl: &MdlFile) -> String {
    let mut out = String::from("version 1\nnodes\n");
    for (i, bone) in mdl.bones.iter().enumerate() {
        out.push_str(&format!("{} \"{}\" {}\n", i, bone.name, bone.parent));
    }
    out.push_str("end\n");
    out
}

fn smd_reference_skeleton(mdl: &MdlFile) -> String {
    let mut out = String::from("skeleton\ntime 0\n");
    for (i, bone) in mdl.bones.iter().enumerate() {
        out.push_str(&format!(
            "{} {} {}\n",
            i,
            vec3s(&bone.pos),
            rot_degs(&bone.rot)
        ));
    }
    out.push_str("end\n");
    out
}

/// Write one model's reference SMD for one LOD. Returns
/// the first-appearance vertex order (the ids VTA frames
/// reference, matching how studiomdl numbers SMD verts).
fn smd_model(
    mdl: &MdlFile,
    vvd: &VvdFile,
    model_index: (usize, usize),
    lod_meshes: &[VtxMesh],
) -> Result<(String, Vec<usize>)> {
    let (bp_i, m_i) = model_index;
    let model = &mdl.body_parts[bp_i].models[m_i];
    let mut out = smd_nodes(mdl);
    out.push_str(&smd_reference_skeleton(mdl));
    out.push_str("triangles\n");
    let mut order: Vec<usize> = Vec::new();
    let mut seen: Vec<bool> = vec![false; vvd.vertices.len()];
    for (mesh_i, mesh) in model.meshes.iter().enumerate() {
        let vtx_mesh = lod_meshes.get(mesh_i);
        let material_name = mdl
            .textures
            .get(mesh.material as usize)
            .cloned()
            .unwrap_or_else(|| "default".to_string());
        let mut triangles: Vec<[usize; 3]> = Vec::new();
        if let Some(vm) = vtx_mesh {
            for group in &vm.strip_groups {
                triangles.extend(strip_group_triangles(
                    group,
                    mesh.vertex_offset,
                    model.num_vertices,
                )?);
            }
        }
        for tri in &triangles {
            out.push_str(&format!("{material_name}\n"));
            for &vi in tri {
                if !seen[vi] {
                    seen[vi] = true;
                    order.push(vi);
                }
                let v = &vvd.vertices[vi];
                let parent = if v.num_bones > 0 {
                    i32::from(v.bones[0])
                } else {
                    0
                };
                let mut line = format!(
                    "{} {} {} {} {}",
                    parent,
                    vec3s(&v.pos),
                    vec3s(&v.normal),
                    f6(v.uv[0]),
                    f6(v.uv[1])
                );
                if v.num_bones > 0 {
                    line.push_str(&format!(" {}", v.num_bones));
                    for a in 0..usize::from(v.num_bones).min(3) {
                        line.push_str(&format!(" {} {}", v.bones[a], f6(v.weights[a])));
                    }
                }
                out.push_str(&line);
                out.push('\n');
            }
        }
    }
    out.push_str("end\n");
    Ok((out, order))
}

/// Write one model's VTA: time 0 is the base pose of the
/// model's flexed vertices; each later time is one flex.
fn smd_vta(
    mdl: &MdlFile,
    vvd: &VvdFile,
    model_index: (usize, usize),
    vertex_order: &[usize],
) -> Option<(String, Vec<String>)> {
    let (bp_i, m_i) = model_index;
    let model = &mdl.body_parts[bp_i].models[m_i];
    // (flex desc name, mesh, flex) in QC frame order.
    let mut frames: Vec<(String, &MdlMesh, &MdlFlex)> = Vec::new();
    for mesh in &model.meshes {
        for flex in &mesh.flexes {
            let name = mdl
                .flex_desc_names
                .get(flex.flex_desc as usize)
                .cloned()
                .unwrap_or_else(|| format!("flex_{}", flex.flex_desc));
            frames.push((name, mesh, flex));
        }
    }
    if frames.is_empty() {
        return None;
    }
    // Ids: position of each global vertex in the SMD order.
    let mut id_of = vec![usize::MAX; vvd.vertices.len()];
    for (pos, &vi) in vertex_order.iter().enumerate() {
        id_of[vi] = pos;
    }
    let mut out = smd_nodes(mdl);
    out.push_str("skeleton\n");
    out.push_str("time 0\n");
    for mesh in &model.meshes {
        for local in 0..mesh.num_vertices.max(0) as usize {
            let global = (mesh.vertex_offset.max(0) as usize) + local;
            if global >= vvd.vertices.len() || id_of[global] == usize::MAX {
                continue;
            }
            let v = &vvd.vertices[global];
            out.push_str(&format!(
                "{} {} {}\n",
                id_of[global],
                vec3s(&v.pos),
                vec3s(&v.normal)
            ));
        }
    }
    let mut names = Vec::new();
    for (fi, (name, mesh, flex)) in frames.iter().enumerate() {
        names.push(name.clone());
        out.push_str(&format!("time {}\n", fi + 1));
        for va in &flex.vert_anims {
            let global = mesh.vertex_offset.max(0) as usize + va.index as usize;
            if global >= vvd.vertices.len() || id_of[global] == usize::MAX {
                continue;
            }
            let base = &vvd.vertices[global];
            let pos = [
                base.pos[0] + va.delta[0],
                base.pos[1] + va.delta[1],
                base.pos[2] + va.delta[2],
            ];
            let nrm = [
                base.normal[0] + va.n_delta[0],
                base.normal[1] + va.n_delta[1],
                base.normal[2] + va.n_delta[2],
            ];
            out.push_str(&format!(
                "{} {} {}\n",
                id_of[global],
                vec3s(&pos),
                vec3s(&nrm)
            ));
        }
    }
    out.push_str("end\n");
    Some((out, names))
}

/// Write one animation SMD from decoded tracks.
fn smd_anim(mdl: &MdlFile, tracks: &[BoneTrack], num_frames: usize) -> String {
    let mut out = smd_nodes(mdl);
    out.push_str("skeleton\n");
    for frame in 0..num_frames {
        out.push_str(&format!("time {frame}\n"));
        for track in tracks {
            out.push_str(&format!(
                "{} {} {}\n",
                track.bone,
                vec3s(&track.pos[frame]),
                rot_degs(&track.rot[frame])
            ));
        }
    }
    out.push_str("end\n");
    out
}

fn sanitize(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

// ---------------------------------------------------------------------
// The tool
// ---------------------------------------------------------------------

/// Companion file beside the target, read whole with a
/// bound. `None` when absent.
fn read_companion(target: &Path, suffix: &str) -> Result<Option<Vec<u8>>> {
    let stem = target
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(".mdl"))
        .unwrap_or("");
    let candidate = target.with_file_name(format!("{stem}{suffix}"));
    if !candidate.exists() {
        return Ok(None);
    }
    let bytes = std::fs::read(&candidate)
        .map_err(|error| mismatch(format!("cannot read {}: {error}", candidate.display())))?;
    if bytes.len() as u64 > MDL_BYTES_MAX {
        return Err(mismatch(format!(
            "companion {} exceeds the byte bound",
            candidate.display()
        )));
    }
    Ok(Some(bytes))
}

/// `extract_mdl_model`: native decompile of one MDL and
/// its VVD/VTX(/ANI) companions into QC + SMD + VTA, with
/// a manifest gating each stage separately.
pub fn extract_mdl_model(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_arg = require_str(args, "output_dir")?;
    let output_dir = paths::validate_output_dir(config, Path::new(output_arg))?;
    let subject = subject_for_file_with_bound(&path, MDL_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let mut evidence = Evidence::new("extract_mdl_model", "source");
    evidence.subject = Some(subject);
    let mdl_bytes =
        std::fs::read(&path).map_err(|error| mismatch(format!("cannot read mdl: {error}")))?;
    let mdl = parse_mdl(&mdl_bytes)?;
    let stem = path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(".mdl"))
        .unwrap_or("model")
        .to_string();

    let vvd_bytes = read_companion(&path, ".vvd")?.ok_or_else(|| {
        mismatch(format!(
            "companion {stem}.vvd is missing; geometry stages cannot run"
        ))
    })?;
    let vvd = parse_vvd(&vvd_bytes)?;
    let mut vtx_used: Option<&str> = None;
    let mut vtx_bytes: Option<Vec<u8>> = None;
    for suffix in [".vtx", ".dx90.vtx", ".dx80.vtx", ".sw.vtx"] {
        if let Some(bytes) = read_companion(&path, suffix)? {
            vtx_used = Some(match suffix {
                ".vtx" => "vtx",
                ".dx90.vtx" => "dx90",
                ".dx80.vtx" => "dx80",
                _ => "sw",
            });
            vtx_bytes = Some(bytes);
            break;
        }
    }
    let vtx_bytes = vtx_bytes.ok_or_else(|| {
        mismatch(format!(
            "no VTX companion ({stem}.vtx / .dx90.vtx / .dx80.vtx / .sw.vtx) is present"
        ))
    })?;
    let (vtx_checksum, vtx) = parse_vtx(&vtx_bytes)?;
    if vvd.checksum != mdl.checksum || vtx_checksum != mdl.checksum {
        return Err(mismatch(format!(
            "checksum disagreement: mdl {:08x}, vvd {:08x}, vtx {:08x}",
            mdl.checksum as u32, vvd.checksum as u32, vtx_checksum as u32
        )));
    }
    let ani_bytes = read_companion(&path, ".ani")?;

    std::fs::create_dir_all(&output_dir)
        .map_err(|error| mismatch(format!("cannot create output directory: {error}")))?;

    let mut written: Vec<Value> = Vec::new();
    fn write_out(
        output_dir: &Path,
        written: &mut Vec<Value>,
        name: &str,
        text: &str,
    ) -> Result<()> {
        let rel = safe_entry_relpath(name)
            .ok_or_else(|| mismatch(format!("unsafe output name {name}")))?;
        write_atomic(&output_dir.join(rel), text.as_bytes())?;
        written.push(json!({
            "file": name,
            "sha256": fathom_core::evidence::sha256_hex(text.as_bytes()),
        }));
        Ok(())
    }

    // Stage (ii): geometry per model per LOD + stage (i)
    // skeleton (every SMD carries nodes + reference pose).
    let mut lod_files: Vec<Value> = Vec::new();
    let mut vta_files: Vec<Value> = Vec::new();
    let mut qc_body_lines: Vec<String> = Vec::new();
    for (bp_i, part) in mdl.body_parts.iter().enumerate() {
        for (m_i, model) in part.models.iter().enumerate() {
            let model_stem = format!("{stem}_{}", sanitize(&model.name));
            let mut first_order: Vec<usize> = Vec::new();
            let empty_lods: &[VtxLod] = &[];
            let lods: &[VtxLod] = vtx
                .get(bp_i)
                .and_then(|models| models.get(m_i))
                .map(|v| v.as_slice())
                .unwrap_or(empty_lods);
            for (lod_i, lod) in lods.iter().enumerate() {
                let (smd, order) = smd_model(&mdl, &vvd, (bp_i, m_i), &lod.meshes)?;
                let file = if lod_i == 0 {
                    format!("{model_stem}_reference.smd")
                } else {
                    format!("{model_stem}_lod{lod_i}.smd")
                };
                if lod_i == 0 {
                    first_order = order;
                }
                write_out(&output_dir, &mut written, &file, &smd)?;
                lod_files.push(json!({
                    "bodypart": part.name, "model": model.name,
                    "lod": lod_i, "switch_point": lod.switch_point, "file": file,
                }));
            }
            // Stage (iii): flexes -> VTA.
            let mut flex_block = String::new();
            if let Some((vta, flex_names)) = smd_vta(&mdl, &vvd, (bp_i, m_i), &first_order) {
                let vta_file = format!("{model_stem}_flexes.vta");
                write_out(&output_dir, &mut written, &vta_file, &vta)?;
                vta_files
                    .push(json!({"model": model.name, "file": vta_file, "flexes": flex_names}));
                flex_block.push_str(&format!("\tflexfile \"{vta_file}\" {{\n"));
                flex_block.push_str("\t\tdefaultflex frame 0\n");
                for (i, fname) in flex_names.iter().enumerate() {
                    flex_block.push_str(&format!("\t\tflex \"{fname}\" frame {}\n", i + 1));
                }
                flex_block.push_str("\t}\n");
                for controller in &mdl.flex_controllers {
                    let group = if controller.type_name.is_empty() {
                        "default"
                    } else {
                        &controller.type_name
                    };
                    flex_block.push_str(&format!(
                        "\tflexcontroller {} range {} {} {}\n",
                        group,
                        f6(controller.min),
                        f6(controller.max),
                        controller.name
                    ));
                }
            }
            let ref_file = format!("{model_stem}_reference.smd");
            if flex_block.is_empty() {
                qc_body_lines.push(format!("$body \"{}\" \"{}\"", part.name, ref_file));
            } else {
                qc_body_lines.push(format!(
                    "$model \"{}\" \"{}\" {{\n{flex_block}}}",
                    model.name, ref_file
                ));
            }
        }
    }

    // Stage (iv): sequences -> animation SMDs.
    let mut sequence_rows: Vec<Value> = Vec::new();
    let mut qc_sequence_lines: Vec<String> = Vec::new();
    for seq in &mdl.seq_descs {
        let Some(&anim_index) = seq.anim_indexes.first() else {
            continue;
        };
        let Some(desc) = mdl.anim_descs.get(anim_index as usize) else {
            continue;
        };
        let tracks = decode_anim(&mdl, &mdl_bytes, ani_bytes.as_deref(), desc)?;
        let frames = desc.num_frames.max(0) as usize;
        let file = format!("anims/{}.smd", sanitize(&seq.label));
        let smd = smd_anim(&mdl, &tracks, frames);
        write_out(&output_dir, &mut written, &file, &smd)?;
        sequence_rows.push(json!({
            "sequence": seq.label, "animation": desc.name, "file": file,
            "fps": desc.fps, "frames": frames, "blends": seq.num_blends,
        }));
        qc_sequence_lines.push(format!(
            "$sequence \"{}\" \"{}\" fps {}",
            seq.label,
            file,
            f6(desc.fps)
        ));
    }

    // QC assembly. Flex rules ride as comments carrying
    // the reconstructed expressions (see the record: the
    // binary's rules are recovered exactly; QC's text rule
    // grammar is a compile-side encoding, so the manifest
    // carries the structured ops as the lossless form).
    let controller_names: Vec<String> = mdl
        .flex_controllers
        .iter()
        .map(|c| c.name.clone())
        .collect();
    let mut qc = String::new();
    qc.push_str(&format!("$modelname \"{}\"\n", mdl.name));
    for cd in &mdl.cd_textures {
        qc.push_str(&format!("$cdmaterials \"{cd}\"\n"));
    }
    if !mdl.surface_prop.is_empty() {
        qc.push_str(&format!("$surfaceprop \"{}\"\n", mdl.surface_prop));
    }
    qc.push_str(&format!("$mass {}\n", f6(mdl.mass)));
    for line in &qc_body_lines {
        qc.push_str(line);
        qc.push('\n');
    }
    for line in &qc_sequence_lines {
        qc.push_str(line);
        qc.push('\n');
    }
    for rule in &mdl.flex_rules {
        let (expression, complete) =
            flex_rule_expression(rule, &mdl.flex_desc_names, &controller_names);
        qc.push_str(&format!(
            "// flexrule: {expression}{}\n",
            if complete {
                ""
            } else {
                " (partial: engine-side op semantics)"
            }
        ));
    }
    let qc_file = format!("{stem}.qc");
    write_out(&output_dir, &mut written, &qc_file, &qc)?;

    let mut unknowns: Vec<Value> = Vec::new();
    if !vvd.has_tangents {
        unknowns.push(json!({
            "aspect": "vvd tangents",
            "reason": "the VVD tangent block is absent; SMD output carries no tangents, so no output is affected",
        }));
    }
    if vvd.num_fixups > 0 {
        unknowns.push(json!({
            "aspect": "vvd fixups",
            "reason": format!(
                "VVD carries {} fixups; LOD vertex reconstruction across fixups is a named frontier — LOD 0 uses the stored prefix order",
                vvd.num_fixups
            ),
        }));
    }
    if mdl.num_anim_blocks > 1 && ani_bytes.is_none() {
        unknowns.push(json!({
            "aspect": "external animation blocks",
            "reason": "MDL declares external anim blocks but no ANI companion is present",
        }));
    }
    let manifest = json!({
        "format": "fathom-mdl-decompile/1",
        "model": mdl.name,
        "version": mdl.version,
        "checksum": format!("{:08x}", mdl.checksum as u32),
        "vtx_variant": vtx_used,
        "stages": {
            "skeleton": "proven",
            "geometry": "proven",
            "flexes": if vta_files.is_empty() { "absent" } else { "proven" },
            "animations": if sequence_rows.is_empty() { "absent" } else { "proven" },
        },
        "files": written,
        "lods": lod_files,
        "vta": vta_files,
        "sequences": sequence_rows,
        "flex_rules": mdl.flex_rules.iter().map(|rule| {
            let (expression, complete) =
                flex_rule_expression(rule, &mdl.flex_desc_names, &controller_names);
            json!({
                "flex": rule.flex,
                "expression": expression,
                "expression_complete": complete,
                "ops": rule.ops.iter().map(|op| json!({
                    "op": flex_op_name(op.op), "index": op.index, "value": op.value,
                })).collect::<Vec<_>>(),
            })
        }).collect::<Vec<_>>(),
        "unknowns": unknowns,
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| mismatch(format!("cannot serialise manifest: {error}")))?;
    write_atomic(&output_dir.join("manifest.json"), &manifest_bytes)?;

    evidence.add_finding(Finding::new(
        "mdl_decompile",
        Confidence::Observed,
        json!({
            "model": mdl.name,
            "version": mdl.version,
            "qc": qc_file,
            "reference_smds": lod_files.iter().filter(|l| l["lod"] == json!(0)).count(),
            "lod_smds": lod_files.len(),
            "vta_files": vta_files.len(),
            "sequences": sequence_rows.len(),
            "files_written": written.len(),
            "target_sha256": sha256,
        }),
    ));
    for unknown in &unknowns {
        evidence.add_unknown(
            unknown["aspect"].as_str().unwrap_or("unknown"),
            unknown["reason"].as_str().unwrap_or(""),
        );
    }
    let _ = proof::retain_export(config, &sha256, "mdl_decompile", &manifest);
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quat48_identity_decodes() {
        // x=y=z=0 encoded: x field 32768, y 32768, z 16384, wneg 0.
        let bytes = [0x00, 0x80, 0x00, 0x80, 0x00, 0x40];
        let q = quat48_decode(&bytes);
        assert_eq!(q, [0.0, 0.0, 0.0, 1.0]);
    }

    #[test]
    fn quat64_identity_decodes() {
        // 21-bit fields at the 1048576 midpoint, wneg 0.
        let v: u64 = 1_048_576 | (1_048_576 << 21) | (1_048_576 << 42);
        let q = quat64_decode(&v.to_le_bytes());
        assert!(q[0].abs() < 0.001 && q[1].abs() < 0.001 && q[2].abs() < 0.001);
        assert!((q[3] - 1.0).abs() < 0.001);
    }

    #[test]
    fn vec48_decodes_half_floats() {
        // (1.0, -2.0, 0.5) as float16: 0x3C00, 0xC000, 0x3800.
        let bytes = [0x00, 0x3C, 0x00, 0xC0, 0x00, 0x38];
        assert_eq!(vec48_decode(&bytes), [1.0, -2.0, 0.5]);
    }

    #[test]
    fn quat_to_euler_identity_and_yaw() {
        assert_eq!(quat_to_euler([0.0, 0.0, 0.0, 1.0]), [0.0, 0.0, 0.0]);
        // 90 degrees about Z: q = (0, 0, sin45, cos45).
        let s = std::f32::consts::FRAC_1_SQRT_2;
        let e = quat_to_euler([0.0, 0.0, s, s]);
        assert!((e[1].to_degrees() - 90.0).abs() < 0.01, "yaw {e:?}");
        assert!(e[0].abs() < 0.01 && e[2].abs() < 0.01);
    }

    #[test]
    fn anim_value_rle_reads_and_interpolates() {
        // Span A: valid 2, total 4, values [100, 200];
        // Span B: valid 1, total 1, values [400].
        let mut bytes = vec![2u8, 4u8];
        bytes.extend_from_slice(&100i16.to_le_bytes());
        bytes.extend_from_slice(&200i16.to_le_bytes());
        bytes.extend_from_slice(&[1u8, 1u8]);
        bytes.extend_from_slice(&400i16.to_le_bytes());
        assert_eq!(anim_value_at(&bytes, 0, 0).unwrap(), Some(100.0));
        assert_eq!(anim_value_at(&bytes, 0, 1).unwrap(), Some(200.0));
        // Frame 2 interpolates: t = (2-2+1)/(4-2) = 0.5 -> 300.
        assert_eq!(anim_value_at(&bytes, 0, 2).unwrap(), Some(300.0));
        // Frame 3: t = 1 -> next span's first value.
        assert_eq!(anim_value_at(&bytes, 0, 3).unwrap(), Some(400.0));
        // Frame 4 is span B's own frame.
        assert_eq!(anim_value_at(&bytes, 0, 4).unwrap(), Some(400.0));
    }

    #[test]
    fn trilist_and_tristrip_convert() {
        let mk = |flags: u8, indices: Vec<u16>| VtxStripGroup {
            verts: (0..6)
                .map(|i| VtxVertex {
                    bone_weight_index: [0, 0, 0],
                    num_bones: 1,
                    orig_vert_id: i,
                    bone_id: [0, 0, 0],
                })
                .collect(),
            indices,
            strips: vec![VtxStrip {
                num_indices: 6,
                index_offset: 0,
                num_verts: 6,
                vert_offset: 0,
                num_bones: 1,
                flags,
            }],
            flags: 0,
        };
        let list =
            strip_group_triangles(&mk(STRIP_IS_TRILIST, vec![0, 1, 2, 3, 4, 5]), 0, 6).unwrap();
        assert_eq!(list, vec![[0, 1, 2], [3, 4, 5]]);
        let strip =
            strip_group_triangles(&mk(STRIP_IS_TRISTRIP, vec![0, 1, 2, 3, 2, 4]), 0, 6).unwrap();
        // k=0: (0,1,2); k=1: (2,1,3); k=2: (2,3,2) is
        // degenerate and skipped; k=3: (2,3,4).
        assert_eq!(strip, vec![[0, 1, 2], [2, 1, 3], [2, 3, 4]]);
    }
}
