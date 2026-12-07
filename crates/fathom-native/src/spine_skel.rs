//! Spine binary skeleton (`.skel`) structural reader rung.
//!
//! Clean-room reader for Esoteric Software's Spine binary
//! skeleton format, in the read order of the official
//! spine-runtimes `SkeletonBinary` readers (3.8 / 4.1 / 4.2),
//! building on the census walk in `spine.rs` (which reads the
//! 4.1 binary layout for counts only). This rung returns the
//! skeleton *structure*: the header, the bones with parents
//! and setup pose, the slots with their bones and setup
//! attachments, the constraints, the skins with every
//! attachment's slot / name / type, the event names, and the
//! animation headers (name, duration, timeline and key
//! counts, in the census vocabulary).
//!
//! Versions pinned by corpus evidence (census 2026-12-06 of
//! the 691 `.skel` payloads under the primo extraction
//! corpus): 3.8.75 (421 files), 4.1.x (109 files: 4.1.17 /
//! 4.1.21 / 4.1.23 / 4.1.24), 4.2.x (124 files: 4.2.32 /
//! 4.2.33 / 4.2.40 / 4.2.42 / 4.2.43). Of those 654
//! payloads, the 630 intact ones all walk byte-exact under
//! the layouts below — 3.8.75 421/421, 4.2.x 124/124,
//! 4.1.x 85/85 intact (the sweep is recorded in this lane's
//! record). The other 24 are extraction-damaged (18 whose
//! bytes were UTF-8-mangled, 6 with `?`-byte loss) and the
//! pre-existing census reader cannot read them either. The
//! remaining 37 corpus `.skel` files are misnamed text
//! assets (atlas text, CSV), not Spine binaries; they are
//! `refused_format` here. Versions NOT covered, refused by
//! name: 3.7 and earlier, 3.8.x other than the corpus-proven
//! layout (the walk is keyed to the 3.8 layout the corpus
//! carries), 4.0.x, 4.3+.
//!
//! One divergence from the official 3.8 runtime, on corpus
//! evidence: that runtime refuses 3.8.75 payloads by name.
//! The 421 corpus payloads carrying 3.8.75 all walk
//! byte-exact under the 3.8 layout implemented here, with
//! sane bone / slot / animation names throughout, so this
//! reader accepts them and the record says so.
//!
//! BLOCH: origin_lane=ntranch (game-extraction programme),
//! content_label=sfw for the mechanism — a public-format
//! structural reader; the mechanism and its reports carry no
//! NSFW content. The corpus payloads the reader was proven
//! on are NSFW-side and do not cross; the fixtures below are
//! synthetic mini-documents built byte by byte in the tests.
//!
//! Fail-closed discipline, kept from the census reader: a
//! payload counts as read only when the walk consumes it
//! exactly (trailing data fails) and the version is one of
//! the pinned families. Every reference the official readers
//! dereference (bone parents, slot bones, skin slots,
//! string-table refs, event indices) is range-checked here
//! instead of panicking. Nothing is guessed.

use serde_json::{Value, json};
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::ARCHIVE_TARGET_BYTES_MAX;
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

use crate::spine::AnimCensus;

/// One bone's setup pose, as the format defines it.
#[derive(Debug, Clone)]
pub struct BoneRead {
    pub name: String,
    pub parent: Option<String>,
    pub rotation: f32,
    pub x: f32,
    pub y: f32,
    pub scale_x: f32,
    pub scale_y: f32,
    pub shear_x: f32,
    pub shear_y: f32,
    pub length: f32,
    /// Transform mode (3.8 / 4.1) / inherit mode (4.2); the
    /// two enums share one name table in these versions.
    pub mode: String,
    pub skin_required: bool,
}

/// One slot's setup data.
#[derive(Debug, Clone)]
pub struct SlotRead {
    pub name: String,
    pub bone: String,
    pub attachment: Option<String>,
    pub blend_mode: String,
}

/// One constraint's setup data (ik / transform / path /
/// physics): the bones it acts on and its target.
#[derive(Debug, Clone)]
pub struct ConstraintRead {
    pub kind: String,
    pub name: String,
    pub bones: Vec<String>,
    pub target: String,
}

/// One skin attachment: which slot it sits on, its name, and
/// its attachment type.
#[derive(Debug, Clone)]
pub struct AttachmentRead {
    pub slot: String,
    pub name: String,
    pub kind: String,
}

/// One skin: its name and every attachment it carries.
#[derive(Debug, Clone)]
pub struct SkinRead {
    pub name: String,
    pub attachments: Vec<AttachmentRead>,
}

/// The full structural read of one `.skel` payload.
#[derive(Debug, Clone)]
pub struct SkelRead {
    pub version: String,
    pub hash: Option<String>,
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    pub reference_scale: Option<f32>,
    pub fps: Option<f32>,
    pub images_path: Option<String>,
    pub audio_path: Option<String>,
    pub bones: Vec<BoneRead>,
    pub slots: Vec<SlotRead>,
    pub constraints: Vec<ConstraintRead>,
    pub skins: Vec<SkinRead>,
    pub events: Vec<String>,
    pub animations: Vec<AnimCensus>,
}

#[derive(Debug)]
pub enum SkelOutcome {
    Read(Box<SkelRead>),
    RefusedVersion(String),
    RefusedFormat(String),
    Failed(String),
}

/// The format family a payload's header pins it to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    V38,
    V41,
    V42,
}

const COUNT_MAX: usize = 1_000_000;

const MODE_NAMES: [&str; 5] = [
    "normal",
    "onlyTranslation",
    "noRotationOrReflection",
    "noScale",
    "noScaleOrReflection",
];

const BLEND_NAMES: [&str; 4] = ["normal", "additive", "multiply", "screen"];

const ATTACHMENT_KINDS: [&str; 7] = [
    "region",
    "boundingbox",
    "mesh",
    "linkedmesh",
    "path",
    "point",
    "clipping",
];

/// A bounds-checked cursor over a `.skel` payload, in the
/// shape of the census reader's `BinReader` (kept separate:
/// the two rungs version independently). Every read is
/// fallible; a short or malformed payload is an `Err`,
/// never a panic.
struct SkelReader<'a> {
    bytes: &'a [u8],
    position: usize,
    strings: Vec<Option<String>>,
}

impl<'a> SkelReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        SkelReader {
            bytes,
            position: 0,
            strings: Vec::new(),
        }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.position
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        let byte = self
            .bytes
            .get(self.position)
            .copied()
            .ok_or_else(|| "skel walk ran past the payload end".to_string())?;
        self.position += 1;
        Ok(byte)
    }

    fn read_bytes(&mut self, count: usize) -> Result<&'a [u8], String> {
        let end = self
            .position
            .checked_add(count)
            .ok_or("skel read overflows")?;
        let slice = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| "skel walk ran past the payload end".to_string())?;
        self.position = end;
        Ok(slice)
    }

    fn read_bool(&mut self) -> Result<bool, String> {
        Ok(self.read_u8()? != 0)
    }

    fn read_i8(&mut self) -> Result<i8, String> {
        Ok(self.read_u8()? as i8)
    }

    fn read_i16(&mut self) -> Result<i16, String> {
        let b = self.read_bytes(2)?;
        Ok(i16::from_be_bytes([b[0], b[1]]))
    }

    fn read_i32(&mut self) -> Result<i32, String> {
        let b = self.read_bytes(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_i64(&mut self) -> Result<i64, String> {
        let b = self.read_bytes(8)?;
        Ok(i64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_f32(&mut self) -> Result<f32, String> {
        let b = self.read_bytes(4)?;
        Ok(f32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn skip_f32s(&mut self, count: usize) -> Result<(), String> {
        self.read_bytes(count.checked_mul(4).ok_or("float run overflows")?)?;
        Ok(())
    }

    /// Unsigned LEB128 varint; with `optimize_positive ==
    /// false` the value is zigzag-decoded (the format's
    /// `readInt(bool)`). Bounded at five bytes.
    fn read_varint(&mut self, optimize_positive: bool) -> Result<i32, String> {
        let mut result: u32 = 0;
        let mut shift = 0_u32;
        loop {
            let byte = self.read_u8()?;
            result |= u32::from(byte & 0x7F) << shift;
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
            if shift >= 35 {
                return Err("varint exceeds five bytes".into());
            }
        }
        if optimize_positive {
            Ok(result as i32)
        } else {
            Ok(((result >> 1) as i32) ^ -((result & 1) as i32))
        }
    }

    /// A counted section length: non-negative and bounded.
    fn read_count(&mut self, what: &str) -> Result<usize, String> {
        let count = self.read_varint(true)?;
        if count < 0 || count as usize > COUNT_MAX || count as usize > self.remaining() + 1 {
            return Err(format!("implausible {what} count {count}"));
        }
        Ok(count as usize)
    }

    fn read_string(&mut self) -> Result<Option<String>, String> {
        let count = self.read_varint(true)?;
        if count < 0 {
            return Err(format!("negative string length {count}"));
        }
        if count == 0 {
            return Ok(None);
        }
        if count == 1 {
            return Ok(Some(String::new()));
        }
        let raw = self.read_bytes((count - 1) as usize)?;
        Ok(Some(String::from_utf8_lossy(raw).into_owned()))
    }

    fn read_string_ref(&mut self) -> Result<Option<String>, String> {
        let index = self.read_varint(true)?;
        if index < 0 {
            return Err(format!("negative string reference {index}"));
        }
        if index == 0 {
            return Ok(None);
        }
        self.strings
            .get((index - 1) as usize)
            .cloned()
            .ok_or_else(|| format!("string reference {index} out of range"))
    }

    fn read_short_array(&mut self) -> Result<(), String> {
        let count = self.read_count("short array")?;
        for _ in 0..count {
            self.read_i16()?;
        }
        Ok(())
    }

    /// Vertex block, 3.8 / 4.1 shape: a weighted flag, then
    /// either a plain float run or per-vertex influences.
    fn read_vertices(&mut self, vertex_count: usize) -> Result<(), String> {
        if !self.read_bool()? {
            return self.skip_f32s(vertex_count * 2);
        }
        for _ in 0..vertex_count {
            let influences = self.read_count("vertex influence")?;
            for _ in 0..influences {
                self.read_varint(true)?;
                self.skip_f32s(3)?;
            }
        }
        Ok(())
    }

    /// Vertex block, 4.2 shape: the weighted flag is carried
    /// by the attachment's flag byte and the vertex count is
    /// read here. Returns the vertex count.
    fn read_vertices_42(&mut self, weighted: bool) -> Result<usize, String> {
        let vertex_count = self.read_count("vertex")?;
        if !weighted {
            self.skip_f32s(vertex_count * 2)?;
        } else {
            for _ in 0..vertex_count {
                let influences = self.read_count("vertex influence")?;
                for _ in 0..influences {
                    self.read_varint(true)?;
                    self.skip_f32s(3)?;
                }
            }
        }
        Ok(vertex_count)
    }

    /// A 4.1 sequence block: a presence bool, then four
    /// varints when present.
    fn read_sequence_41(&mut self) -> Result<(), String> {
        if self.read_bool()? {
            for _ in 0..4 {
                self.read_varint(true)?;
            }
        }
        Ok(())
    }

    /// A 4.2 sequence block: the caller's flag byte already
    /// said a sequence follows; it is four varints.
    fn read_sequence_42(&mut self) -> Result<(), String> {
        for _ in 0..4 {
            self.read_varint(true)?;
        }
        Ok(())
    }
}

/// Sniff the format family from the header, following the
/// official `GetVersionString` shape: a 4.x payload opens
/// with an 8-byte hash and a short version string; a 3.x
/// payload opens with a string hash and a string version.
/// Returns the family and the version string, or the
/// refusal the payload earns.
fn sniff_family(bytes: &[u8]) -> Result<(Family, String), SkelOutcome> {
    // 4.x attempt: i64 hash, then a version string whose
    // encoded length is at most 13 and which starts with a
    // digit.
    if let Some(version) = sniff_version_4x(bytes) {
        let mut parts = version.split('.');
        return match (parts.next(), parts.next()) {
            (Some("4"), Some("1")) => Ok((Family::V41, version)),
            (Some("4"), Some("2")) => Ok((Family::V42, version)),
            _ => Err(SkelOutcome::RefusedVersion(version)),
        };
    }
    // 3.x attempt: string hash, then a string version.
    if let Some(version) = sniff_version_3x(bytes) {
        let mut parts = version.split('.');
        return match (parts.next(), parts.next()) {
            (Some("3"), Some("8")) => Ok((Family::V38, version)),
            _ => Err(SkelOutcome::RefusedVersion(version)),
        };
    }
    Err(SkelOutcome::RefusedFormat(
        "no Spine binary skeleton header (neither the 4.x i64-hash nor the 3.x string-hash form)"
            .into(),
    ))
}

/// The version string of a 4.x-header payload, when the
/// header parses and the string is version-shaped.
fn sniff_version_4x(bytes: &[u8]) -> Option<String> {
    let mut probe = SkelReader::new(bytes);
    probe.read_i64().ok()?;
    let version = probe.read_string().ok()??;
    (version.len() <= 12 && version.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .then_some(version)
}

/// The version string of a 3.x-header payload, when the
/// header parses and the string is version-shaped.
fn sniff_version_3x(bytes: &[u8]) -> Option<String> {
    let mut probe = SkelReader::new(bytes);
    probe.read_string().ok()?;
    let version = probe.read_string().ok()??;
    (version.len() <= 12 && version.chars().next().is_some_and(|c| c.is_ascii_digit()))
        .then_some(version)
}

struct Setup {
    hash: Option<String>,
    x: f32,
    y: f32,
    width: f32,
    height: f32,
    reference_scale: Option<f32>,
    fps: Option<f32>,
    images_path: Option<String>,
    audio_path: Option<String>,
    bones: Vec<BoneRead>,
    slots: Vec<SlotRead>,
    constraints: Vec<ConstraintRead>,
    skins: Vec<SkinRead>,
    events: Vec<String>,
    event_has_audio: Vec<bool>,
}

fn mode_name(index: i32) -> Result<String, String> {
    MODE_NAMES
        .get(index as usize)
        .map(|s| (*s).to_string())
        .ok_or_else(|| format!("transform/inherit mode {index} out of range"))
}

fn blend_name(index: i32) -> Result<String, String> {
    BLEND_NAMES
        .get(index as usize)
        .map(|s| (*s).to_string())
        .ok_or_else(|| format!("blend mode {index} out of range"))
}

/// Walk the setup pose (header through events) for one
/// family, capturing the structure.
#[allow(clippy::too_many_lines)]
fn read_setup(reader: &mut SkelReader<'_>, family: Family, version: &str) -> Result<Setup, String> {
    // Header. 3.x carries a string hash; 4.x an i64 hash.
    let (hash, x, y, width, height, reference_scale);
    match family {
        Family::V38 => {
            hash = reader.read_string()?;
            let v = reader.read_string()?;
            if v.as_deref() != Some(version) {
                return Err("header version changed between sniff and walk".into());
            }
            x = reader.read_f32()?;
            y = reader.read_f32()?;
            width = reader.read_f32()?;
            height = reader.read_f32()?;
            reference_scale = None;
        }
        Family::V41 | Family::V42 => {
            let raw = reader.read_i64()?;
            hash = Some(raw.to_string());
            let v = reader.read_string()?;
            if v.as_deref() != Some(version) {
                return Err("header version changed between sniff and walk".into());
            }
            x = reader.read_f32()?;
            y = reader.read_f32()?;
            width = reader.read_f32()?;
            height = reader.read_f32()?;
            reference_scale = if family == Family::V42 {
                Some(reader.read_f32()?)
            } else {
                None
            };
        }
    }
    let nonessential = reader.read_bool()?;
    let (mut fps, mut images_path, mut audio_path) = (None, None, None);
    if nonessential {
        fps = Some(reader.read_f32()?);
        images_path = reader.read_string()?;
        audio_path = reader.read_string()?;
    }
    // String table (all three families carry one).
    let string_count = reader.read_count("string table")?;
    let mut strings = Vec::with_capacity(string_count);
    for _ in 0..string_count {
        strings.push(reader.read_string()?);
    }
    reader.strings = strings;

    // Bones.
    let bone_count = reader.read_count("bone")?;
    let mut bones: Vec<BoneRead> = Vec::with_capacity(bone_count);
    for index in 0..bone_count {
        let name = reader
            .read_string()?
            .unwrap_or_else(|| "<unnamed>".to_string());
        let parent = if index == 0 {
            None
        } else {
            let p = reader.read_varint(true)?;
            if p < 0 || p as usize >= index {
                return Err(format!("bone {index} parent {p} out of range"));
            }
            Some(bones[p as usize].name.clone())
        };
        let rotation = reader.read_f32()?;
        let bx = reader.read_f32()?;
        let by = reader.read_f32()?;
        let scale_x = reader.read_f32()?;
        let scale_y = reader.read_f32()?;
        let shear_x = reader.read_f32()?;
        let shear_y = reader.read_f32()?;
        let length = reader.read_f32()?;
        let mode = mode_name(reader.read_varint(true)?)?;
        let skin_required = reader.read_bool()?;
        if nonessential {
            reader.read_i32()?;
            if family == Family::V42 {
                reader.read_string()?;
                reader.read_bool()?;
            }
        }
        bones.push(BoneRead {
            name,
            parent,
            rotation,
            x: bx,
            y: by,
            scale_x,
            scale_y,
            shear_x,
            shear_y,
            length,
            mode,
            skin_required,
        });
    }
    let bone_names: Vec<String> = bones.iter().map(|b| b.name.clone()).collect();

    // Slots.
    let slot_count = reader.read_count("slot")?;
    let mut slots: Vec<SlotRead> = Vec::with_capacity(slot_count);
    for _ in 0..slot_count {
        let name = reader
            .read_string()?
            .unwrap_or_else(|| "<unnamed>".to_string());
        let bone = reader.read_varint(true)?;
        if bone < 0 || bone as usize >= bone_count {
            return Err(format!("slot {name} references bone {bone} out of range"));
        }
        reader.read_i32()?;
        reader.read_i32()?;
        let attachment = reader.read_string_ref()?;
        let blend_mode = blend_name(reader.read_varint(true)?)?;
        if nonessential && family == Family::V42 {
            reader.read_bool()?;
        }
        slots.push(SlotRead {
            name,
            bone: bone_names[bone as usize].clone(),
            attachment,
            blend_mode,
        });
    }
    let slot_names: Vec<String> = slots.iter().map(|s| s.name.clone()).collect();

    // Constraints.
    let mut constraints: Vec<ConstraintRead> = Vec::new();
    let read_bone_list = |reader: &mut SkelReader<'_>| -> Result<Vec<String>, String> {
        let count = reader.read_count("constraint bone")?;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let bone = reader.read_varint(true)?;
            if bone < 0 || bone as usize >= bone_count {
                return Err(format!("constraint references bone {bone} out of range"));
            }
            out.push(bone_names[bone as usize].clone());
        }
        Ok(out)
    };
    match family {
        Family::V38 | Family::V41 => {
            let ik_count = reader.read_count("ik constraint")?;
            for _ in 0..ik_count {
                let name = reader
                    .read_string()?
                    .unwrap_or_else(|| "<unnamed>".to_string());
                reader.read_varint(true)?;
                reader.read_bool()?;
                let cbones = read_bone_list(reader)?;
                let target = reader.read_varint(true)?;
                if target < 0 || target as usize >= bone_count {
                    return Err(format!("ik target bone {target} out of range"));
                }
                reader.skip_f32s(2)?;
                reader.read_i8()?;
                reader.read_bool()?;
                reader.read_bool()?;
                reader.read_bool()?;
                constraints.push(ConstraintRead {
                    kind: "ik".into(),
                    name,
                    bones: cbones,
                    target: bone_names[target as usize].clone(),
                });
            }
            let transform_count = reader.read_count("transform constraint")?;
            for _ in 0..transform_count {
                let name = reader
                    .read_string()?
                    .unwrap_or_else(|| "<unnamed>".to_string());
                reader.read_varint(true)?;
                reader.read_bool()?;
                let cbones = read_bone_list(reader)?;
                let target = reader.read_varint(true)?;
                if target < 0 || target as usize >= bone_count {
                    return Err(format!("transform target bone {target} out of range"));
                }
                reader.read_bool()?;
                reader.read_bool()?;
                // 3.8 carries ten floats here; 4.1 twelve.
                reader.skip_f32s(if family == Family::V38 { 10 } else { 12 })?;
                constraints.push(ConstraintRead {
                    kind: "transform".into(),
                    name,
                    bones: cbones,
                    target: bone_names[target as usize].clone(),
                });
            }
            let path_count = reader.read_count("path constraint")?;
            for _ in 0..path_count {
                let name = reader
                    .read_string()?
                    .unwrap_or_else(|| "<unnamed>".to_string());
                reader.read_varint(true)?;
                reader.read_bool()?;
                let cbones = read_bone_list(reader)?;
                let target = reader.read_varint(true)?;
                if target < 0 || target as usize >= slot_count {
                    return Err(format!("path target slot {target} out of range"));
                }
                reader.read_varint(true)?;
                reader.read_varint(true)?;
                reader.read_varint(true)?;
                // 3.8 carries five floats here; 4.1 six.
                reader.skip_f32s(if family == Family::V38 { 5 } else { 6 })?;
                constraints.push(ConstraintRead {
                    kind: "path".into(),
                    name,
                    bones: cbones,
                    target: slot_names[target as usize].clone(),
                });
            }
        }
        Family::V42 => {
            // 4.2 packs the constraint setup values into
            // flag bytes; a set bit means the value follows.
            let ik_count = reader.read_count("ik constraint")?;
            for _ in 0..ik_count {
                let name = reader
                    .read_string()?
                    .unwrap_or_else(|| "<unnamed>".to_string());
                reader.read_varint(true)?;
                let cbones = read_bone_list(reader)?;
                let target = reader.read_varint(true)?;
                if target < 0 || target as usize >= bone_count {
                    return Err(format!("ik target bone {target} out of range"));
                }
                let flags = reader.read_u8()?;
                if flags & 32 != 0 && flags & 64 != 0 {
                    reader.read_f32()?;
                }
                if flags & 128 != 0 {
                    reader.read_f32()?;
                }
                constraints.push(ConstraintRead {
                    kind: "ik".into(),
                    name,
                    bones: cbones,
                    target: bone_names[target as usize].clone(),
                });
            }
            let transform_count = reader.read_count("transform constraint")?;
            for _ in 0..transform_count {
                let name = reader
                    .read_string()?
                    .unwrap_or_else(|| "<unnamed>".to_string());
                reader.read_varint(true)?;
                let cbones = read_bone_list(reader)?;
                let target = reader.read_varint(true)?;
                if target < 0 || target as usize >= bone_count {
                    return Err(format!("transform target bone {target} out of range"));
                }
                let flags = reader.read_u8()?;
                for bit in [8, 16, 32, 64, 128] {
                    if flags & bit != 0 {
                        reader.read_f32()?;
                    }
                }
                let flags = reader.read_u8()?;
                for bit in [1, 2, 4, 8, 16, 32, 64] {
                    if flags & bit != 0 {
                        reader.read_f32()?;
                    }
                }
                constraints.push(ConstraintRead {
                    kind: "transform".into(),
                    name,
                    bones: cbones,
                    target: bone_names[target as usize].clone(),
                });
            }
            let path_count = reader.read_count("path constraint")?;
            for _ in 0..path_count {
                let name = reader
                    .read_string()?
                    .unwrap_or_else(|| "<unnamed>".to_string());
                reader.read_varint(true)?;
                reader.read_bool()?;
                let cbones = read_bone_list(reader)?;
                let target = reader.read_varint(true)?;
                if target < 0 || target as usize >= slot_count {
                    return Err(format!("path target slot {target} out of range"));
                }
                let flags = reader.read_u8()?;
                if flags & 128 != 0 {
                    reader.read_f32()?;
                }
                reader.skip_f32s(5)?;
                constraints.push(ConstraintRead {
                    kind: "path".into(),
                    name,
                    bones: cbones,
                    target: slot_names[target as usize].clone(),
                });
            }
            let physics_count = reader.read_count("physics constraint")?;
            for _ in 0..physics_count {
                let name = reader
                    .read_string()?
                    .unwrap_or_else(|| "<unnamed>".to_string());
                reader.read_varint(true)?;
                let bone = reader.read_varint(true)?;
                if bone < 0 || bone as usize >= bone_count {
                    return Err(format!("physics bone {bone} out of range"));
                }
                let flags = reader.read_u8()?;
                for bit in [2, 4, 8, 16, 32, 64] {
                    if flags & bit != 0 {
                        reader.read_f32()?;
                    }
                }
                reader.read_u8()?;
                reader.skip_f32s(3)?;
                if flags & 128 != 0 {
                    reader.read_f32()?;
                }
                reader.skip_f32s(2)?;
                let flags = reader.read_u8()?;
                if flags & 128 != 0 {
                    reader.read_f32()?;
                }
                constraints.push(ConstraintRead {
                    kind: "physics".into(),
                    name,
                    bones: vec![bone_names[bone as usize].clone()],
                    target: bone_names[bone as usize].clone(),
                });
            }
        }
    }

    // Skins.
    let mut skins: Vec<SkinRead> = Vec::new();
    if let Some(skin) = read_skin(reader, family, true, nonessential, &slot_names)? {
        skins.push(skin);
    }
    let skin_count = reader.read_count("skin")?;
    for _ in 0..skin_count {
        if let Some(skin) = read_skin(reader, family, false, nonessential, &slot_names)? {
            skins.push(skin);
        }
    }

    // Events.
    let event_count = reader.read_count("event")?;
    let mut events: Vec<String> = Vec::with_capacity(event_count);
    let mut event_has_audio: Vec<bool> = Vec::with_capacity(event_count);
    for _ in 0..event_count {
        let name = match family {
            // 3.8 / 4.1 name events by string-table ref;
            // 4.2 writes the name inline.
            Family::V42 => reader.read_string()?,
            _ => reader.read_string_ref()?,
        };
        reader.read_varint(false)?;
        reader.read_f32()?;
        reader.read_string()?;
        let audio = reader.read_string()?;
        if audio.is_some() {
            reader.skip_f32s(2)?;
        }
        event_has_audio.push(audio.is_some());
        events.push(name.unwrap_or_else(|| "<unnamed>".to_string()));
    }

    Ok(Setup {
        hash,
        x,
        y,
        width,
        height,
        reference_scale,
        fps,
        images_path,
        audio_path,
        bones,
        slots,
        constraints,
        skins,
        events,
        event_has_audio,
    })
}

/// One skin's attachments, walked per family. The default
/// skin carries no name / bone / constraint lists.
fn read_skin(
    reader: &mut SkelReader<'_>,
    family: Family,
    default: bool,
    nonessential: bool,
    slot_names: &[String],
) -> Result<Option<SkinRead>, String> {
    if default {
        let slot_count = reader.read_count("default skin slot")?;
        if slot_count == 0 {
            return Ok(None);
        }
        return read_skin_attachments(reader, family, slot_count, nonessential, slot_names).map(
            |atts| {
                Some(SkinRead {
                    name: "default".to_string(),
                    attachments: atts,
                })
            },
        );
    }
    let name = match family {
        // 4.2 writes skin names inline; 3.8 / 4.1 use the
        // string table.
        Family::V42 => reader.read_string()?,
        _ => reader.read_string_ref()?,
    }
    .unwrap_or_else(|| "<unnamed>".to_string());
    if family == Family::V42 && nonessential {
        reader.read_i32()?;
    }
    let bone_count = reader.read_count("skin bone")?;
    for _ in 0..bone_count {
        reader.read_varint(true)?;
    }
    // Constraint lists: ik / transform / path, plus physics
    // in 4.2.
    let lists = if family == Family::V42 { 4 } else { 3 };
    for _ in 0..lists {
        let constraint_count = reader.read_count("skin constraint")?;
        for _ in 0..constraint_count {
            reader.read_varint(true)?;
        }
    }
    let slot_count = reader.read_count("skin slot")?;
    read_skin_attachments(reader, family, slot_count, nonessential, slot_names).map(|atts| {
        Some(SkinRead {
            name,
            attachments: atts,
        })
    })
}

fn read_skin_attachments(
    reader: &mut SkelReader<'_>,
    family: Family,
    slot_count: usize,
    nonessential: bool,
    slot_names: &[String],
) -> Result<Vec<AttachmentRead>, String> {
    let mut attachments = Vec::new();
    for _ in 0..slot_count {
        let slot = reader.read_varint(true)?;
        if slot < 0 || slot as usize >= slot_names.len() {
            return Err(format!("skin references slot {slot} out of range"));
        }
        let slot_name = slot_names[slot as usize].clone();
        let count = reader.read_count("skin attachment")?;
        for _ in 0..count {
            let att_name = reader
                .read_string_ref()?
                .unwrap_or_else(|| "<unnamed>".to_string());
            let kind = read_attachment(reader, family, nonessential, &att_name)?;
            attachments.push(AttachmentRead {
                slot: slot_name.clone(),
                name: att_name,
                kind,
            });
        }
    }
    Ok(attachments)
}

/// Walk one attachment body; returns its type name.
/// 3.8 / 4.1 carry a name ref then a type byte (4.1 adds
/// sequence blocks); 4.2 packs type and presence flags into
/// one byte.
fn read_attachment(
    reader: &mut SkelReader<'_>,
    family: Family,
    nonessential: bool,
    att_name: &str,
) -> Result<String, String> {
    match family {
        Family::V38 | Family::V41 => {
            reader.read_string_ref()?;
            let kind = reader.read_u8()?;
            match kind {
                0 => {
                    reader.read_string_ref()?;
                    reader.skip_f32s(7)?;
                    reader.read_i32()?;
                    if family == Family::V41 {
                        reader.read_sequence_41()?;
                    }
                }
                1 => {
                    let vertex_count = reader.read_count("boundingbox vertex")?;
                    reader.read_vertices(vertex_count)?;
                    if nonessential {
                        reader.read_i32()?;
                    }
                }
                2 => {
                    reader.read_string_ref()?;
                    reader.read_i32()?;
                    let vertex_count = reader.read_count("mesh vertex")?;
                    reader.skip_f32s(vertex_count * 2)?;
                    reader.read_short_array()?;
                    reader.read_vertices(vertex_count)?;
                    reader.read_varint(true)?;
                    if family == Family::V41 {
                        reader.read_sequence_41()?;
                    }
                    if nonessential {
                        reader.read_short_array()?;
                        reader.skip_f32s(2)?;
                    }
                }
                3 => {
                    reader.read_string_ref()?;
                    reader.read_i32()?;
                    reader.read_string_ref()?;
                    reader.read_string_ref()?;
                    reader.read_bool()?;
                    if family == Family::V41 {
                        reader.read_sequence_41()?;
                    }
                    if nonessential {
                        reader.skip_f32s(2)?;
                    }
                }
                4 => {
                    reader.read_bool()?;
                    reader.read_bool()?;
                    let vertex_count = reader.read_count("path vertex")?;
                    reader.read_vertices(vertex_count)?;
                    reader.skip_f32s(vertex_count / 3)?;
                    if nonessential {
                        reader.read_i32()?;
                    }
                }
                5 => {
                    reader.skip_f32s(3)?;
                    if nonessential {
                        reader.read_i32()?;
                    }
                }
                6 => {
                    reader.read_varint(true)?;
                    let vertex_count = reader.read_count("clipping vertex")?;
                    reader.read_vertices(vertex_count)?;
                    if nonessential {
                        reader.read_i32()?;
                    }
                }
                other => return Err(format!("unknown attachment type {other}")),
            }
            ATTACHMENT_KINDS
                .get(usize::from(kind))
                .map(|s| (*s).to_string())
                .ok_or_else(|| format!("unknown attachment type {kind}"))
        }
        Family::V42 => {
            let flags = reader.read_u8()?;
            let kind = flags & 7;
            if flags & 8 != 0 {
                reader.read_string_ref()?;
            }
            match kind {
                0 => {
                    if flags & 16 != 0 {
                        reader.read_string_ref()?;
                    }
                    if flags & 32 != 0 {
                        reader.read_i32()?;
                    }
                    if flags & 64 != 0 {
                        reader.read_sequence_42()?;
                    }
                    if flags & 128 != 0 {
                        reader.read_f32()?;
                    }
                    reader.skip_f32s(6)?;
                }
                1 => {
                    reader.read_vertices_42(flags & 16 != 0)?;
                    if nonessential {
                        reader.read_i32()?;
                    }
                }
                2 => {
                    if flags & 16 != 0 {
                        reader.read_string_ref()?;
                    }
                    if flags & 32 != 0 {
                        reader.read_i32()?;
                    }
                    if flags & 64 != 0 {
                        reader.read_sequence_42()?;
                    }
                    let hull = reader.read_varint(true)?;
                    if hull < 0 {
                        return Err("negative mesh hull length".into());
                    }
                    let vertex_count = reader.read_vertices_42(flags & 128 != 0)?;
                    reader.skip_f32s(vertex_count * 2)?;
                    let triangles = (vertex_count * 2)
                        .checked_sub(hull as usize)
                        .and_then(|v| v.checked_sub(2))
                        .and_then(|v| v.checked_mul(3))
                        .ok_or("mesh triangle count underflows")?;
                    for _ in 0..triangles {
                        reader.read_varint(true)?;
                    }
                    if nonessential {
                        let edges = reader.read_count("mesh edge")?;
                        for _ in 0..edges {
                            reader.read_varint(true)?;
                        }
                        reader.skip_f32s(2)?;
                    }
                }
                3 => {
                    if flags & 16 != 0 {
                        reader.read_string_ref()?;
                    }
                    if flags & 32 != 0 {
                        reader.read_i32()?;
                    }
                    if flags & 64 != 0 {
                        reader.read_sequence_42()?;
                    }
                    reader.read_varint(true)?;
                    reader.read_string_ref()?;
                    if nonessential {
                        reader.skip_f32s(2)?;
                    }
                }
                4 => {
                    let vertex_count = reader.read_vertices_42(flags & 64 != 0)?;
                    reader.skip_f32s(vertex_count * 2 / 6)?;
                    if nonessential {
                        reader.read_i32()?;
                    }
                }
                5 => {
                    reader.skip_f32s(3)?;
                    if nonessential {
                        reader.read_i32()?;
                    }
                }
                6 => {
                    reader.read_varint(true)?;
                    reader.read_vertices_42(flags & 16 != 0)?;
                    if nonessential {
                        reader.read_i32()?;
                    }
                }
                other => return Err(format!("unknown attachment type {other}")),
            }
            let _ = att_name;
            ATTACHMENT_KINDS
                .get(usize::from(kind))
                .map(|s| (*s).to_string())
                .ok_or_else(|| format!("unknown attachment type {kind}"))
        }
    }
}

/// The animation walks' shared context.
struct AnimCtx {
    bone_names: Vec<String>,
    event_has_audio: Vec<bool>,
    skin_count: usize,
}

fn anim_push(
    per_timeline: &mut Vec<(String, usize)>,
    duration: &mut f64,
    keys: &mut usize,
    id: String,
    times: &[f32],
) {
    for time in times {
        if f64::from(*time) > *duration {
            *duration = f64::from(*time);
        }
    }
    *keys += times.len();
    per_timeline.push((id, times.len()));
}

type AnimWalkResult = (Vec<(String, usize)>, f64, usize);

fn finish_animation(
    name: String,
    per_timeline: Vec<(String, usize)>,
    duration: f64,
    keys: usize,
) -> AnimCensus {
    let mut per_timeline = per_timeline;
    per_timeline.sort();
    AnimCensus {
        name,
        duration,
        timelines: per_timeline.len(),
        keys,
        keys_per_sec: if duration > 0.0 {
            Some(keys as f64 / duration)
        } else {
            None
        },
        per_timeline,
    }
}

impl SkelReader<'_> {
    /// A one-value-per-frame timeline in the 4.1 wire shape
    /// (the census walk's `read_timeline1`): first frame,
    /// then per frame a value and an optional bezier run.
    fn read_timeline1(&mut self, frame_count: usize) -> Result<Vec<f32>, String> {
        let mut times = Vec::with_capacity(frame_count.max(1));
        times.push(self.read_f32()?);
        self.read_f32()?;
        for _ in 1..frame_count {
            let time = self.read_f32()?;
            self.read_f32()?;
            if self.read_u8()? == 2 {
                self.skip_f32s(4)?;
            }
            times.push(time);
        }
        Ok(times)
    }

    /// A two-value-per-frame timeline, 4.1 wire shape.
    fn read_timeline2(&mut self, frame_count: usize) -> Result<Vec<f32>, String> {
        let mut times = Vec::with_capacity(frame_count.max(1));
        times.push(self.read_f32()?);
        self.skip_f32s(2)?;
        for _ in 1..frame_count {
            let time = self.read_f32()?;
            self.skip_f32s(2)?;
            if self.read_u8()? == 2 {
                self.skip_f32s(8)?;
            }
            times.push(time);
        }
        Ok(times)
    }

    /// A 4.2 generic curve timeline with `values` floats
    /// per frame: the bezier count precedes the frames (the
    /// caller reads it), and a bezier segment carries
    /// `values * 4` floats.
    fn read_timeline_42(&mut self, frame_count: usize, values: usize) -> Result<Vec<f32>, String> {
        let mut times = Vec::with_capacity(frame_count.max(1));
        if frame_count == 0 {
            return Ok(times);
        }
        times.push(self.read_f32()?);
        self.skip_f32s(values)?;
        for _ in 1..frame_count {
            let time = self.read_f32()?;
            self.skip_f32s(values)?;
            match self.read_u8()? {
                0 | 1 => {}
                2 => self.skip_f32s(values * 4)?,
                other => return Err(format!("unknown curve type {other}")),
            }
            times.push(time);
        }
        Ok(times)
    }

    /// A 3.8 curve segment: a curve byte, and four floats
    /// when it is a bezier — one curve per segment in this
    /// format, however many values the timeline carries.
    fn read_curve_38(&mut self) -> Result<(), String> {
        match self.read_u8()? {
            0 | 1 => Ok(()),
            2 => self.skip_f32s(4),
            other => Err(format!("unknown curve type {other}")),
        }
    }
}

/// The 4.1 animation walk: a field-for-field port of the
/// census reader's proven `read_binary_animation`, kept in
/// this rung so the structure read stands on its own.
#[allow(clippy::too_many_lines)]
fn read_animation_41(reader: &mut SkelReader<'_>, ctx: &AnimCtx) -> Result<AnimWalkResult, String> {
    let mut per_timeline: Vec<(String, usize)> = Vec::new();
    let mut duration = 0.0_f64;
    let mut keys = 0_usize;
    reader.read_varint(true)?;
    // Slot timelines.
    let slot_timelines = reader.read_count("slot timeline group")?;
    for _ in 0..slot_timelines {
        let slot = reader.read_varint(true)?;
        let timelines = reader.read_count("slot timeline")?;
        for _ in 0..timelines {
            let kind = reader.read_u8()?;
            let frame_count = reader.read_count("slot timeline frame")?;
            match kind {
                0 => {
                    let mut times = Vec::with_capacity(frame_count);
                    for _ in 0..frame_count {
                        times.push(reader.read_f32()?);
                        reader.read_string_ref()?;
                    }
                    anim_push(
                        &mut per_timeline,
                        &mut duration,
                        &mut keys,
                        format!("slots/{slot}/attachment"),
                        &times,
                    );
                }
                1..=5 => {
                    reader.read_varint(true)?;
                    let value_bytes = match kind {
                        1 => 4,
                        2 => 3,
                        3 => 7,
                        4 => 6,
                        _ => 1,
                    };
                    let mut times = Vec::with_capacity(frame_count.max(1));
                    times.push(reader.read_f32()?);
                    reader.read_bytes(value_bytes)?;
                    for _ in 1..frame_count {
                        let time = reader.read_f32()?;
                        reader.read_bytes(value_bytes)?;
                        if reader.read_u8()? == 2 {
                            reader.skip_f32s(value_bytes * 4)?;
                        }
                        times.push(time);
                    }
                    anim_push(
                        &mut per_timeline,
                        &mut duration,
                        &mut keys,
                        format!("slots/{slot}/color-{kind}"),
                        &times,
                    );
                }
                other => return Err(format!("unknown slot timeline type {other}")),
            }
        }
    }
    // Bone timelines.
    const BONE_KINDS: [&str; 10] = [
        "rotate",
        "translate",
        "translateX",
        "translateY",
        "scale",
        "scaleX",
        "scaleY",
        "shear",
        "shearX",
        "shearY",
    ];
    let bone_timelines = reader.read_count("bone timeline group")?;
    for _ in 0..bone_timelines {
        let bone = reader.read_varint(true)?;
        let bone_name = ctx
            .bone_names
            .get(bone as usize)
            .ok_or_else(|| format!("bone timeline references bone {bone} out of range"))?;
        let timelines = reader.read_count("bone timeline")?;
        for _ in 0..timelines {
            let kind = reader.read_u8()?;
            let frame_count = reader.read_count("bone timeline frame")?;
            reader.read_varint(true)?;
            let times = if matches!(kind, 0 | 2 | 3 | 5 | 6 | 8 | 9) {
                reader.read_timeline1(frame_count)?
            } else {
                reader.read_timeline2(frame_count)?
            };
            let kind_name = BONE_KINDS
                .get(usize::from(kind))
                .copied()
                .unwrap_or("unknown");
            anim_push(
                &mut per_timeline,
                &mut duration,
                &mut keys,
                format!("bones/{bone_name}/{kind_name}"),
                &times,
            );
        }
    }
    // IK timelines.
    let ik_timelines = reader.read_count("ik timeline")?;
    for _ in 0..ik_timelines {
        let index = reader.read_varint(true)?;
        let frame_count = reader.read_count("ik timeline frame")?;
        reader.read_varint(true)?;
        let mut times = Vec::with_capacity(frame_count.max(1));
        times.push(reader.read_f32()?);
        reader.skip_f32s(2)?;
        for frame in 0..frame_count {
            reader.read_i8()?;
            reader.read_bool()?;
            reader.read_bool()?;
            if frame + 1 == frame_count {
                break;
            }
            let time = reader.read_f32()?;
            reader.skip_f32s(2)?;
            if reader.read_u8()? == 2 {
                reader.skip_f32s(8)?;
            }
            times.push(time);
        }
        anim_push(
            &mut per_timeline,
            &mut duration,
            &mut keys,
            format!("ik/{index}"),
            &times,
        );
    }
    // Transform timelines.
    let transform_timelines = reader.read_count("transform timeline")?;
    for _ in 0..transform_timelines {
        let index = reader.read_varint(true)?;
        let frame_count = reader.read_count("transform timeline frame")?;
        reader.read_varint(true)?;
        let mut times = Vec::with_capacity(frame_count.max(1));
        times.push(reader.read_f32()?);
        reader.skip_f32s(6)?;
        for _ in 1..frame_count {
            let time = reader.read_f32()?;
            reader.skip_f32s(6)?;
            if reader.read_u8()? == 2 {
                reader.skip_f32s(24)?;
            }
            times.push(time);
        }
        anim_push(
            &mut per_timeline,
            &mut duration,
            &mut keys,
            format!("transform/{index}"),
            &times,
        );
    }
    // Path timelines.
    let path_timelines = reader.read_count("path timeline group")?;
    for _ in 0..path_timelines {
        let index = reader.read_varint(true)?;
        let timelines = reader.read_count("path timeline")?;
        for _ in 0..timelines {
            let kind = reader.read_u8()?;
            match kind {
                0 | 1 => {
                    let frame_count = reader.read_count("path timeline frame")?;
                    reader.read_varint(true)?;
                    let times = reader.read_timeline1(frame_count)?;
                    anim_push(
                        &mut per_timeline,
                        &mut duration,
                        &mut keys,
                        format!("path/{index}/{kind}"),
                        &times,
                    );
                }
                2 => {
                    let frame_count = reader.read_count("path timeline frame")?;
                    reader.read_varint(true)?;
                    let mut times = Vec::with_capacity(frame_count.max(1));
                    times.push(reader.read_f32()?);
                    reader.skip_f32s(3)?;
                    for _ in 1..frame_count {
                        let time = reader.read_f32()?;
                        reader.skip_f32s(3)?;
                        if reader.read_u8()? == 2 {
                            reader.skip_f32s(12)?;
                        }
                        times.push(time);
                    }
                    anim_push(
                        &mut per_timeline,
                        &mut duration,
                        &mut keys,
                        format!("path/{index}/mix"),
                        &times,
                    );
                }
                other => return Err(format!("unknown path timeline type {other}")),
            }
        }
    }
    // Attachment timelines (deform and sequence).
    let skin_timelines = reader.read_count("attachment timeline skin")?;
    for _ in 0..skin_timelines {
        let skin = reader.read_varint(true)?;
        if skin < 0 || skin as usize >= ctx.skin_count {
            return Err(format!(
                "attachment timeline references skin {skin} out of range"
            ));
        }
        let slot_timelines = reader.read_count("attachment timeline slot")?;
        for _ in 0..slot_timelines {
            let slot = reader.read_varint(true)?;
            let timelines = reader.read_count("attachment timeline")?;
            for _ in 0..timelines {
                let attachment = reader
                    .read_string_ref()?
                    .unwrap_or_else(|| "<unnamed>".to_string());
                let kind = reader.read_u8()?;
                let frame_count = reader.read_count("attachment timeline frame")?;
                match kind {
                    0 => {
                        reader.read_varint(true)?;
                        let mut times = Vec::with_capacity(frame_count.max(1));
                        times.push(reader.read_f32()?);
                        for frame in 0..frame_count {
                            let end = reader.read_varint(true)?;
                            if end < 0 {
                                return Err("negative deform end".into());
                            }
                            if end != 0 {
                                reader.read_varint(true)?;
                                reader.skip_f32s(end as usize)?;
                            }
                            if frame + 1 == frame_count {
                                break;
                            }
                            let time = reader.read_f32()?;
                            if reader.read_u8()? == 2 {
                                reader.skip_f32s(4)?;
                            }
                            times.push(time);
                        }
                        anim_push(
                            &mut per_timeline,
                            &mut duration,
                            &mut keys,
                            format!("attachments/{skin}/{slot}/{attachment}/deform"),
                            &times,
                        );
                    }
                    1 => {
                        let mut times = Vec::with_capacity(frame_count);
                        for _ in 0..frame_count {
                            times.push(reader.read_f32()?);
                            reader.read_i32()?;
                            reader.read_f32()?;
                        }
                        anim_push(
                            &mut per_timeline,
                            &mut duration,
                            &mut keys,
                            format!("attachments/{skin}/{slot}/{attachment}/sequence"),
                            &times,
                        );
                    }
                    other => {
                        return Err(format!("unknown attachment timeline type {other}"));
                    }
                }
            }
        }
    }
    // Draw order timeline.
    let draw_order_count = reader.read_count("draw order frame")?;
    if draw_order_count > 0 {
        let mut times = Vec::with_capacity(draw_order_count);
        for _ in 0..draw_order_count {
            times.push(reader.read_f32()?);
            let offsets = reader.read_count("draw order offset")?;
            for _ in 0..offsets {
                reader.read_varint(true)?;
                reader.read_varint(true)?;
            }
        }
        anim_push(
            &mut per_timeline,
            &mut duration,
            &mut keys,
            "drawOrder".to_string(),
            &times,
        );
    }
    // Event timeline.
    let event_count = reader.read_count("event frame")?;
    if event_count > 0 {
        let mut times = Vec::with_capacity(event_count);
        for _ in 0..event_count {
            times.push(reader.read_f32()?);
            let event = reader.read_varint(true)?;
            let has_audio = ctx
                .event_has_audio
                .get(event as usize)
                .copied()
                .ok_or_else(|| format!("event frame references event {event} out of range"))?;
            reader.read_varint(false)?;
            reader.read_f32()?;
            if reader.read_bool()? {
                reader.read_string()?;
            }
            if has_audio {
                reader.skip_f32s(2)?;
            }
        }
        anim_push(
            &mut per_timeline,
            &mut duration,
            &mut keys,
            "events".to_string(),
            &times,
        );
    }
    Ok((per_timeline, duration, keys))
}

/// The 3.8 animation walk. Section order matches the 3.8
/// reader (slots, bones, ik, transform, path, deform,
/// drawOrder, events); curves are one 4-float bezier per
/// segment, as the corpus files carry them.
#[allow(clippy::too_many_lines)]
fn read_animation_38(reader: &mut SkelReader<'_>, ctx: &AnimCtx) -> Result<AnimWalkResult, String> {
    let mut per_timeline: Vec<(String, usize)> = Vec::new();
    let mut duration = 0.0_f64;
    let mut keys = 0_usize;
    // Slot timelines.
    let slot_groups = reader.read_count("slot timeline group")?;
    for _ in 0..slot_groups {
        let slot = reader.read_varint(true)?;
        let timelines = reader.read_count("slot timeline")?;
        for _ in 0..timelines {
            let kind = reader.read_u8()?;
            let frame_count = reader.read_count("slot timeline frame")?;
            match kind {
                0 => {
                    let mut times = Vec::with_capacity(frame_count);
                    for _ in 0..frame_count {
                        times.push(reader.read_f32()?);
                        reader.read_string_ref()?;
                    }
                    anim_push(
                        &mut per_timeline,
                        &mut duration,
                        &mut keys,
                        format!("slots/{slot}/attachment"),
                        &times,
                    );
                }
                1 | 2 => {
                    let colors = if kind == 1 { 1 } else { 2 };
                    let mut times = Vec::with_capacity(frame_count);
                    for frame in 0..frame_count {
                        times.push(reader.read_f32()?);
                        for _ in 0..colors {
                            reader.read_i32()?;
                        }
                        if frame + 1 < frame_count {
                            reader.read_curve_38()?;
                        }
                    }
                    anim_push(
                        &mut per_timeline,
                        &mut duration,
                        &mut keys,
                        format!(
                            "slots/{slot}/{}",
                            if kind == 1 { "color" } else { "two-color" }
                        ),
                        &times,
                    );
                }
                other => return Err(format!("unknown slot timeline type {other}")),
            }
        }
    }
    // Bone timelines: rotate / translate / scale / shear.
    const BONE_KINDS_38: [&str; 4] = ["rotate", "translate", "scale", "shear"];
    let bone_groups = reader.read_count("bone timeline group")?;
    for _ in 0..bone_groups {
        let bone = reader.read_varint(true)?;
        let bone_name = ctx
            .bone_names
            .get(bone as usize)
            .ok_or_else(|| format!("bone timeline references bone {bone} out of range"))?;
        let timelines = reader.read_count("bone timeline")?;
        for _ in 0..timelines {
            let kind = reader.read_u8()?;
            let frame_count = reader.read_count("bone timeline frame")?;
            let values = match kind {
                0 => 1,
                1..=3 => 2,
                other => return Err(format!("unknown bone timeline type {other}")),
            };
            let mut times = Vec::with_capacity(frame_count);
            for frame in 0..frame_count {
                times.push(reader.read_f32()?);
                reader.skip_f32s(values)?;
                if frame + 1 < frame_count {
                    reader.read_curve_38()?;
                }
            }
            anim_push(
                &mut per_timeline,
                &mut duration,
                &mut keys,
                format!("bones/{bone_name}/{}", BONE_KINDS_38[usize::from(kind)]),
                &times,
            );
        }
    }
    // IK timelines.
    let ik_timelines = reader.read_count("ik timeline")?;
    for _ in 0..ik_timelines {
        let index = reader.read_varint(true)?;
        let frame_count = reader.read_count("ik timeline frame")?;
        let mut times = Vec::with_capacity(frame_count);
        for frame in 0..frame_count {
            times.push(reader.read_f32()?);
            reader.skip_f32s(2)?;
            reader.read_i8()?;
            reader.read_bool()?;
            reader.read_bool()?;
            if frame + 1 < frame_count {
                reader.read_curve_38()?;
            }
        }
        anim_push(
            &mut per_timeline,
            &mut duration,
            &mut keys,
            format!("ik/{index}"),
            &times,
        );
    }
    // Transform timelines.
    let transform_timelines = reader.read_count("transform timeline")?;
    for _ in 0..transform_timelines {
        let index = reader.read_varint(true)?;
        let frame_count = reader.read_count("transform timeline frame")?;
        let mut times = Vec::with_capacity(frame_count);
        for frame in 0..frame_count {
            times.push(reader.read_f32()?);
            reader.skip_f32s(4)?;
            if frame + 1 < frame_count {
                reader.read_curve_38()?;
            }
        }
        anim_push(
            &mut per_timeline,
            &mut duration,
            &mut keys,
            format!("transform/{index}"),
            &times,
        );
    }
    // Path timelines.
    let path_groups = reader.read_count("path timeline group")?;
    for _ in 0..path_groups {
        let index = reader.read_varint(true)?;
        let timelines = reader.read_count("path timeline")?;
        for _ in 0..timelines {
            let kind = reader.read_i8()?;
            let frame_count = reader.read_count("path timeline frame")?;
            let values = match kind {
                0 | 1 => 1,
                2 => 3,
                other => return Err(format!("unknown path timeline type {other}")),
            };
            let mut times = Vec::with_capacity(frame_count);
            for frame in 0..frame_count {
                times.push(reader.read_f32()?);
                reader.skip_f32s(values)?;
                if frame + 1 < frame_count {
                    reader.read_curve_38()?;
                }
            }
            anim_push(
                &mut per_timeline,
                &mut duration,
                &mut keys,
                format!(
                    "path/{index}/{}",
                    if kind == 2 {
                        "mix".to_string()
                    } else {
                        kind.to_string()
                    }
                ),
                &times,
            );
        }
    }
    // Deform timelines.
    let deform_skins = reader.read_count("deform timeline skin")?;
    for _ in 0..deform_skins {
        let skin = reader.read_varint(true)?;
        if skin < 0 || skin as usize >= ctx.skin_count {
            return Err(format!(
                "deform timeline references skin {skin} out of range"
            ));
        }
        let slot_groups = reader.read_count("deform timeline slot")?;
        for _ in 0..slot_groups {
            let slot = reader.read_varint(true)?;
            let timelines = reader.read_count("deform timeline")?;
            for _ in 0..timelines {
                let attachment = reader
                    .read_string_ref()?
                    .unwrap_or_else(|| "<unnamed>".to_string());
                let frame_count = reader.read_count("deform timeline frame")?;
                let mut times = Vec::with_capacity(frame_count);
                for frame in 0..frame_count {
                    times.push(reader.read_f32()?);
                    let end = reader.read_varint(true)?;
                    if end < 0 {
                        return Err("negative deform end".into());
                    }
                    if end != 0 {
                        // `end` is the vertex count; a start
                        // offset follows and that many floats
                        // are written (the count is not
                        // reduced by the offset).
                        let start = reader.read_varint(true)?;
                        if start < 0 {
                            return Err("negative deform start".into());
                        }
                        reader.skip_f32s(end as usize)?;
                    }
                    if frame + 1 < frame_count {
                        reader.read_curve_38()?;
                    }
                }
                anim_push(
                    &mut per_timeline,
                    &mut duration,
                    &mut keys,
                    format!("attachments/{skin}/{slot}/{attachment}/deform"),
                    &times,
                );
            }
        }
    }
    // Draw order timeline.
    let draw_order_count = reader.read_count("draw order frame")?;
    if draw_order_count > 0 {
        let mut times = Vec::with_capacity(draw_order_count);
        for _ in 0..draw_order_count {
            times.push(reader.read_f32()?);
            let offsets = reader.read_count("draw order offset")?;
            for _ in 0..offsets {
                reader.read_varint(true)?;
                reader.read_varint(true)?;
            }
        }
        anim_push(
            &mut per_timeline,
            &mut duration,
            &mut keys,
            "drawOrder".to_string(),
            &times,
        );
    }
    // Event timeline.
    let event_count = reader.read_count("event frame")?;
    if event_count > 0 {
        let mut times = Vec::with_capacity(event_count);
        for _ in 0..event_count {
            times.push(reader.read_f32()?);
            let event = reader.read_varint(true)?;
            let has_audio = ctx
                .event_has_audio
                .get(event as usize)
                .copied()
                .ok_or_else(|| format!("event frame references event {event} out of range"))?;
            reader.read_varint(false)?;
            reader.read_f32()?;
            if reader.read_bool()? {
                reader.read_string()?;
            }
            if has_audio {
                reader.skip_f32s(2)?;
            }
        }
        anim_push(
            &mut per_timeline,
            &mut duration,
            &mut keys,
            "events".to_string(),
            &times,
        );
    }
    Ok((per_timeline, duration, keys))
}

/// The 4.2 animation walk. Timelines carry a bezier count
/// before their frames; slot colors are byte-packed;
/// physics timelines sit between path and attachments.
#[allow(clippy::too_many_lines)]
fn read_animation_42(reader: &mut SkelReader<'_>, ctx: &AnimCtx) -> Result<AnimWalkResult, String> {
    let mut per_timeline: Vec<(String, usize)> = Vec::new();
    let mut duration = 0.0_f64;
    let mut keys = 0_usize;
    reader.read_varint(true)?;
    // Slot timelines.
    let slot_groups = reader.read_count("slot timeline group")?;
    for _ in 0..slot_groups {
        let slot = reader.read_varint(true)?;
        let timelines = reader.read_count("slot timeline")?;
        for _ in 0..timelines {
            let kind = reader.read_u8()?;
            let frame_count = reader.read_count("slot timeline frame")?;
            match kind {
                0 => {
                    let mut times = Vec::with_capacity(frame_count);
                    for _ in 0..frame_count {
                        times.push(reader.read_f32()?);
                        reader.read_string_ref()?;
                    }
                    anim_push(
                        &mut per_timeline,
                        &mut duration,
                        &mut keys,
                        format!("slots/{slot}/attachment"),
                        &times,
                    );
                }
                1..=5 => {
                    // (value bytes per frame, bezier values)
                    let (value_bytes, beziers) = match kind {
                        1 => (4, 4),
                        2 => (3, 3),
                        3 => (7, 7),
                        4 => (6, 6),
                        _ => (1, 1),
                    };
                    reader.read_varint(true)?;
                    let mut times = Vec::with_capacity(frame_count.max(1));
                    if frame_count > 0 {
                        times.push(reader.read_f32()?);
                        reader.read_bytes(value_bytes)?;
                        for _ in 1..frame_count {
                            let time = reader.read_f32()?;
                            reader.read_bytes(value_bytes)?;
                            match reader.read_u8()? {
                                0 | 1 => {}
                                2 => reader.skip_f32s(beziers * 4)?,
                                other => {
                                    return Err(format!("unknown curve type {other}"));
                                }
                            }
                            times.push(time);
                        }
                    }
                    let kind_name =
                        ["rgba", "rgb", "rgba2", "rgb2", "alpha"][usize::from(kind - 1)];
                    anim_push(
                        &mut per_timeline,
                        &mut duration,
                        &mut keys,
                        format!("slots/{slot}/{kind_name}"),
                        &times,
                    );
                }
                other => return Err(format!("unknown slot timeline type {other}")),
            }
        }
    }
    // Bone timelines.
    const BONE_KINDS_42: [&str; 10] = [
        "rotate",
        "translate",
        "translateX",
        "translateY",
        "scale",
        "scaleX",
        "scaleY",
        "shear",
        "shearX",
        "shearY",
    ];
    const BONE_VALUES_42: [usize; 10] = [1, 2, 1, 1, 2, 1, 1, 2, 1, 1];
    let bone_groups = reader.read_count("bone timeline group")?;
    for _ in 0..bone_groups {
        let bone = reader.read_varint(true)?;
        let bone_name = ctx
            .bone_names
            .get(bone as usize)
            .ok_or_else(|| format!("bone timeline references bone {bone} out of range"))?;
        let timelines = reader.read_count("bone timeline")?;
        for _ in 0..timelines {
            let kind = reader.read_u8()?;
            let frame_count = reader.read_count("bone timeline frame")?;
            if kind == 10 {
                let mut times = Vec::with_capacity(frame_count);
                for _ in 0..frame_count {
                    times.push(reader.read_f32()?);
                    reader.read_u8()?;
                }
                anim_push(
                    &mut per_timeline,
                    &mut duration,
                    &mut keys,
                    format!("bones/{bone_name}/inherit"),
                    &times,
                );
                continue;
            }
            let values = BONE_VALUES_42
                .get(usize::from(kind))
                .copied()
                .ok_or_else(|| format!("unknown bone timeline type {kind}"))?;
            reader.read_varint(true)?;
            let times = reader.read_timeline_42(frame_count, values)?;
            anim_push(
                &mut per_timeline,
                &mut duration,
                &mut keys,
                format!("bones/{bone_name}/{}", BONE_KINDS_42[usize::from(kind)]),
                &times,
            );
        }
    }
    // IK timelines: per-frame flag bytes gate the mix /
    // softness floats and the segment curve.
    let ik_timelines = reader.read_count("ik timeline")?;
    for _ in 0..ik_timelines {
        let index = reader.read_varint(true)?;
        let frame_count = reader.read_count("ik timeline frame")?;
        reader.read_varint(true)?;
        let mut times = Vec::with_capacity(frame_count);
        if frame_count > 0 {
            let mut flags = reader.read_u8()?;
            times.push(reader.read_f32()?);
            if flags & 1 != 0 && flags & 2 != 0 {
                reader.read_f32()?;
            }
            if flags & 4 != 0 {
                reader.read_f32()?;
            }
            for _ in 1..frame_count {
                flags = reader.read_u8()?;
                let time = reader.read_f32()?;
                if flags & 1 != 0 && flags & 2 != 0 {
                    reader.read_f32()?;
                }
                if flags & 4 != 0 {
                    reader.read_f32()?;
                }
                if flags & 128 != 0 {
                    reader.skip_f32s(8)?;
                }
                times.push(time);
            }
        }
        anim_push(
            &mut per_timeline,
            &mut duration,
            &mut keys,
            format!("ik/{index}"),
            &times,
        );
    }
    // Transform timelines.
    let transform_timelines = reader.read_count("transform timeline")?;
    for _ in 0..transform_timelines {
        let index = reader.read_varint(true)?;
        let frame_count = reader.read_count("transform timeline frame")?;
        reader.read_varint(true)?;
        let times = reader.read_timeline_42(frame_count, 6)?;
        anim_push(
            &mut per_timeline,
            &mut duration,
            &mut keys,
            format!("transform/{index}"),
            &times,
        );
    }
    // Path timelines.
    let path_groups = reader.read_count("path timeline group")?;
    for _ in 0..path_groups {
        let index = reader.read_varint(true)?;
        let timelines = reader.read_count("path timeline")?;
        for _ in 0..timelines {
            let kind = reader.read_u8()?;
            let frame_count = reader.read_count("path timeline frame")?;
            reader.read_varint(true)?;
            let values = match kind {
                0 | 1 => 1,
                2 => 3,
                other => return Err(format!("unknown path timeline type {other}")),
            };
            let times = reader.read_timeline_42(frame_count, values)?;
            anim_push(
                &mut per_timeline,
                &mut duration,
                &mut keys,
                format!(
                    "path/{index}/{}",
                    if kind == 2 {
                        "mix".to_string()
                    } else {
                        kind.to_string()
                    }
                ),
                &times,
            );
        }
    }
    // Physics timelines.
    let physics_groups = reader.read_count("physics timeline group")?;
    for _ in 0..physics_groups {
        let index = reader.read_varint(true)?;
        let timelines = reader.read_count("physics timeline")?;
        for _ in 0..timelines {
            let kind = reader.read_u8()?;
            let frame_count = reader.read_count("physics timeline frame")?;
            match kind {
                8 => {
                    let mut times = Vec::with_capacity(frame_count);
                    for _ in 0..frame_count {
                        times.push(reader.read_f32()?);
                    }
                    anim_push(
                        &mut per_timeline,
                        &mut duration,
                        &mut keys,
                        format!("physics/{index}/reset"),
                        &times,
                    );
                }
                0 | 1 | 2 | 4 | 5 | 6 | 7 => {
                    reader.read_varint(true)?;
                    let times = reader.read_timeline_42(frame_count, 1)?;
                    let kind_name = match kind {
                        0 => "inertia",
                        1 => "strength",
                        2 => "damping",
                        4 => "mass",
                        5 => "wind",
                        6 => "gravity",
                        _ => "mix",
                    };
                    anim_push(
                        &mut per_timeline,
                        &mut duration,
                        &mut keys,
                        format!("physics/{index}/{kind_name}"),
                        &times,
                    );
                }
                other => return Err(format!("unknown physics timeline type {other}")),
            }
        }
    }
    // Attachment timelines (deform and sequence).
    let skin_timelines = reader.read_count("attachment timeline skin")?;
    for _ in 0..skin_timelines {
        let skin = reader.read_varint(true)?;
        if skin < 0 || skin as usize >= ctx.skin_count {
            return Err(format!(
                "attachment timeline references skin {skin} out of range"
            ));
        }
        let slot_timelines = reader.read_count("attachment timeline slot")?;
        for _ in 0..slot_timelines {
            let slot = reader.read_varint(true)?;
            let timelines = reader.read_count("attachment timeline")?;
            for _ in 0..timelines {
                let attachment = reader
                    .read_string_ref()?
                    .unwrap_or_else(|| "<unnamed>".to_string());
                let kind = reader.read_u8()?;
                let frame_count = reader.read_count("attachment timeline frame")?;
                match kind {
                    0 => {
                        reader.read_varint(true)?;
                        let mut times = Vec::with_capacity(frame_count.max(1));
                        if frame_count > 0 {
                            times.push(reader.read_f32()?);
                            for frame in 0..frame_count {
                                let end = reader.read_varint(true)?;
                                if end < 0 {
                                    return Err("negative deform end".into());
                                }
                                if end != 0 {
                                    let start = reader.read_varint(true)?;
                                    if start < 0 {
                                        return Err("negative deform start".into());
                                    }
                                    reader.skip_f32s(end as usize)?;
                                }
                                if frame + 1 == frame_count {
                                    break;
                                }
                                let time = reader.read_f32()?;
                                match reader.read_u8()? {
                                    0 | 1 => {}
                                    2 => reader.skip_f32s(4)?,
                                    other => {
                                        return Err(format!("unknown curve type {other}"));
                                    }
                                }
                                times.push(time);
                            }
                        }
                        anim_push(
                            &mut per_timeline,
                            &mut duration,
                            &mut keys,
                            format!("attachments/{skin}/{slot}/{attachment}/deform"),
                            &times,
                        );
                    }
                    1 => {
                        let mut times = Vec::with_capacity(frame_count);
                        for _ in 0..frame_count {
                            times.push(reader.read_f32()?);
                            reader.read_i32()?;
                            reader.read_f32()?;
                        }
                        anim_push(
                            &mut per_timeline,
                            &mut duration,
                            &mut keys,
                            format!("attachments/{skin}/{slot}/{attachment}/sequence"),
                            &times,
                        );
                    }
                    other => {
                        return Err(format!("unknown attachment timeline type {other}"));
                    }
                }
            }
        }
    }
    // Draw order timeline.
    let draw_order_count = reader.read_count("draw order frame")?;
    if draw_order_count > 0 {
        let mut times = Vec::with_capacity(draw_order_count);
        for _ in 0..draw_order_count {
            times.push(reader.read_f32()?);
            let offsets = reader.read_count("draw order offset")?;
            for _ in 0..offsets {
                reader.read_varint(true)?;
                reader.read_varint(true)?;
            }
        }
        anim_push(
            &mut per_timeline,
            &mut duration,
            &mut keys,
            "drawOrder".to_string(),
            &times,
        );
    }
    // Event timeline: the string value is a plain string
    // here (no presence bool, unlike 3.8 / 4.1).
    let event_count = reader.read_count("event frame")?;
    if event_count > 0 {
        let mut times = Vec::with_capacity(event_count);
        for _ in 0..event_count {
            times.push(reader.read_f32()?);
            let event = reader.read_varint(true)?;
            let has_audio = ctx
                .event_has_audio
                .get(event as usize)
                .copied()
                .ok_or_else(|| format!("event frame references event {event} out of range"))?;
            reader.read_varint(false)?;
            reader.read_f32()?;
            reader.read_string()?;
            if has_audio {
                reader.skip_f32s(2)?;
            }
        }
        anim_push(
            &mut per_timeline,
            &mut duration,
            &mut keys,
            "events".to_string(),
            &times,
        );
    }
    Ok((per_timeline, duration, keys))
}

/// Read one Spine binary skeleton payload into its
/// structure. JSON payloads are `refused_format` (the JSON
/// reader's rung is `census_spine_json`); unsupported
/// versions are `refused_version` by name.
pub fn read_spine_skel(bytes: &[u8]) -> SkelOutcome {
    // A JSON payload opens with `{` and then a quote, a
    // closing brace, or whitespace before either. A binary
    // payload whose hash's first byte is 0x7B (`{`) is not
    // JSON — the corpus carries one (a 4.2.32 skeleton whose
    // i64 hash starts with 0x7B) — so the JSON refusal needs
    // the second byte's testimony, not just the first.
    let mut significant = bytes.iter().copied().filter(|b| !b.is_ascii_whitespace());
    match (significant.next(), significant.next()) {
        (Some(b'{'), Some(b'"') | Some(b'}')) => {
            return SkelOutcome::RefusedFormat(
                "JSON skeleton payload; this rung reads binary .skel (see census_spine_json)"
                    .into(),
            );
        }
        (Some(_), _) => {}
        (None, _) => return SkelOutcome::Failed("empty payload".into()),
    }
    let (family, version) = match sniff_family(bytes) {
        Ok(pair) => pair,
        Err(outcome) => return outcome,
    };
    match read_spine_skel_inner(bytes, family, &version) {
        Ok(read) => SkelOutcome::Read(Box::new(read)),
        Err(reason) => SkelOutcome::Failed(reason),
    }
}

fn read_spine_skel_inner(bytes: &[u8], family: Family, version: &str) -> Result<SkelRead, String> {
    let mut reader = SkelReader::new(bytes);
    let setup = read_setup(&mut reader, family, version)?;
    let ctx = AnimCtx {
        bone_names: setup.bones.iter().map(|b| b.name.clone()).collect(),
        event_has_audio: setup.event_has_audio.clone(),
        skin_count: setup.skins.len(),
    };
    let animation_count = reader.read_count("animation")?;
    let mut animations = Vec::with_capacity(animation_count);
    for _ in 0..animation_count {
        let name = reader
            .read_string()?
            .unwrap_or_else(|| "<unnamed>".to_string());
        let (per_timeline, duration, keys) = match family {
            Family::V38 => read_animation_38(&mut reader, &ctx)?,
            Family::V41 => read_animation_41(&mut reader, &ctx)?,
            Family::V42 => read_animation_42(&mut reader, &ctx)?,
        };
        animations.push(finish_animation(name, per_timeline, duration, keys));
    }
    if reader.position != bytes.len() {
        return Err(format!(
            "skel walk consumed {} of {} bytes (trailing data fails)",
            reader.position,
            bytes.len()
        ));
    }
    animations.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(SkelRead {
        version: version.to_string(),
        hash: setup.hash,
        x: setup.x,
        y: setup.y,
        width: setup.width,
        height: setup.height,
        reference_scale: setup.reference_scale,
        fps: setup.fps,
        images_path: setup.images_path,
        audio_path: setup.audio_path,
        bones: setup.bones,
        slots: setup.slots,
        constraints: setup.constraints,
        skins: setup.skins,
        events: setup.events,
        animations,
    })
}

/// The structural read as a JSON value, in the census
/// reader's outcome vocabulary (`read_exact` /
/// `refused_version` / `refused_format` / `failed`).
pub fn read_value(outcome: &SkelOutcome, bytes_len: usize) -> Value {
    match outcome {
        SkelOutcome::Read(r) => json!({
            "outcome": "read_exact",
            "bytes": bytes_len,
            "version": r.version,
            "hash": r.hash,
            "x": r.x,
            "y": r.y,
            "width": r.width,
            "height": r.height,
            "reference_scale": r.reference_scale,
            "fps": r.fps,
            "images_path": r.images_path,
            "audio_path": r.audio_path,
            "bones": r.bones.iter().map(|b| json!({
                "name": b.name,
                "parent": b.parent,
                "rotation": b.rotation,
                "x": b.x,
                "y": b.y,
                "scale_x": b.scale_x,
                "scale_y": b.scale_y,
                "shear_x": b.shear_x,
                "shear_y": b.shear_y,
                "length": b.length,
                "mode": b.mode,
                "skin_required": b.skin_required,
            })).collect::<Vec<_>>(),
            "slots": r.slots.iter().map(|s| json!({
                "name": s.name,
                "bone": s.bone,
                "attachment": s.attachment,
                "blend_mode": s.blend_mode,
            })).collect::<Vec<_>>(),
            "constraints": r.constraints.iter().map(|c| json!({
                "kind": c.kind,
                "name": c.name,
                "bones": c.bones,
                "target": c.target,
            })).collect::<Vec<_>>(),
            "skins": r.skins.iter().map(|s| json!({
                "name": s.name,
                "attachments": s.attachments.iter().map(|a| json!({
                    "slot": a.slot,
                    "name": a.name,
                    "type": a.kind,
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "events": r.events,
            "animations": r.animations.iter().map(|a| json!({
                "name": a.name,
                "duration": a.duration,
                "timelines": a.timelines,
                "keys": a.keys,
                "keys_per_sec": a.keys_per_sec,
                "per_timeline": a.per_timeline.iter().map(|(id, n)| json!({"id": id, "keys": n})).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        }),
        SkelOutcome::RefusedVersion(v) => json!({
            "outcome": "refused_version",
            "bytes": bytes_len,
            "version": v,
        }),
        SkelOutcome::RefusedFormat(reason) => json!({
            "outcome": "refused_format",
            "bytes": bytes_len,
            "reason": reason,
        }),
        SkelOutcome::Failed(reason) => json!({
            "outcome": "failed",
            "bytes": bytes_len,
            "reason": reason,
        }),
    }
}

/// `read_spine_skel` — read one Spine binary skeleton
/// (`.skel`) file's structure.
pub fn read_spine_skel_handler(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    let bytes = std::fs::read(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!(
                "cannot read spine skel target {}: {error}",
                target.display()
            ),
        )
    })?;
    let outcome = read_spine_skel(&bytes);
    let value = read_value(&outcome, bytes.len());
    let mut evidence_record = Evidence::new("read_spine_skel", "game");
    if let Ok(subject) = subject_for_file_with_bound(&target, ARCHIVE_TARGET_BYTES_MAX) {
        evidence_record.subject = Some(subject);
    }
    evidence_record.add_finding(Finding::new("spine_skel_read", Confidence::Observed, value));
    Ok(evidence_record.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A byte builder for synthetic `.skel` fixtures: every
    /// fixture below is built field by field from the format
    /// definitions, never copied from a corpus payload.
    #[derive(Default)]
    struct B(Vec<u8>);

    impl B {
        fn u8(&mut self, v: u8) {
            self.0.push(v);
        }
        fn boolean(&mut self, v: bool) {
            self.u8(u8::from(v));
        }
        fn i32(&mut self, v: i32) {
            self.0.extend_from_slice(&v.to_be_bytes());
        }
        fn i64(&mut self, v: i64) {
            self.0.extend_from_slice(&v.to_be_bytes());
        }
        fn f32(&mut self, v: f32) {
            self.0.extend_from_slice(&v.to_be_bytes());
        }
        fn varint(&mut self, v: u32) {
            let mut v = v;
            loop {
                let byte = (v & 0x7F) as u8;
                v >>= 7;
                if v == 0 {
                    self.u8(byte);
                    break;
                }
                self.u8(byte | 0x80);
            }
        }
        fn string(&mut self, s: &str) {
            self.varint(s.len() as u32 + 1);
            self.0.extend_from_slice(s.as_bytes());
        }
        /// Setup-pose floats shared by all three families:
        /// rotation, x, y, scaleX, scaleY, shearX, shearY,
        /// length.
        fn bone_pose(&mut self, rotation: f32, x: f32, y: f32, length: f32) {
            for v in [rotation, x, y, 1.0, 1.0, 0.0, 0.0, length] {
                self.f32(v);
            }
        }
    }

    /// One-bone, one-slot, one-region-attachment skeleton
    /// header shared by the family fixtures up to the slot
    /// bone index.
    fn slot_header(b: &mut B, bone: u32) {
        b.string("s1");
        b.varint(bone);
        b.i32(0xFFFF_FFFF_u32 as i32); // color
        b.i32(-1); // dark color
        b.varint(1); // attachment string ref -> "att1"
        b.varint(0); // blend mode normal
    }

    fn mini_41() -> Vec<u8> {
        let mut b = B::default();
        b.i64(42);
        b.string("4.1.20");
        b.f32(1.0);
        b.f32(2.0);
        b.f32(100.0);
        b.f32(50.0);
        b.boolean(false); // nonessential
        b.varint(1);
        b.string("att1");
        // Bones: root, child.
        b.varint(2);
        b.string("root");
        b.bone_pose(0.0, 0.0, 0.0, 0.0);
        b.varint(0);
        b.boolean(false);
        b.string("child");
        b.varint(0); // parent root
        b.bone_pose(10.0, 5.0, 6.0, 20.0);
        b.varint(0);
        b.boolean(false);
        // Slots: s1 on child.
        b.varint(1);
        slot_header(&mut b, 1);
        // Constraints: none.
        b.varint(0);
        b.varint(0);
        b.varint(0);
        // Default skin: slot 0, one region attachment.
        b.varint(1);
        b.varint(0);
        b.varint(1);
        b.varint(1); // attachment name ref "att1"
        b.varint(0); // attachment name override: null
        b.u8(0); // region
        b.varint(0); // path: null
        for _ in 0..7 {
            b.f32(0.0);
        }
        b.i32(0);
        b.boolean(false); // no sequence
        b.varint(0); // skins
        b.varint(0); // events
        // Animations: idle, one rotate timeline on child.
        b.varint(1);
        b.string("idle");
        b.varint(1); // timeline capacity
        b.varint(0); // slot timeline groups
        b.varint(1); // bone timeline groups
        b.varint(1); // bone child
        b.varint(1); // timelines
        b.u8(0); // rotate
        b.varint(2); // frames
        b.varint(0); // bezier count
        b.f32(0.0);
        b.f32(0.0);
        b.f32(1.0);
        b.f32(45.0);
        b.u8(0); // curve linear
        b.varint(0); // ik
        b.varint(0); // transform
        b.varint(0); // path
        b.varint(0); // attachment skins
        b.varint(0); // draw order
        b.varint(0); // events
        b.0
    }

    fn mini_38() -> Vec<u8> {
        let mut b = B::default();
        b.string("hash38");
        b.string("3.8.75");
        b.f32(0.0);
        b.f32(0.0);
        b.f32(80.0);
        b.f32(40.0);
        b.boolean(false);
        b.varint(1);
        b.string("att1");
        b.varint(1); // bones
        b.string("root");
        b.bone_pose(0.0, 0.0, 0.0, 0.0);
        b.varint(0);
        b.boolean(false);
        b.varint(1); // slots
        slot_header(&mut b, 0);
        b.varint(0); // ik
        b.varint(0); // transform
        b.varint(0); // path
        // Default skin: one region attachment (no sequence
        // in 3.8).
        b.varint(1);
        b.varint(0);
        b.varint(1);
        b.varint(1);
        b.varint(0);
        b.u8(0);
        b.varint(0);
        for _ in 0..7 {
            b.f32(0.0);
        }
        b.i32(0);
        b.varint(0); // skins
        b.varint(0); // events
        // Animations: idle38, rotate on root.
        b.varint(1);
        b.string("idle38");
        b.varint(0); // slot groups
        b.varint(1); // bone groups
        b.varint(0); // bone root
        b.varint(1); // timelines
        b.u8(0); // rotate
        b.varint(2); // frames
        b.f32(0.0);
        b.f32(0.0);
        b.u8(0); // curve
        b.f32(0.5);
        b.f32(30.0);
        b.varint(0); // ik
        b.varint(0); // transform
        b.varint(0); // path
        b.varint(0); // deform
        b.varint(0); // draw order
        b.varint(0); // events
        b.0
    }

    fn mini_42() -> Vec<u8> {
        let mut b = B::default();
        b.i64(7);
        b.string("4.2.32");
        b.f32(0.0);
        b.f32(0.0);
        b.f32(60.0);
        b.f32(30.0);
        b.f32(100.0); // reference scale
        b.boolean(false);
        b.varint(1);
        b.string("att1");
        b.varint(1); // bones
        b.string("root");
        b.bone_pose(0.0, 0.0, 0.0, 0.0);
        b.varint(0); // inherit normal
        b.boolean(false);
        b.varint(1); // slots
        slot_header(&mut b, 0);
        b.varint(0); // ik
        b.varint(0); // transform
        b.varint(0); // path
        b.varint(0); // physics
        // Default skin: flags byte 0 = region with no
        // optional fields, then six floats.
        b.varint(1);
        b.varint(0);
        b.varint(1);
        b.varint(1);
        b.u8(0);
        for _ in 0..6 {
            b.f32(0.0);
        }
        b.varint(0); // skins
        b.varint(0); // events
        // Animations: idle42, rotate on root.
        b.varint(1);
        b.string("idle42");
        b.varint(1); // capacity
        b.varint(0); // slot groups
        b.varint(1); // bone groups
        b.varint(0); // bone root
        b.varint(1); // timelines
        b.u8(0); // rotate
        b.varint(2); // frames
        b.varint(0); // bezier count
        b.f32(0.0);
        b.f32(0.0);
        b.f32(2.0);
        b.f32(90.0);
        b.u8(0); // curve
        b.varint(0); // ik
        b.varint(0); // transform
        b.varint(0); // path
        b.varint(0); // physics
        b.varint(0); // attachment skins
        b.varint(0); // draw order
        b.varint(0); // events
        b.0
    }

    // ---- validation ----

    #[test]
    fn valid_41_reads_structure_exact() {
        match read_spine_skel(&mini_41()) {
            SkelOutcome::Read(r) => {
                assert_eq!(r.version, "4.1.20");
                assert_eq!(r.hash.as_deref(), Some("42"));
                assert_eq!(r.width, 100.0);
                assert_eq!(r.bones.len(), 2);
                assert_eq!(r.bones[0].parent, None);
                assert_eq!(r.bones[1].name, "child");
                assert_eq!(r.bones[1].parent.as_deref(), Some("root"));
                assert_eq!(r.bones[1].rotation, 10.0);
                assert_eq!(r.bones[1].length, 20.0);
                assert_eq!(r.slots.len(), 1);
                assert_eq!(r.slots[0].bone, "child");
                assert_eq!(r.slots[0].attachment.as_deref(), Some("att1"));
                assert_eq!(r.skins.len(), 1);
                assert_eq!(r.skins[0].name, "default");
                assert_eq!(r.skins[0].attachments.len(), 1);
                assert_eq!(r.skins[0].attachments[0].slot, "s1");
                assert_eq!(r.skins[0].attachments[0].name, "att1");
                assert_eq!(r.skins[0].attachments[0].kind, "region");
                assert_eq!(r.animations.len(), 1);
                assert_eq!(r.animations[0].name, "idle");
                assert_eq!(r.animations[0].duration, 1.0);
                assert_eq!(r.animations[0].keys, 2);
            }
            o => panic!("expected Read, got {o:?}"),
        }
    }

    #[test]
    fn valid_38_reads_structure_exact() {
        match read_spine_skel(&mini_38()) {
            SkelOutcome::Read(r) => {
                assert_eq!(r.version, "3.8.75");
                assert_eq!(r.hash.as_deref(), Some("hash38"));
                assert_eq!(r.reference_scale, None);
                assert_eq!(r.bones.len(), 1);
                assert_eq!(r.slots[0].bone, "root");
                assert_eq!(r.skins[0].attachments[0].kind, "region");
                assert_eq!(r.animations[0].name, "idle38");
                assert_eq!(r.animations[0].duration, 0.5);
                assert_eq!(r.animations[0].keys, 2);
            }
            o => panic!("expected Read, got {o:?}"),
        }
    }

    #[test]
    fn valid_42_reads_structure_exact() {
        match read_spine_skel(&mini_42()) {
            SkelOutcome::Read(r) => {
                assert_eq!(r.version, "4.2.32");
                assert_eq!(r.reference_scale, Some(100.0));
                assert_eq!(r.bones.len(), 1);
                assert_eq!(r.skins[0].attachments[0].kind, "region");
                assert_eq!(r.animations[0].name, "idle42");
                assert_eq!(r.animations[0].duration, 2.0);
                assert_eq!(r.animations[0].keys, 2);
            }
            o => panic!("expected Read, got {o:?}"),
        }
    }

    #[test]
    fn valid_42_with_brace_hash_byte_reads() {
        // Planted control for the corpus's 0x7B-hash file: a
        // binary whose i64 hash starts with `{` is not JSON.
        let mut bytes = mini_42();
        bytes[0] = 0x7B;
        match read_spine_skel(&bytes) {
            SkelOutcome::Read(r) => assert_eq!(r.version, "4.2.32"),
            o => panic!("expected Read, got {o:?}"),
        }
    }

    // ---- adversarial (planted controls) ----

    #[test]
    fn truncated_fails_closed() {
        let full = mini_41();
        let cut = &full[..full.len() - 3];
        assert!(matches!(read_spine_skel(cut), SkelOutcome::Failed(_)));
        let full = mini_38();
        let cut = &full[..full.len() / 2];
        assert!(matches!(read_spine_skel(cut), SkelOutcome::Failed(_)));
        let full = mini_42();
        let cut = &full[..full.len() - 1];
        assert!(matches!(read_spine_skel(cut), SkelOutcome::Failed(_)));
    }

    #[test]
    fn trailing_byte_fails_closed() {
        let mut bytes = mini_42();
        bytes.push(0);
        assert!(matches!(read_spine_skel(&bytes), SkelOutcome::Failed(_)));
    }

    #[test]
    fn unsupported_versions_refused_by_name() {
        // 4.x header form, uncovered majors/minors.
        for v in ["4.0.64", "4.3.0"] {
            let mut b = B::default();
            b.i64(1);
            b.string(v);
            b.f32(0.0);
            match read_spine_skel(&b.0) {
                SkelOutcome::RefusedVersion(got) => assert_eq!(got, v),
                o => panic!("expected RefusedVersion({v}), got {o:?}"),
            }
        }
        // 3.x header form, uncovered line.
        let mut b = B::default();
        b.string("h");
        b.string("3.7.90");
        match read_spine_skel(&b.0) {
            SkelOutcome::RefusedVersion(got) => assert_eq!(got, "3.7.90"),
            o => panic!("expected RefusedVersion(3.7.90), got {o:?}"),
        }
    }

    #[test]
    fn json_payload_refused_format() {
        let doc = br#"{"skeleton":{"spine":"4.1.20"},"bones":[]}"#;
        assert!(matches!(
            read_spine_skel(doc),
            SkelOutcome::RefusedFormat(_)
        ));
    }

    #[test]
    fn text_payload_is_not_read() {
        // Planted control in the shape of the corpus's
        // misnamed `.skel` text assets (atlas text): never a
        // structural read.
        let doc = b"Stella_Clicker.png\r\nsize:7212,7212\r\nfilter:Linear,Linear\r\n";
        assert!(!matches!(read_spine_skel(doc), SkelOutcome::Read(_)));
    }

    #[test]
    fn planted_bad_bone_parent_fails() {
        // Rebuild mini_41 with the child's parent index
        // planted out of range: the parent varint is the
        // byte right after the "child" string; locate the
        // fixture's known layout by rebuilding with 7.
        let mut b = B::default();
        b.i64(42);
        b.string("4.1.20");
        b.f32(1.0);
        b.f32(2.0);
        b.f32(100.0);
        b.f32(50.0);
        b.boolean(false);
        b.varint(1);
        b.string("att1");
        b.varint(2);
        b.string("root");
        b.bone_pose(0.0, 0.0, 0.0, 0.0);
        b.varint(0);
        b.boolean(false);
        b.string("child");
        b.varint(7); // planted: parent 7 with only 1 prior bone
        b.bone_pose(10.0, 5.0, 6.0, 20.0);
        b.varint(0);
        b.boolean(false);
        assert!(matches!(read_spine_skel(&b.0), SkelOutcome::Failed(_)));
    }

    #[test]
    fn planted_unknown_attachment_type_fails() {
        let mut bytes = mini_38();
        // The region type byte is the only 0x00 in the
        // fixture followed by a null path ref and 28 zero
        // float bytes; plant type 9 at the position the
        // builder emitted: find the default-skin attachment
        // by rebuilding the prefix length.
        let mut prefix = B::default();
        prefix.string("hash38");
        prefix.string("3.8.75");
        prefix.f32(0.0);
        prefix.f32(0.0);
        prefix.f32(80.0);
        prefix.f32(40.0);
        prefix.boolean(false);
        prefix.varint(1);
        prefix.string("att1");
        prefix.varint(1);
        prefix.string("root");
        prefix.bone_pose(0.0, 0.0, 0.0, 0.0);
        prefix.varint(0);
        prefix.boolean(false);
        prefix.varint(1);
        slot_header(&mut prefix, 0);
        prefix.varint(0);
        prefix.varint(0);
        prefix.varint(0);
        prefix.varint(1);
        prefix.varint(0);
        prefix.varint(1);
        prefix.varint(1);
        prefix.varint(0); // attachment name override (null)
        let type_at = prefix.0.len();
        assert_eq!(bytes[type_at], 0);
        bytes[type_at] = 9;
        assert!(matches!(read_spine_skel(&bytes), SkelOutcome::Failed(_)));
    }

    #[test]
    fn planted_bad_string_ref_fails() {
        let mut b = B::default();
        b.i64(42);
        b.string("4.1.20");
        b.f32(1.0);
        b.f32(2.0);
        b.f32(100.0);
        b.f32(50.0);
        b.boolean(false);
        b.varint(1);
        b.string("att1");
        b.varint(1);
        b.string("root");
        b.bone_pose(0.0, 0.0, 0.0, 0.0);
        b.varint(0);
        b.boolean(false);
        b.varint(1); // slots
        b.string("s1");
        b.varint(0);
        b.i32(0);
        b.i32(-1);
        b.varint(99); // planted: string ref 99, table has 1
        assert!(matches!(read_spine_skel(&b.0), SkelOutcome::Failed(_)));
    }

    #[test]
    fn empty_fails() {
        assert!(matches!(read_spine_skel(b""), SkelOutcome::Failed(_)));
    }

    // ---- handler (the verb surface) ----

    fn run_read(test_name: &str, file_name: &str, bytes: &[u8]) -> Value {
        let root = std::env::temp_dir().join(format!(
            "fathom-skel-test-{}-{test_name}",
            std::process::id()
        ));
        let dir = root.join("game");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(file_name), bytes).unwrap();
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let args = json!({"target": dir.join(file_name).to_string_lossy()});
        read_spine_skel_handler(&Registry::new(), &config, &args).unwrap()
    }

    #[test]
    fn handler_reads_41_fixture() {
        let value = run_read("mini41", "mini.skel", &mini_41());
        let text = value.to_string();
        assert!(text.contains("\"read_exact\""), "{text}");
        assert!(text.contains("\"parent\":\"root\""), "{text}");
        assert!(text.contains("\"name\":\"child\""), "{text}");
    }

    #[test]
    fn handler_reads_38_and_42_fixtures() {
        let value = run_read("mini38", "mini.skel", &mini_38());
        assert!(value.to_string().contains("\"version\":\"3.8.75\""));
        let value = run_read("mini42", "mini.skel", &mini_42());
        let text = value.to_string();
        assert!(text.contains("\"version\":\"4.2.32\""), "{text}");
        assert!(text.contains("\"reference_scale\":100.0"), "{text}");
    }

    #[test]
    fn handler_refuses_json() {
        let value = run_read("json", "mini.json", br#"{"skeleton":{}}"#);
        assert!(value.to_string().contains("\"refused_format\""));
    }
}
