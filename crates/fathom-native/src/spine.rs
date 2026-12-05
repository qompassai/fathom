//! Spine skeleton-data census (Spine 4.1 / 4.2 JSON).
//!
//! Clean-room parser for Esoteric Software's publicly documented
//! Spine JSON export format, landed from the Censor F-closure F3
//! standalone crate (`spine-census`, 2026-11-28) under the
//! game-lessons harvest (proving-ground sweep, W7 annex / W8 lane).
//!
//! BLOCH: origin_lane=ntranch (Censor programme), content_label=sfw
//! for the mechanism — a public-format census parser; the mechanism
//! and its reports carry no NSFW content. The Censor payloads the
//! parser was proven on are NSFW-side and do not cross; the fixtures
//! below are synthetic mini-documents, not Censor payloads.
//!
//! Fail-closed discipline, kept exactly from the F3 crate: a payload
//! counts as parsed only when the document consumes the payload
//! exactly (trailing data fails) and the Spine version is supported.
//! A JSON payload with no Spine `skeleton` object is
//! `refused_format` (it is not a Spine document); any unsupported
//! version is `refused_version` by name. Nothing is guessed.
//!
//! Binary `.skel` support (2026-12-04, G-Spine): the 4.1 binary
//! layout is walked field for field in the official 4.1
//! `SkeletonBinary` read order (`parse_spine_binary`), under the
//! same exact-consumption rule. The differential oracle is the
//! estate's proven seat translation of that reader (Elven Watcher
//! lane, 2026-12-04): 24 skeletons, byte-exact consumption and
//! per-skeleton counts, gated in this lane's record. The 4.2
//! binary layout (physics constraints in the setup walk) is not
//! modelled: a 4.2 `.skel` is `refused_version` by name. Two
//! deliberate divergences from the reference walk, both on inputs
//! the corpus never carries: an unknown path or attachment
//! timeline type fails closed here (the reference walk reads
//! nothing for it and desynchronises), and every reference the
//! reference walk dereferences (bones, slots, skins, events) is
//! range-checked here instead of panicking.
//!
//! 4.2 support (2026-12-02, widened on evidence, not on the version
//! string alone — diffed against the official spine-runtimes 4.1
//! and 4.2 `SkeletonJson` readers and a full field census of the
//! 34-skeleton Kotama 4.2.20 corpus of record):
//! - Surfaces this census reads that are shape-identical in 4.2:
//!   `bones`/`slots` array counts, the `skins` array form
//!   (`{name, attachments:{slot:{att:{...}}}}`), `ik`/`transform`/
//!   `path` array counts, keyframe objects carrying `time`, and the
//!   animation sections `slots`/`bones`/`ik`/`transform`/`path`/
//!   `attachments`/`drawOrder`/`events` in their existing
//!   `{entity:{type:[keys]}}` / `{entity:[keys]}` shapes. Timeline
//!   *type* names are counted generically, so the 4.2 slot
//!   `rgba`/`rgb`/`alpha` splits and the 4.2 bone `translatex`/
//!   `translatey`/`scalex`/`scaley`/`shearx`/`sheary` splits count
//!   exactly as their 4.1 parents did.
//! - 4.2 additions this census now reads: the top-level `physics`
//!   constraint array (counted, like `ik`/`transform`/`path`) and
//!   the animation `physics` section (`{constraint:{type:[keys]}}`,
//!   types `reset`/`inertia`/`strength`/`damping`/`mass`/`wind`/
//!   `gravity`/`mix` per the 4.2 reader). A `physics` animation
//!   section in a 4.1 document still fails closed by name — it is
//!   not a 4.1 field.
//! - 4.2 renames that do not reach this census's surfaces: the bone
//!   setup field `transform` is `inherit` in 4.2 (bone fields are
//!   counted, never read) and the new bone `inherit` timeline rides
//!   the generic typed walk; the skeleton object's new
//!   `referenceScale` field is not a census surface (`hash`/`width`/
//!   `height` keep their 4.1 names).
//! - Retained superset, unchanged from the F3 reader: a top-level
//!   animation `deform` section is counted for both versions (in
//!   the official readers deform timelines live under
//!   `attachments`; the F3 shape stays accepted so the record's
//!   fixtures keep their meaning).

use serde_json::{Value, json};
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::ARCHIVE_TARGET_BYTES_MAX;
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

#[derive(Debug, Clone)]
pub struct AnimCensus {
    pub name: String,
    pub duration: f64,
    pub timelines: usize,
    pub keys: usize,
    pub keys_per_sec: Option<f64>,
    pub per_timeline: Vec<(String, usize)>,
}

#[derive(Debug, Clone)]
pub struct SkeletonCensus {
    pub version: String,
    pub hash: Option<String>,
    pub width: Option<f64>,
    pub height: Option<f64>,
    pub bones: usize,
    pub slots: usize,
    pub ik: usize,
    pub transform: usize,
    pub path: usize,
    pub physics: usize,
    pub skins: Vec<(String, usize)>, // (name, attachment count)
    pub animations: Vec<AnimCensus>,
}

#[derive(Debug)]
pub enum Outcome {
    Parsed(SkeletonCensus),
    RefusedVersion(String),
    RefusedFormat(String),
    Failed(String),
}

fn key_time(k: &Value) -> f64 {
    k.get("time").and_then(|t| t.as_f64()).unwrap_or(0.0)
}

// Count one timeline: a JSON array of keyframe objects.
fn count_timeline(
    arr: &Value,
    id: String,
    out: &mut Vec<(String, usize)>,
    duration: &mut f64,
    keys: &mut usize,
) -> Result<(), String> {
    let a = arr
        .as_array()
        .ok_or_else(|| format!("timeline {id} is not an array"))?;
    for k in a {
        if !k.is_object() {
            return Err(format!("timeline {id} has a non-object keyframe"));
        }
        let t = key_time(k);
        if t > *duration {
            *duration = t;
        }
    }
    *keys += a.len();
    out.push((id, a.len()));
    Ok(())
}

// Walk a {entity: {type: [keys]}} timeline group (bones, slots, path).
fn walk_typed(
    group: &Value,
    prefix: &str,
    out: &mut Vec<(String, usize)>,
    duration: &mut f64,
    keys: &mut usize,
) -> Result<(), String> {
    let m = group
        .as_object()
        .ok_or_else(|| format!("{prefix} group is not an object"))?;
    for (entity, types) in m {
        let tm = types
            .as_object()
            .ok_or_else(|| format!("{prefix}/{entity} is not an object"))?;
        for (ty, arr) in tm {
            count_timeline(arr, format!("{prefix}/{entity}/{ty}"), out, duration, keys)?;
        }
    }
    Ok(())
}

// Walk a {entity: [keys]} timeline group (ik, transform).
fn walk_direct(
    group: &Value,
    prefix: &str,
    out: &mut Vec<(String, usize)>,
    duration: &mut f64,
    keys: &mut usize,
) -> Result<(), String> {
    let m = group
        .as_object()
        .ok_or_else(|| format!("{prefix} group is not an object"))?;
    for (entity, arr) in m {
        count_timeline(arr, format!("{prefix}/{entity}"), out, duration, keys)?;
    }
    Ok(())
}

pub fn parse_spine_json(bytes: &[u8]) -> Outcome {
    // Format gate: JSON payloads start with '{' after whitespace.
    let first = bytes.iter().copied().find(|b| !b.is_ascii_whitespace());
    match first {
        Some(b'{') => {}
        Some(_) => {
            return Outcome::RefusedFormat(
                "non-JSON payload (binary .skel is not implemented by this reader)".into(),
            );
        }
        None => return Outcome::Failed("empty payload".into()),
    }
    // Exact consumption: from_slice errors on any trailing characters.
    let v: Value = match serde_json::from_slice(bytes) {
        Ok(v) => v,
        Err(e) => return Outcome::Failed(format!("json parse: {e}")),
    };
    let root = match v.as_object() {
        Some(m) => m,
        None => return Outcome::Failed("root is not an object".into()),
    };
    let skel = match root.get("skeleton").and_then(|s| s.as_object()) {
        Some(s) => s,
        None => {
            return Outcome::RefusedFormat(
                "JSON payload has no Spine skeleton object (not a Spine document)".into(),
            );
        }
    };
    let version = match skel.get("spine").and_then(|s| s.as_str()) {
        Some(s) => s.to_string(),
        None => return Outcome::Failed("missing skeleton.spine version string".into()),
    };
    // Version gate: this reader implements the Spine 4.1 and 4.2
    // JSON formats (see the module header for the evidenced delta).
    let mut parts = version.split('.');
    let minor = match (parts.next(), parts.next()) {
        (Some("4"), Some(m)) => m,
        _ => return Outcome::RefusedVersion(version),
    };
    let is_42 = match minor {
        "1" => false,
        "2" => true,
        _ => return Outcome::RefusedVersion(version),
    };
    let bones = match root.get("bones").and_then(|b| b.as_array()) {
        Some(a) => a.len(),
        None => return Outcome::Failed("missing bones array".into()),
    };
    let slots = match root.get("slots").and_then(|s| s.as_array()) {
        Some(a) => a.len(),
        None => return Outcome::Failed("missing slots array".into()),
    };
    let count_of = |k: &str| -> usize {
        root.get(k)
            .and_then(|x| x.as_array())
            .map_or(0, |a| a.len())
    };
    // Skins (4.1 JSON form: array of {name, attachments:{slot:{att:{...}}}}).
    let mut skins: Vec<(String, usize)> = Vec::new();
    match root.get("skins") {
        Some(Value::Array(arr)) => {
            for sk in arr {
                let name = sk
                    .get("name")
                    .and_then(|n| n.as_str())
                    .unwrap_or("<unnamed>")
                    .to_string();
                let mut atts = 0usize;
                if let Some(slots_m) = sk.get("attachments").and_then(|a| a.as_object()) {
                    for (_slot, attm) in slots_m {
                        if let Some(m) = attm.as_object() {
                            atts += m.len();
                        }
                    }
                }
                skins.push((name, atts));
            }
        }
        Some(Value::Object(_)) => {
            return Outcome::Failed("skins in pre-3.8 object form; not the 4.1 layout".into());
        }
        _ => return Outcome::Failed("missing skins".into()),
    }
    // Animations.
    let mut animations: Vec<AnimCensus> = Vec::new();
    if let Some(anims) = root.get("animations") {
        let am = match anims.as_object() {
            Some(m) => m,
            None => return Outcome::Failed("animations is not an object".into()),
        };
        for (name, anim) in am {
            let ao = match anim.as_object() {
                Some(o) => o,
                None => return Outcome::Failed(format!("animation {name} is not an object")),
            };
            let mut per_timeline: Vec<(String, usize)> = Vec::new();
            let mut duration = 0.0f64;
            let mut keys = 0usize;
            for (section, val) in ao {
                let r = match section.as_str() {
                    "bones" | "slots" | "path" => {
                        walk_typed(val, section, &mut per_timeline, &mut duration, &mut keys)
                    }
                    "ik" | "transform" => {
                        walk_direct(val, section, &mut per_timeline, &mut duration, &mut keys)
                    }
                    // 4.2 physics timelines: {constraint:{type:[keys]}},
                    // the walk_typed shape. Not a 4.1 field: a 4.1
                    // document carrying it fails closed by name.
                    "physics" if is_42 => {
                        walk_typed(val, section, &mut per_timeline, &mut duration, &mut keys)
                    }
                    "physics" => {
                        Err("physics animation section is Spine 4.2; not in the 4.1 format".into())
                    }
                    // 4.1 attachment timelines: {skin:{slot:{att:{type:[keys]}}}}
                    "attachments" | "deform" => {
                        let mut err = Ok(());
                        if let Some(skins_m) = val.as_object() {
                            for (skin, slots_m) in skins_m {
                                if let Some(sm) = slots_m.as_object() {
                                    for (slot, atts_m) in sm {
                                        if let Some(am2) = atts_m.as_object() {
                                            for (att, types) in am2 {
                                                if let Some(tm) = types.as_object() {
                                                    for (ty, arr) in tm {
                                                        if let Err(e) = count_timeline(
                                                            arr,
                                                            format!(
                                                                "{section}/{skin}/{slot}/{att}/{ty}"
                                                            ),
                                                            &mut per_timeline,
                                                            &mut duration,
                                                            &mut keys,
                                                        ) {
                                                            err = Err(e);
                                                            break;
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            err = Err(format!("{section} is not an object"));
                        }
                        err
                    }
                    "drawOrder" | "draworder" | "events" => count_timeline(
                        val,
                        section.clone(),
                        &mut per_timeline,
                        &mut duration,
                        &mut keys,
                    ),
                    other => Err(format!("unknown animation section: {other}")),
                };
                if let Err(e) = r {
                    return Outcome::Failed(format!("animation {name}: {e}"));
                }
            }
            per_timeline.sort();
            let keys_per_sec = if duration > 0.0 {
                Some(keys as f64 / duration)
            } else {
                None
            };
            animations.push(AnimCensus {
                name: name.clone(),
                duration,
                timelines: per_timeline.len(),
                keys,
                keys_per_sec,
                per_timeline,
            });
        }
    }
    animations.sort_by(|a, b| a.name.cmp(&b.name));
    Outcome::Parsed(SkeletonCensus {
        version,
        hash: skel
            .get("hash")
            .and_then(|h| h.as_str())
            .map(str::to_string),
        width: skel.get("width").and_then(|x| x.as_f64()),
        height: skel.get("height").and_then(|x| x.as_f64()),
        bones,
        slots,
        ik: count_of("ik"),
        transform: count_of("transform"),
        path: count_of("path"),
        physics: count_of("physics"),
        skins,
        animations,
    })
}

/// Largest element count a binary walk will accept for
/// one counted section (bones, slots, strings, frames...).
/// Every element consumes at least one byte on the wire,
/// so a count above the remaining byte count is already
/// refused by that bound first; this is the second wall.
const BINARY_COUNT_MAX: usize = 1_000_000;

/// A bounds-checked cursor over a Spine 4.1 binary
/// (`.skel`) payload. Every read is fallible; a short or
/// malformed payload is an `Err`, never a panic. The walk
/// mirrors the official 4.1 `SkeletonBinary` read order
/// field for field (the estate's proven seat translation
/// of that reader is the differential oracle for this
/// port: 24 Elven Watcher skeletons, byte-exact
/// consumption, per-skeleton counts — see the G-Spine
/// record).
struct BinReader<'a> {
    bytes: &'a [u8],
    position: usize,
    strings: Vec<Option<String>>,
}

impl<'a> BinReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        BinReader {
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
            .ok_or_else(|| "binary walk ran past the payload end".to_string())?;
        self.position += 1;
        Ok(byte)
    }

    fn read_bytes(&mut self, count: usize) -> Result<&'a [u8], String> {
        let slice = self
            .bytes
            .get(self.position..self.position + count)
            .ok_or_else(|| "binary walk ran past the payload end".to_string())?;
        self.position += count;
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

    /// libgdx `DataInput.readInt(optimizePositive)`: an
    /// unsigned LEB128 varint (little-endian 7-bit groups);
    /// with `optimize_positive == false` the value is
    /// zigzag-decoded. Bounded at five bytes (a 32-bit
    /// varint's wire maximum in this format).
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

    /// A counted section length: non-negative, bounded by
    /// the remaining payload and by `BINARY_COUNT_MAX`.
    fn read_count(&mut self, what: &str) -> Result<usize, String> {
        let count = self.read_varint(true)?;
        if count < 0 || count as usize > BINARY_COUNT_MAX || count as usize > self.remaining() + 1 {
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

    /// Vertex block of a mesh-class attachment: either a
    /// plain float run or, when weighted, per-vertex bone
    /// counts with (bone, x, y, weight) influence runs.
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

    fn read_sequence(&mut self) -> Result<(), String> {
        if self.read_bool()? {
            for _ in 0..4 {
                self.read_varint(true)?;
            }
        }
        Ok(())
    }

    /// One attachment body; the type byte is the official
    /// `AttachmentType` ordinal (region 0, boundingbox 1,
    /// mesh 2, linkedmesh 3, path 4, point 5, clipping 6).
    fn read_attachment(&mut self, nonessential: bool) -> Result<(), String> {
        self.read_string_ref()?;
        match self.read_u8()? {
            0 => {
                self.read_string_ref()?;
                self.skip_f32s(7)?;
                self.read_i32()?;
                self.read_sequence()?;
            }
            1 => {
                let vertex_count = self.read_count("boundingbox vertex")?;
                self.read_vertices(vertex_count)?;
                if nonessential {
                    self.read_i32()?;
                }
            }
            2 => {
                self.read_string_ref()?;
                self.read_i32()?;
                let vertex_count = self.read_count("mesh vertex")?;
                self.skip_f32s(vertex_count * 2)?;
                self.read_short_array()?;
                self.read_vertices(vertex_count)?;
                self.read_varint(true)?;
                self.read_sequence()?;
                if nonessential {
                    self.read_short_array()?;
                    self.skip_f32s(2)?;
                }
            }
            3 => {
                self.read_string_ref()?;
                self.read_i32()?;
                self.read_string_ref()?;
                self.read_string_ref()?;
                self.read_bool()?;
                self.read_sequence()?;
                if nonessential {
                    self.skip_f32s(2)?;
                }
            }
            4 => {
                self.read_bool()?;
                self.read_bool()?;
                let vertex_count = self.read_count("path vertex")?;
                self.read_vertices(vertex_count)?;
                self.skip_f32s(vertex_count / 3)?;
                if nonessential {
                    self.read_i32()?;
                }
            }
            5 => {
                self.skip_f32s(3)?;
                if nonessential {
                    self.read_i32()?;
                }
            }
            6 => {
                self.read_varint(true)?;
                let vertex_count = self.read_count("clipping vertex")?;
                self.read_vertices(vertex_count)?;
                if nonessential {
                    self.read_i32()?;
                }
            }
            other => return Err(format!("unknown attachment type {other}")),
        }
        Ok(())
    }

    /// One skin: the default skin carries no name, bone or
    /// constraint lists. Returns the skin's name and its
    /// total attachment count.
    fn read_skin(
        &mut self,
        default: bool,
        nonessential: bool,
    ) -> Result<Option<(String, usize)>, String> {
        let name;
        if default {
            let slot_count = self.read_count("default skin slot")?;
            if slot_count == 0 {
                return Ok(None);
            }
            name = "default".to_string();
            return self
                .read_skin_attachments(slot_count, nonessential)
                .map(|atts| Some((name, atts)));
        }
        name = self
            .read_string_ref()?
            .unwrap_or_else(|| "<unnamed>".to_string());
        let bone_count = self.read_count("skin bone")?;
        for _ in 0..bone_count {
            self.read_varint(true)?;
        }
        for _ in 0..3 {
            let constraint_count = self.read_count("skin constraint")?;
            for _ in 0..constraint_count {
                self.read_varint(true)?;
            }
        }
        let slot_count = self.read_count("skin slot")?;
        self.read_skin_attachments(slot_count, nonessential)
            .map(|atts| Some((name, atts)))
    }

    fn read_skin_attachments(
        &mut self,
        slot_count: usize,
        nonessential: bool,
    ) -> Result<usize, String> {
        let mut attachments = 0_usize;
        for _ in 0..slot_count {
            self.read_varint(true)?;
            let count = self.read_count("skin attachment")?;
            for _ in 0..count {
                self.read_string_ref()?;
                self.read_attachment(nonessential)?;
                attachments += 1;
            }
        }
        Ok(attachments)
    }

    /// A one-value-per-frame timeline (CurveTimeline1):
    /// returns the frame times.
    fn read_timeline1(&mut self, frame_count: usize) -> Result<Vec<f32>, String> {
        // The reference walk reads the first frame
        // unconditionally (a zero frame count still
        // consumes it); this port keeps that shape exactly.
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

    /// A two-value-per-frame timeline (CurveTimeline2).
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
}

/// The animation walk's shared context: what the timeline
/// readers need to validate references against.
struct AnimWalk {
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

/// Walk one binary animation's timelines, counting in the
/// JSON census's vocabulary. Mirrors the reference walk
/// section by section (slots, bones, ik, transform, path,
/// attachments, drawOrder, events).
#[allow(clippy::too_many_lines)]
/// One animation's walk result: (timeline name, key
/// count) pairs in walk order, the duration in seconds,
/// and the total key count.
type AnimWalkResult = (Vec<(String, usize)>, f64, usize);

fn read_binary_animation(
    reader: &mut BinReader<'_>,
    ctx: &AnimWalk,
) -> Result<AnimWalkResult, String> {
    let mut per_timeline: Vec<(String, usize)> = Vec::new();
    let mut duration = 0.0_f64;
    let mut keys = 0_usize;
    // A capacity prefix precedes the sections (the
    // reference reader constructs its timeline array from
    // it); it carries no census data.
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
        let mut times = Vec::with_capacity(frame_count);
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

/// Parse a Spine 4.1 binary (`.skel`) payload into the
/// same census the JSON reader produces. Fail-closed,
/// like the JSON path: the payload counts as parsed only
/// when the walk consumes it exactly and the version is
/// supported (4.1 binary only; the 4.2 binary layout adds
/// physics constraints this walk does not model, so a
/// 4.2 `.skel` is `refused_version` by name).
pub fn parse_spine_binary(bytes: &[u8]) -> Outcome {
    match parse_spine_binary_inner(bytes) {
        Ok(census) => Outcome::Parsed(census),
        Err(BinaryRefusal::Version(version)) => Outcome::RefusedVersion(version),
        Err(BinaryRefusal::Failed(reason)) => Outcome::Failed(reason),
    }
}

enum BinaryRefusal {
    Version(String),
    Failed(String),
}

impl From<String> for BinaryRefusal {
    fn from(reason: String) -> Self {
        BinaryRefusal::Failed(reason)
    }
}

#[allow(clippy::too_many_lines)]
fn parse_spine_binary_inner(bytes: &[u8]) -> Result<SkeletonCensus, BinaryRefusal> {
    let mut reader = BinReader::new(bytes);
    let hash = reader.read_i64()?;
    let version = reader
        .read_string()?
        .ok_or_else(|| "missing skeleton version string".to_string())?;
    let mut parts = version.split('.');
    if !matches!((parts.next(), parts.next()), (Some("4"), Some("1"))) {
        return Err(BinaryRefusal::Version(version));
    }
    let _x = reader.read_f32()?;
    let _y = reader.read_f32()?;
    let width = f64::from(reader.read_f32()?);
    let height = f64::from(reader.read_f32()?);
    let nonessential = reader.read_bool()?;
    if nonessential {
        reader.read_f32()?;
        reader.read_string()?;
        reader.read_string()?;
    }
    let string_count = reader.read_count("string table")?;
    let mut strings = Vec::with_capacity(string_count);
    for _ in 0..string_count {
        strings.push(reader.read_string()?);
    }
    reader.strings = strings;
    // Bones.
    let bone_count = reader.read_count("bone")?;
    let mut bone_names: Vec<String> = Vec::with_capacity(bone_count);
    for index in 0..bone_count {
        let name = reader
            .read_string()?
            .unwrap_or_else(|| "<unnamed>".to_string());
        if index > 0 {
            let parent = reader.read_varint(true)?;
            if parent < 0 || parent as usize >= index {
                return Err(format!("bone {index} parent {parent} out of range").into());
            }
        }
        reader.skip_f32s(8)?;
        reader.read_varint(true)?;
        reader.read_bool()?;
        if nonessential {
            reader.read_i32()?;
        }
        bone_names.push(name);
    }
    // Slots.
    let slot_count = reader.read_count("slot")?;
    for _ in 0..slot_count {
        reader.read_string()?;
        let bone = reader.read_varint(true)?;
        if bone < 0 || bone as usize >= bone_count {
            return Err(format!("slot references bone {bone} out of range").into());
        }
        reader.read_i32()?;
        reader.read_i32()?;
        reader.read_string_ref()?;
        reader.read_varint(true)?;
    }
    // Constraints: ik, transform, path (counts are census
    // surfaces; the bodies are walked field for field).
    let read_bone_list = |reader: &mut BinReader<'_>| -> Result<(), String> {
        let count = reader.read_count("constraint bone")?;
        for _ in 0..count {
            let bone = reader.read_varint(true)?;
            if bone < 0 || bone as usize >= bone_count {
                return Err(format!("constraint references bone {bone} out of range"));
            }
        }
        Ok(())
    };
    let ik_count = reader.read_count("ik constraint")?;
    for _ in 0..ik_count {
        reader.read_string()?;
        reader.read_varint(true)?;
        reader.read_bool()?;
        read_bone_list(&mut reader)?;
        let target = reader.read_varint(true)?;
        if target < 0 || target as usize >= bone_count {
            return Err(format!("ik target bone {target} out of range").into());
        }
        reader.skip_f32s(2)?;
        reader.read_i8()?;
        reader.read_bool()?;
        reader.read_bool()?;
        reader.read_bool()?;
    }
    let transform_count = reader.read_count("transform constraint")?;
    for _ in 0..transform_count {
        reader.read_string()?;
        reader.read_varint(true)?;
        reader.read_bool()?;
        read_bone_list(&mut reader)?;
        let target = reader.read_varint(true)?;
        if target < 0 || target as usize >= bone_count {
            return Err(format!("transform target bone {target} out of range").into());
        }
        reader.read_bool()?;
        reader.read_bool()?;
        reader.skip_f32s(12)?;
    }
    let path_count = reader.read_count("path constraint")?;
    for _ in 0..path_count {
        reader.read_string()?;
        reader.read_varint(true)?;
        reader.read_bool()?;
        read_bone_list(&mut reader)?;
        let target = reader.read_varint(true)?;
        if target < 0 || target as usize >= slot_count {
            return Err(format!("path target slot {target} out of range").into());
        }
        reader.read_varint(true)?;
        reader.read_varint(true)?;
        reader.read_varint(true)?;
        reader.skip_f32s(6)?;
    }
    // Skins.
    let mut skins: Vec<(String, usize)> = Vec::new();
    if let Some(skin) = reader.read_skin(true, nonessential)? {
        skins.push(skin);
    }
    let skin_count = reader.read_count("skin")?;
    for _ in 0..skin_count {
        if let Some(skin) = reader.read_skin(false, nonessential)? {
            skins.push(skin);
        }
    }
    // Events (setup data; the animation walk needs to
    // know which events carry audio).
    let event_count = reader.read_count("event")?;
    let mut event_has_audio: Vec<bool> = Vec::with_capacity(event_count);
    for _ in 0..event_count {
        reader.read_string_ref()?;
        reader.read_varint(false)?;
        reader.read_f32()?;
        reader.read_string()?;
        let audio = reader.read_string()?;
        if audio.is_some() {
            reader.skip_f32s(2)?;
        }
        event_has_audio.push(audio.is_some());
    }
    // Animations.
    let ctx = AnimWalk {
        bone_names,
        event_has_audio,
        skin_count: skins.len(),
    };
    let animation_count = reader.read_count("animation")?;
    let mut animations: Vec<AnimCensus> = Vec::with_capacity(animation_count);
    for _ in 0..animation_count {
        let name = reader
            .read_string()?
            .unwrap_or_else(|| "<unnamed>".to_string());
        let (mut per_timeline, duration, keys) = read_binary_animation(&mut reader, &ctx)?;
        per_timeline.sort();
        let keys_per_sec = if duration > 0.0 {
            Some(keys as f64 / duration)
        } else {
            None
        };
        animations.push(AnimCensus {
            name,
            duration,
            timelines: per_timeline.len(),
            keys,
            keys_per_sec,
            per_timeline,
        });
    }
    if reader.position != bytes.len() {
        return Err(format!(
            "binary walk consumed {} of {} bytes (trailing data fails)",
            reader.position,
            bytes.len()
        )
        .into());
    }
    animations.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(SkeletonCensus {
        version,
        hash: Some(hash.to_string()),
        width: Some(width),
        height: Some(height),
        bones: bone_count,
        slots: slot_count,
        ik: ik_count,
        transform: transform_count,
        path: path_count,
        physics: 0,
        skins,
        animations,
    })
}

/// Dispatch on the payload shape: a Spine document is
/// either JSON (leading `{`) or a 4.1 binary `.skel`.
/// Anything else is refused as a format this reader does
/// not implement, never guessed at.
pub fn parse_spine(bytes: &[u8]) -> Outcome {
    let first = bytes.iter().copied().find(|b| !b.is_ascii_whitespace());
    match first {
        Some(b'{') => parse_spine_json(bytes),
        Some(_) => parse_spine_binary(bytes),
        None => Outcome::Failed("empty payload".into()),
    }
}

/// The census as a JSON value, in the F3 record vocabulary
/// (`parsed_exact` / `refused_version` / `refused_format` / `failed`).
pub fn census_value(outcome: &Outcome, bytes_len: usize) -> Value {
    match outcome {
        Outcome::Parsed(c) => {
            let total_keys: usize = c.animations.iter().map(|a| a.keys).sum();
            json!({
                "outcome": "parsed_exact",
                "bytes": bytes_len,
                "version": c.version,
                "hash": c.hash,
                "width": c.width,
                "height": c.height,
                "bones": c.bones,
                "slots": c.slots,
                "ik": c.ik,
                "transform": c.transform,
                "path": c.path,
                "physics": c.physics,
                "skins": c.skins.iter().map(|(n, a)| json!({"name": n, "attachments": a})).collect::<Vec<_>>(),
                "animations_count": c.animations.len(),
                "total_keys": total_keys,
                "animations": c.animations.iter().map(|a| json!({
                    "name": a.name,
                    "duration": a.duration,
                    "timelines": a.timelines,
                    "keys": a.keys,
                    "keys_per_sec": a.keys_per_sec,
                    "per_timeline": a.per_timeline.iter().map(|(id, n)| json!({"id": id, "keys": n})).collect::<Vec<_>>(),
                })).collect::<Vec<_>>(),
            })
        }
        Outcome::RefusedVersion(v) => json!({
            "outcome": "refused_version",
            "bytes": bytes_len,
            "version": v,
        }),
        Outcome::RefusedFormat(r) => json!({
            "outcome": "refused_format",
            "bytes": bytes_len,
            "reason": r,
        }),
        Outcome::Failed(r) => json!({
            "outcome": "failed",
            "bytes": bytes_len,
            "reason": r,
        }),
    }
}

/// `census_spine_json` — census one Spine 4.1 / 4.2 JSON skeleton file.
pub fn census_spine_json(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    let bytes = std::fs::read(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot read spine target {}: {error}", target.display()),
        )
    })?;
    let outcome = parse_spine(&bytes);
    let census = census_value(&outcome, bytes.len());
    let mut evidence_record = Evidence::new("census_spine_json", "game");
    if let Ok(subject) = subject_for_file_with_bound(&target, ARCHIVE_TARGET_BYTES_MAX) {
        evidence_record.subject = Some(subject);
    }
    evidence_record.add_finding(Finding::new("spine_census", Confidence::Observed, census));
    Ok(evidence_record.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Synthetic mini fixture (provenance: the F3 crate's own test
    // fixture, a hand-written mini-document — not a Censor payload).
    const MINI: &[u8] = br#"{"skeleton":{"hash":"abc","spine":"4.1.20","width":100.0,"height":50.0},
      "bones":[{"name":"root"},{"name":"child","parent":"root"}],
      "slots":[{"name":"s1","bone":"root"}],
      "ik":[{"name":"ik1","bones":["child"],"target":"root"}],
      "skins":[{"name":"default","attachments":{"s1":{"a1":{"type":"region"}}}}],
      "animations":{"idle":{"bones":{"child":{"rotate":[{"time":0.0,"angle":0.0},{"time":0.5,"angle":10.0},{"time":1.0,"angle":0.0}]}},
                            "slots":{"s1":{"attachment":[{"time":0.0,"name":"a1"}]}}}}}"#;

    // ---- validation ----
    #[test]
    fn valid_mini_parses_exact() {
        match parse_spine_json(MINI) {
            Outcome::Parsed(c) => {
                assert_eq!(c.version, "4.1.20");
                assert_eq!(c.bones, 2);
                assert_eq!(c.slots, 1);
                assert_eq!(c.ik, 1);
                assert_eq!(c.skins.len(), 1);
                assert_eq!(c.skins[0].1, 1);
                assert_eq!(c.animations.len(), 1);
                let a = &c.animations[0];
                assert_eq!(a.duration, 1.0);
                assert_eq!(a.keys, 4);
                assert_eq!(a.timelines, 2);
                assert_eq!(a.keys_per_sec, Some(4.0));
            }
            o => panic!("expected Parsed, got {o:?}"),
        }
    }

    #[test]
    fn duration_is_last_key_time() {
        // keyframe without explicit time counts as t=0
        let doc = br#"{"skeleton":{"spine":"4.1.0"},"bones":[],"slots":[],
          "skins":[{"name":"default"}],
          "animations":{"a":{"events":[{"name":"e"},{"time":2.5,"name":"e"}]}}}"#;
        match parse_spine_json(doc) {
            Outcome::Parsed(c) => {
                assert_eq!(c.animations[0].duration, 2.5);
                assert_eq!(c.animations[0].keys, 2);
            }
            o => panic!("expected Parsed, got {o:?}"),
        }
    }

    // Synthetic 4.2 mini fixture: exercises every 4.2 surface this
    // census reads that differs from 4.1 — the top-level `physics`
    // array, the animation `physics` section, the bone `inherit`
    // timeline, a split `translatex` timeline, the slot `rgba`
    // timeline, and deform under `attachments`.
    const MINI42: &[u8] = br#"{"skeleton":{"hash":"def","spine":"4.2.20","width":10.0,"height":20.0,"referenceScale":100},
      "bones":[{"name":"root"},{"name":"hair","parent":"root","inherit":"onlyTranslation"}],
      "slots":[{"name":"s1","bone":"root"}],
      "physics":[{"name":"p1","bone":"hair"},{"name":"p2","bone":"hair"}],
      "skins":[{"name":"default","attachments":{"s1":{"a1":{"type":"region"}}}}],
      "animations":{"idle":{"bones":{"hair":{"inherit":[{"time":0.0,"inherit":"normal"},{"time":1.0,"inherit":"onlyTranslation"}],
                                              "translatex":[{"time":0.0,"value":0.0},{"time":1.0,"value":2.0}]}},
                            "slots":{"s1":{"rgba":[{"time":0.0,"color":"ffffffff"}]}},
                            "physics":{"p1":{"gravity":[{"time":0.0,"value":0.0},{"time":1.0,"value":1.0}],
                                              "reset":[{"time":1.0}]}},
                            "attachments":{"default":{"s1":{"a1":{"deform":[{"time":0.0,"vertices":[0,0]},{"time":1.0,"vertices":[0,0]}]}}}}}}}"#;

    #[test]
    fn valid_mini_42_parses_exact() {
        match parse_spine_json(MINI42) {
            Outcome::Parsed(c) => {
                assert_eq!(c.version, "4.2.20");
                assert_eq!(c.bones, 2);
                assert_eq!(c.slots, 1);
                assert_eq!(c.physics, 2);
                assert_eq!(c.skins.len(), 1);
                assert_eq!(c.skins[0].1, 1);
                assert_eq!(c.animations.len(), 1);
                let a = &c.animations[0];
                assert_eq!(a.duration, 1.0);
                assert_eq!(a.timelines, 6);
                assert_eq!(a.keys, 10);
                assert_eq!(a.keys_per_sec, Some(10.0));
            }
            o => panic!("expected Parsed, got {o:?}"),
        }
    }

    // ---- adversarial ----
    #[test]
    fn truncated_refuses() {
        let half = &MINI[..MINI.len() / 2];
        assert!(matches!(
            parse_spine_json(half),
            Outcome::Failed(_) | Outcome::RefusedFormat(_)
        ));
    }

    #[test]
    fn wrong_version_refused_by_name() {
        let doc =
            br#"{"skeleton":{"spine":"3.8.99"},"bones":[],"slots":[],"skins":[],"animations":{}}"#;
        match parse_spine_json(doc) {
            Outcome::RefusedVersion(v) => assert_eq!(v, "3.8.99"),
            o => panic!("expected RefusedVersion, got {o:?}"),
        }
    }

    // Planted controls for the widened gate: the next versions up
    // still refuse by name — the widening is 4.2.x, not open-ended.
    #[test]
    fn version_43_and_50_refused_by_name() {
        for v in ["4.3.0", "5.0.0"] {
            let doc = format!(
                r#"{{"skeleton":{{"spine":"{v}"}},"bones":[],"slots":[],"skins":[],"animations":{{}}}}"#
            );
            match parse_spine_json(doc.as_bytes()) {
                Outcome::RefusedVersion(got) => assert_eq!(got, v),
                o => panic!("expected RefusedVersion({v}), got {o:?}"),
            }
        }
    }

    // A `physics` animation section is a 4.2 field; in a 4.1
    // document it keeps failing closed rather than being counted
    // under the wrong format's semantics.
    #[test]
    fn physics_section_in_41_fails_closed() {
        let doc = br#"{"skeleton":{"spine":"4.1.20"},"bones":[],"slots":[],
          "skins":[{"name":"default"}],
          "animations":{"a":{"physics":{"p1":{"gravity":[{"time":1.0,"value":1.0}]}}}}}"#;
        assert!(matches!(parse_spine_json(doc), Outcome::Failed(_)));
    }

    // ---- binary .skel (G-Spine) ----
    // A hand-built minimal 4.1 binary skeleton: one root
    // bone, nothing else. Writers follow the wire format
    // (big-endian scalars, LEB128 varints, length+1
    // string bodies) field for field.
    fn mini_skel(version: &str) -> Vec<u8> {
        fn varint(out: &mut Vec<u8>, mut value: u32) {
            loop {
                let mut byte = (value & 0x7F) as u8;
                value >>= 7;
                if value != 0 {
                    byte |= 0x80;
                }
                out.push(byte);
                if value == 0 {
                    break;
                }
            }
        }
        fn string(out: &mut Vec<u8>, value: &str) {
            if value.is_empty() {
                varint(out, 1);
                return;
            }
            varint(out, (value.len() + 1) as u32);
            out.extend_from_slice(value.as_bytes());
        }
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&0_i64.to_be_bytes()); // hash
        string(&mut out, version);
        for v in [0.0_f32, 0.0, 100.0, 50.0] {
            out.extend_from_slice(&v.to_be_bytes());
        }
        out.push(0); // nonessential = false
        varint(&mut out, 0); // string table
        varint(&mut out, 1); // one bone
        string(&mut out, "root");
        for _ in 0..8 {
            out.extend_from_slice(&0.0_f32.to_be_bytes());
        }
        varint(&mut out, 0); // transform mode
        out.push(0); // skin required
        varint(&mut out, 0); // slots
        varint(&mut out, 0); // ik
        varint(&mut out, 0); // transform
        varint(&mut out, 0); // path
        varint(&mut out, 0); // default skin slot count
        varint(&mut out, 0); // skins
        varint(&mut out, 0); // events
        varint(&mut out, 0); // animations
        out
    }

    #[test]
    fn binary_mini_parses_exact() {
        match parse_spine(&mini_skel("4.1.20")) {
            Outcome::Parsed(c) => {
                assert_eq!(c.version, "4.1.20");
                assert_eq!(c.bones, 1);
                assert_eq!(c.slots, 0);
                assert_eq!(c.width, Some(100.0));
                assert_eq!(c.height, Some(50.0));
                assert!(c.skins.is_empty());
                assert!(c.animations.is_empty());
            }
            o => panic!("expected Parsed, got {o:?}"),
        }
    }

    #[test]
    fn binary_42_refused_by_name() {
        match parse_spine(&mini_skel("4.2.20")) {
            Outcome::RefusedVersion(v) => assert_eq!(v, "4.2.20"),
            o => panic!("expected RefusedVersion, got {o:?}"),
        }
    }

    #[test]
    fn binary_truncated_fails_closed() {
        let full = mini_skel("4.1.20");
        assert!(matches!(
            parse_spine(&full[..full.len() - 1]),
            Outcome::Failed(_)
        ));
        assert!(matches!(parse_spine(&full[..9]), Outcome::Failed(_)));
    }

    #[test]
    fn binary_trailing_bytes_fail() {
        let mut doc = mini_skel("4.1.20");
        doc.push(0);
        assert!(matches!(parse_spine(&doc), Outcome::Failed(_)));
    }

    #[test]
    fn binary_garbage_refused_not_misparsed() {
        let bin: &[u8] = &[0x08, 0x00, 0x6b, 0x62, 0x63, 0x6c, 0x69, 0x03, 0x38, 0x2e];
        assert!(matches!(parse_spine_json(bin), Outcome::RefusedFormat(_)));
    }

    #[test]
    fn non_spine_json_refused_format() {
        let doc = br#"{"name":"not spine","items":[1,2,3]}"#;
        assert!(matches!(parse_spine_json(doc), Outcome::RefusedFormat(_)));
    }

    #[test]
    fn trailing_garbage_refuses() {
        let mut doc = MINI.to_vec();
        doc.extend_from_slice(b"{\"extra\":1}");
        assert!(matches!(parse_spine_json(&doc), Outcome::Failed(_)));
    }

    #[test]
    fn empty_refuses() {
        assert!(matches!(parse_spine_json(b""), Outcome::Failed(_)));
    }

    #[test]
    fn missing_version_fails_closed() {
        let doc = br#"{"skeleton":{},"bones":[],"slots":[],"skins":[]}"#;
        assert!(matches!(parse_spine_json(doc), Outcome::Failed(_)));
    }

    #[test]
    fn unknown_animation_section_fails_closed() {
        let doc = br#"{"skeleton":{"spine":"4.1.20"},"bones":[],"slots":[],
          "skins":[{"name":"default"}],
          "animations":{"a":{"mystery":[{"time":1.0}]}}}"#;
        assert!(matches!(parse_spine_json(doc), Outcome::Failed(_)));
    }

    // ---- handler (the verb surface) ----
    fn run_spine(test_name: &str, file_name: &str, bytes: &[u8]) -> Value {
        let root = std::env::temp_dir().join(format!(
            "fathom-spine-test-{}-{test_name}",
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
        census_spine_json(&Registry::new(), &config, &args).unwrap()
    }

    #[test]
    fn handler_censuses_mini_fixture() {
        let value = run_spine("mini", "mini.json", MINI);
        let text = value.to_string();
        assert!(text.contains("\"parsed_exact\""), "{text}");
        assert!(text.contains("\"bones\":2"), "{text}");
        assert!(text.contains("\"slots\":1"), "{text}");
        assert!(text.contains("\"total_keys\":4"), "{text}");
    }

    #[test]
    fn handler_triple_run_byte_identical() {
        let a = run_spine("triple", "mini.json", MINI).to_string();
        let b = run_spine("triple", "mini.json", MINI).to_string();
        let c = run_spine("triple", "mini.json", MINI).to_string();
        assert_eq!(a, b);
        assert_eq!(b, c);
    }

    #[test]
    fn handler_censuses_42_fixture() {
        let value = run_spine("mini42", "mini42.json", MINI42);
        let text = value.to_string();
        assert!(text.contains("\"parsed_exact\""), "{text}");
        assert!(text.contains("\"version\":\"4.2.20\""), "{text}");
        assert!(text.contains("\"physics\":2"), "{text}");
    }

    #[test]
    fn handler_refuses_wrong_version() {
        let doc =
            br#"{"skeleton":{"spine":"3.8.99"},"bones":[],"slots":[],"skins":[],"animations":{}}"#;
        let value = run_spine("version", "old.json", doc);
        let text = value.to_string();
        assert!(text.contains("\"refused_version\""), "{text}");
        assert!(text.contains("3.8.99"), "{text}");
    }
}
