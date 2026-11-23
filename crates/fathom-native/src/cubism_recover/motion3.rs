//! AnimationClip → motion3.json (work item W6).
//!
//! Byte facts, measured on aria-succubism (Unity 2021.3.16f1,
//! clip `Suc_reaction01_Nomal.anim`, 2026-11-22) and enforced
//! as closure checks on every clip, never assumed:
//! - Head: aligned m_Name; four flag bytes (legacy, compressed,
//!   high-quality curve, pad); seven editor-curve array counts
//!   (all zero in a player build); f32 sample rate; i32 wrap
//!   mode; 24-byte bounds; u32 muscle-clip size.
//! - Curve data: a streamed block (u32 word count, words, u32
//!   curve count), a dense block (i32 frame count, u32 curve
//!   count, f32 rate, f32 begin, sample array of frame × curve
//!   floats), a constant block (float array), then f32 start /
//!   stop time. The streamed words are frames of (f32 time, u32
//!   key count, keys of u32 curve index + three cubic
//!   coefficients + value); the first frame sits at -FLT_MAX
//!   and the last at +inf. Located by structural search from
//!   the muscle clip's start, accepted only when every block
//!   consumes exactly and the curve total equals the binding
//!   count (aria: 26 streamed + 0 dense + 11 constant = 37
//!   bindings).
//! - Bindings: u32 count then 28-byte records (u32 path hash,
//!   u32 attribute hash, 12-byte script PPtr, i32 class id,
//!   four flag bytes). Path hash = CRC-32 of the root-relative
//!   path ("Parameters/ParamAngleX"), attribute = CRC-32 of the
//!   property ("Value"): 17 / 37 aria bindings resolved from
//!   standard parameter names alone before the model's own
//!   names were consulted.
//! - Continuity: each streamed key's cubic evaluated at the next
//!   key's time equals that key's value (aria clip: 141
//!   segments, max error 2.2e-6), so each segment converts to a
//!   motion3 Bezier with control points at thirds — the same
//!   cubic, not an approximation. Discontinuous zero-slope
//!   segments are stepped; anything else refuses the curve.
//!
//! Round-trip fidelity to the original motion3 is not claimed
//! (dossier U6): segment types, group names, and Meta fields
//! that Unity import discards cannot be recovered.

use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

use fathom_core::limits::CUBISM_RECOVER_STREAM_FRAMES_MAX;

const BINDING_RECORD_BYTES: usize = 28;
const BINDING_SEARCH_WINDOW: usize = 64;
const CONTINUITY_TOLERANCE: f64 = 1e-4;
const EDITOR_CURVE_ARRAYS: usize = 7;

/// One generic binding of a clip curve.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Binding {
    pub(super) attribute: u32,
    pub(super) class_id: i32,
    pub(super) path: u32,
    pub(super) script: (i32, i64),
}

#[derive(Clone, Copy, Debug)]
struct Key {
    a: f32,
    b: f32,
    c: f32,
    time: f32,
    value: f32,
}

#[derive(Debug)]
enum Curve {
    Constant(f32),
    Dense {
        begin: f32,
        rate: f32,
        samples: Vec<f32>,
    },
    Streamed(Vec<Key>),
}

/// A parsed AnimationClip.
#[derive(Debug)]
pub(super) struct Clip {
    pub(super) bindings: Vec<Binding>,
    curves: Vec<Curve>,
    pub(super) name: String,
    pub(super) sample_rate: f32,
    pub(super) start: f32,
    pub(super) stop: f32,
    pub(super) streamed_offset: usize,
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn u32(&mut self) -> Option<u32> {
        let raw = self.bytes.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_le_bytes(raw.try_into().ok()?))
    }
    fn i32(&mut self) -> Option<i32> {
        self.u32().map(|v| v as i32)
    }
    fn f32(&mut self) -> Option<f32> {
        self.u32().map(f32::from_bits)
    }
    fn i64(&mut self) -> Option<i64> {
        let raw = self.bytes.get(self.pos..self.pos + 8)?;
        self.pos += 8;
        Some(i64::from_le_bytes(raw.try_into().ok()?))
    }
    fn count(&mut self, element_bytes: usize) -> Option<usize> {
        let n = usize::try_from(self.u32()?).ok()?;
        let need = n.checked_mul(element_bytes)?;
        (self.pos.checked_add(need)? <= self.bytes.len()).then_some(n)
    }
    fn floats(&mut self, n: usize) -> Option<Vec<f32>> {
        (0..n).map(|_| self.f32()).collect()
    }
}

/// Parse the clip head up to the muscle clip's first byte.
fn parse_head(bytes: &[u8]) -> Result<(String, f32, usize), String> {
    let mut r = Reader { bytes, pos: 0 };
    let len = r.u32().ok_or("clip truncated at name")? as usize;
    let raw = bytes
        .get(4..4 + len)
        .ok_or("clip name overruns the payload")?;
    let name = String::from_utf8(raw.to_vec()).map_err(|_| "clip name is not UTF-8")?;
    r.pos = (4 + len).div_ceil(4) * 4;
    let flags = bytes
        .get(r.pos..r.pos + 4)
        .ok_or("clip truncated at flags")?;
    if flags[0] != 0 {
        return Err("legacy AnimationClip is not implemented".to_string());
    }
    if flags[1] != 0 {
        return Err("compressed-curve AnimationClip is not implemented".to_string());
    }
    r.pos += 4;
    for _ in 0..EDITOR_CURVE_ARRAYS {
        if r.u32().ok_or("clip truncated at curve arrays")? != 0 {
            return Err(
                "clip carries editor curve arrays (not a stripped player clip)".to_string(),
            );
        }
    }
    let sample_rate = r.f32().ok_or("clip truncated at sample rate")?;
    if !(sample_rate.is_finite() && sample_rate > 0.0) {
        return Err(format!("sample rate {sample_rate} is not positive"));
    }
    r.pos += 4 + 24 + 4; // wrap mode, bounds, muscle clip size
    if r.pos > bytes.len() {
        return Err("clip truncated before the muscle clip".to_string());
    }
    Ok((name, sample_rate, r.pos))
}

/// One streamed frame: its time and its (curve index, key) pairs.
type Frame = (f32, Vec<(u32, Key)>);

fn parse_streamed(words: &[u8]) -> Option<Vec<Frame>> {
    let mut r = Reader {
        bytes: words,
        pos: 0,
    };
    let mut frames = Vec::new();
    while r.pos < words.len() {
        if frames.len() >= CUBISM_RECOVER_STREAM_FRAMES_MAX {
            return None;
        }
        let time = r.f32()?;
        let n = r.count(20)?;
        let mut keys = Vec::with_capacity(n);
        for _ in 0..n {
            let index = r.u32()?;
            let (a, b, c, value) = (r.f32()?, r.f32()?, r.f32()?, r.f32()?);
            keys.push((
                index,
                Key {
                    a,
                    b,
                    c,
                    time,
                    value,
                },
            ));
        }
        frames.push((time, keys));
    }
    (r.pos == words.len()).then_some(frames)
}

/// Try to read the curve blocks and bindings starting at `at`.
fn try_curves_at(bytes: &[u8], at: usize) -> Option<(Vec<Curve>, f32, f32, Vec<Binding>)> {
    let mut r = Reader { bytes, pos: at };
    let words = r.count(4)?;
    let streamed_bytes = &bytes[r.pos..r.pos + words * 4];
    r.pos += words * 4;
    let streamed_count = usize::try_from(r.u32()?).ok()?;
    let frames = parse_streamed(streamed_bytes)?;
    let frame_count = usize::try_from(r.i32()?).ok()?;
    let dense_count = usize::try_from(r.u32()?).ok()?;
    if dense_count > 0 && frame_count == 0 {
        return None;
    }
    let rate = r.f32()?;
    let begin = r.f32()?;
    let samples = r.count(4)?;
    if samples != frame_count.checked_mul(dense_count)? {
        return None;
    }
    let dense = r.floats(samples)?;
    let constants_n = r.count(4)?;
    let constants = r.floats(constants_n)?;
    let start = r.f32()?;
    let stop = r.f32()?;
    if !(start.is_finite() && stop.is_finite() && stop >= start) {
        return None;
    }
    let total = streamed_count
        .checked_add(dense_count)?
        .checked_add(constants_n)?;
    // A clip with no curves is not a clip; and every streamed
    // curve carries at least one key, which bounds the count
    // before anything is allocated from it.
    let keys_total: usize = frames.iter().map(|(_, keys)| keys.len()).sum();
    if total == 0 || streamed_count > keys_total {
        return None;
    }
    // Every streamed key names a streamed curve.
    let mut streamed: Vec<Vec<Key>> = vec![Vec::new(); streamed_count];
    for (_, keys) in &frames {
        for (index, key) in keys {
            streamed.get_mut(*index as usize)?.push(*key);
        }
    }
    r.pos += 16; // orientation offset, level, cycle offset, average angular speed
    let index_n = r.count(4)?;
    r.pos += index_n * 4;
    let delta_n = r.count(8)?;
    if delta_n != total {
        return None;
    }
    r.pos += delta_n * 8;
    let window_end = (r.pos + BINDING_SEARCH_WINDOW).min(bytes.len().saturating_sub(4));
    let mut found = None;
    let mut probe = r.pos;
    while probe <= window_end {
        let mut b = Reader { bytes, pos: probe };
        if b.u32().map(|n| n as usize) == Some(total)
            && probe + 4 + total * BINDING_RECORD_BYTES <= bytes.len()
        {
            let mut bindings = Vec::with_capacity(total);
            let mut valid = true;
            for _ in 0..total {
                let path = b.u32()?;
                let attribute = b.u32()?;
                let file = b.i32()?;
                let pid = b.i64()?;
                let class_id = b.i32()?;
                b.pos += 4;
                if class_id <= 0 {
                    valid = false;
                    break;
                }
                bindings.push(Binding {
                    attribute,
                    class_id,
                    path,
                    script: (file, pid),
                });
            }
            if valid {
                found = Some(bindings);
                break;
            }
        }
        probe += 4;
    }
    let bindings = found?;
    let mut curves = Vec::with_capacity(total);
    curves.extend(streamed.into_iter().map(Curve::Streamed));
    for column in 0..dense_count {
        let column_samples = (0..frame_count)
            .map(|f| dense[f * dense_count + column])
            .collect();
        curves.push(Curve::Dense {
            begin,
            rate,
            samples: column_samples,
        });
    }
    curves.extend(constants.into_iter().map(Curve::Constant));
    Some((curves, start, stop, bindings))
}

/// Parse one AnimationClip payload.
pub(super) fn parse_clip(bytes: &[u8], little: bool) -> Result<Clip, String> {
    if !little {
        return Err("big-endian AnimationClip is not implemented".to_string());
    }
    let (name, sample_rate, muscle_start) = parse_head(bytes)?;
    let mut at = muscle_start;
    while at + 4 <= bytes.len() {
        if let Some((curves, start, stop, bindings)) = try_curves_at(bytes, at) {
            return Ok(Clip {
                bindings,
                curves,
                name,
                sample_rate,
                start,
                stop,
                streamed_offset: at,
            });
        }
        at += 4;
    }
    Err("no curve block closes against the binding table".to_string())
}

/// CRC-32 (IEEE, the zlib polynomial) of a string.
pub(super) fn crc32(text: &str) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(text.as_bytes());
    crc.sum()
}

/// A JSON number carrying an f32's shortest decimal form.
pub(super) fn num(value: f64) -> Value {
    let short: f64 = format!("{}", value as f32).parse().unwrap_or(value);
    serde_json::Number::from_f64(short).map_or(Value::Null, Value::Number)
}

fn streamed_segments(keys: &[Key]) -> Result<Vec<f64>, String> {
    let finite: Vec<Key> = keys
        .iter()
        .copied()
        .filter(|k| k.time.is_finite() && k.time > -1e30)
        .collect();
    if finite.is_empty() {
        let value = keys.first().map_or(0.0, |k| f64::from(k.value));
        return Ok(vec![0.0, value]);
    }
    let mut out = vec![f64::from(finite[0].time), f64::from(finite[0].value)];
    for pair in finite.windows(2) {
        let (k0, k1) = (pair[0], pair[1]);
        let (t0, t1) = (f64::from(k0.time), f64::from(k1.time));
        let dt = t1 - t0;
        if dt <= 0.0 {
            return Err(format!("non-increasing key times {t0} -> {t1}"));
        }
        let (a, b, c, v0, v1) = (
            f64::from(k0.a),
            f64::from(k0.b),
            f64::from(k0.c),
            f64::from(k0.value),
            f64::from(k1.value),
        );
        let predicted = ((a * dt + b) * dt + c) * dt + v0;
        let continuous = (predicted - v1).abs() <= CONTINUITY_TOLERANCE * v1.abs().max(1.0);
        if continuous && a == 0.0 && b == 0.0 {
            out.extend([0.0, t1, v1]);
        } else if continuous {
            let slope_end = (3.0 * a * dt + 2.0 * b) * dt + c;
            out.extend([
                1.0,
                t0 + dt / 3.0,
                v0 + c * dt / 3.0,
                t1 - dt / 3.0,
                v1 - slope_end * dt / 3.0,
                t1,
                v1,
            ]);
        } else if a == 0.0 && b == 0.0 && c == 0.0 {
            out.extend([2.0, t1, v1]);
        } else {
            return Err(format!(
                "segment at {t0} neither continuous nor stepped (error {:.3e})",
                (predicted - v1).abs()
            ));
        }
    }
    Ok(out)
}

impl Clip {
    fn segments(&self, index: usize) -> Result<Vec<f64>, String> {
        match &self.curves[index] {
            Curve::Streamed(keys) => streamed_segments(keys),
            Curve::Dense {
                begin,
                rate,
                samples,
            } => {
                if samples.is_empty() || *rate <= 0.0 {
                    return Err("empty dense curve".to_string());
                }
                let time = |f: usize| f64::from(*begin) + f as f64 / f64::from(*rate);
                let mut out = vec![time(0), f64::from(samples[0])];
                for (f, value) in samples.iter().enumerate().skip(1) {
                    out.extend([0.0, time(f), f64::from(*value)]);
                }
                Ok(out)
            }
            Curve::Constant(value) => {
                let v = f64::from(*value);
                Ok(vec![f64::from(self.start), v, 0.0, f64::from(self.stop), v])
            }
        }
    }
}

/// What a binding animates, resolved against a model.
pub(super) enum Target {
    Parameter(String),
    PartOpacity(String),
    /// Not convertible, with the reason.
    Dropped(String),
}

/// Convert a parsed clip to motion3.json. `targets[i]` is the
/// resolution of `clip.bindings[i]`. Returns the document and
/// the per-curve drops.
pub(super) fn to_motion3(clip: &Clip, targets: &[Target]) -> (Value, Vec<Value>) {
    debug_assert_eq!(targets.len(), clip.bindings.len());
    let mut curves = Vec::new();
    let mut dropped = Vec::new();
    let (mut segment_total, mut point_total) = (0usize, 0usize);
    for (index, target) in targets.iter().enumerate() {
        let (kind, id) = match target {
            Target::Parameter(id) => ("Parameter", id),
            Target::PartOpacity(id) => ("PartOpacity", id),
            Target::Dropped(reason) => {
                dropped.push(json!({"binding": index, "reason": reason}));
                continue;
            }
        };
        match clip.segments(index) {
            Ok(flat) => {
                let values: Vec<Value> = flat.iter().map(|v| num(*v)).collect();
                if let Ok((s, p)) = super::model3::motion3_segment_counts(&values) {
                    segment_total += s;
                    point_total += p;
                }
                curves.push(json!({"Target": kind, "Id": id, "Segments": values}));
            }
            Err(reason) => dropped.push(json!({"binding": index, "id": id, "reason": reason})),
        }
    }
    let doc = json!({
        "Version": 3,
        "Meta": {
            "AreBeziersRestricted": true,
            "CurveCount": curves.len(),
            "Duration": num(f64::from(clip.stop - clip.start)),
            "Fps": num(f64::from(clip.sample_rate)),
            "TotalPointCount": point_total,
            "TotalSegmentCount": segment_total,
            "TotalUserDataSize": 0,
            "UserDataCount": 0,
        },
        "Curves": curves,
    });
    (doc, dropped)
}

/// Path hashes of a model's nodes → node name, for nodes that
/// carry the named component class.
pub(super) fn hash_index<'a>(
    paths: impl Iterator<Item = (&'a str, &'a str)>,
) -> BTreeMap<u32, String> {
    let mut out = BTreeMap::new();
    let mut ambiguous = BTreeSet::new();
    for (path, name) in paths {
        let hash = crc32(path);
        if out.insert(hash, name.to_string()).is_some() {
            ambiguous.insert(hash);
        }
    }
    for hash in ambiguous {
        out.remove(&hash);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn le(out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&v.to_le_bytes());
    }
    fn lf(out: &mut Vec<u8>, v: f32) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    /// A synthetic stripped clip: one streamed curve (two keys,
    /// a cubic that closes), one constant curve, two bindings.
    fn clip_bytes(break_continuity: bool) -> Vec<u8> {
        let mut out = Vec::new();
        le(&mut out, 4);
        out.extend_from_slice(b"idle");
        out.extend_from_slice(&[0, 0, 1, 0]);
        for _ in 0..EDITOR_CURVE_ARRAYS {
            le(&mut out, 0);
        }
        lf(&mut out, 30.0);
        le(&mut out, 0);
        out.extend_from_slice(&[0u8; 24]);
        le(&mut out, 0);
        out.extend_from_slice(&[0u8; 16]); // muscle-clip prefix the search must skip
        // cubic v(t) = t^3 - t + 1 on [0, 2]: a=1, b=0, c=-1, v0=1 → v(2)=7
        let mut words = Vec::new();
        let frame = |w: &mut Vec<u8>, t: f32, keys: &[(u32, f32, f32, f32, f32)]| {
            lf(w, t);
            le(w, keys.len() as u32);
            for (i, a, b, c, v) in keys {
                le(w, *i);
                lf(w, *a);
                lf(w, *b);
                lf(w, *c);
                lf(w, *v);
            }
        };
        frame(&mut words, -f32::MAX, &[(0, 0.0, 0.0, 0.0, 1.0)]);
        frame(&mut words, 0.0, &[(0, 1.0, 0.0, -1.0, 1.0)]);
        frame(
            &mut words,
            2.0,
            &[(0, 0.0, 0.0, 0.0, if break_continuity { 9.0 } else { 7.0 })],
        );
        frame(&mut words, f32::INFINITY, &[(0, 0.0, 0.0, 0.0, 7.0)]);
        le(&mut out, (words.len() / 4) as u32);
        out.extend_from_slice(&words);
        le(&mut out, 1); // streamed curve count
        le(&mut out, 0); // dense frames
        le(&mut out, 0); // dense curves
        lf(&mut out, 30.0);
        lf(&mut out, 0.0);
        le(&mut out, 0); // samples
        le(&mut out, 1); // constants
        lf(&mut out, 0.5);
        lf(&mut out, 0.0); // start
        lf(&mut out, 2.0); // stop
        out.extend_from_slice(&[0u8; 16]);
        le(&mut out, 0); // index array
        le(&mut out, 2); // value array delta
        out.extend_from_slice(&[0u8; 16]);
        le(&mut out, 0); // reference pose
        out.extend_from_slice(&[0u8; 12]); // flag block
        le(&mut out, 2);
        for path in ["Parameters/ParamAngleX", "Parts/PartArm"] {
            le(&mut out, crc32(path));
            le(&mut out, crc32("Value"));
            le(&mut out, 1);
            out.extend_from_slice(&812i64.to_le_bytes());
            le(&mut out, 114);
            le(&mut out, 0);
        }
        out
    }

    #[test]
    fn validation_clip_parses_and_converts_exactly() {
        let clip = parse_clip(&clip_bytes(false), true).unwrap();
        assert_eq!(clip.name, "idle");
        assert_eq!(clip.bindings.len(), 2);
        assert_eq!(clip.bindings[0].path, crc32("Parameters/ParamAngleX"));
        let targets = [
            Target::Parameter("ParamAngleX".into()),
            Target::PartOpacity("PartArm".into()),
        ];
        let (doc, dropped) = to_motion3(&clip, &targets);
        assert!(dropped.is_empty());
        assert_eq!(
            super::super::model3::schema_check("motion3", &doc)["pass"],
            true,
            "{doc}"
        );
        let seg = doc["Curves"][0]["Segments"].as_array().unwrap();
        // bezier: control points at thirds of the cubic
        assert_eq!(seg[2], json!(1.0));
        let p1y = seg[4].as_f64().unwrap();
        assert!((p1y - (1.0 - 2.0 / 3.0)).abs() < 1e-6);
        let p2y = seg[6].as_f64().unwrap(); // v1 - s1*dt/3, s1 = 3*4 - 1 = 11
        assert!((p2y - (7.0 - 22.0 / 3.0)).abs() < 1e-5);
        assert_eq!(
            doc["Curves"][1]["Segments"],
            json!([0.0, 0.5, 0.0, 2.0, 0.5])
        );
    }

    #[test]
    fn adversarial_duplicate_binding_paths_are_ambiguous() {
        let index = hash_index(
            [
                ("Parts/Arm", "Arm"),
                ("Parts/Arm", "Arm"),
                ("Parts/Head", "Head"),
            ]
            .into_iter(),
        );
        assert!(!index.contains_key(&crc32("Parts/Arm")));
        assert_eq!(
            index.get(&crc32("Parts/Head")).map(String::as_str),
            Some("Head")
        );
    }

    #[test]
    fn validation_crc32_path_hash() {
        // zlib CRC-32 check value for "123456789".
        assert_eq!(crc32("123456789"), 0xCBF4_3926);
    }

    #[test]
    fn adversarial_discontinuous_cubic_refused_per_curve() {
        let clip = parse_clip(&clip_bytes(true), true).unwrap();
        let targets = [Target::Parameter("A".into()), Target::Parameter("B".into())];
        let (doc, dropped) = to_motion3(&clip, &targets);
        assert_eq!(dropped.len(), 1);
        assert_eq!(doc["Meta"]["CurveCount"], 1);
    }

    #[test]
    fn adversarial_binding_count_mismatch_refused() {
        let mut bytes = clip_bytes(false);
        let len = bytes.len();
        // Corrupt the binding count (2 -> 3): no curve block closes.
        let at = len - 2 * BINDING_RECORD_BYTES - 4;
        bytes[at..at + 4].copy_from_slice(&3u32.to_le_bytes());
        let parsed = parse_clip(&bytes, true);
        assert!(
            parsed.is_err(),
            "{:?}",
            parsed.map(|c| (c.streamed_offset, c.bindings))
        );
    }

    #[test]
    fn adversarial_legacy_and_truncated_clips_refused() {
        let mut bytes = clip_bytes(false);
        bytes[8] = 1; // legacy flag
        assert!(parse_clip(&bytes, true).is_err());
        assert!(parse_clip(&clip_bytes(false)[..40], true).is_err());
        assert!(parse_clip(&clip_bytes(false), false).is_err());
    }
}
