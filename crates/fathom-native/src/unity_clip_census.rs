//! AnimationClip curve census: the counting half of
//! the UnityFS clip pipeline.
//!
//! The pipeline runs UnityFS bundle -> SerializedFile
//! -> object table -> AnimationClip payload. The source
//! stage (`unity::media_sources`) yields one
//! `SfSource` per SerializedFile, whether it arrived as
//! a bundle node or a loose file; a decoded-container
//! producer (the mhy1 payload rung's output) plugs into
//! the same stage by handing serialized-file bytes over
//! as `SfSource::Memory` sources, and the census core
//! (`unity::census_sources`) consumes sources, never
//! paths — so no stage below this one changes when the
//! container does. This module is the per-clip
//! accounting over the clip parser's output: every
//! curve is counted once, under exactly one heading,
//! with denominators always stated by the caller.
//!
//! Legacy keyframe curves are classed by the Phase 08
//! definitions of record. A curve is `held` when its
//! component range rounds to zero at 1e-6 (max over
//! components of max - min, the spring census's
//! operationalisation: its per-curve range is rounded
//! to six decimals and held reads range == 0 there);
//! `stepped` when it is not held and any key carries an
//! infinite in/out slope; `continuous` otherwise. The
//! clipstats class ladder (constant / stepped / two_key
//! / per_frame / sparse), its tangent classes, hold
//! segments and moving-curve count are computed
//! alongside so the census reconciles against the
//! Phase 08 tables mechanically: the clipstats
//! duration is the last key time over all the clip's
//! curves (not the parser's nominal clip length), and
//! constant curves (fewer than two keys, or every key
//! value within 1e-6 of the first) are counted and
//! then skipped — they contribute no tangents, no
//! hold segments and no moving verdict. Non-finite
//! f32 values
//! reach this module as JSON nulls (serde_json's
//! rendering of infinity); a null slope cell is an
//! infinite slope, a null value cell is a non-finite
//! value, and both are treated as such, never as zero.
//!
//! Packed (muscle) curves are lanes, not keyframe
//! arrays. Lanes are counted from the muscle store
//! (streamed + dense + constant) and checked against
//! the binding table: bindings take lanes in table
//! order, a Transform binding (type 4) takes 3/4/3/3
//! lanes for attributes 1/2/3/4, any other float
//! binding takes one, and an object-reference binding
//! takes none. An integer binding may sit on a lane
//! (as a constant) or lane-less; the stored total
//! decides which, and a stored total below both
//! readings fails the clip rather than trimming the
//! account. Lane-less stream indices and surplus lanes
//! are discrete curves: counted, not measured.
//! Constant lanes are held; a dense lane is held when
//! every sample is equal; a streamed lane is stepped
//! when any segment has a = b = c = 0 with a differing
//! next value, and continuous otherwise.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::unity::{ClipRaw, GenericBindingRow};

/// Motion under this distance is no motion (the
/// clipstats hold / moving threshold).
const MOTION_EPS: f64 = 1e-6;
/// A component range under this bound rounds to zero
/// at 1e-6: the spring census's held bound.
const HELD_RANGE_EPS: f64 = 5e-7;
/// Two key values closer than this are the same value
/// (the clipstats constant test).
const CONSTANT_DIST_EPS: f64 = 1e-6;
/// Slopes under this magnitude are flat (the clipstats
/// tangent test).
const FLAT_SLOPE_EPS: f64 = 1e-9;
/// In/out slopes closer than this are smooth (the
/// clipstats tangent test).
const SMOOTH_DIST_EPS: f64 = 1e-6;

/// One numeric cell of a keyframe row: a finite f64,
/// or None for a non-finite f32 (JSON null).
fn cell(value: &Value) -> Option<f64> {
    value.as_f64().filter(|v| v.is_finite())
}

/// The f64 cells of one keyframe-row array, with
/// non-finite entries widened to signed infinity by
/// position is unknowable; a non-finite entry yields
/// None for the whole vector so callers treat the
/// curve as non-finite rather than guessing a sign.
fn vec_cells(row: &Value, key: &str) -> Option<Vec<f64>> {
    let items = row.get(key)?.as_array()?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(cell(item)?);
    }
    Some(out)
}

/// Euclidean distance, compensated (Kahan) summation:
/// a plain sum moves borderline hold/motion decisions,
/// the exact defect the Phase 08 port record names.
fn dist(a: &[f64], b: &[f64]) -> f64 {
    let mut sum = 0.0_f64;
    let mut comp = 0.0_f64;
    for (x, y) in a.iter().zip(b.iter()) {
        let d = x - y;
        let term = d * d;
        let y = term - comp;
        let t = sum + y;
        comp = (t - sum) - y;
        sum = t;
    }
    sum.sqrt()
}

/// Quaternion angle between two keys (the clipstats
/// rotation motion measure), compensated dot product.
fn qangle(a: &[f64], b: &[f64]) -> f64 {
    let mut dot = 0.0_f64;
    let mut comp = 0.0_f64;
    for (x, y) in a.iter().zip(b.iter()) {
        let term = x * y;
        let y = term - comp;
        let t = dot + y;
        comp = (t - dot) - y;
        dot = t;
    }
    let na = a.iter().map(|x| x * x).sum::<f64>().sqrt();
    let nb = b.iter().map(|x| x * x).sum::<f64>().sqrt();
    if na == 0.0 || nb == 0.0 {
        return 0.0;
    }
    (2.0 * (dot.abs() / (na * nb)).min(1.0).acos()).abs()
}

/// The keys of one legacy curve element, in file
/// order: (time, values, in slopes, out slopes,
/// weighted flag). A malformed row shape yields None
/// for that component vector, which the classifier
/// treats as non-finite.
struct CurveKeys {
    times: Vec<f64>,
    values: Vec<Option<Vec<f64>>>,
    in_slopes: Vec<Option<Vec<f64>>>,
    out_slopes: Vec<Option<Vec<f64>>>,
    weighted: Vec<bool>,
}

fn curve_keys(element: &Value) -> CurveKeys {
    let mut out = CurveKeys {
        times: Vec::new(),
        values: Vec::new(),
        in_slopes: Vec::new(),
        out_slopes: Vec::new(),
        weighted: Vec::new(),
    };
    let Some(rows) = element.get("keyframes").and_then(Value::as_array) else {
        return out;
    };
    for row in rows {
        out.times
            .push(row.get("time").and_then(cell).unwrap_or(0.0));
        out.values.push(vec_cells(row, "value"));
        out.in_slopes.push(vec_cells(row, "in_slope"));
        out.out_slopes.push(vec_cells(row, "out_slope"));
        out.weighted.push(
            row.get("weighted_mode")
                .and_then(Value::as_i64)
                .unwrap_or(0)
                != 0,
        );
    }
    out
}

/// Max over components of (max - min) across the
/// curve's key values; infinite when any value cell
/// is non-finite, zero for fewer than two keys.
fn component_range(keys: &CurveKeys) -> f64 {
    let mut range = 0.0_f64;
    let mut width = 0_usize;
    for values in &keys.values {
        match values {
            Some(v) => width = width.max(v.len()),
            None => return f64::INFINITY,
        }
    }
    for c in 0..width {
        let mut lo = f64::INFINITY;
        let mut hi = f64::NEG_INFINITY;
        for values in &keys.values {
            let v = values.as_ref().map_or(0.0, |v| v[c]);
            lo = lo.min(v);
            hi = hi.max(v);
        }
        range = range.max(hi - lo);
    }
    range
}

/// True when any in/out slope cell of any key is
/// non-finite (an infinite slope: a step).
fn has_infinite_slope(keys: &CurveKeys) -> bool {
    keys.in_slopes.iter().any(Option::is_none) || keys.out_slopes.iter().any(Option::is_none)
}

/// The clipstats constant test: every key value
/// within CONSTANT_DIST_EPS of the first key's value.
fn is_constant(keys: &CurveKeys) -> bool {
    if keys.values.len() < 2 {
        return true;
    }
    let Some(first) = keys.values[0].as_ref() else {
        return false;
    };
    keys.values.iter().all(|v| match v {
        Some(v) => dist(v, first) < CONSTANT_DIST_EPS,
        None => false,
    })
}

/// Per-clip legacy accounting.
#[derive(Default)]
struct LegacyCensus {
    curves: u64,
    keys: u64,
    held: u64,
    stepped: u64,
    continuous: u64,
    constant: u64,
    class_stepped: u64,
    two_key: u64,
    per_frame: u64,
    sparse: u64,
    tangent_flat: u64,
    tangent_smooth: u64,
    tangent_broken: u64,
    tangent_weighted: u64,
    tangent_stepped: u64,
    holds: u64,
    moving_curves: u64,
    per_kind: BTreeMap<&'static str, u64>,
}

fn census_legacy(curves_doc: &Value, sample_rate: f64) -> LegacyCensus {
    // First pass: the clipstats duration — the last
    // key time over all curves in the clip.
    let mut duration = 0.0_f64;
    for field in ["rotation", "euler", "position", "scale", "float"] {
        if let Some(elements) = curves_doc.get(field).and_then(Value::as_array) {
            for element in elements {
                let keys = curve_keys(element);
                for time in &keys.times {
                    duration = duration.max(*time);
                }
            }
        }
    }
    let mut out = LegacyCensus::default();
    for (field, kind, rotation) in [
        ("rotation", "rotation", true),
        ("euler", "euler", false),
        ("position", "position", false),
        ("scale", "scale", false),
        ("float", "float", false),
    ] {
        let Some(elements) = curves_doc.get(field).and_then(Value::as_array) else {
            continue;
        };
        for element in elements {
            *out.per_kind.entry(kind).or_insert(0) += 1;
            out.curves += 1;
            let keys = curve_keys(element);
            out.keys += keys.times.len() as u64;
            let range = component_range(&keys);
            let held = range < HELD_RANGE_EPS;
            let stepped = !held && has_infinite_slope(&keys);
            if held {
                out.held += 1;
            } else if stepped {
                out.stepped += 1;
            } else {
                out.continuous += 1;
            }
            // The clipstats ladder, in its own order and
            // with its own control flow: a constant
            // curve (fewer than two keys, or every key
            // value within CONSTANT_DIST_EPS of the
            // first) is counted and skipped — no
            // tangents, holds or moving verdict.
            let constant = keys.times.len() < 2 || is_constant(&keys);
            if constant {
                out.constant += 1;
                continue;
            }
            if has_infinite_slope(&keys) {
                out.class_stepped += 1;
            } else if keys.times.len() == 2 {
                out.two_key += 1;
            } else if duration > 0.0
                && sample_rate > 0.0
                && (keys.times.len() as f64) >= 0.9 * (duration * sample_rate + 1.0)
            {
                out.per_frame += 1;
            } else {
                out.sparse += 1;
            }
            // Tangent classes over interior keys.
            let n = keys.times.len();
            if n >= 3 {
                for i in 1..n - 1 {
                    let inf = keys.in_slopes[i].is_none() || keys.out_slopes[i].is_none();
                    if inf {
                        out.tangent_stepped += 1;
                    } else if keys.weighted[i] {
                        out.tangent_weighted += 1;
                    } else {
                        let ins = keys.in_slopes[i].as_ref().unwrap();
                        let outs = keys.out_slopes[i].as_ref().unwrap();
                        if ins
                            .iter()
                            .chain(outs.iter())
                            .all(|s| s.abs() < FLAT_SLOPE_EPS)
                        {
                            out.tangent_flat += 1;
                        } else if dist(ins, outs) < SMOOTH_DIST_EPS {
                            out.tangent_smooth += 1;
                        } else {
                            out.tangent_broken += 1;
                        }
                    }
                }
            }
            // Hold segments and total motion.
            if n >= 2 {
                let mut total = 0.0_f64;
                for i in 1..n {
                    let dt = keys.times[i] - keys.times[i - 1];
                    let m = match (keys.values[i].as_ref(), keys.values[i - 1].as_ref()) {
                        (Some(a), Some(b)) => {
                            if rotation {
                                qangle(a, b)
                            } else {
                                dist(a, b)
                            }
                        }
                        _ => f64::INFINITY,
                    };
                    if m < MOTION_EPS && dt > 0.0 {
                        out.holds += 1;
                    }
                    if m.is_finite() {
                        total += m;
                    } else {
                        total = f64::INFINITY;
                    }
                }
                if total > 0.0 && duration > 0.0 {
                    out.moving_curves += 1;
                }
            }
        }
    }
    out
}

/// One streamed curve's keys from the packed word
/// stream: (time, a, b, c, d) in file order.
type StreamedKey = (f32, f32, f32, f32, f32);

/// Walk the streamed word stream into per-curve key
/// lists. Frame shape: time (f32 bits), key count,
/// then that many keys of five words (curve index,
/// a, b, c, d). A stream that ends inside a frame is
/// malformed and yields None.
fn walk_streamed(words: &[u32]) -> Option<BTreeMap<u32, Vec<StreamedKey>>> {
    let mut curves: BTreeMap<u32, Vec<StreamedKey>> = BTreeMap::new();
    let mut pos = 0_usize;
    while pos < words.len() {
        if pos + 2 > words.len() {
            return None;
        }
        let time = f32::from_bits(words[pos]);
        let count = words[pos + 1] as usize;
        pos += 2;
        let need = count.checked_mul(5)?;
        if pos + need > words.len() {
            return None;
        }
        for _ in 0..count {
            let index = words[pos];
            let key = (
                time,
                f32::from_bits(words[pos + 1]),
                f32::from_bits(words[pos + 2]),
                f32::from_bits(words[pos + 3]),
                f32::from_bits(words[pos + 4]),
            );
            pos += 5;
            curves.entry(index).or_default().push(key);
        }
    }
    Some(curves)
}

/// True when the curve has a stepped segment: a key
/// with a = b = c = 0 whose successor's value differs.
fn streamed_stepped(keys: &[StreamedKey]) -> bool {
    keys.windows(2).any(|pair| {
        let (_, a, b, c, d) = pair[0];
        a == 0.0 && b == 0.0 && c == 0.0 && pair[1].4 != d
    })
}

/// The lane width one binding takes: object-reference
/// bindings none; a Transform binding (type 4) takes
/// 3/4/3/3 for attributes 1/2/3/4; any other float
/// binding one.
fn binding_lanes(binding: &GenericBindingRow, int_laned: bool) -> u64 {
    if binding.is_pptr_curve {
        return 0;
    }
    if binding_is_int(binding) {
        return u64::from(int_laned);
    }
    if binding.type_id == 4 {
        match binding.attribute {
            1 => 3,
            2 => 4,
            3 => 3,
            4 => 3,
            _ => 1,
        }
    } else {
        1
    }
}

/// The binding table's lane range: the minimum reads
/// integer bindings as lane-less, the maximum as
/// laned; a stored total inside the range is
/// accountable against the table.
pub(crate) fn binding_lane_range(bindings: &[GenericBindingRow]) -> (u64, u64) {
    let mut lanes_min = 0_u64;
    let mut lanes_max = 0_u64;
    for binding in bindings {
        lanes_min += binding_lanes(binding, false);
        lanes_max += binding_lanes(binding, true);
    }
    (lanes_min, lanes_max)
}

/// The integer-curve flag: the third byte of the
/// binding's four-byte tail (custom type, is-PPtr,
/// is-int, reserved). The lane account never trusts
/// the flag alone; the stored total arbitrates.
fn binding_is_int(binding: &GenericBindingRow) -> bool {
    binding.tail_flags[0] != 0
}

/// Per-clip packed (muscle) accounting.
#[derive(Default)]
struct PackedCensus {
    present: bool,
    streamed: u64,
    dense: u64,
    constant: u64,
    discrete: u64,
    held: u64,
    stepped: u64,
    continuous: u64,
    stored_lanes: u64,
    binding_lanes_min: u64,
    binding_lanes_max: u64,
    lane_status: &'static str,
}

fn census_packed(raw: Option<&ClipRaw>) -> Result<PackedCensus, String> {
    let mut out = PackedCensus {
        lane_status: "no_muscle",
        ..PackedCensus::default()
    };
    let Some(raw) = raw else {
        return Ok(out);
    };
    let Some(muscle) = raw.muscle.as_ref() else {
        return Ok(out);
    };
    out.present = true;
    out.streamed = u64::from(muscle.streamed_curve_count);
    out.dense = u64::from(muscle.dense_curve_count);
    out.constant = muscle.constant_values.len() as u64;
    out.stored_lanes = out.streamed + out.dense + out.constant;

    // Streamed lanes: stepped segments and lane-less
    // (discrete) indices.
    let walked = walk_streamed(&muscle.streamed_words)
        .ok_or_else(|| "streamed word stream ends inside a frame".to_string())?;
    let mut lanefree_indices = 0_u64;
    for (index, keys) in &walked {
        if u64::from(*index) >= out.streamed {
            lanefree_indices += 1;
        } else if streamed_stepped(keys) {
            out.stepped += 1;
        } else {
            out.continuous += 1;
        }
    }
    // Streamed curves the stream never touches carry
    // no keys; they are continuous by default of
    // evidence (nothing steps, nothing is proven
    // held).
    let touched = walked
        .keys()
        .filter(|i| u64::from(**i) < out.streamed)
        .count() as u64;
    out.continuous += out.streamed.saturating_sub(touched);

    // Dense lanes: held when every sample is equal.
    let frames = muscle.dense_frame_count;
    let dense_curves = muscle.dense_curve_count as usize;
    if frames > 0 && dense_curves > 0 {
        let samples = &muscle.dense_samples;
        let expected = (frames as usize)
            .checked_mul(dense_curves)
            .ok_or_else(|| "dense sample count overflows".to_string())?;
        if samples.len() < expected {
            return Err(format!(
                "dense sample array holds {} values for {} frames x {} curves",
                samples.len(),
                frames,
                dense_curves
            ));
        }
        for c in 0..dense_curves {
            let first = samples[c];
            let held = (0..frames as usize).all(|f| samples[f * dense_curves + c] == first);
            if held {
                out.held += 1;
            } else {
                out.continuous += 1;
            }
        }
    }
    // Constant lanes are held by construction.
    out.held += out.constant;

    // Lane account against the binding table.
    let (lanes_min, lanes_max) = binding_lane_range(&raw.bindings);
    let mut pptr_bindings = 0_u64;
    let mut int_bindings = 0_u64;
    for binding in &raw.bindings {
        if binding.is_pptr_curve {
            pptr_bindings += 1;
        }
        if binding_is_int(binding) {
            int_bindings += 1;
        }
    }
    out.binding_lanes_min = lanes_min;
    out.binding_lanes_max = lanes_max;
    let mut discrete = pptr_bindings + lanefree_indices;
    if out.stored_lanes == lanes_max {
        out.lane_status = if int_bindings > 0 {
            "int_laned"
        } else {
            "balanced"
        };
    } else if out.stored_lanes == lanes_min {
        out.lane_status = if int_bindings > 0 {
            "int_laneless"
        } else {
            "balanced"
        };
        discrete += int_bindings;
    } else if out.stored_lanes > lanes_max {
        out.lane_status = "surplus_discrete";
        discrete += out.stored_lanes - lanes_max;
    } else {
        return Err(format!(
            "lane accounting underflow: stored {} lanes below binding lanes {}..={}",
            out.stored_lanes, lanes_min, lanes_max
        ));
    }
    out.discrete = discrete;
    Ok(out)
}

/// The outcome of censusing one clip payload.
pub(crate) enum ClipOutcome {
    /// Curves accounted; the row is the census row.
    Measured(Value),
    /// The clip parses but carries no curve of any
    /// kind; the row is the census row.
    NoKeyframes(Value),
    /// The clip could not be accounted, with reason.
    Failed(String),
}

/// Census one parsed AnimationClip: `record` and
/// `curves_doc` are the clip parser's outputs (the
/// keyframe-retaining parse), `raw` its retained
/// packed data. The caller adds source and path id.
pub(crate) fn census_clip(
    record: &Value,
    curves_doc: &Value,
    raw: Option<&ClipRaw>,
) -> ClipOutcome {
    let sample_rate = record
        .get("sample_rate")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let legacy = census_legacy(curves_doc, sample_rate);
    let packed = match census_packed(raw) {
        Ok(packed) => packed,
        Err(reason) => return ClipOutcome::Failed(reason),
    };
    let curve_counts = record.get("curve_counts");
    let count_of = |key: &str| -> u64 {
        curve_counts
            .and_then(|c| c.get(key))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    };
    let pptr = count_of("pptr");
    let compressed_rotation = count_of("compressed_rotation");
    let packed_total = packed.streamed + packed.dense + packed.constant;
    let total = legacy.curves + pptr + compressed_rotation + packed_total + packed.discrete;
    let mut per_kind = serde_json::Map::new();
    for (kind, n) in &legacy.per_kind {
        per_kind.insert((*kind).to_string(), json!(n));
    }
    let row = json!({
        "classes": {
            "continuous": legacy.continuous + packed.continuous,
            "held": legacy.held + packed.held,
            "stepped": legacy.stepped + packed.stepped,
        },
        "clipstats": {
            "constant": legacy.constant,
            "holds": legacy.holds,
            "moving_curves": legacy.moving_curves,
            "per_frame": legacy.per_frame,
            "sparse": legacy.sparse,
            "stepped": legacy.class_stepped,
            "tangents": {
                "broken": legacy.tangent_broken,
                "flat": legacy.tangent_flat,
                "smooth": legacy.tangent_smooth,
                "stepped": legacy.tangent_stepped,
                "weighted": legacy.tangent_weighted,
            },
            "two_key": legacy.two_key,
        },
        "compressed": record.get("compressed").cloned().unwrap_or(Value::Null),
        "curves": {
            "compressed_rotation": compressed_rotation,
            "discrete": packed.discrete,
            "float": legacy.per_kind.get("float").copied().unwrap_or(0),
            "legacy": legacy.curves,
            "packed_constant": packed.constant,
            "packed_dense": packed.dense,
            "packed_streamed": packed.streamed,
            "pptr": pptr,
            "rotation": legacy.per_kind.get("rotation").copied().unwrap_or(0),
            "euler": legacy.per_kind.get("euler").copied().unwrap_or(0),
            "position": legacy.per_kind.get("position").copied().unwrap_or(0),
            "scale": legacy.per_kind.get("scale").copied().unwrap_or(0),
            "total": total,
        },
        "duration_seconds": record.get("duration_seconds").cloned().unwrap_or(Value::Null),
        "events": record.get("events").cloned().unwrap_or(Value::Null),
        "keys": legacy.keys,
        "lane_account": if packed.present {
            json!({
                "binding_lanes_max": packed.binding_lanes_max,
                "binding_lanes_min": packed.binding_lanes_min,
                "status": packed.lane_status,
                "stored_lanes": packed.stored_lanes,
            })
        } else {
            Value::Null
        },
        "legacy": record.get("legacy").cloned().unwrap_or(Value::Null),
        "name": record.get("name").cloned().unwrap_or(Value::Null),
        "sample_rate": record.get("sample_rate").cloned().unwrap_or(Value::Null),
        "wrap_mode": record.get("wrap_mode").cloned().unwrap_or(Value::Null),
    });
    if total == 0 {
        ClipOutcome::NoKeyframes(row)
    } else {
        ClipOutcome::Measured(row)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unity::{ClipRaw, GenericBindingRow, MuscleClipRaw};

    fn key(time: f64, value: Value, slope: f64) -> Value {
        json!({
            "in_slope": [slope],
            "in_weight": [0.0],
            "out_slope": [slope],
            "out_weight": [0.0],
            "time": time,
            "value": value,
            "weighted_mode": 0,
        })
    }

    fn record(duration: f64, rate: f64) -> Value {
        json!({
            "compressed": false,
            "curve_counts": {"compressed_rotation": 0, "pptr": 0},
            "duration_seconds": duration,
            "events": 0,
            "legacy": true,
            "name": "fixture",
            "sample_rate": rate,
            "wrap_mode": 0,
        })
    }

    fn outcome_row(outcome: ClipOutcome) -> Value {
        match outcome {
            ClipOutcome::Measured(row) | ClipOutcome::NoKeyframes(row) => row,
            ClipOutcome::Failed(reason) => panic!("unexpected failure: {reason}"),
        }
    }

    #[test]
    fn legacy_held_stepped_continuous_classes() {
        // Curve A: two keys, one value: held.
        // Curve B: an infinite (null) slope: stepped.
        // Curve C: three finite moving keys: continuous.
        let mut stepped_key = key(0.5, json!([0.5]), 1.0);
        stepped_key["out_slope"] = json!([Value::Null]);
        let doc = json!({
            "float": [
                {"attribute": "a", "path": "p", "keyframes": [
                    key(0.0, json!([2.0]), 0.0),
                    key(1.0, json!([2.0]), 0.0),
                ]},
                {"attribute": "b", "path": "p", "keyframes": [
                    key(0.0, json!([0.0]), 0.0),
                    stepped_key,
                    key(1.0, json!([0.0]), 0.0),
                ]},
                {"attribute": "c", "path": "p", "keyframes": [
                    key(0.0, json!([0.0]), 1.0),
                    key(0.5, json!([0.5]), 1.0),
                    key(1.0, json!([1.0]), 1.0),
                ]},
            ],
        });
        let row = outcome_row(census_clip(&record(1.0, 60.0), &doc, None));
        assert_eq!(row["classes"]["held"], 1);
        assert_eq!(row["classes"]["stepped"], 1);
        assert_eq!(row["classes"]["continuous"], 1);
        assert_eq!(row["clipstats"]["constant"], 1);
        assert_eq!(row["clipstats"]["stepped"], 1);
        assert_eq!(row["clipstats"]["sparse"], 1);
        assert_eq!(row["keys"], 8);
        assert_eq!(row["curves"]["legacy"], 3);
        assert_eq!(row["curves"]["total"], 3);
    }

    #[test]
    fn legacy_two_key_and_weighted_tangent() {
        let mut interior = key(0.5, json!([0.5]), 1.0);
        interior["weighted_mode"] = json!(1);
        let doc = json!({
            "float": [
                {"attribute": "a", "path": "p", "keyframes": [
                    key(0.0, json!([0.0]), 1.0),
                    interior,
                    key(1.0, json!([1.0]), 1.0),
                ]},
                {"attribute": "b", "path": "p", "keyframes": [
                    key(0.0, json!([0.0]), 1.0),
                    key(1.0, json!([1.0]), 1.0),
                ]},
            ],
        });
        let row = outcome_row(census_clip(&record(1.0, 60.0), &doc, None));
        assert_eq!(row["clipstats"]["tangents"]["weighted"], 1);
        assert_eq!(row["clipstats"]["two_key"], 1);
        assert_eq!(row["clipstats"]["moving_curves"], 2);
    }

    #[test]
    fn nonfinite_value_is_not_held() {
        let doc = json!({
            "float": [
                {"attribute": "a", "path": "p", "keyframes": [
                    key(0.0, json!([Value::Null]), 0.0),
                    key(1.0, json!([1.0]), 0.0),
                ]},
            ],
        });
        let row = outcome_row(census_clip(&record(1.0, 60.0), &doc, None));
        assert_eq!(row["classes"]["held"], 0);
        assert_eq!(row["classes"]["continuous"], 1);
    }

    #[test]
    fn empty_clip_is_no_keyframes() {
        let outcome = census_clip(&record(0.0, 60.0), &json!({}), None);
        match outcome {
            ClipOutcome::NoKeyframes(row) => {
                assert_eq!(row["curves"]["total"], 0);
            }
            _ => panic!("expected NoKeyframes"),
        }
    }

    /// One streamed-frame fixture: the frame time
    /// and its keys, each (curve, a, b, c, d).
    type Frame<'a> = (f32, &'a [(u32, f32, f32, f32, f32)]);

    fn words(frames: &[Frame<'_>]) -> Vec<u32> {
        let mut out = Vec::new();
        for (time, keys) in frames {
            out.push(time.to_bits());
            out.push(keys.len() as u32);
            for (index, a, b, c, d) in *keys {
                out.push(*index);
                out.push(a.to_bits());
                out.push(b.to_bits());
                out.push(c.to_bits());
                out.push(d.to_bits());
            }
        }
        out
    }

    fn binding(type_id: i32, attribute: u32, pptr: bool, int: bool) -> GenericBindingRow {
        GenericBindingRow {
            attribute,
            custom_type: 0,
            is_pptr_curve: pptr,
            path: 0,
            script_file: 0,
            script_path: 0,
            tail_flags: [u8::from(int), 0],
            type_id,
        }
    }

    fn muscle(streamed_words: Vec<u32>, streamed: u16, dense_samples: Vec<f32>) -> MuscleClipRaw {
        MuscleClipRaw {
            constant_values: Vec::new(),
            dense_begin_time: 0.0,
            dense_curve_count: 0,
            dense_frame_count: 0,
            dense_sample_rate: 0.0,
            dense_samples,
            discrete_curve_count: 0,
            streamed_curve_count: streamed,
            streamed_words,
        }
    }

    #[test]
    fn streamed_walk_detects_steps_and_rejects_truncation() {
        let stream = words(&[
            (0.0, &[(0, 0.0, 0.0, 0.0, 1.0)]),
            (1.0, &[(0, 0.0, 0.0, 0.0, 2.0)]),
            (f32::INFINITY, &[]),
        ]);
        let walked = walk_streamed(&stream).expect("well-formed stream");
        assert!(streamed_stepped(&walked[&0]));
        let mut truncated = stream.clone();
        truncated.pop();
        assert!(walk_streamed(&truncated).is_none());
    }

    #[test]
    fn packed_balanced_with_discrete_accounting() {
        // Two streamed curves (curve 0 steps, curve 1
        // does not), one lane-less stream index (7),
        // two float bindings and one PPtr binding:
        // stored 2 lanes == binding lanes 2, discrete
        // = PPtr 1 + lane-less 1.
        let stream = words(&[
            (
                0.0,
                &[
                    (0, 0.0, 0.0, 0.0, 1.0),
                    (1, 0.1, 0.0, 0.0, 0.5),
                    (7, 0.0, 0.0, 0.0, 3.0),
                ],
            ),
            (0.5, &[(0, 0.0, 0.0, 0.0, 2.0), (1, 0.0, 0.0, 0.0, 0.6)]),
            (f32::INFINITY, &[]),
        ]);
        let raw = ClipRaw {
            bindings: vec![
                binding(114, 0, false, false),
                binding(114, 0, false, false),
                binding(114, 0, true, false),
            ],
            muscle: Some(muscle(stream, 2, Vec::new())),
        };
        let mut rec = record(0.5, 60.0);
        rec["legacy"] = json!(false);
        let row = outcome_row(census_clip(&rec, &json!({}), Some(&raw)));
        assert_eq!(row["lane_account"]["status"], "balanced");
        assert_eq!(row["curves"]["packed_streamed"], 2);
        assert_eq!(row["curves"]["discrete"], 2);
        assert_eq!(row["classes"]["stepped"], 1);
        assert_eq!(row["classes"]["continuous"], 1);
    }

    #[test]
    fn packed_int_laneless_and_underflow() {
        // One integer binding, no lanes stored: the
        // binding is lane-less discrete.
        let raw = ClipRaw {
            bindings: vec![binding(114, 0, false, true)],
            muscle: Some(muscle(Vec::new(), 0, Vec::new())),
        };
        let mut rec = record(0.0, 60.0);
        rec["legacy"] = json!(false);
        let row = outcome_row(census_clip(&rec, &json!({}), Some(&raw)));
        assert_eq!(row["lane_account"]["status"], "int_laneless");
        assert_eq!(row["curves"]["discrete"], 1);
        // A Transform binding (3 lanes) over one
        // stored lane underflows: a failed clip.
        let raw = ClipRaw {
            bindings: vec![binding(4, 1, false, false)],
            muscle: Some({
                let mut m = muscle(Vec::new(), 1, Vec::new());
                m.constant_values = vec![1.0];
                m
            }),
        };
        match census_clip(&rec, &json!({}), Some(&raw)) {
            ClipOutcome::Failed(reason) => {
                assert!(reason.contains("lane accounting underflow"), "{reason}");
            }
            _ => panic!("expected lane underflow failure"),
        }
    }

    #[test]
    fn packed_dense_held_and_continuous() {
        let mut m = muscle(Vec::new(), 0, vec![1.0, 5.0, 1.0, 7.0]);
        m.dense_frame_count = 2;
        m.dense_curve_count = 2;
        let raw = ClipRaw {
            bindings: vec![binding(114, 0, false, false), binding(114, 0, false, false)],
            muscle: Some(m),
        };
        let mut rec = record(0.03, 60.0);
        rec["legacy"] = json!(false);
        let row = outcome_row(census_clip(&rec, &json!({}), Some(&raw)));
        assert_eq!(row["lane_account"]["status"], "balanced");
        assert_eq!(row["curves"]["packed_dense"], 2);
        assert_eq!(row["classes"]["held"], 1);
        assert_eq!(row["classes"]["continuous"], 1);
    }

    #[test]
    fn constant_curves_skip_statistics() {
        // A constant curve's segments are not holds,
        // its interior keys carry no tangent class,
        // and it never counts as moving (the clipstats
        // control flow: counted, then skipped).
        let doc = json!({
            "float": [
                {"attribute": "a", "path": "p", "keyframes": [
                    key(0.0, json!([2.0]), 0.0),
                    key(0.5, json!([2.0]), 0.0),
                    key(1.0, json!([2.0]), 0.0),
                ]},
            ],
        });
        let row = outcome_row(census_clip(&record(1.0, 60.0), &doc, None));
        assert_eq!(row["clipstats"]["constant"], 1);
        assert_eq!(row["clipstats"]["holds"], 0);
        assert_eq!(row["clipstats"]["moving_curves"], 0);
        assert_eq!(row["clipstats"]["tangents"]["flat"], 0);
        assert_eq!(row["classes"]["held"], 1);
    }

    #[test]
    fn held_uses_the_scan_rounding_bound() {
        // Range 4e-7 rounds to zero at 1e-6: held.
        // Range 6e-7 does not: not held.
        let doc = json!({
            "float": [
                {"attribute": "a", "path": "p", "keyframes": [
                    key(0.0, json!([0.0]), 1.0),
                    key(1.0, json!([0.0000004]), 1.0),
                ]},
                {"attribute": "b", "path": "p", "keyframes": [
                    key(0.0, json!([0.0]), 1.0),
                    key(1.0, json!([0.0000006]), 1.0),
                ]},
            ],
        });
        let row = outcome_row(census_clip(&record(1.0, 60.0), &doc, None));
        assert_eq!(row["classes"]["held"], 1);
        assert_eq!(row["classes"]["continuous"], 1);
    }

    #[test]
    fn per_frame_uses_last_key_time_not_record_duration() {
        // The record claims 100 s; the keys span 1 s.
        // The clipstats duration is the last key time,
        // so a 55-key curve at 60 Hz is per-frame.
        let mut keys = Vec::new();
        for i in 0..55 {
            keys.push(key(f64::from(i) / 54.0, json!([f64::from(i)]), 54.0));
        }
        let doc = json!({
            "float": [
                {"attribute": "a", "path": "p", "keyframes": keys},
            ],
        });
        let row = outcome_row(census_clip(&record(100.0, 60.0), &doc, None));
        assert_eq!(row["clipstats"]["per_frame"], 1);
        assert_eq!(row["clipstats"]["sparse"], 0);
    }
}
