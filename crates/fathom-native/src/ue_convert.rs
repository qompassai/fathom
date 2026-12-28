//! Cooked-asset converter rung: fathom's decoded Unreal
//! cooked values -> estate frozen spec documents
//! (`torogao-motion-clip/2`), under D-1397.
//!
//! GAP.md item 2 of the three-target build-proof programme
//! (commissioned 2026-12-18): fathom stops at chunk
//! extraction + cooked-value decode; the engines have no
//! cooked importer. This rung is the bridge, and it emits
//! SPEC, never engine-internal state: canonical JSON clip
//! documents in the format torogao-format owns (FORMATS.md
//! of record), frozen by SHA-256 over their canonical
//! bytes, plus a converter manifest that censuses every
//! export it did not convert, with the reason. Nothing is
//! dropped silently; nothing is guessed.
//!
//! Inputs are fathom's landed decode forms only: the
//! header-level rows of the `ue_cooked` walk (class names
//! via the global container's ScriptObjects, serial spans,
//! FRichCurve keys) joined on (package, export index) with
//! the property-level rows of the `uasset` schema decode
//! (the ZenWalker DecodedStream grammar), cross-checked by
//! export name — a name disagreement refuses that export,
//! never a silent misjoin. Property-level conversion needs
//! the class schema (.usmap): without one, the CurveFloat
//! leg (whose layout is fixed by the engine and closes
//! exactly) still converts and the MovieScene legs are
//! recorded as schema-blocked, exactly as the cooked-values
//! rung records its own `property_schema` unknown.
//!
//! Conversion rules (stated here so the D-1563 parity rung
//! can falsify them):
//! - A sequence clip's rate is its MovieScene's
//!   TickResolution; keys are FFrameNumber integers at that
//!   resolution, so MovieScene conversion is lossless.
//!   When the MovieScene carries no TickResolution of its
//!   own (the UMG widget animations), the rate falls back
//!   to the channels' native TickResolution — used only
//!   when every channel that carries one agrees, counted
//!   as the `tick_resolution_from_channels` loss, and
//!   refused by name when no source yields a rate or the
//!   channels disagree (landing cure, 2026-12-19).
//!   Channel key times are section-relative in UE: absolute
//!   frame = SectionRange lower bound + key time.
//! - FRichCurve / MovieScene tangents are slopes w.r.t.
//!   seconds; clip tangents are derivatives w.r.t. frames
//!   and are scaled by seconds-per-frame. Weighted tangent
//!   modes keep the slope and are counted as a loss.
//! - Interp mapping (ERichCurveInterpMode): Linear ->
//!   linear, Constant -> step, Cubic -> cubic, Sine ->
//!   linear (loss), None -> step (loss); the RCIM_MAX
//!   sentinel refuses.
//! - Standalone CurveFloat times are float seconds with no
//!   native rate: they are quantised onto a 1000/1 grid
//!   (frame = round(time * 1000)); the run's maximum
//!   quantisation error is measured into the manifest, and
//!   a frame collision after quantisation refuses the
//!   whole curve — no partial silent spec. Keys before
//!   frame 0 are re-origined to the first key (a standalone
//!   curve is not timeline-anchored; shape and relative
//!   timing are preserved) and the shift is recorded per
//!   document in the manifest.
//! - 3D transform sections: the nine per-axis channels
//!   (UE order Translation XYZ, Rotation XYZ, Scale XYZ)
//!   are assembled into joint translation/rotation/scale
//!   channels, each axis sampled at the union of key
//!   frames with its own interp honoured, so assembled
//!   keys are exact at their frames; assembled keys carry
//!   interp linear (step when every contributing segment
//!   is constant) and the section counts a
//!   `trs_axis_resample` loss. Rotator components
//!   (X=Roll, Y=Pitch, Z=Yaw, degrees) convert with
//!   q = qYaw * qPitch * qRoll (axis-quaternion product,
//!   pinned by goldens in this module's tests).
//! - Skeletal-animation, audio and camera-cut tracks
//!   place assets over spans: they become exposure
//!   columns (cells tile the clip range; gaps are exposed
//!   as "(none)"; overlaps refuse the column). Asset
//!   names resolve through the package index (same-package
//!   export, or a ScriptObjects-resolved import); an
//!   unresolvable ref renders "(unresolved)" and counts a
//!   loss. Camera cuts name the camera binding, resolved
//!   by ObjectGuid against the MovieScene's bindings
//!   (the schema decode's emitted names for the binding
//!   walk are `ObjectBindings` / `BindingName` /
//!   `ObjectGuid`; the legacy `Bindings` / `Name` /
//!   `BindingID` spellings are still read as fallbacks).
//! - Payloads that are native-serialised binary (meshes,
//!   AnimSequence data, textures, sounds, morph targets,
//!   blueprint bytecode) are not property streams. The
//!   converter-surfaces rung (2026-12-19) attempts every
//!   such export through the header-class schema decode
//!   below and emits a per-export evidence document
//!   (`fathom-cooked-evidence/1`: decoded properties when
//!   the schema decode closes, plus the native tail's size
//!   and SHA-256) under `surfaces/` in the output tree,
//!   with a per-surface census in the manifest (attempted /
//!   decoded / evidence / estate-converted / refused, every
//!   refusal named). Estate conversion of a surface happens
//!   only where an estate format of record exists and the
//!   native tail decodes: on this corpus every surface's
//!   estate conversion is refused by name (see the surface
//!   table in this module: no mesh/image/audio format of
//!   record exists in torogao-format, the AnimSequence tail
//!   is compression-codec data with no estate decoder, the
//!   SoundWave audio bulk lives in separate IoStore bulk
//!   chunks no landed rung joins, and the SkeletalMesh
//!   property stream itself refuses on native-struct slots
//!   inside the stream — the Zen-walker native-struct gap).
//!   Blueprint Function exports carry no `.usmap` struct
//!   at all, so their evidence is byte-level by design:
//!   identity, serial size, SHA-256, and an end-of-script
//!   marker census — evidence for the D-1563 spec rung,
//!   never a decompiler claim.
//!
//! Schema-decode class sourcing (converter-surfaces rung):
//! the schema decode of a package sources every export's
//! class from the header rows (the `ue_cooked` walk's
//! ScriptObjects resolution), never from the shared-core
//! payload census, whose class string for container
//! packages is an unresolved `script_import:` hash token.
//! Measured on the ikisaw corpus before this change, that
//! token left every StaticMesh / SkeletalMesh / Texture2D /
//! SoundWave / AnimSequence / MorphTarget export
//! class-unresolved (only 23 of 1,171 Texture2D exports
//! decoded, via export-name prefix matching); with header
//! sourcing the same exports decode at the rates the
//! `extract_unreal_cooked_values` rung (which always sourced
//! from the header walk) achieves. The MovieScene leg's
//! decoded entries now come from this same decode; its
//! refusals are unchanged in kind (the walker refuses on
//! native-struct slots inside unversioned streams).

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::{Value, json};
use sha2::Digest;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding};
use fathom_core::limits::GAME_EXTRACT_BYTES_MAX;
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};

use crate::iostore::{
    ChunkOutcome, container_encrypted, extract_one_chunk, hex_lower, load_subject, parse_toc,
    read_toc_bytes, write_atomic,
};
use crate::uasset::{LoadedSchema, ZenDecodedExport, load_schema};
use crate::usmap::ZenWalker;
use crate::ue_cooked::{
    CHUNK_TYPE_EXPORT_BUNDLE_DATA, ScriptObjects, ZenPackage, display_name, export_json,
    load_script_objects, parse_zen_package,
};

type Result<T> = std::result::Result<T, FathomError>;

/// The freeze block's compiler stamp.
const COMPILER: &str = "fathom convert_unreal_cooked_spec";
/// The freeze block's band stamp.
const BAND: &str = "converted-evidence";
/// Op-log session stamp for converted documents.
const SESSION: &str = "fathom-cooked-convert-20261218";
/// Standalone-curve quantisation rate (frames per second).
const CURVE_RATE_NUM: i64 = 1000;

// ---------------------------------------------------------------------
// Canonical JSON — an exact port of torogao-format's
// D-writer (`jsonfmt::to_d_json`): alphabetical keys,
// compact separators, `/` escaped, floats in C `%.18g`
// form with the `.0` rule. The freeze hash is only as
// good as this port; the landing gate re-derives every
// hash with torogao-format's own checker.
// ---------------------------------------------------------------------

/// Serialise a value in the estate canonical byte form.
pub(crate) fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_value(value, &mut out);
    out
}

fn write_value(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => {
            if let Some(v) = number.as_i64() {
                out.push_str(&v.to_string());
            } else if let Some(v) = number.as_u64() {
                out.push_str(&v.to_string());
            } else if let Some(v) = number.as_f64() {
                out.push_str(&fmt_f64(v));
            } else {
                out.push_str("null");
            }
        }
        Value::String(text) => write_string(text, out),
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            out.push('{');
            for (index, &(key, item)) in entries.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_value(item, out);
            }
            out.push('}');
        }
    }
}

fn write_string(text: &str, out: &mut String) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '/' => out.push_str("\\/"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", ch as u32));
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
}

/// Format an f64 exactly as the reference writer does:
/// C `printf("%.18g")`, then `.0` appended when the result
/// has no `.` and no exponent marker.
fn fmt_f64(value: f64) -> String {
    if value.is_nan() {
        return "nan".to_string();
    }
    if value.is_infinite() {
        return if value < 0.0 {
            "-inf".to_string()
        } else {
            "inf".to_string()
        };
    }
    if value == 0.0 {
        return if value.is_sign_negative() {
            "-0.0".to_string()
        } else {
            "0.0".to_string()
        };
    }
    let scientific = format!("{:.17e}", value.abs());
    let (mantissa, exponent_text) = scientific
        .split_once('e')
        .expect("exponential format always carries an exponent");
    let exponent: i32 = exponent_text
        .parse()
        .expect("exponential exponent is an integer");
    let mut digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    while digits.len() > 1 && digits.ends_with('0') {
        digits.pop();
    }
    let mut body = String::new();
    if (-4..18).contains(&exponent) {
        if exponent >= 0 {
            let int_len = (exponent + 1) as usize;
            if digits.len() > int_len {
                body.push_str(&digits[..int_len]);
                body.push('.');
                body.push_str(&digits[int_len..]);
            } else {
                body.push_str(&digits);
                for _ in digits.len()..int_len {
                    body.push('0');
                }
            }
        } else {
            body.push_str("0.");
            for _ in 0..(-exponent - 1) {
                body.push('0');
            }
            body.push_str(&digits);
        }
    } else {
        body.push_str(&digits[..1]);
        if digits.len() > 1 {
            body.push('.');
            body.push_str(&digits[1..]);
        }
        body.push('e');
        body.push(if exponent < 0 { '-' } else { '+' });
        let magnitude = exponent.unsigned_abs();
        if magnitude < 10 {
            body.push('0');
        }
        body.push_str(&magnitude.to_string());
    }
    if !body.contains('.') && !body.contains('e') {
        body.push_str(".0");
    }
    if value < 0.0 {
        format!("-{body}")
    } else {
        body
    }
}

/// Lowercase hex SHA-256 of a byte string.
fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&sha2::Sha256::digest(bytes))
}

/// The canonical bytes of a clip document: the canonical
/// writer over the document with its freeze block removed.
fn canonical_bytes(doc: &Value) -> String {
    let mut stripped = doc.clone();
    if let Some(object) = stripped.as_object_mut() {
        object.remove("freeze");
    }
    canonical_json(&stripped)
}

/// The freeze hash of a document.
fn freeze_hash(doc: &Value) -> String {
    sha256_hex(canonical_bytes(doc).as_bytes())
}

/// Freeze a thawed clip document, replicating
/// torogao-format's `freeze_document` for shader-less
/// documents: rotation keys are normalised to unit norm
/// (a change beyond 1e-9 is recorded in the op log), then
/// the freeze block is inserted. The caller has already
/// held the document to the format's construction rules;
/// the estate checker re-validates the frozen form.
pub(crate) fn freeze_clip(doc: &Value) -> std::result::Result<Value, String> {
    let root = doc
        .as_object()
        .ok_or_else(|| "the document root is not an object".to_string())?;
    if root.contains_key("freeze") {
        return Err("the document already carries a freeze block".to_string());
    }
    let mut frozen = doc.clone();
    let (changed, worst) = normalise_rotation_keys(&mut frozen);
    if changed > 0 {
        append_op(
            &mut frozen,
            &format!(
                "freeze renormalised {changed} rotation keys to unit norm (worst dev {worst})"
            ),
        );
    }
    let hash = freeze_hash(&frozen);
    frozen
        .as_object_mut()
        .expect("validated as an object")
        .insert(
            "freeze".to_string(),
            json!({"band": BAND, "compiler": COMPILER, "sha256": hash}),
        );
    Ok(frozen)
}

/// Scale every rotation key value to unit norm, in place.
/// Returns the number of keys changed and the worst
/// deviation seen (mirrors the reference freeze).
fn normalise_rotation_keys(doc: &mut Value) -> (usize, f64) {
    let mut changed = 0usize;
    let mut worst = 0.0f64;
    let Some(channels) = doc.get_mut("channels").and_then(Value::as_array_mut) else {
        return (changed, worst);
    };
    for channel in channels.iter_mut() {
        let is_rotation = channel
            .get("target")
            .and_then(|target| target.get("property"))
            .and_then(Value::as_str)
            == Some("rotation");
        if !is_rotation {
            continue;
        }
        let Some(keys) = channel.get_mut("keys").and_then(Value::as_array_mut) else {
            continue;
        };
        for key in keys.iter_mut() {
            let Some(value) = key.get_mut("value").and_then(Value::as_array_mut) else {
                continue;
            };
            if value.len() != 4 {
                continue;
            }
            let mut comps = [0.0f64; 4];
            let mut ok = true;
            for (slot, component) in value.iter().enumerate() {
                match component.as_f64() {
                    Some(v) if v.is_finite() => comps[slot] = v,
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            if !ok {
                continue;
            }
            let norm = (comps[0] * comps[0]
                + comps[1] * comps[1]
                + comps[2] * comps[2]
                + comps[3] * comps[3])
                .sqrt();
            if norm == 0.0 {
                continue;
            }
            let deviation = (norm - 1.0).abs();
            if deviation > worst {
                worst = deviation;
            }
            if deviation > 1e-9 {
                for (slot, component) in value.iter_mut().enumerate() {
                    *component = json!(comps[slot] / norm);
                }
                changed += 1;
            }
        }
    }
    (changed, worst)
}

/// Append one op-log entry to a clip document.
fn append_op(doc: &mut Value, op: &str) {
    let Some(root) = doc.as_object_mut() else {
        return;
    };
    let log = root
        .entry("op_log".to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Some(entries) = log.as_array_mut() {
        let seq = entries.len();
        entries.push(json!({
            "actor": "agent",
            "op": op,
            "seq": seq,
            "session": SESSION,
        }));
    }
}

// ---------------------------------------------------------------------
// Loss accounting: every approximation the conversion
// makes is counted under a stable kind string and lands
// in the manifest. A conversion with no losses has an
// empty table; nothing is absorbed silently.
// ---------------------------------------------------------------------

/// Named, counted conversion losses for one run.
#[derive(Default)]
struct Losses {
    counts: BTreeMap<String, u64>,
}

impl Losses {
    fn add(&mut self, kind: &str, n: u64) {
        *self.counts.entry(kind.to_string()).or_insert(0) += n;
    }
    fn note(&mut self, kind: &str) {
        self.add(kind, 1);
    }
}

// ---------------------------------------------------------------------
// DecodedStream navigation. Property rows are
// [{name, value} | {name, value: null, zero: true}];
// generic structs are {"struct": name, "properties":
// [rows]}; a handful of engine structs (Vector, Rotator,
// Quat, Guid, ...) decode to bare values instead.
// ---------------------------------------------------------------------

/// The property rows of a decoded value: a bare row array,
/// or a generic struct's `properties`.
fn rows_of(value: &Value) -> Option<&Vec<Value>> {
    match value {
        Value::Array(rows) => Some(rows),
        Value::Object(map) => map.get("properties").and_then(Value::as_array),
        _ => None,
    }
}

/// One property's value by name. A zero row (the walker
/// marks default-constructed slots `"zero": true` with a
/// null value) reads as absent: the default is the value
/// the converter would have to invent, so the property is
/// treated as not carried.
fn prop<'a>(rows: &'a [Value], name: &str) -> Option<&'a Value> {
    for row in rows {
        if row.get("name").and_then(Value::as_str) == Some(name) {
            if row.get("zero").and_then(Value::as_bool) == Some(true) {
                return None;
            }
            return row.get("value");
        }
    }
    None
}

/// A finite f64 from a JSON number.
fn num(value: &Value) -> Option<f64> {
    value.as_f64().filter(|v| v.is_finite())
}

/// An i64 from a JSON integer (or an integral float).
fn int(value: &Value) -> Option<i64> {
    if let Some(v) = value.as_i64() {
        return Some(v);
    }
    if let Some(v) = value.as_u64() {
        return i64::try_from(v).ok();
    }
    value.as_f64().and_then(|v| {
        if v.is_finite() && v.fract() == 0.0 && v.abs() <= 9.007_199_254_740_992e15 {
            Some(v as i64)
        } else {
            None
        }
    })
}

/// An FFrameNumber: a bare integer, or a struct carrying
/// an integer `Value` property.
fn frame_number(value: &Value) -> Option<i64> {
    if let Some(v) = int(value) {
        return Some(v);
    }
    let rows = rows_of(value)?;
    int(prop(rows, "Value")?)
}

/// An FFrameRate: a struct with integer `Numerator` and
/// `Denominator` properties, both positive. An unversioned
/// stream omits properties at their struct default, and
/// FFrameRate's default denominator is 1 (the engine's
/// default-constructed rate is 0/1), so a carried numerator
/// with no denominator row reads as that numerator over 1;
/// a missing numerator is not a rate at all.
fn frame_rate(value: &Value) -> Option<(i64, i64)> {
    let rows = rows_of(value)?;
    let num = int(prop(rows, "Numerator")?)?;
    let den = prop(rows, "Denominator").and_then(int).unwrap_or(1);
    if num > 0 && den > 0 {
        Some((num, den))
    } else {
        None
    }
}

/// The first present property among `names`, in order.
/// The schema decode and the converter's original tranche
/// name some fields differently (the MovieScene binding
/// walk is the measured case: the decode emits
/// `ObjectBindings` / `BindingName` / `ObjectGuid` where
/// the walk first read `Bindings` / `Name` / `BindingID`);
/// callers list the emitted name first, the legacy name
/// second, and both shapes convert identically.
fn prop_any<'a>(rows: &'a [Value], names: &[&str]) -> Option<&'a Value> {
    names.iter().find_map(|name| prop(rows, name))
}

/// A canonical key for a decoded Guid-shaped value: a
/// bare hex string (the walker's native Guid form), a
/// struct wrapping one under a `Guid` / `ObjectGuid`
/// property (the ObjectBindingID shape), or an A/B/C/D
/// row set. Anything else is no key — never a guess.
fn guid_key(value: &Value) -> Option<String> {
    if let Some(text) = value.as_str() {
        return Some(text.to_lowercase());
    }
    let rows = rows_of(value)?;
    if let (Some(a), Some(b), Some(c), Some(d)) = (
        prop(rows, "A").and_then(int),
        prop(rows, "B").and_then(int),
        prop(rows, "C").and_then(int),
        prop(rows, "D").and_then(int),
    ) {
        return Some(format!(
            "{:08x}{:08x}{:08x}{:08x}",
            a as u32, b as u32, c as u32, d as u32
        ));
    }
    for nested in ["Guid", "ObjectGuid", "BindingID"] {
        if let Some(key) = prop(rows, nested).and_then(guid_key) {
            return Some(key);
        }
    }
    None
}

/// The channel-rate fallback for a MovieScene that
/// carries no decodable TickResolution of its own: scan
/// the sequence's own sections' channels (the native
/// channel frame carries TickResolution per channel —
/// measured (60000, 1) on the ikisaw widget animations)
/// and return the rate only when every channel that
/// carries one agrees. Conflicting channel rates refuse
/// by name; no channel rate at all returns None and the
/// caller refuses as before. Provenance is the caller's
/// `tick_resolution_from_channels` loss note.
fn channel_fallback_rate(
    ctx: &PkgCtx<'_>,
    ms_rows: &[Value],
) -> std::result::Result<Option<(i64, i64)>, String> {
    let decoded = ctx
        .decoded
        .ok_or("sequence assembly requires decoded exports")?;
    let mut found: Option<(i64, i64)> = None;
    let bindings = prop_any(ms_rows, &["ObjectBindings", "Bindings"])
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for binding_value in &bindings {
        let Some(brows) = rows_of(binding_value) else {
            continue;
        };
        let tracks = prop(brows, "Tracks")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for track_ref in &tracks {
            let Some(track_index) = track_ref
                .get("package_index")
                .and_then(int)
                .filter(|n| *n > 0)
                .map(|n| (n - 1) as usize)
            else {
                continue;
            };
            let Some(track_entry) = decoded.get(track_index) else {
                continue;
            };
            let Some(track_props) = track_entry.properties.as_ref() else {
                continue;
            };
            let Some(trows) = rows_of(track_props) else {
                continue;
            };
            let sections = prop(trows, "Sections")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            for section_ref in &sections {
                let Some(section_index) = section_ref
                    .get("package_index")
                    .and_then(int)
                    .filter(|n| *n > 0)
                    .map(|n| (n - 1) as usize)
                else {
                    continue;
                };
                let Some(section_entry) = decoded.get(section_index) else {
                    continue;
                };
                let Some(sprops) = section_entry.properties.as_ref() else {
                    continue;
                };
                let Some(srows) = rows_of(sprops) else {
                    continue;
                };
                for (_, channel_value) in find_channels(srows) {
                    let Some(crows) = rows_of(channel_value) else {
                        continue;
                    };
                    let Some(rate) = prop(crows, "TickResolution").and_then(frame_rate)
                    else {
                        continue;
                    };
                    match found {
                        None => found = Some(rate),
                        Some(existing) if existing == rate => {}
                        Some(existing) => {
                            return Err(format!(
                                "MovieScene channels disagree on TickResolution: {}/{} vs {}/{}; refusing rather than choosing a rate",
                                existing.0, existing.1, rate.0, rate.1
                            ));
                        }
                    }
                }
            }
        }
    }
    Ok(found)
}

/// One range bound: Ok(Some(frame)) for a finite bound
/// (exclusivity folded in), Ok(None) for an open bound.
fn bound_frame(value: &Value, lower: bool) -> std::result::Result<Option<i64>, String> {
    let rows = rows_of(value)
        .ok_or_else(|| "range bound is not a struct".to_string())?;
    let kind = prop(rows, "Type")
        .and_then(Value::as_str)
        .map(|text| text.rsplit("::").next().unwrap_or(text).to_string())
        .unwrap_or_else(|| "Inclusive".to_string());
    match kind.as_str() {
        "Open" => Ok(None),
        "Inclusive" | "Exclusive" => {
            let raw = prop(rows, "Value")
                .and_then(frame_number)
                .ok_or_else(|| "range bound carries no frame value".to_string())?;
            let adjusted = if kind == "Exclusive" {
                if lower { raw + 1 } else { raw - 1 }
            } else {
                raw
            };
            Ok(Some(adjusted))
        }
        other => Err(format!("range bound type {other:?} is not recognised")),
    }
}

/// A TRange of frame numbers -> the inclusive
/// [start, end] span. An open bound refuses by name.
fn range_frames(value: &Value) -> std::result::Result<(i64, i64), String> {
    let rows = rows_of(value).ok_or_else(|| "range is not a struct".to_string())?;
    let lower = prop(rows, "LowerBound").ok_or("range has no LowerBound")?;
    let upper = prop(rows, "UpperBound").ok_or("range has no UpperBound")?;
    let start = bound_frame(lower, true)?
        .ok_or_else(|| "range lower bound is open".to_string())?;
    let end = bound_frame(upper, false)?
        .ok_or_else(|| "range upper bound is open".to_string())?;
    if end < start {
        return Err(format!("range is empty after folding bounds: [{start}, {end}]"));
    }
    Ok((start, end))
}

// ---------------------------------------------------------------------
// Interp mapping. ERichCurveInterpMode, by enum member
// name (schema-decoded values) or by the cooked byte
// (CurveFloat keys). Sine and None have no clip mode:
// they map with a named loss.
// ---------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Interp {
    Step,
    Linear,
    Cubic,
}

impl Interp {
    fn as_str(self) -> &'static str {
        match self {
            Interp::Step => "step",
            Interp::Linear => "linear",
            Interp::Cubic => "cubic",
        }
    }
}

/// Map an interp mode from its numeric value (the UE
/// enum order: Linear 0, Constant 1, Cubic 2, Sine 3,
/// None 4; 5 is the RCIM_MAX sentinel and refuses).
fn interp_from_number(n: i64, losses: &mut Losses) -> std::result::Result<Interp, String> {
    match n {
        0 => Ok(Interp::Linear),
        1 => Ok(Interp::Step),
        2 => Ok(Interp::Cubic),
        3 => {
            losses.note("sine_interp_approximated");
            Ok(Interp::Linear)
        }
        4 => {
            losses.note("none_interp_as_step");
            Ok(Interp::Step)
        }
        other => Err(format!("interp mode {other} is not a rich-curve mode")),
    }
}

/// Map an interp mode from a decoded enum value: either
/// a number, or a rendered "Enum::Member" string.
fn interp_from_value(value: &Value, losses: &mut Losses) -> std::result::Result<Interp, String> {
    if let Some(n) = int(value) {
        return interp_from_number(n, losses);
    }
    let text = value
        .as_str()
        .ok_or_else(|| "interp mode is neither a number nor an enum string".to_string())?;
    let member = text.rsplit("::").next().unwrap_or(text);
    match member {
        "Linear" | "RCIM_Linear" => Ok(Interp::Linear),
        "Constant" | "RCIM_Constant" => Ok(Interp::Step),
        "Cubic" | "RCIM_Cubic" => Ok(Interp::Cubic),
        "Sine" | "RCIM_Sine" => {
            losses.note("sine_interp_approximated");
            Ok(Interp::Linear)
        }
        "None" | "RCIM_None" => {
            losses.note("none_interp_as_step");
            Ok(Interp::Step)
        }
        other => {
            // A rendered "Enum::123" fallback: the member is
            // the raw numeric value.
            if let Ok(n) = other.parse::<i64>() {
                interp_from_number(n, losses)
            } else {
                Err(format!("interp mode {text:?} is not recognised"))
            }
        }
    }
}

/// Whether a decoded enum value names a weighted tangent
/// mode (anything but WeightedNone / 0).
fn tangent_weighted(value: Option<&Value>) -> bool {
    match value {
        None => false,
        Some(v) => {
            if let Some(n) = int(v) {
                return n != 0;
            }
            match v.as_str() {
                Some(text) => {
                    let member = text.rsplit("::").next().unwrap_or(text);
                    !matches!(member, "WeightedNone" | "RCTWM_WeightedNone" | "0")
                }
                None => false,
            }
        }
    }
}

// ---------------------------------------------------------------------
// The float-channel model: keys at integer frames with
// clip interp modes and per-frame tangents. Sampling
// honours each segment's own mode (step / linear /
// Hermite), exactly as the clip evaluator does.
// ---------------------------------------------------------------------

#[derive(Clone, Debug)]
struct KeyF {
    frame: i64,
    value: f64,
    interp: Interp,
    in_tan: Option<f64>,
    out_tan: Option<f64>,
}

#[derive(Clone, Debug)]
struct ChanF {
    keys: Vec<KeyF>,
}

impl ChanF {
    /// Enforce the channel invariant: strictly increasing
    /// frames, finite values, and the final key's interp
    /// forced to step (it opens no segment), with tangent
    /// presence matching the segment modes.
    fn finish(mut self) -> std::result::Result<Self, String> {
        if self.keys.is_empty() {
            return Err("channel carries no keys".to_string());
        }
        for pair in self.keys.windows(2) {
            if pair[1].frame <= pair[0].frame {
                return Err(format!(
                    "channel key frames are not strictly increasing ({} then {})",
                    pair[0].frame, pair[1].frame
                ));
            }
        }
        for key in self.keys.iter_mut() {
            if !key.value.is_finite() {
                return Err("channel key value is not finite".to_string());
            }
        }
        let last = self.keys.len() - 1;
        for index in 0..=last {
            let opens_cubic = index < last && self.keys[index].interp == Interp::Cubic;
            let prev_cubic = index > 0 && self.keys[index - 1].interp == Interp::Cubic;
            if !opens_cubic {
                self.keys[index].out_tan = None;
            }
            if !prev_cubic {
                self.keys[index].in_tan = None;
            }
            if opens_cubic && self.keys[index].out_tan.is_none() {
                self.keys[index].out_tan = Some(0.0);
            }
            if prev_cubic && self.keys[index].in_tan.is_none() {
                self.keys[index].in_tan = Some(0.0);
            }
        }
        self.keys[last].interp = Interp::Step;
        self.keys[last].out_tan = None;
        Ok(self)
    }

    /// Sample the channel at one frame: end values hold
    /// outside the keyed span; each segment evaluates by
    /// its opening key's mode.
    fn sample(&self, frame: i64) -> f64 {
        let keys = &self.keys;
        if frame <= keys[0].frame {
            return keys[0].value;
        }
        let last = keys.len() - 1;
        if frame >= keys[last].frame {
            return keys[last].value;
        }
        let mut lo = 0usize;
        while lo < last && keys[lo + 1].frame <= frame {
            lo += 1;
        }
        let a = &keys[lo];
        let b = &keys[lo + 1];
        match a.interp {
            Interp::Step => a.value,
            Interp::Linear => {
                let span = (b.frame - a.frame) as f64;
                let t = (frame - a.frame) as f64 / span;
                a.value + (b.value - a.value) * t
            }
            Interp::Cubic => {
                let span = (b.frame - a.frame) as f64;
                let t = (frame - a.frame) as f64 / span;
                let t2 = t * t;
                let t3 = t2 * t;
                let m0 = a.out_tan.unwrap_or(0.0) * span;
                let m1 = b.in_tan.unwrap_or(0.0) * span;
                (2.0 * t3 - 3.0 * t2 + 1.0) * a.value
                    + (t3 - 2.0 * t2 + t) * m0
                    + (-2.0 * t3 + 3.0 * t2) * b.value
                    + (t3 - t2) * m1
            }
        }
    }

    /// The clip JSON form of this channel's keys.
    fn keys_json(&self) -> Value {
        let mut out = Vec::with_capacity(self.keys.len());
        for key in &self.keys {
            let mut row = json!({
                "frame": key.frame,
                "interp": key.interp.as_str(),
                "key_type": "keyframe",
                "value": key.value,
            });
            if let Some(tan) = key.in_tan {
                row["in_tangent"] = json!(tan);
            }
            if let Some(tan) = key.out_tan {
                row["out_tangent"] = json!(tan);
            }
            out.push(row);
        }
        Value::Array(out)
    }
}

// ---------------------------------------------------------------------
// CurveFloat conversion (schema-free leg). Keys carry
// float-second times; they are quantised onto the
// CURVE_RATE_NUM grid. The whole curve refuses on any
// key that cannot convert — no partial silent spec.
// ---------------------------------------------------------------------

/// Convert one CurveFloat export's decoded keys (the
/// `curve_keys` rows of the header walk) into a thawed
/// clip document. Returns the document and the maximum
/// quantisation error in seconds.
fn convert_curve(
    package: &str,
    export_name: &str,
    curve_keys: &[Value],
    losses: &mut Losses,
) -> std::result::Result<(Value, f64, f64), String> {
    if curve_keys.is_empty() {
        return Err("curve export carries no keys".to_string());
    }
    if export_name.len() > 128 {
        return Err("curve export name exceeds the format's 128-byte bound".to_string());
    }
    let mut keys: Vec<KeyF> = Vec::with_capacity(curve_keys.len());
    let mut max_error = 0.0f64;
    for row in curve_keys {
        let time = num(row.get("time").ok_or("curve key has no time")?)
            .ok_or("curve key time is not a finite number")?;
        let value = num(row.get("value").ok_or("curve key has no value")?)
            .ok_or("curve key value is not a finite number")?;
        let frame_f = time * CURVE_RATE_NUM as f64;
        if !frame_f.is_finite() || frame_f.abs() > 9.007_199_254_740_992e15 {
            return Err(format!("curve key time {time} overflows the frame grid"));
        }
        let frame = frame_f.round() as i64;
        let error = (time - frame as f64 / CURVE_RATE_NUM as f64).abs();
        if error > max_error {
            max_error = error;
        }
        let interp_raw = int(row.get("interp").ok_or("curve key has no interp mode")?)
            .ok_or("curve key interp mode is not an integer")?;
        let interp = interp_from_number(interp_raw, losses)?;
        let seconds_per_frame = 1.0 / CURVE_RATE_NUM as f64;
        let arrive = num(row.get("arrive_tangent").ok_or("curve key has no arrive tangent")?)
            .ok_or("curve key arrive tangent is not finite")?
            * seconds_per_frame;
        let leave = num(row.get("leave_tangent").ok_or("curve key has no leave tangent")?)
            .ok_or("curve key leave tangent is not finite")?
            * seconds_per_frame;
        let weighted = row
            .get("weight")
            .and_then(int)
            .is_some_and(|w| w != 0);
        if weighted {
            losses.note("weighted_tangent_slope_only");
        }
        keys.push(KeyF {
            frame,
            value,
            interp,
            in_tan: Some(arrive),
            out_tan: Some(leave),
        });
    }
    // A standalone curve is not timeline-anchored: keys
    // before frame 0 (UE permits negative key times) are
    // re-origined to the first key, preserving the shape
    // and relative timing exactly. The shift is returned
    // so the manifest records it per document.
    let first_frame = keys.first().map(|key| key.frame).unwrap_or(0);
    let shift_seconds = if first_frame < 0 {
        let shift = -first_frame;
        for key in keys.iter_mut() {
            key.frame += shift;
        }
        losses.note("time_shifted_negative_origin");
        shift as f64 / CURVE_RATE_NUM as f64
    } else {
        0.0
    };
    let channel = ChanF { keys }.finish().map_err(|reason| {
        format!("curve {package}/{export_name}: {reason}")
    })?;
    if max_error > 0.0 {
        losses.add("time_quantized_ms_grid", 1);
    }
    let rig = sha256_hex(
        canonical_json(&json!({
            "class": "CurveFloat",
            "export": export_name,
            "package": package,
        }))
        .as_bytes(),
    );
    let start = channel.keys.first().map(|k| k.frame).unwrap_or(0);
    let end = channel.keys.last().map(|k| k.frame).unwrap_or(0);
    let mut doc = json!({
        "channels": [{
            "keys": channel.keys_json(),
            "target": {"kind": "parameter", "name": export_name, "property": "value"},
        }],
        "format": "torogao-motion-clip/2",
        "loop": Value::Null,
        "name": export_name,
        "range": {"end": end, "start": start},
        "rate": {"den": 1, "num": CURVE_RATE_NUM},
        "rig": rig,
    });
    append_op(
        &mut doc,
        "converted from an Unreal cooked CurveFloat by fathom convert_unreal_cooked_spec",
    );
    Ok((doc, max_error, shift_seconds))
}

// ---------------------------------------------------------------------
// MovieScene conversion (schema leg). One package's
// decoded exports are traversed positionally: bindings
// name tracks by package index, tracks name sections the
// same way — the same indexing the export map carries.
// ---------------------------------------------------------------------

/// Everything the sequence assembler needs about one
/// package: its header rows (class names, curve keys),
/// its schema-decoded exports when a schema was supplied,
/// and the container's script objects for import refs.
struct PkgCtx<'a> {
    name: &'a str,
    package: &'a ZenPackage,
    header_rows: &'a [Value],
    decoded: Option<&'a [crate::uasset::ZenDecodedExport]>,
    script_objects: Option<&'a ScriptObjects>,
}

impl PkgCtx<'_> {
    /// The export name at a positional index.
    fn name_at(&self, index: usize) -> Option<&str> {
        self.header_rows
            .get(index)?
            .get("name")
            .and_then(Value::as_str)
    }

    /// The class name at a positional index, from the
    /// header rows: the header walk resolves class names
    /// the Zen summary parser leaves as `script_import:`
    /// hash tokens, so ALL class dispatch sources from
    /// here, never from a decoded entry's class string.
    fn class_at(&self, index: usize) -> Option<&str> {
        self.header_rows
            .get(index)?
            .get("class_name")
            .and_then(Value::as_str)
    }

    /// Whether this package carries a MorphTarget export
    /// with exactly this name.
    fn has_morph(&self, name: &str) -> bool {
        self.header_rows.iter().any(|row| {
            row.get("class_name").and_then(Value::as_str) == Some("MorphTarget")
                && row.get("name").and_then(Value::as_str) == Some(name)
        })
    }
}

/// A raw property lookup that ignores the zero flag:
/// channel detection needs to see a channel whose Times
/// array is empty (a zero row) as a channel.
fn raw_prop<'a>(rows: &'a [Value], name: &str) -> Option<&'a Value> {
    for row in rows {
        if row.get("name").and_then(Value::as_str) == Some(name) {
            return row.get("value");
        }
    }
    None
}

/// Whether a decoded value is shaped like a float
/// channel: a struct carrying Times and Values rows.
fn is_channel(value: &Value) -> bool {
    let Some(rows) = rows_of(value) else {
        return false;
    };
    raw_prop(rows, "Times").is_some() && raw_prop(rows, "Values").is_some()
}

/// Find every channel-shaped property in a row set: a
/// direct channel property (label = its name), or an
/// array of channels (label = "Name[i]").
fn find_channels(rows: &[Value]) -> Vec<(String, &Value)> {
    let mut found = Vec::new();
    for row in rows {
        let Some(name) = row.get("name").and_then(Value::as_str) else {
            continue;
        };
        if row.get("zero").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let Some(value) = row.get("value") else {
            continue;
        };
        if is_channel(value) {
            found.push((name.to_string(), value));
        } else if let Some(items) = value.as_array() {
            for (index, item) in items.iter().enumerate() {
                if is_channel(item) {
                    found.push((format!("{name}[{index}]"), item));
                }
            }
        }
    }
    found
}

/// A section's frame span: its SectionRange folded to
/// inclusive frames, or the clip range when the section
/// carries none (counted as a loss).
fn section_range(
    rows: &[Value],
    clip_range: (i64, i64),
    losses: &mut Losses,
) -> std::result::Result<(i64, i64), String> {
    match prop(rows, "SectionRange") {
        Some(value) => match range_frames(value) {
            Ok(span) => Ok(span),
            Err(reason) if reason.contains("bound is open") => {
                // An open section bound is unbounded in UE
                // semantics, not unknown: within the emitted
                // clip the section can only ever cover the
                // clip's own range, so the open side folds to
                // the clip bound (counted as a loss). The
                // sequence's PlaybackRange itself still
                // refuses open bounds by name — only section
                // ranges fold (landing cure, 2026-12-19:
                // measured on ikisaw, 183 sequences refused
                // here once the binding walk reached their
                // sections).
                losses.note("section_range_open_bound_folded");
                range_frames_folding_open(value, clip_range)
            }
            Err(reason) => Err(reason),
        },
        None => {
            losses.note("section_range_defaulted");
            Ok(clip_range)
        }
    }
}

/// A frame range with open bounds folded to `clip_range`:
/// an open lower bound takes the clip start, an open
/// upper bound the clip end; finite bounds fold exactly
/// as `range_frames` folds them.
fn range_frames_folding_open(
    value: &Value,
    clip_range: (i64, i64),
) -> std::result::Result<(i64, i64), String> {
    let rows = rows_of(value).ok_or_else(|| "range is not a struct".to_string())?;
    let lower = prop(rows, "LowerBound").ok_or("range has no LowerBound")?;
    let upper = prop(rows, "UpperBound").ok_or("range has no UpperBound")?;
    let start = bound_frame(lower, true)?.unwrap_or(clip_range.0);
    let end = bound_frame(upper, false)?.unwrap_or(clip_range.1);
    if end < start {
        return Err(format!(
            "range is empty after folding bounds: [{start}, {end}]"
        ));
    }
    Ok((start, end))
}

/// Convert one decoded float channel into the frame
/// model. Key times are section-relative; the section
/// start is added here. Tangents are scaled from
/// per-second slopes to per-frame derivatives. An empty
/// channel with a DefaultValue becomes one step key at
/// the section start; an empty channel without one comes
/// back empty for the caller to count.
fn channel_from_value(
    value: &Value,
    section_start: i64,
    rate_num: i64,
    rate_den: i64,
    losses: &mut Losses,
) -> std::result::Result<ChanF, String> {
    let rows = rows_of(value).ok_or("channel is not a struct")?;
    let times = raw_prop(rows, "Times")
        .and_then(Value::as_array)
        .ok_or("channel carries no Times array")?;
    let values = raw_prop(rows, "Values")
        .and_then(Value::as_array)
        .ok_or("channel carries no Values array")?;
    if times.len() != values.len() {
        return Err(format!(
            "channel Times/Values length mismatch ({} vs {})",
            times.len(),
            values.len()
        ));
    }
    for side in ["PreInfinityExtrap", "PostInfinityExtrap"] {
        if let Some(mode) = prop(rows, side).and_then(Value::as_str) {
            let member = mode.rsplit("::").next().unwrap_or(mode);
            if member != "Constant" && member != "RCCE_Constant" {
                losses.note("infinity_extrap_held");
            }
        }
    }
    if times.is_empty() {
        if let Some(default) = prop(rows, "DefaultValue").and_then(num) {
            return Ok(ChanF {
                keys: vec![KeyF {
                    frame: section_start,
                    value: default,
                    interp: Interp::Step,
                    in_tan: None,
                    out_tan: None,
                }],
            });
        }
        return Ok(ChanF { keys: Vec::new() });
    }
    let seconds_per_frame = rate_den as f64 / rate_num as f64;
    let mut keys = Vec::with_capacity(times.len());
    for (index, (time, value_struct)) in times.iter().zip(values.iter()).enumerate() {
        let relative = frame_number(time)
            .ok_or_else(|| format!("channel key {index} time is not a frame number"))?;
        let vrows = rows_of(value_struct)
            .ok_or_else(|| format!("channel key {index} value is not a struct"))?;
        let value = prop(vrows, "Value")
            .and_then(num)
            .ok_or_else(|| format!("channel key {index} carries no finite Value"))?;
        let interp = match prop(vrows, "InterpMode") {
            Some(mode) => interp_from_value(mode, losses)?,
            None => Interp::Linear,
        };
        let mut arrive = 0.0f64;
        let mut leave = 0.0f64;
        if let Some(tangent) = prop(vrows, "Tangent")
            && let Some(trows) = rows_of(tangent)
        {
            arrive = prop(trows, "ArriveTangent").and_then(num).unwrap_or(0.0);
            leave = prop(trows, "LeaveTangent").and_then(num).unwrap_or(0.0);
            if tangent_weighted(prop(trows, "TangentWeightMode")) {
                losses.note("weighted_tangent_slope_only");
            }
        }
        keys.push(KeyF {
            frame: section_start + relative,
            value,
            interp,
            in_tan: Some(arrive * seconds_per_frame),
            out_tan: Some(leave * seconds_per_frame),
        });
    }
    Ok(ChanF { keys })
}

/// Resolve an object reference ({"package_index": n}) to
/// a display name: a same-package export by position, or
/// an import through the container's script objects.
/// Anything else renders "(unresolved)" and counts a
/// loss — a name is never invented.
fn resolve_ref(value: &Value, ctx: &PkgCtx<'_>, losses: &mut Losses) -> String {
    let unresolved = |losses: &mut Losses| {
        losses.note("unresolved_ref");
        "(unresolved)".to_string()
    };
    let Some(index) = value.get("package_index").and_then(int) else {
        return unresolved(losses);
    };
    if index == 0 {
        return unresolved(losses);
    }
    if index > 0 {
        let position = (index - 1) as usize;
        return match ctx.name_at(position) {
            Some(name) => name.to_string(),
            None => unresolved(losses),
        };
    }
    let slot = (-index - 1) as usize;
    let hash = ctx.package.imports.get(slot).copied();
    match (hash, ctx.script_objects) {
        (Some(hash), Some(objects)) => match objects.resolve(hash) {
            Some(name) => name,
            None => unresolved(losses),
        },
        _ => unresolved(losses),
    }
}

/// UE's identity defaults for the nine transform axes
/// (Translation XYZ, Rotation XYZ, Scale XYZ).
const AXIS_DEFAULTS: [f64; 9] = [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0, 1.0];

/// Map a transform channel label to its axis index:
/// "Translation[0]" / "TranslationX" -> 0..2,
/// "Rotation[i]" -> 3..5 (X=Roll, Y=Pitch, Z=Yaw),
/// "Scale[i]" -> 6..8.
fn axis_index(label: &str) -> Option<usize> {
    let (base, numbered) = match label.find('[') {
        Some(open) => {
            let close = label.rfind(']')?;
            let n: usize = label[open + 1..close].parse().ok()?;
            (&label[..open], Some(n))
        }
        None => (label, None),
    };
    let mut picked: Option<(usize, &str)> = None;
    for (prefix, group) in [("Translation", 0), ("Rotation", 3), ("Scale", 6)] {
        if let Some(rest) = base.strip_prefix(prefix) {
            picked = Some((group, rest));
            break;
        }
    }
    let (group, rest) = picked?;
    let component = match (numbered, rest) {
        (Some(n), "") if n < 3 => n,
        (None, "X") => 0,
        (None, "Y") => 1,
        (None, "Z") => 2,
        _ => return None,
    };
    Some(group + component)
}

/// A unit quaternion for a rotation of `degrees` about
/// one axis, in [x, y, z, w] order.
fn quat_axis(axis: [f64; 3], degrees: f64) -> [f64; 4] {
    let half = degrees.to_radians() * 0.5;
    let (s, c) = half.sin_cos();
    [axis[0] * s, axis[1] * s, axis[2] * s, c]
}

/// Hamilton product a*b: the rotation that applies b
/// first, then a.
fn quat_mul(a: [f64; 4], b: [f64; 4]) -> [f64; 4] {
    [
        a[3] * b[0] + a[0] * b[3] + a[1] * b[2] - a[2] * b[1],
        a[3] * b[1] - a[0] * b[2] + a[1] * b[3] + a[2] * b[0],
        a[3] * b[2] + a[0] * b[1] - a[1] * b[0] + a[2] * b[3],
        a[3] * b[3] - a[0] * b[0] - a[1] * b[1] - a[2] * b[2],
    ]
}

/// An FRotator (Roll about X, Pitch about Y, Yaw about
/// Z, degrees) as a quaternion: q = qYaw * qPitch * qRoll.
fn rotator_quat(roll: f64, pitch: f64, yaw: f64) -> [f64; 4] {
    let qx = quat_axis([1.0, 0.0, 0.0], roll);
    let qy = quat_axis([0.0, 1.0, 0.0], pitch);
    let qz = quat_axis([0.0, 0.0, 1.0], yaw);
    quat_mul(qz, quat_mul(qy, qx))
}

/// The interp of the segment a channel is in at a frame
/// (step past the final key).
fn segment_interp(chan: &ChanF, frame: i64) -> Interp {
    let keys = &chan.keys;
    if keys.is_empty() || frame >= keys[keys.len() - 1].frame {
        return Interp::Step;
    }
    let mut lo = 0usize;
    while lo + 1 < keys.len() && keys[lo + 1].frame <= frame {
        lo += 1;
    }
    keys[lo].interp
}

/// One assembled TRS channel's keys: (frame, value, interp).
type VecKeys = Vec<(i64, Value, Interp)>;

/// The channels of a 3D transform section, with axis
/// labels. The schema decode emits the nine channels as
/// repeated same-name rows — three `Translation`, three
/// `Rotation`, three `Scale`, in axis order (measured on
/// the ikisaw corpus) — so a repeated direct channel
/// takes its occurrence index as its axis (`Translation[1]`
/// = Y). Array-carried channels keep their element index,
/// and a label that already resolves (a `TranslationX`
/// spelling) is kept as-is.
fn trs_channels(rows: &[Value]) -> Vec<(String, &Value)> {
    let mut found = Vec::new();
    let mut occurrences: BTreeMap<String, usize> = BTreeMap::new();
    for row in rows {
        let Some(name) = row.get("name").and_then(Value::as_str) else {
            continue;
        };
        if row.get("zero").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let Some(value) = row.get("value") else {
            continue;
        };
        if is_channel(value) {
            let occurrence = {
                let slot = occurrences.entry(name.to_string()).or_insert(0);
                let occurrence = *slot;
                *slot += 1;
                occurrence
            };
            if axis_index(name).is_some() {
                found.push((name.to_string(), value));
            } else {
                found.push((format!("{name}[{occurrence}]"), value));
            }
        } else if let Some(items) = value.as_array() {
            for (index, item) in items.iter().enumerate() {
                if is_channel(item) {
                    found.push((format!("{name}[{index}]"), item));
                }
            }
        }
    }
    found
}

/// Assemble one 3D transform section's nine axis channels
/// into translation / rotation / scale key lists of
/// (frame, value, interp), sampled at the union of the
/// axes' key frames inside the clip range.
fn trs_section(
    section_rows: &[Value],
    section_start: i64,
    rate: (i64, i64),
    clip_range: (i64, i64),
    losses: &mut Losses,
) -> std::result::Result<[VecKeys; 3], String> {
    let mut axes: [Option<ChanF>; 9] = Default::default();
    for (label, value) in trs_channels(section_rows) {
        let axis = axis_index(&label)
            .ok_or_else(|| format!("transform channel {label:?} resolves to no axis"))?;
        if axes[axis].is_some() {
            return Err(format!("transform channel axis {axis} is carried twice"));
        }
        let mut chan = channel_from_value(value, section_start, rate.0, rate.1, losses)?;
        if chan.keys.is_empty() {
            chan = ChanF {
                keys: vec![KeyF {
                    frame: section_start,
                    value: AXIS_DEFAULTS[axis],
                    interp: Interp::Step,
                    in_tan: None,
                    out_tan: None,
                }],
            };
        }
        axes[axis] = Some(chan);
    }
    let resolved = axes.iter().filter(|axis| axis.is_some()).count();
    if resolved != 9 {
        return Err(format!(
            "transform section resolves {resolved} of 9 axes"
        ));
    }
    let axes: [ChanF; 9] = axes.map(|axis| axis.expect("all nine axes resolved"));
    let mut union: Vec<i64> = Vec::new();
    for chan in &axes {
        for key in &chan.keys {
            if key.frame >= clip_range.0 && key.frame <= clip_range.1 {
                union.push(key.frame);
            }
        }
    }
    union.sort_unstable();
    union.dedup();
    if union.is_empty() {
        losses.note("section_outside_range");
        return Ok(Default::default());
    }
    losses.note("trs_axis_resample");
    let mut out: [VecKeys; 3] = Default::default();
    for (position, frame) in union.iter().enumerate() {
        let last = position + 1 == union.len();
        for group in 0..3 {
            let members = &axes[group * 3..group * 3 + 3];
            let interp = if last
                || members.iter().all(|chan| segment_interp(chan, *frame) == Interp::Step)
            {
                Interp::Step
            } else {
                Interp::Linear
            };
            let value = match group {
                0 => json!([
                    members[0].sample(*frame),
                    members[1].sample(*frame),
                    members[2].sample(*frame)
                ]),
                1 => {
                    let quat = rotator_quat(
                        members[0].sample(*frame),
                        members[1].sample(*frame),
                        members[2].sample(*frame),
                    );
                    json!([quat[0], quat[1], quat[2], quat[3]])
                }
                _ => json!([
                    members[0].sample(*frame),
                    members[1].sample(*frame),
                    members[2].sample(*frame)
                ]),
            };
            out[group].push((*frame, value, interp));
        }
    }
    Ok(out)
}

/// Build one exposure column: cells are clamped to the
/// clip range, sorted, and tiled — gaps exposed as
/// "(none)", overlaps refuse the column by name.
fn build_column(
    column: &str,
    cells: &[(i64, i64, String)],
    range: (i64, i64),
    losses: &mut Losses,
) -> std::result::Result<Value, String> {
    let mut spans: Vec<(i64, i64, String)> = Vec::new();
    for (start, end, asset) in cells {
        let asset = if asset.len() > 128 {
            losses.note("asset_name_too_long");
            "(unresolved)"
        } else {
            asset.as_str()
        };
        let start = (*start).max(range.0);
        let end = (*end).min(range.1);
        if start > end {
            losses.note("cell_outside_range");
            continue;
        }
        spans.push((start, end, asset.to_string()));
    }
    spans.sort_by_key(|span| (span.0, span.1));
    let mut out_cells: Vec<Value> = Vec::new();
    let mut cursor = range.0;
    for (start, end, asset) in spans {
        if start < cursor {
            return Err(format!(
                "exposure column {column:?}: cells overlap at frame {start}"
            ));
        }
        if start > cursor {
            out_cells.push(json!({"asset": "(none)", "end": start - 1, "start": cursor}));
        }
        out_cells.push(json!({"asset": asset, "end": end, "start": start}));
        cursor = end + 1;
    }
    if cursor <= range.1 {
        out_cells.push(json!({"asset": "(none)", "end": range.1, "start": cursor}));
    }
    if out_cells.len() > 36_000 {
        return Err(format!(
            "exposure column {column:?}: {} cells is over the format's per-track limit",
            out_cells.len()
        ));
    }
    Ok(json!({"cells": out_cells, "column": column}))
}

/// Whether a string is shaped like an event identifier.
fn identifier_shaped(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 128
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
}

/// What one assembled sequence contributes to the run.
struct SeqOutcome {
    doc: Value,
    channels: usize,
    keys: usize,
    columns: usize,
    events: usize,
}

/// Assemble one MovieScene export into a thawed clip
/// document. Ok(None) means the sequence converted
/// nothing at all (counted by the caller); Err refuses
/// the whole sequence by name — never a partial document.
fn assemble_sequence(
    ctx: &PkgCtx<'_>,
    ms_index: usize,
    losses: &mut Losses,
    refusals: &mut Vec<Value>,
    not_in_tranche: &mut BTreeMap<String, u64>,
) -> std::result::Result<Option<SeqOutcome>, String> {
    let decoded = ctx
        .decoded
        .ok_or("sequence assembly requires decoded exports")?;
    let entry = decoded
        .get(ms_index)
        .ok_or("MovieScene index is out of range")?;
    let ms_name = entry.name.clone();
    let props = entry.properties.as_ref().ok_or_else(|| match &entry.refusal {
        Some(refusal) => {
            format!("MovieScene export was refused by the schema decode: {refusal}")
        }
        None => "MovieScene export carries no decoded properties".to_string(),
    })?;
    let rows = rows_of(props).ok_or("MovieScene properties are not rows")?;
    let rate = match prop(rows, "TickResolution").and_then(frame_rate) {
        Some(rate) => rate,
        None => match channel_fallback_rate(ctx, rows)? {
            Some(rate) => {
                losses.note("tick_resolution_from_channels");
                rate
            }
            None => {
                return Err(
                    "MovieScene carries no decodable TickResolution".to_string(),
                );
            }
        },
    };
    let range_value = prop(rows, "PlaybackRange").ok_or("MovieScene carries no PlaybackRange")?;
    let range = range_frames(range_value)?;
    if range.0 < 0 {
        return Err(format!(
            "playback range starts at frame {}, before the format's frame 0",
            range.0
        ));
    }
    if ms_name.len() > 128 {
        return Err("sequence name exceeds the format's 128-byte bound".to_string());
    }

    // Float channels, merged per target across sections.
    let mut float_channels: BTreeMap<String, (Value, Vec<KeyF>)> = BTreeMap::new();
    // Assembled TRS keys, merged per target.
    let mut vec_channels: BTreeMap<String, (Value, VecKeys)> = BTreeMap::new();
    // Exposure cells per column.
    let mut columns: BTreeMap<String, Vec<(i64, i64, String)>> = BTreeMap::new();
    let mut events: Vec<(i64, String)> = Vec::new();
    // Binding roster for the rig hash.
    let mut roster: Vec<Value> = Vec::new();
    // BindingID (lowercased hex) -> binding name, for
    // camera-cut resolution.
    let mut binding_ids: BTreeMap<String, String> = BTreeMap::new();

    let bindings = prop_any(rows, &["ObjectBindings", "Bindings"])
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for (binding_pos, binding_value) in bindings.iter().enumerate() {
        let Some(brows) = rows_of(binding_value) else {
            continue;
        };
        let binding_name = prop_any(brows, &["BindingName", "Name"])
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("binding_{binding_pos}"));
        if binding_name.len() > 128 {
            refusals.push(json!({
                "export": binding_name,
                "package": ctx.name,
                "reason": "binding_name_too_long",
            }));
            continue;
        }
        if let Some(guid) = prop_any(brows, &["ObjectGuid", "BindingID"]).and_then(guid_key) {
            binding_ids.insert(guid, binding_name.clone());
        }
        let mut track_classes: Vec<String> = Vec::new();
        let tracks = prop(brows, "Tracks")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for track_ref in &tracks {
            let Some(track_index) = track_ref
                .get("package_index")
                .and_then(int)
                .filter(|n| *n > 0)
                .map(|n| (n - 1) as usize)
            else {
                refusals.push(json!({
                    "export": ms_name,
                    "package": ctx.name,
                    "reason": "track_ref_not_same_package",
                }));
                continue;
            };
            let Some(track_entry) = decoded.get(track_index) else {
                refusals.push(json!({
                    "export": ms_name,
                    "package": ctx.name,
                    "reason": "track_ref_out_of_range",
                }));
                continue;
            };
            // Class dispatch sources from the header rows:
            // the decoded entry's class is an unresolved
            // `script_import:` token for container packages.
            let track_class = ctx
                .class_at(track_index)
                .map(str::to_string)
                .unwrap_or_else(|| track_entry.class.clone());
            let track_name = track_entry.name.clone();
            track_classes.push(track_class.clone());
            let Some(track_props) = track_entry.properties.as_ref() else {
                // A schema decode that refused this track by
                // name (the MovieScene family's natively
                // serialised channel structs, whose payloads
                // are not plain unversioned property streams)
                // is a named refusal in the manifest, never a
                // silent skip; a track the census never
                // attempted stays census-only.
                if let Some(refusal) = &track_entry.refusal {
                    refusals.push(json!({
                        "export": track_name,
                        "package": ctx.name,
                        "reason": format!("schema decode refused the track: {refusal}"),
                    }));
                }
                continue;
            };
            let Some(trows) = rows_of(track_props) else {
                continue;
            };
            let sections = prop(trows, "Sections")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut section_entries: Vec<&crate::uasset::ZenDecodedExport> = Vec::new();
            for section_ref in &sections {
                if let Some(section_index) = section_ref
                    .get("package_index")
                    .and_then(int)
                    .filter(|n| *n > 0)
                    .map(|n| (n - 1) as usize)
                    && let Some(section_entry) = decoded.get(section_index)
                {
                    section_entries.push(section_entry);
                }
            }
            match track_class.as_str() {
                "MovieSceneFloatTrack" => {
                    for section in &section_entries {
                        let Some(sprops) = section.properties.as_ref() else {
                            continue;
                        };
                        let Some(srows) = rows_of(sprops) else {
                            continue;
                        };
                        let (sec_start, _) = section_range(srows, range, losses)?;
                        for (_, channel_value) in find_channels(srows) {
                            let chan = channel_from_value(
                                channel_value,
                                sec_start,
                                rate.0,
                                rate.1,
                                losses,
                            )?;
                            if chan.keys.is_empty() {
                                losses.note("empty_channel");
                                continue;
                            }
                            if track_name.len() > 128
                                || binding_name.len() + 1 + track_name.len() > 128
                            {
                                refusals.push(json!({
                                    "export": track_name,
                                    "package": ctx.name,
                                    "reason": "channel_name_too_long",
                                }));
                                continue;
                            }
                            let (target, key) = if ctx.has_morph(&track_name) {
                                (
                                    json!({"kind": "morph", "name": track_name, "property": "weight"}),
                                    format!("morph\u{1}{track_name}\u{1}weight"),
                                )
                            } else {
                                let full = format!("{binding_name}/{track_name}");
                                (
                                    json!({"kind": "parameter", "name": full, "property": "value"}),
                                    format!("parameter\u{1}{full}\u{1}value"),
                                )
                            };
                            let slot = float_channels
                                .entry(key)
                                .or_insert_with(|| (target, Vec::new()));
                            slot.1.extend(chan.keys);
                        }
                    }
                }
                "MovieScene3DTransformTrack" => {
                    for section in &section_entries {
                        let Some(sprops) = section.properties.as_ref() else {
                            continue;
                        };
                        let Some(srows) = rows_of(sprops) else {
                            continue;
                        };
                        let (sec_start, _) = section_range(srows, range, losses)?;
                        let assembled = trs_section(srows, sec_start, rate, range, losses)?;
                        for (group, property) in
                            ["translation", "rotation", "scale"].iter().enumerate()
                        {
                            let keys = &assembled[group];
                            if keys.is_empty() {
                                continue;
                            }
                            let key = format!("joint\u{1}{binding_name}\u{1}{property}");
                            let target = json!({
                                "kind": "joint",
                                "name": binding_name,
                                "property": property,
                            });
                            let slot = vec_channels
                                .entry(key)
                                .or_insert_with(|| (target, Vec::new()));
                            slot.1.extend(keys.iter().cloned());
                        }
                    }
                }
                "MovieSceneSkeletalAnimationTrack" | "MovieSceneAudioTrack" => {
                    let column = format!("{binding_name}/{track_name}");
                    for section in &section_entries {
                        let Some(sprops) = section.properties.as_ref() else {
                            continue;
                        };
                        let Some(srows) = rows_of(sprops) else {
                            continue;
                        };
                        let span = section_range(srows, range, losses)?;
                        let asset_prop = if track_class == "MovieSceneSkeletalAnimationTrack" {
                            "AnimSequence"
                        } else {
                            "Sound"
                        };
                        let asset = match prop(srows, asset_prop) {
                            Some(reference) => resolve_ref(reference, ctx, losses),
                            None => {
                                losses.note("unresolved_ref");
                                "(unresolved)".to_string()
                            }
                        };
                        columns
                            .entry(column.clone())
                            .or_default()
                            .push((span.0, span.1, asset));
                    }
                }
                "MovieSceneCameraCutTrack" => {
                    let column = format!("{binding_name}/{track_name}");
                    for section in &section_entries {
                        let Some(sprops) = section.properties.as_ref() else {
                            continue;
                        };
                        let Some(srows) = rows_of(sprops) else {
                            continue;
                        };
                        let span = section_range(srows, range, losses)?;
                        let asset = match prop(srows, "CameraBindingID").and_then(guid_key) {
                            Some(guid) => match binding_ids.get(&guid) {
                                Some(name) => name.clone(),
                                None => {
                                    losses.note("unresolved_ref");
                                    "(unresolved)".to_string()
                                }
                            },
                            None => {
                                losses.note("unresolved_ref");
                                "(unresolved)".to_string()
                            }
                        };
                        columns
                            .entry(column.clone())
                            .or_default()
                            .push((span.0, span.1, asset));
                    }
                }
                "MovieSceneEventTrack" => {
                    for section in &section_entries {
                        let Some(sprops) = section.properties.as_ref() else {
                            continue;
                        };
                        let Some(srows) = rows_of(sprops) else {
                            continue;
                        };
                        let (sec_start, _) = section_range(srows, range, losses)?;
                        let mut placed = false;
                        for row in srows.iter() {
                            let Some(row_name) = row.get("name").and_then(Value::as_str) else {
                                continue;
                            };
                            if !row_name.to_lowercase().contains("event") {
                                continue;
                            }
                            if let Some(text) = row.get("value").and_then(Value::as_str)
                                && identifier_shaped(text)
                            {
                                events.push((sec_start, text.to_string()));
                                placed = true;
                                break;
                            }
                        }
                        if !placed {
                            refusals.push(json!({
                                "export": section.name,
                                "package": ctx.name,
                                "reason": "event_section_shape_unhandled",
                            }));
                        }
                    }
                }
                other => {
                    *not_in_tranche.entry(other.to_string()).or_insert(0) += 1;
                }
            }
        }
        track_classes.sort();
        track_classes.dedup();
        roster.push(json!({"name": binding_name, "track_classes": track_classes}));
    }

    // Finalise channels: merge, order, bound, count.
    let mut channel_docs: Vec<Value> = Vec::new();
    let mut total_keys = 0usize;
    for (key, (target, mut keys)) in float_channels {
        keys.sort_by_key(|k| k.frame);
        let mut kept: Vec<KeyF> = Vec::with_capacity(keys.len());
        for key_f in keys {
            if key_f.frame < range.0 || key_f.frame > range.1 {
                losses.note("keys_outside_range");
                continue;
            }
            if let Some(prev) = kept.last()
                && prev.frame == key_f.frame
            {
                return Err(format!(
                    "channel {key:?}: duplicate key frame {} across sections",
                    key_f.frame
                ));
            }
            kept.push(key_f);
        }
        if kept.is_empty() {
            continue;
        }
        if kept.len() > 65_536 {
            return Err(format!(
                "channel {key:?}: {} keys is over the format's per-channel limit",
                kept.len()
            ));
        }
        let chan = ChanF { keys: kept }.finish()?;
        total_keys += chan.keys.len();
        channel_docs.push(json!({"keys": chan.keys_json(), "target": target}));
    }
    for (key, (target, mut keys)) in vec_channels {
        keys.sort_by_key(|(frame, _, _)| *frame);
        let mut kept: VecKeys = Vec::with_capacity(keys.len());
        for item in keys {
            if let Some(prev) = kept.last()
                && prev.0 == item.0
            {
                return Err(format!(
                    "channel {key:?}: duplicate key frame {} across sections",
                    item.0
                ));
            }
            kept.push(item);
        }
        if kept.is_empty() {
            continue;
        }
        if kept.len() > 65_536 {
            return Err(format!(
                "channel {key:?}: {} keys is over the format's per-channel limit",
                kept.len()
            ));
        }
        total_keys += kept.len();
        let last = kept.len() - 1;
        let mut key_rows = Vec::with_capacity(kept.len());
        for (index, (frame, value, interp)) in kept.into_iter().enumerate() {
            let interp = if index == last { Interp::Step } else { interp };
            key_rows.push(json!({
                "frame": frame,
                "interp": interp.as_str(),
                "key_type": "keyframe",
                "value": value,
            }));
        }
        channel_docs.push(json!({"keys": key_rows, "target": target}));
    }
    if channel_docs.len() > 1024 {
        return Err(format!(
            "sequence converts {} channels, over the format's 1024-channel limit",
            channel_docs.len()
        ));
    }

    let mut column_docs: Vec<Value> = Vec::new();
    for (column, cells) in &columns {
        if column.len() > 128 {
            refusals.push(json!({
                "export": column,
                "package": ctx.name,
                "reason": "column_name_too_long",
            }));
            continue;
        }
        column_docs.push(build_column(column, cells, range, losses)?);
    }
    if column_docs.len() > 64 {
        return Err(format!(
            "sequence converts {} exposure columns, over the format's 64-column limit",
            column_docs.len()
        ));
    }

    events.sort();
    events.dedup();
    let mut event_docs: Vec<Value> = Vec::new();
    for (frame, name) in events {
        if frame < range.0 || frame > range.1 {
            losses.note("event_outside_range");
            continue;
        }
        event_docs.push(json!({"frame": frame, "name": name}));
    }

    if channel_docs.is_empty() {
        if column_docs.is_empty() && event_docs.is_empty() {
            return Ok(None);
        }
        return Err(
            "sequence converts no continuous channels; torogao-motion-clip/2 requires at least one channel"
                .to_string(),
        );
    }

    let n_channels = channel_docs.len();
    let n_columns = column_docs.len();
    let n_events = event_docs.len();
    roster.sort_by(|a, b| {
        a.get("name")
            .and_then(Value::as_str)
            .cmp(&b.get("name").and_then(Value::as_str))
    });
    let rig = sha256_hex(canonical_json(&Value::Array(roster)).as_bytes());
    let mut doc = json!({
        "channels": channel_docs,
        "format": "torogao-motion-clip/2",
        "loop": Value::Null,
        "name": ms_name,
        "range": {"end": range.1, "start": range.0},
        "rate": {"den": rate.1, "num": rate.0},
        "rig": rig,
    });
    if !column_docs.is_empty() {
        doc["exposure"] = Value::Array(column_docs);
    }
    if !event_docs.is_empty() {
        doc["events"] = Value::Array(event_docs);
    }
    append_op(
        &mut doc,
        "converted from an Unreal cooked MovieScene by fathom convert_unreal_cooked_spec",
    );
    Ok(Some(SeqOutcome {
        doc,
        channels: n_channels,
        keys: total_keys,
        columns: n_columns,
        events: n_events,
    }))
}

// ---------------------------------------------------------------------
// Output paths. Package paths become relative document
// paths; any character outside [A-Za-z0-9._-] folds to
// '_'. A collision after folding refuses by name.
// ---------------------------------------------------------------------

fn sanitize_path(text: &str) -> String {
    text.split('/')
        .map(|segment| {
            let cleaned: String = segment
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            if cleaned.is_empty() {
                "_".to_string()
            } else {
                cleaned
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Allocate a document's relative path: the package path
/// first, then package+export when that collides.
fn doc_rel_path(
    kind: &str,
    package: &str,
    export: &str,
    used: &BTreeMap<String, String>,
) -> std::result::Result<String, String> {
    let trimmed = package.trim_start_matches('/');
    let primary = format!("{kind}/{}.clip.json", sanitize_path(trimmed));
    if !used.contains_key(&primary) {
        return Ok(primary);
    }
    let secondary = format!(
        "{kind}/{}/{}.clip.json",
        sanitize_path(trimmed),
        sanitize_path(export)
    );
    if !used.contains_key(&secondary) {
        return Ok(secondary);
    }
    Err(format!(
        "output paths for {package}/{export} collide after sanitising"
    ))
}

/// Freeze one converted document, write it atomically,
/// and record it in the manifest's document list.
fn emit_document(
    output_dir: &Path,
    rel: &str,
    doc: &Value,
    used: &mut BTreeMap<String, String>,
    documents: &mut Vec<Value>,
    mut meta: Value,
) -> std::result::Result<String, String> {
    let frozen = freeze_clip(doc)?;
    if let Some(parent) = output_dir.join(rel).parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("cannot create document directory: {error}"))?;
    }
    let hash = frozen
        .get("freeze")
        .and_then(|freeze| freeze.get("sha256"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    write_atomic(&output_dir.join(rel), canonical_json(&frozen).as_bytes())
        .map_err(|error| error.message.clone())?;
    used.insert(rel.to_string(), rel.to_string());
    meta["freeze_sha256"] = json!(hash);
    meta["path"] = json!(rel);
    documents.push(meta);
    Ok(hash)
}

/// Decode every export of one package against the schema,
/// sourcing each export's class from the header rows (the
/// `ue_cooked` walk's ScriptObjects resolution). This is
/// the converter-surfaces rung's decode source for ALL
/// schema legs: the shared-core payload census
/// (`decode_zen_exports`) names a container package's
/// classes only as unresolved `script_import:` hash tokens,
/// so its class resolution fell back to export-name prefix
/// matching and left the native-serialised classes
/// class-unresolved (measured on ikisaw: 0 of 416
/// StaticMesh, 23 of 1,171 Texture2D, 0 of 628 SoundWave
/// decoded). Header sourcing is the `ue_cooked` schema
/// decode's own proven route. The returned entries are in
/// export order, joined to the header rows by construction
/// (names are taken from the header rows themselves).
fn decode_header_class_exports(pkg: &PkgWork, loaded: &LoadedSchema) -> Vec<ZenDecodedExport> {
    let mut walker = ZenWalker::new(&loaded.schema, &pkg.package.names);
    let mut out: Vec<ZenDecodedExport> = Vec::with_capacity(pkg.package.exports.len());
    for (index, export) in pkg.package.exports.iter().enumerate() {
        let name = pkg
            .header_rows
            .get(index)
            .and_then(|row| row.get("name"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let class = pkg
            .header_rows
            .get(index)
            .and_then(|row| row.get("class_name"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let mut entry = ZenDecodedExport {
            class: class.clone().unwrap_or_default(),
            kind: "not_decoded".to_string(),
            name,
            native_trailing_bytes: None,
            properties: None,
            refusal: None,
            schema_class: None,
            status: "not_decoded".to_string(),
        };
        let Some(class) = class else {
            entry.refusal = Some(
                "class_unresolved: the header walk resolved no class name for this export"
                    .to_string(),
            );
            out.push(entry);
            continue;
        };
        if !loaded.schema.has_struct(&class) {
            entry.refusal = Some(format!(
                "class_unresolved: no schema class candidate for this export (header class {class} has no .usmap struct)"
            ));
            out.push(entry);
            continue;
        }
        entry.schema_class = Some(class.clone());
        let start = pkg.package.header_size as usize + export.serial_offset as usize;
        let range = start
            .checked_add(export.serial_size as usize)
            .filter(|end| *end <= pkg.payload.len())
            .map(|end| (start, end));
        let Some((start, end)) = range else {
            entry.refusal = Some(
                "schema_mismatch: export serial range is outside the chunk payload".to_string(),
            );
            out.push(entry);
            continue;
        };
        match walker.decode(&pkg.payload[start..end], &class) {
            Ok(decoded) => {
                entry.status = "decoded".to_string();
                entry.kind = "unversioned_properties".to_string();
                entry.native_trailing_bytes = Some(u64::try_from(decoded.trailing_bytes).unwrap_or(u64::MAX));
                entry.properties = Some(decoded.properties);
            }
            Err(error) => {
                entry.refusal = Some(format!("schema_mismatch: {error}"));
            }
        }
        out.push(entry);
    }
    out
}

/// The converter surfaces beyond curves, by header class.
/// Each surface's estate-conversion refusal is stated in
/// `surface_estate_refusal`; evidence emission is uniform.
fn surface_for_class(class: &str) -> Option<&'static str> {
    match class {
        "StaticMesh" | "SkeletalMesh" => Some("mesh"),
        "Texture2D" => Some("texture"),
        "SoundWave" => Some("audio"),
        "AnimSequence" => Some("anim_sequence"),
        "MorphTarget" => Some("morph_target"),
        "Function" => Some("blueprint_function"),
        _ => None,
    }
}

/// Why a surface's evidence does not become an estate
/// artefact on this rung, stated per surface. `None` would
/// mean the surface converts; every surface here refuses,
/// each for its own measured cause (see the module docs
/// and this lane's record for the reproductions).
fn surface_estate_refusal(surface: &str) -> &'static str {
    match surface {
        "mesh" => "no estate mesh format of record: torogao-format FORMATS.md carries no mesh format (the estate rig interchange is GLB, pinned by SHA-256 in the paired-scene registry, but no format entry governs a converted mesh), and the native render-data tail (LOD vertex/index buffers) is not decoded by any landed rung",
        "texture" => "no estate image format of record in torogao-format, and the native platform-data tail's pixel layout (pixel format, mip chain) is not decoded by any landed rung; the tail's bulk closure is censused in the evidence, not guessed into pixels",
        "audio" => "the export's serial data carries properties and a small native tail only; the audio bulk data lives in separate IoStore bulk chunks that no landed rung joins to SoundWave exports, so no audio stream can be emitted from the export alone",
        "anim_sequence" => "the property stream carries no key arrays (measured: SequenceLength, Skeleton and compression-setting references only); the per-bone keys live in the native tail as compression-codec data and no decoder for that codec exists in the estate, so no motion-clip channels can be authored from it",
        "morph_target" => "no estate morph format of record (motion-clip/2 carries morph weights, not morph vertex deltas), and the native tail's vertex-delta layout is not decoded by any landed rung",
        "blueprint_function" => "evidence only by commission: a faithful behaviour-evidence extraction for the D-1563 spec rung, not a decompiler claim and not an estate behaviour format",
        _ => "surface not in this rung",
    }
}

/// Census of one Texture2D native tail (the platform-data
/// blob after the property stream). Empirically closed on
/// the ikisaw corpus (probe, 2026-12-19): the tail opens
/// with a 32-byte header whose word at byte 24 is the
/// little-endian i64 size of the single bulk payload that
/// follows it; 1,168 of 1,171 tails close exactly under
/// `32 + size == tail length` and the remaining 3 carry
/// further parts after the first payload. Anything else
/// refuses by name. Returns (payload_bytes, bytes after
/// the first payload).
fn texture_tail_census(tail: &[u8]) -> std::result::Result<(u64, u64), String> {
    if tail.len() < 32 {
        return Err(format!(
            "texture platform tail too small for its 32-byte header: {} bytes",
            tail.len()
        ));
    }
    let size = i64::from_le_bytes(
        tail[24..32]
            .try_into()
            .expect("32-byte header checked above"),
    );
    if size < 0 {
        return Err(format!("texture platform tail payload size is negative: {size}"));
    }
    let size = size as u64;
    let end = 32u64
        .checked_add(size)
        .filter(|end| *end <= tail.len() as u64)
        .ok_or_else(|| {
            format!(
                "texture platform tail payload overruns the tail: header declares {size} bytes, tail is {}",
                tail.len()
            )
        })?;
    Ok((size, tail.len() as u64 - end))
}

/// Census of one blueprint Function export's byte-level
/// script markers: the offsets of every `EX_EndOfScript`
/// (0x53) byte that is followed by at least 8 bytes whose
/// last 8 are zero — the trailing shape the corpus's
/// function exports exhibit after the script region (the
/// marker byte alone, without the trailing shape, is not
/// claimed: 0x53 also occurs inside operands). This is a
/// census, not a bytecode parse: the recovered `.usmap`
/// carries no `Function` struct (measured: all 5,151
/// ikisaw Function exports), so neither the property
/// stream nor the FField child chain that precedes the
/// script region can be walked, and the script region's
/// start offset is therefore not claimed.
fn function_script_census(data: &[u8]) -> Vec<u64> {
    // Measured shape (ikisaw corpus, 2026-12-19): a
    // function export ends with the script region's
    // EX_EndOfScript byte (0x53) exactly 13 bytes before
    // the export's end, followed by 4 uninterpreted bytes,
    // a u32, and 8 zero bytes. Only that exact shape is
    // claimed; anything else is an unmarked export, counted
    // as such in the surface census.
    let mut offsets = Vec::new();
    if data.len() >= 21 && data[data.len() - 8..] == [0u8; 8] {
        let at = data.len() - 13;
        if data[at] == 0x53 {
            offsets.push(at as u64);
        }
    }
    offsets
}

/// Per-surface running census for the manifest.
#[derive(Default)]
struct SurfaceCensus {
    attempted: u64,
    decoded: u64,
    estate_converted: u64,
    evidence: u64,
    refusals_by_reason: BTreeMap<String, u64>,
}

/// Write one evidence document (canonical JSON, no freeze
/// block: evidence is the converter's own record, not a
/// torogao-format artefact), and record it in the
/// manifest's evidence list with the SHA-256 of its
/// canonical bytes.
fn emit_evidence(
    output_dir: &Path,
    rel: &str,
    doc: &Value,
    used: &mut BTreeMap<String, String>,
    documents: &mut Vec<Value>,
    mut meta: Value,
) -> std::result::Result<String, String> {
    let bytes = canonical_json(doc);
    let hash = sha256_hex(bytes.as_bytes());
    if let Some(parent) = output_dir.join(rel).parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("cannot create evidence directory: {error}"))?;
    }
    write_atomic(&output_dir.join(rel), bytes.as_bytes())
        .map_err(|error| error.message.clone())?;
    used.insert(rel.to_string(), rel.to_string());
    meta["path"] = json!(rel);
    meta["sha256"] = json!(hash);
    documents.push(meta);
    Ok(hash)
}

/// Allocate an evidence document's relative path under
/// `surfaces/<surface>/`, with the same collision rule as
/// clip documents (package first, then package+export).
fn evidence_rel_path(
    surface: &str,
    package: &str,
    export: &str,
    index: usize,
    used: &BTreeMap<String, String>,
) -> std::result::Result<String, String> {
    let trimmed = package.trim_start_matches('/');
    let primary = format!("surfaces/{surface}/{}.evidence.json", sanitize_path(trimmed));
    if !used.contains_key(&primary) {
        return Ok(primary);
    }
    let secondary = format!(
        "surfaces/{surface}/{}/{}.evidence.json",
        sanitize_path(trimmed),
        sanitize_path(export)
    );
    if !used.contains_key(&secondary) {
        return Ok(secondary);
    }
    // Tertiary: the export index. Distinct exports in one
    // package whose names sanitise identically (measured on
    // ikisaw: the non-ASCII morph-target names mouth_Λ /
    // mouth_ω / mouth_□ all sanitise to the same path) are
    // separated by their export-map position, which is
    // unique by construction.
    let tertiary = format!(
        "surfaces/{surface}/{}/{}-{index}.evidence.json",
        sanitize_path(trimmed),
        sanitize_path(export)
    );
    if !used.contains_key(&tertiary) {
        return Ok(tertiary);
    }
    Err(format!(
        "evidence output paths for {package}/{export} collide after sanitising"
    ))
}

/// One parsed package carried into the conversion phase.
struct PkgWork {
    name: String,
    payload: Vec<u8>,
    package: ZenPackage,
    header_rows: Vec<Value>,
}

/// Convert a container's decoded cooked assets into
/// frozen estate spec documents. See the module docs for
/// the conversion rules and the manifest contract.
pub fn convert_unreal_cooked_spec(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let (path, subject) = load_subject(config, args)?;
    let subject_sha256 = subject.sha256.clone();
    let output_dir =
        paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let loaded_schema = load_schema(config, args)?;
    let schema_sha256 = loaded_schema
        .as_ref()
        .map(|loaded| loaded.sha256.clone());
    let bytes = read_toc_bytes(&path)?;
    let toc = parse_toc(&bytes)?;

    let ucas_path = path.with_extension("ucas");
    let ucas_len = std::fs::metadata(&ucas_path)
        .map(|meta| meta.len())
        .map_err(|error| {
            FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("cannot stat the paired .ucas: {error}"),
            )
        })?;
    let mut ucas = std::fs::File::open(&ucas_path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot open the paired .ucas: {error}"),
        )
    })?;
    std::fs::create_dir_all(&output_dir).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("cannot create output directory: {error}"),
        )
    })?;
    let scratch_dir = config
        .state_dir
        .join(format!("iostore-oodle-scratch-{}", std::process::id()));
    let encrypted = container_encrypted(&toc.header);
    let ooz_decoder = config.ooz_decoder.as_deref();

    let mut spent: u64 = 0;
    let mut unknowns: Vec<(String, String)> = Vec::new();
    let script_objects = if encrypted {
        None
    } else {
        match load_script_objects(&path, ooz_decoder, &scratch_dir, &mut spent) {
            Ok(table) => Some(table),
            Err(reason) => {
                unknowns.push((
                    "script_objects".to_string(),
                    format!(
                        "script-object resolution unavailable ({reason}); import references render unresolved"
                    ),
                ));
                None
            }
        }
    };

    // Phase 1: the container walk, mirroring the
    // cooked-values rung — every chunk accounted for.
    let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
    let mut packages: Vec<PkgWork> = Vec::new();
    let mut refusals: Vec<Value> = Vec::new();
    let mut unavailable_type1: u64 = 0;
    let mut curve_key_count: u64 = 0;
    let mut export_total: u64 = 0;

    for (index, chunk) in toc.chunks.iter().enumerate() {
        if chunk.id[11] != CHUNK_TYPE_EXPORT_BUNDLE_DATA {
            *counts.entry("not_cooked_package").or_insert(0) += 1;
            continue;
        }
        if encrypted {
            unavailable_type1 += 1;
            *counts.entry("encrypted").or_insert(0) += 1;
            continue;
        }
        if spent.saturating_add(chunk.uncompressed_length) > GAME_EXTRACT_BYTES_MAX {
            unavailable_type1 += 1;
            *counts.entry("skipped_budget").or_insert(0) += 1;
            continue;
        }
        match extract_one_chunk(
            &toc,
            chunk,
            &mut ucas,
            ucas_len,
            ooz_decoder,
            &scratch_dir,
            None,
        ) {
            Ok(ChunkOutcome::Written(payload)) => {
                spent = spent.saturating_add(chunk.uncompressed_length);
                match parse_zen_package(&payload) {
                    Ok(package) => {
                        let package_name = display_name(
                            &package.names,
                            package.package_name_index,
                            package.package_name_number,
                        )
                        .unwrap_or_default();
                        let mut export_rows: Vec<Value> =
                            Vec::with_capacity(package.exports.len());
                        let mut package_error: Option<String> = None;
                        for export in &package.exports {
                            match export_json(
                                &payload,
                                &package,
                                export,
                                script_objects.as_ref(),
                                &mut curve_key_count,
                            ) {
                                Ok(export_row) => export_rows.push(export_row),
                                Err(reason) => {
                                    package_error = Some(reason);
                                    break;
                                }
                            }
                        }
                        if let Some(reason) = package_error {
                            refusals.push(json!({
                                "chunk_index": index,
                                "export": Value::Null,
                                "package": package_name,
                                "reason": reason,
                            }));
                            *counts.entry("parse_refused").or_insert(0) += 1;
                            continue;
                        }
                        export_total += package.exports.len() as u64;
                        packages.push(PkgWork {
                            name: package_name,
                            payload,
                            package,
                            header_rows: export_rows,
                        });
                        *counts.entry("parsed").or_insert(0) += 1;
                    }
                    Err(reason) => {
                        refusals.push(json!({
                            "chunk_index": index,
                            "export": Value::Null,
                            "package": Value::Null,
                            "reason": reason,
                        }));
                        *counts.entry("parse_refused").or_insert(0) += 1;
                    }
                }
            }
            Ok(ChunkOutcome::Recorded(status, detail)) => {
                unavailable_type1 += 1;
                *counts.entry(status).or_insert(0) += 1;
                refusals.push(json!({
                    "chunk_index": index,
                    "export": Value::Null,
                    "package": Value::Null,
                    "reason": detail,
                }));
            }
            Err(error) => {
                unavailable_type1 += 1;
                *counts.entry("decode_failed").or_insert(0) += 1;
                refusals.push(json!({
                    "chunk_index": index,
                    "export": Value::Null,
                    "package": Value::Null,
                    "reason": error.message,
                }));
            }
        }
    }
    let _ = std::fs::remove_dir_all(&scratch_dir);

    // Phase 2: conversion. Header-row legs first (curves),
    // then the schema legs (sequences) per package.
    let mut losses = Losses::default();
    let mut documents: Vec<Value> = Vec::new();
    let mut used_paths: BTreeMap<String, String> = BTreeMap::new();
    let mut exports_by_class: BTreeMap<String, u64> = BTreeMap::new();
    let mut decoded_by_status: BTreeMap<String, u64> = BTreeMap::new();
    let mut not_in_tranche: BTreeMap<String, u64> = BTreeMap::new();
    let mut curves_written: u64 = 0;
    let mut sequences_written: u64 = 0;
    let mut channels_written: u64 = 0;
    let mut keys_written: u64 = 0;
    let mut columns_written: u64 = 0;
    let mut events_written: u64 = 0;
    let mut empty_sequences: u64 = 0;
    let mut decoded_by_pkg: Vec<Option<Vec<ZenDecodedExport>>> = Vec::new();
    let mut max_quant_error = 0.0f64;

    for pkg in &packages {
        for row in &pkg.header_rows {
            if let Some(class) = row.get("class_name").and_then(Value::as_str) {
                *exports_by_class.entry(class.to_string()).or_insert(0) += 1;
            }
        }

        // The schema leg for this package: the
        // header-class decode (see
        // decode_header_class_exports). Entries are in
        // export order and joined to the header rows by
        // construction, so no cross-check can misjoin.
        let decoded: Option<Vec<ZenDecodedExport>> = loaded_schema.as_ref().map(|loaded| {
            let list = decode_header_class_exports(pkg, loaded);
            for decoded_row in &list {
                *decoded_by_status
                    .entry(decoded_row.status.clone())
                    .or_insert(0) += 1;
            }
            list
        });

        // CurveFloat leg (schema-free).
        for row in &pkg.header_rows {
            if row.get("class_name").and_then(Value::as_str) != Some("CurveFloat") {
                continue;
            }
            let export_name = row
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            match row.get("curve_keys") {
                Some(Value::Array(keys)) => {
                    match convert_curve(&pkg.name, &export_name, keys, &mut losses) {
                        Ok((doc, error, shift_seconds)) => {
                            if error > max_quant_error {
                                max_quant_error = error;
                            }
                            let mut meta = json!({
                                "export": export_name,
                                "kind": "curve",
                                "package": pkg.name,
                            });
                            if shift_seconds != 0.0 {
                                meta["time_shift_seconds"] = json!(shift_seconds);
                            }
                            match doc_rel_path("curves", &pkg.name, &export_name, &used_paths) {
                                Ok(rel) => match emit_document(
                                    &output_dir,
                                    &rel,
                                    &doc,
                                    &mut used_paths,
                                    &mut documents,
                                    meta,
                                ) {
                                    Ok(_) => {
                                        curves_written += 1;
                                        channels_written += 1;
                                        keys_written += keys.len() as u64;
                                    }
                                    Err(reason) => refusals.push(json!({
                                        "export": export_name,
                                        "package": pkg.name,
                                        "reason": reason,
                                    })),
                                },
                                Err(reason) => refusals.push(json!({
                                    "export": export_name,
                                    "package": pkg.name,
                                    "reason": reason,
                                })),
                            }
                        }
                        Err(reason) => refusals.push(json!({
                            "export": export_name,
                            "package": pkg.name,
                            "reason": reason,
                        })),
                    }
                }
                _ => {
                    let reason = row
                        .get("curve_refusal")
                        .and_then(Value::as_str)
                        .unwrap_or("curve keys unavailable")
                        .to_string();
                    refusals.push(json!({
                        "export": export_name,
                        "package": pkg.name,
                        "reason": reason,
                    }));
                }
            }
        }

        // MovieScene leg (schema-dependent).
        if let Some(list) = &decoded {
            let ctx = PkgCtx {
                name: &pkg.name,
                package: &pkg.package,
                header_rows: &pkg.header_rows,
                decoded: Some(list),
                script_objects: script_objects.as_ref(),
            };
            for (index, entry) in list.iter().enumerate() {
                // Class dispatch sources from the header
                // rows: for container packages the decoded
                // entry's class is an unresolved
                // `script_import:` hash token, never the
                // literal class name (the pause-point
                // diagnosis in this lane's RECORD.md).
                if ctx.class_at(index) != Some("MovieScene") {
                    continue;
                }
                match assemble_sequence(&ctx, index, &mut losses, &mut refusals, &mut not_in_tranche) {
                    Ok(Some(outcome)) => {
                        match doc_rel_path("sequences", &pkg.name, &entry.name, &used_paths) {
                            Ok(rel) => match emit_document(
                                &output_dir,
                                &rel,
                                &outcome.doc,
                                &mut used_paths,
                                &mut documents,
                                json!({
                                    "export": entry.name,
                                    "kind": "sequence",
                                    "package": pkg.name,
                                }),
                            ) {
                                Ok(_) => {
                                    sequences_written += 1;
                                    channels_written += outcome.channels as u64;
                                    keys_written += outcome.keys as u64;
                                    columns_written += outcome.columns as u64;
                                    events_written += outcome.events as u64;
                                }
                                Err(reason) => refusals.push(json!({
                                    "export": entry.name,
                                    "package": pkg.name,
                                    "reason": reason,
                                })),
                            },
                            Err(reason) => refusals.push(json!({
                                "export": entry.name,
                                "package": pkg.name,
                                "reason": reason,
                            })),
                        }
                    }
                    Ok(None) => {
                        empty_sequences += 1;
                    }
                    Err(reason) => refusals.push(json!({
                        "export": entry.name,
                        "package": pkg.name,
                        "reason": reason,
                    })),
                }
            }
        }
        decoded_by_pkg.push(decoded);
    }

    // Surface legs (converter-surfaces rung): every
    // native-serialised target class is attempted, its
    // evidence emitted, and its estate conversion refused
    // by name where it does not happen. Nothing here is
    // dropped silently: the manifest's `surfaces` section
    // carries the full census.
    let mut surfaces: BTreeMap<&'static str, SurfaceCensus> = BTreeMap::new();
    let mut evidence_documents: Vec<Value> = Vec::new();
    let mut script_unmarked: u64 = 0;
    for (pkg_index, pkg) in packages.iter().enumerate() {
        let decoded_list: Option<&Vec<ZenDecodedExport>> =
            decoded_by_pkg.get(pkg_index).and_then(|entry| entry.as_ref());
        for (index, export) in pkg.package.exports.iter().enumerate() {
            let class = pkg
                .header_rows
                .get(index)
                .and_then(|row| row.get("class_name"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let Some(surface) = surface_for_class(&class) else {
                continue;
            };
            let census = surfaces.entry(surface).or_default();
            census.attempted += 1;
            let export_name = pkg
                .header_rows
                .get(index)
                .and_then(|row| row.get("name"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let start = pkg.package.header_size as usize + export.serial_offset as usize;
            let data = start
                .checked_add(export.serial_size as usize)
                .and_then(|end| pkg.payload.get(start..end));
            let Some(data) = data else {
                *census
                    .refusals_by_reason
                    .entry(
                        "export serial range is outside the chunk payload".to_string(),
                    )
                    .or_insert(0) += 1;
                continue;
            };
            if surface == "blueprint_function" {
                // Byte-level evidence by design (no .usmap
                // struct exists for Function): identity,
                // size, hash, script-end marker census.
                let markers = function_script_census(data);
                if markers.is_empty() {
                    script_unmarked += 1;
                }
                let doc = json!({
                    "class": class,
                    "estate_conversion_refusal": surface_estate_refusal(surface),
                    "export": export_name,
                    "format": "fathom-cooked-evidence/1",
                    "kind": surface,
                    "package": pkg.name,
                    "script_end_marker_offsets": markers,
                    "serial_sha256": sha256_hex(data),
                    "serial_size": data.len(),
                });
                match evidence_rel_path(surface, &pkg.name, &export_name, index, &used_paths) {
                    Ok(rel) => match emit_evidence(
                        &output_dir,
                        &rel,
                        &doc,
                        &mut used_paths,
                        &mut evidence_documents,
                        json!({
                            "export": export_name,
                            "kind": surface,
                            "package": pkg.name,
                        }),
                    ) {
                        Ok(_) => census.evidence += 1,
                        Err(reason) => {
                            *census.refusals_by_reason.entry(reason).or_insert(0) += 1;
                        }
                    },
                    Err(reason) => {
                        *census.refusals_by_reason.entry(reason).or_insert(0) += 1;
                    }
                }
                continue;
            }
            let entry = decoded_list.and_then(|list| list.get(index));
            match entry {
                Some(entry) if entry.status == "decoded" => {
                    census.decoded += 1;
                    let tail_len = entry.native_trailing_bytes.unwrap_or(0) as usize;
                    let tail = &data[data.len().saturating_sub(tail_len)..];
                    let mut doc = json!({
                        "class": class,
                        "estate_conversion_refusal": surface_estate_refusal(surface),
                        "export": export_name,
                        "format": "fathom-cooked-evidence/1",
                        "kind": surface,
                        "native_tail": {
                            "bytes": tail.len(),
                            "sha256": sha256_hex(tail),
                        },
                        "package": pkg.name,
                        "properties": entry.properties,
                        "serial_size": data.len(),
                    });
                    if surface == "texture" {
                        match texture_tail_census(tail) {
                            Ok((payload_bytes, rest)) => {
                                doc["platform_tail"] = json!({
                                    "bulk_payload_bytes": payload_bytes,
                                    "bytes_after_first_payload": rest,
                                    "closure": if rest == 0 {
                                        "exact_single_payload"
                                    } else {
                                        "multi_part"
                                    },
                                    "header_bytes": 32,
                                });
                            }
                            Err(reason) => {
                                doc["platform_tail_refusal"] = json!(reason);
                                *census.refusals_by_reason.entry(reason).or_insert(0) += 1;
                            }
                        }
                    }
                    match evidence_rel_path(surface, &pkg.name, &export_name, index, &used_paths) {
                        Ok(rel) => match emit_evidence(
                            &output_dir,
                            &rel,
                            &doc,
                            &mut used_paths,
                            &mut evidence_documents,
                            json!({
                                "export": export_name,
                                "kind": surface,
                                "package": pkg.name,
                            }),
                        ) {
                            Ok(_) => census.evidence += 1,
                            Err(reason) => {
                                *census.refusals_by_reason.entry(reason).or_insert(0) += 1;
                            }
                        },
                        Err(reason) => {
                            *census.refusals_by_reason.entry(reason).or_insert(0) += 1;
                        }
                    }
                }
                other => {
                    let reason = match other {
                        Some(entry) => entry
                            .refusal
                            .clone()
                            .unwrap_or_else(|| "schema decode did not close".to_string()),
                        None => "schema decode unavailable: no class schema (.usmap) was supplied"
                            .to_string(),
                    };
                    *census.refusals_by_reason.entry(reason).or_insert(0) += 1;
                }
            }
        }
    }
    evidence_documents.sort_by(|a, b| {
        a.get("path")
            .and_then(Value::as_str)
            .cmp(&b.get("path").and_then(Value::as_str))
    });
    let surfaces_json: serde_json::Map<String, Value> = surfaces
        .iter()
        .map(|(name, census)| {
            (
                name.to_string(),
                json!({
                    "attempted": census.attempted,
                    "decoded": census.decoded,
                    "estate_converted": census.estate_converted,
                    "estate_refusal": surface_estate_refusal(name),
                    "evidence": census.evidence,
                    "refusals_by_reason": census.refusals_by_reason,
                }),
            )
        })
        .collect();

    // The manifest: the run's census of itself.
    let document_count = documents.len();
    let refusal_count = refusals.len();
    let loss_kind_count = losses.counts.len();
    documents.sort_by(|a, b| {
        a.get("path")
            .and_then(Value::as_str)
            .cmp(&b.get("path").and_then(Value::as_str))
    });
    refusals.sort_by_key(canonical_json);
    let status_counts: serde_json::Map<String, Value> = counts
        .iter()
        .map(|(status, count)| (status.to_string(), json!(count)))
        .collect();
    let manifest = json!({
        "census": {
            "chunks": status_counts,
            "decoded_by_status": decoded_by_status,
            "empty_sequences": empty_sequences,
            "exports_by_class": exports_by_class,
            "exports_total": export_total,
            "packages_parsed": packages.len(),
            "tracks_not_in_tranche": not_in_tranche,
        },
        "conversions": {
            "channels": channels_written,
            "curves": curves_written,
            "events": events_written,
            "exposure_columns": columns_written,
            "keys": keys_written,
            "sequences": sequences_written,
        },
        "documents": documents,
        "evidence_documents": evidence_documents,
        "format": "fathom-cooked-convert/1",
        "losses": losses.counts,
        "measurements": {
            "curve_time_max_quantization_error_seconds": max_quant_error,
        },
        "refusals": refusals,
        "schema": schema_sha256.as_ref().map(|sha| json!({"sha256": sha})),
        "surfaces": surfaces_json,
        "surfaces_script_end_unmarked": script_unmarked,
        "target": {"sha256": subject_sha256},
        "tool": "convert_unreal_cooked_spec",
    });
    write_atomic(
        &output_dir.join("manifest.json"),
        canonical_json(&manifest).as_bytes(),
    )?;
    let (digest, retention_note) =
        match proof::retain_export(config, &subject_sha256, "ue_cooked_convert", &manifest) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };

    let mut evidence = Evidence::new("convert_unreal_cooked_spec", "unreal_iostore");
    evidence.subject = Some(subject);
    evidence.add_finding(Finding::new(
        "ue_cooked_convert",
        Confidence::Observed,
        json!({
            "channels": channels_written,
            "chunk_count": toc.chunks.len(),
            "curves": curves_written,
            "documents": document_count,
            "export_count": export_total,
            "export_digest": digest,
            "keys": keys_written,
            "loss_kinds": loss_kind_count,
            "max_quantization_error_seconds": max_quant_error,
            "output_dir": output_dir.display().to_string(),
            "package_count": packages.len(),
            "refusal_count": refusal_count,
            "schema_supplied": loaded_schema.is_some(),
            "sequences": sequences_written,
            "target_sha256": subject_sha256,
        }),
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "convert-manifest retention failed ({note}); the documents stand on disk, but no proof can bind this run"
            ),
        );
    }
    if encrypted {
        evidence.add_unknown(
            "encryption",
            "the container declares encrypted payloads; chunks were recorded, never decrypted",
        );
    }
    if loaded_schema.is_none() {
        evidence.add_unknown(
            "property_schema",
            "no class schema (.usmap) was supplied: MovieScene property streams were not decoded, so this run converts the schema-free CurveFloat leg only; supply the schema to convert sequences",
        );
    }
    evidence.add_unknown(
        "native_serialized",
        "payloads that are native-serialised binary (meshes, AnimSequence data, textures, sounds, morph targets, blueprint bytecode) are attempted by the converter-surfaces legs: per-export evidence documents are emitted under surfaces/ and the manifest's surfaces section censuses attempted/decoded/evidence/estate-converted per surface with every refusal named; estate conversion of those surfaces is refused by name per surface (no estate format of record and/or an undecoded native tail — see the surface table)",
    );
    if unavailable_type1 > 0 {
        evidence.add_unknown(
            "unavailable_chunks",
            format!(
                "{unavailable_type1} ExportBundleData chunks could not be decoded (see the manifest's refusals); they are recorded unavailable, never guessed"
            ),
        );
    }
    for (name, text) in unknowns {
        evidence.add_unknown(&name, text);
    }
    Ok(evidence.to_value())
}

// ---------------------------------------------------------------------
// Tests. Validation controls pin the format ports
// against hand-computed values; adversarial controls are
// planted corruptions the converter must refuse by name.
// The estate checker (torogao-format's motion-clip-check)
// re-validates every emitted document at the landing
// gate — these tests pin the converter's own arithmetic.
// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn row(name: &str, value: Value) -> Value {
        json!({"name": name, "value": value})
    }

    pub(crate) fn strukt(name: &str, rows: Vec<Value>) -> Value {
        json!({"struct": name, "properties": rows})
    }

    pub(crate) fn frame_no(n: i64) -> Value {
        strukt("FrameNumber", vec![row("Value", json!(n))])
    }

    pub(crate) fn bound(kind: &str, frame: i64) -> Value {
        strukt(
            "RangeBound",
            vec![row("Type", json!(kind)), row("Value", frame_no(frame))],
        )
    }

    pub(crate) fn frame_range(start: i64, end: i64) -> Value {
        strukt(
            "FrameRange",
            vec![
                row("LowerBound", bound("ERangeBoundType::Inclusive", start)),
                row("UpperBound", bound("ERangeBoundType::Inclusive", end)),
            ],
        )
    }

    /// A decoded float channel: (value, interp member,
    /// arrive tangent, leave tangent) per key.
    pub(crate) fn channel(times: &[i64], values: &[(f64, &str, f64, f64)]) -> Value {
        strukt(
            "MovieSceneFloatChannel",
            vec![
                row(
                    "Times",
                    Value::Array(times.iter().map(|t| frame_no(*t)).collect()),
                ),
                row(
                    "Values",
                    Value::Array(
                        values
                            .iter()
                            .map(|(v, mode, arrive, leave)| {
                                strukt(
                                    "MovieSceneFloatValue",
                                    vec![
                                        row("Value", json!(v)),
                                        row("InterpMode", json!(mode)),
                                        row(
                                            "Tangent",
                                            strukt(
                                                "MovieSceneTangentData",
                                                vec![
                                                    row("ArriveTangent", json!(arrive)),
                                                    row("LeaveTangent", json!(leave)),
                                                    row(
                                                        "TangentWeightMode",
                                                        json!("ERichCurveTangentWeightMode::RCTWM_WeightedNone"),
                                                    ),
                                                ],
                                            ),
                                        ),
                                    ],
                                )
                            })
                            .collect(),
                    ),
                ),
            ],
        )
    }

    pub(crate) const LINEAR: &str = "ERichCurveInterpMode::RCIM_Linear";
    pub(crate) const CUBIC: &str = "ERichCurveInterpMode::RCIM_Cubic";
    pub(crate) const STEP: &str = "ERichCurveInterpMode::RCIM_Constant";

    #[test]
    fn fmt_f64_matches_c_percent_18g() {
        assert_eq!(fmt_f64(0.3), "0.299999999999999989");
        assert_eq!(fmt_f64(1.0), "1.0");
        assert_eq!(fmt_f64(2.5), "2.5");
        assert_eq!(fmt_f64(-0.0), "-0.0");
        assert_eq!(fmt_f64(0.0), "0.0");
        assert_eq!(fmt_f64(100.0), "100.0");
        assert_eq!(fmt_f64(123_456_789.0), "123456789.0");
        assert_eq!(fmt_f64(1e21), "1e+21");
        assert_eq!(fmt_f64(1e20), "1e+20");
        assert_eq!(fmt_f64(1e17), "100000000000000000.0");
        assert_eq!(fmt_f64(1e-5), "1.00000000000000008e-05");
        assert_eq!(fmt_f64(1.23456789e-5), "1.23456789000000003e-05");
        assert_eq!(fmt_f64(f64::NAN), "nan");
        assert_eq!(fmt_f64(f64::INFINITY), "inf");
        assert_eq!(fmt_f64(f64::NEG_INFINITY), "-inf");
    }

    #[test]
    fn canonical_writer_orders_keys_and_escapes() {
        let value = json!({"b": 1, "a": "x/y\"z", "c": [true, Value::Null]});
        assert_eq!(
            canonical_json(&value),
            "{\"a\":\"x\\/y\\\"z\",\"b\":1,\"c\":[true,null]}"
        );
    }

    #[test]
    fn freeze_hash_matches_independent_sha256() {
        // The expected hash is computed here from a
        // hand-written canonical literal, independently of
        // the module's writer.
        let doc = json!({
            "channels": [],
            "format": "torogao-motion-clip/2",
            "name": "probe",
            "value": 0.3,
        });
        let literal = "{\"channels\":[],\"format\":\"torogao-motion-clip\\/2\",\"name\":\"probe\",\"value\":0.299999999999999989}";
        let expected = hex_lower(&sha2::Sha256::digest(literal.as_bytes()));
        assert_eq!(freeze_hash(&doc), expected);
        let frozen = freeze_clip(&doc).expect("freeze");
        assert_eq!(
            frozen["freeze"]["sha256"].as_str(),
            Some(expected.as_str())
        );
        // The frozen form hashes identically (the freeze
        // block is stripped before hashing).
        assert_eq!(freeze_hash(&frozen), expected);
    }

    #[test]
    fn interp_mapping_table() {
        let mut losses = Losses::default();
        assert_eq!(interp_from_number(0, &mut losses).unwrap(), Interp::Linear);
        assert_eq!(interp_from_number(1, &mut losses).unwrap(), Interp::Step);
        assert_eq!(interp_from_number(2, &mut losses).unwrap(), Interp::Cubic);
        assert_eq!(interp_from_number(3, &mut losses).unwrap(), Interp::Linear);
        assert_eq!(interp_from_number(4, &mut losses).unwrap(), Interp::Step);
        assert_eq!(losses.counts.get("sine_interp_approximated"), Some(&1));
        assert_eq!(losses.counts.get("none_interp_as_step"), Some(&1));
        assert_eq!(
            interp_from_value(&json!("ERichCurveInterpMode::RCIM_Cubic"), &mut losses).unwrap(),
            Interp::Cubic
        );
        assert_eq!(
            interp_from_value(&json!("ERichCurveInterpMode::3"), &mut losses).unwrap(),
            Interp::Linear
        );
    }

    #[test]
    fn rotator_quat_goldens() {
        let close = |a: [f64; 4], b: [f64; 4]| {
            a.iter().zip(b.iter()).all(|(x, y)| (x - y).abs() < 1e-12)
        };
        let h = std::f64::consts::FRAC_1_SQRT_2;
        assert!(close(rotator_quat(0.0, 0.0, 0.0), [0.0, 0.0, 0.0, 1.0]));
        assert!(close(rotator_quat(90.0, 0.0, 0.0), [h, 0.0, 0.0, h]));
        assert!(close(rotator_quat(0.0, 90.0, 0.0), [0.0, h, 0.0, h]));
        assert!(close(rotator_quat(0.0, 0.0, 90.0), [0.0, 0.0, h, h]));
        assert!(close(
            rotator_quat(0.0, 90.0, 90.0),
            [-0.5, 0.5, 0.5, 0.5]
        ));
    }

    #[test]
    fn range_bounds_fold() {
        assert_eq!(range_frames(&frame_range(10, 20)).unwrap(), (10, 20));
        let exclusive_upper = strukt(
            "FrameRange",
            vec![
                row("LowerBound", bound("ERangeBoundType::Inclusive", 10)),
                row("UpperBound", bound("ERangeBoundType::Exclusive", 20)),
            ],
        );
        assert_eq!(range_frames(&exclusive_upper).unwrap(), (10, 19));
        let exclusive_lower = strukt(
            "FrameRange",
            vec![
                row("LowerBound", bound("ERangeBoundType::Exclusive", 10)),
                row("UpperBound", bound("ERangeBoundType::Inclusive", 20)),
            ],
        );
        assert_eq!(range_frames(&exclusive_lower).unwrap(), (11, 20));
    }

    #[test]
    fn channel_conversion_scales_tangents_and_offsets_frames() {
        let mut losses = Losses::default();
        let value = channel(
            &[0, 30],
            &[(1.0, CUBIC, 0.0, 60.0), (3.0, CUBIC, 30.0, 0.0)],
        );
        let chan = channel_from_value(&value, 100, 30, 1, &mut losses)
            .unwrap()
            .finish()
            .unwrap();
        assert_eq!(chan.keys[0].frame, 100);
        assert_eq!(chan.keys[0].out_tan, Some(2.0));
        assert_eq!(chan.keys[1].frame, 130);
        assert_eq!(chan.keys[1].in_tan, Some(1.0));
        assert_eq!(chan.keys[1].interp, Interp::Step);
        assert_eq!(chan.keys[1].out_tan, None);
    }

    #[test]
    fn curve_conversion_golden() {
        let key = |time: f64, value: f64, interp: i64| {
            json!({
                "arrive_tangent": 0.0,
                "arrive_tangent_weight": 0,
                "interp": interp,
                "leave_tangent": 0.0,
                "leave_tangent_weight": 0,
                "tangent": 0,
                "time": time,
                "value": value,
                "weight": 0,
            })
        };
        let mut losses = Losses::default();
        let (doc, error, shift) = convert_curve(
            "Game/Curves/C",
            "C",
            &[key(0.0, 0.0, 1), key(0.5, 2.0, 0)],
            &mut losses,
        )
        .unwrap();
        assert_eq!(error, 0.0);
        assert_eq!(shift, 0.0);
        assert_eq!(doc["rate"], json!({"den": 1, "num": 1000}));
        assert_eq!(doc["range"], json!({"end": 500, "start": 0}));
        let keys = doc["channels"][0]["keys"].as_array().unwrap();
        assert_eq!(keys[0]["frame"], json!(0));
        assert_eq!(keys[0]["interp"], json!("step"));
        assert_eq!(keys[1]["frame"], json!(500));
        assert_eq!(keys[1]["value"], json!(2.0));
        let frozen = freeze_clip(&doc).unwrap();
        assert_eq!(freeze_hash(&frozen), freeze_hash(&doc));
    }

    #[test]
    fn curve_negative_origin_shifts_to_zero() {
        let key = |time: f64, value: f64| {
            json!({
                "arrive_tangent": 0.0,
                "arrive_tangent_weight": 0,
                "interp": 0,
                "leave_tangent": 0.0,
                "leave_tangent_weight": 0,
                "tangent": 0,
                "time": time,
                "value": value,
                "weight": 0,
            })
        };
        let mut losses = Losses::default();
        let (doc, _, shift) =
            convert_curve("P", "C", &[key(-0.004, 1.0), key(0.5, 2.0)], &mut losses).unwrap();
        assert_eq!(shift, 0.004);
        assert_eq!(doc["range"], json!({"end": 504, "start": 0}));
        assert_eq!(losses.counts.get("time_shifted_negative_origin"), Some(&1));
    }

    #[test]
    fn exposure_tiles_gaps_with_none() {
        let mut losses = Losses::default();
        let column = build_column("cam", &[(10, 19, "A".to_string())], (0, 29), &mut losses)
            .unwrap();
        let cells = column["cells"].as_array().unwrap();
        assert_eq!(cells.len(), 3);
        assert_eq!(cells[0], json!({"asset": "(none)", "end": 9, "start": 0}));
        assert_eq!(cells[1], json!({"asset": "A", "end": 19, "start": 10}));
        assert_eq!(cells[2], json!({"asset": "(none)", "end": 29, "start": 20}));
    }

    fn axis_channels(x: Value, y: Value, z: Value) -> Value {
        Value::Array(vec![x, y, z])
    }

    fn step_channel(value: f64) -> Value {
        channel(&[0], &[(value, STEP, 0.0, 0.0)])
    }

    #[test]
    fn trs_assembly_samples_axes_at_union_frames() {
        let section = vec![
            row("SectionRange", frame_range(0, 20)),
            row(
                "Translation",
                axis_channels(
                    channel(&[0, 10], &[(0.0, LINEAR, 0.0, 0.0), (100.0, LINEAR, 0.0, 0.0)]),
                    channel(&[0, 20], &[(0.0, LINEAR, 0.0, 0.0), (40.0, LINEAR, 0.0, 0.0)]),
                    step_channel(0.0),
                ),
            ),
            row(
                "Rotation",
                axis_channels(step_channel(0.0), step_channel(0.0), step_channel(0.0)),
            ),
            row(
                "Scale",
                axis_channels(step_channel(1.0), step_channel(1.0), step_channel(1.0)),
            ),
        ];
        let mut losses = Losses::default();
        let assembled = trs_section(&section, 0, (30, 1), (0, 20), &mut losses).unwrap();
        let translation = &assembled[0];
        assert_eq!(translation.len(), 3);
        assert_eq!(translation[0].0, 0);
        assert_eq!(translation[0].1, json!([0.0, 0.0, 0.0]));
        assert_eq!(translation[1].0, 10);
        assert_eq!(translation[1].1, json!([100.0, 20.0, 0.0]));
        assert_eq!(translation[2].0, 20);
        assert_eq!(translation[2].1, json!([100.0, 40.0, 0.0]));
        let rotation = &assembled[1];
        assert_eq!(rotation[0].1, json!([0.0, 0.0, 0.0, 1.0]));
        assert_eq!(losses.counts.get("trs_axis_resample"), Some(&1));
    }

    // ---- adversarial controls ----

    #[test]
    fn freeze_refuses_an_already_frozen_document() {
        let doc = json!({"freeze": {"band": "x"}, "name": "n"});
        assert!(freeze_clip(&doc).is_err());
    }

    #[test]
    fn interp_sentinel_refuses() {
        let mut losses = Losses::default();
        assert!(interp_from_number(5, &mut losses).is_err());
        assert!(interp_from_value(&json!("ERichCurveInterpMode::RCIM_MAX"), &mut losses).is_err());
    }

    #[test]
    fn open_range_bound_refuses() {
        let open_upper = strukt(
            "FrameRange",
            vec![
                row("LowerBound", bound("ERangeBoundType::Inclusive", 0)),
                row("UpperBound", bound("ERangeBoundType::Open", 0)),
            ],
        );
        assert!(range_frames(&open_upper).is_err());
    }

    #[test]
    fn channel_length_mismatch_refuses() {
        let mut losses = Losses::default();
        let value = channel(&[0, 10], &[(1.0, LINEAR, 0.0, 0.0)]);
        assert!(channel_from_value(&value, 0, 30, 1, &mut losses).is_err());
    }

    #[test]
    fn frame_rate_missing_denominator_reads_default() {
        // Validation: an unversioned stream omits
        // default-valued properties; FFrameRate's default
        // denominator is 1, so a numerator-only rate is
        // that numerator over 1.
        let rate = json!({"struct": "FrameRate", "properties": [
            {"name": "Numerator", "value": 24000},
        ]});
        assert_eq!(frame_rate(&rate), Some((24000, 1)));
        let full = json!({"struct": "FrameRate", "properties": [
            {"name": "Numerator", "value": 30000},
            {"name": "Denominator", "value": 1001},
        ]});
        assert_eq!(frame_rate(&full), Some((30000, 1001)));
    }

    #[test]
    fn frame_rate_without_numerator_is_no_rate() {
        // Adversarial: a denominator alone, a zero
        // numerator, and a carried zero denominator all
        // refuse rather than invent a rate.
        let den_only = json!({"struct": "FrameRate", "properties": [
            {"name": "Denominator", "value": 1},
        ]});
        assert_eq!(frame_rate(&den_only), None);
        let zero_num = json!({"struct": "FrameRate", "properties": [
            {"name": "Numerator", "value": 0},
        ]});
        assert_eq!(frame_rate(&zero_num), None);
        let zero_den = json!({"struct": "FrameRate", "properties": [
            {"name": "Numerator", "value": 24000},
            {"name": "Denominator", "value": 0},
        ]});
        assert_eq!(frame_rate(&zero_den), None);
    }

    #[test]
    fn curve_frame_collision_refuses() {
        let key = |time: f64| {
            json!({
                "arrive_tangent": 0.0,
                "arrive_tangent_weight": 0,
                "interp": 0,
                "leave_tangent": 0.0,
                "leave_tangent_weight": 0,
                "tangent": 0,
                "time": time,
                "value": 1.0,
                "weight": 0,
            })
        };
        let mut losses = Losses::default();
        // 0.1 ms and 0.4 ms both quantise to frame 0.
        assert!(convert_curve("P", "C", &[key(0.0001), key(0.0004)], &mut losses).is_err());
    }

    #[test]
    fn curve_sentinel_interp_refuses() {
        let key = json!({
            "arrive_tangent": 0.0,
            "arrive_tangent_weight": 0,
            "interp": 5,
            "leave_tangent": 0.0,
            "leave_tangent_weight": 0,
            "tangent": 0,
            "time": 0.0,
            "value": 1.0,
            "weight": 0,
        });
        let mut losses = Losses::default();
        assert!(convert_curve("P", "C", &[key], &mut losses).is_err());
    }

    #[test]
    fn exposure_overlap_refuses() {
        let mut losses = Losses::default();
        let cells = vec![(0, 10, "A".to_string()), (10, 20, "B".to_string())];
        assert!(build_column("cam", &cells, (0, 29), &mut losses).is_err());
    }

    #[test]
    fn emit_document_creates_parent_dirs() {
        let base = std::env::temp_dir().join(format!(
            "ue-convert-emit-{}",
            std::process::id()
        ));
        let doc = json!({
            "channels": [{
                "keys": [{"frame": 0, "interp": "step", "key_type": "keyframe", "value": 1.0}],
                "target": {"kind": "parameter", "name": "X", "property": "value"},
            }],
            "format": "torogao-motion-clip/2",
            "loop": Value::Null,
            "name": "X",
            "range": {"end": 0, "start": 0},
            "rate": {"den": 1, "num": 1000},
            "rig": "0".repeat(64),
        });
        let mut used = BTreeMap::new();
        let mut documents = Vec::new();
        let hash = emit_document(
            &base,
            "curves/Game/X.clip.json",
            &doc,
            &mut used,
            &mut documents,
            json!({"kind": "curve"}),
        )
        .unwrap();
        let written = std::fs::read_to_string(base.join("curves/Game/X.clip.json")).unwrap();
        let parsed: Value = serde_json::from_str(&written).unwrap();
        assert_eq!(parsed["freeze"]["sha256"].as_str(), Some(hash.as_str()));
        assert_eq!(freeze_hash(&parsed), hash);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn trs_missing_axis_refuses() {
        let section = vec![
            row("SectionRange", frame_range(0, 20)),
            row(
                "Translation",
                axis_channels(step_channel(0.0), step_channel(0.0), step_channel(0.0)),
            ),
            row(
                "Rotation",
                axis_channels(step_channel(0.0), step_channel(0.0), step_channel(0.0)),
            ),
            // Scale Z missing: only two scale channels.
            row(
                "Scale",
                Value::Array(vec![step_channel(1.0), step_channel(1.0)]),
            ),
        ];
        let mut losses = Losses::default();
        assert!(trs_section(&section, 0, (30, 1), (0, 20), &mut losses).is_err());
    }

}

#[cfg(test)]
mod tests_e2e {
    use super::tests::*;
    use super::*;
    use crate::uasset::ZenDecodedExport;

    /// A three-export package: a MovieScene, one float
    /// track on one binding, one section with one channel.
    fn seq_fixture(
        range: Value,
        track_name: &str,
        morph: bool,
    ) -> (ZenPackage, Vec<Value>, Vec<ZenDecodedExport>) {
        let package = ZenPackage {
            continuation: "test",
            cooked_header_size: 0,
            exports: Vec::new(),
            header_size: 0,
            imported_hashes: Vec::new(),
            imports: Vec::new(),
            layout: "test",
            names: Vec::new(),
            package_flags: 0,
            package_name_index: 0,
            package_name_number: 0,
            serial_base: 0,
            trailing_bytes: 0,
        };
        let mut header_rows = vec![
            json!({"class_name": "MovieScene", "name": "Seq"}),
            json!({"class_name": "MovieSceneFloatTrack", "name": track_name}),
            json!({"class_name": "MovieSceneFloatSection", "name": "Section"}),
        ];
        if morph {
            header_rows.push(json!({"class_name": "MorphTarget", "name": track_name}));
        }
        let ms_props = Value::Array(vec![
            row(
                "TickResolution",
                strukt(
                    "FrameRate",
                    vec![row("Numerator", json!(30)), row("Denominator", json!(1))],
                ),
            ),
            row("PlaybackRange", range),
            row(
                "ObjectBindings",
                Value::Array(vec![strukt(
                    "MovieSceneBinding",
                    vec![
                        row("BindingName", json!("Hero")),
                        row("ObjectGuid", json!("0123456789abcdef0123456789abcdef")),
                        row("Tracks", Value::Array(vec![json!({"package_index": 2})])),
                    ],
                )]),
            ),
        ]);
        let track_props = Value::Array(vec![row(
            "Sections",
            Value::Array(vec![json!({"package_index": 3})]),
        )]);
        let section_props = Value::Array(vec![
            row("SectionRange", frame_range(0, 90)),
            row(
                "FloatChannel",
                channel(&[0, 30], &[(1.0, LINEAR, 0.0, 0.0), (4.0, LINEAR, 0.0, 0.0)]),
            ),
        ]);
        let entry = |class: &str, name: &str, props: Value| ZenDecodedExport {
            class: class.to_string(),
            kind: "unversioned_properties".to_string(),
            name: name.to_string(),
            native_trailing_bytes: None,
            properties: Some(props),
            refusal: None,
            schema_class: None,
            status: "decoded".to_string(),
        };
        let decoded = vec![
            entry("MovieScene", "Seq", ms_props),
            entry("MovieSceneFloatTrack", track_name, track_props),
            entry("MovieSceneFloatSection", "Section", section_props),
        ];
        (package, header_rows, decoded)
    }

    #[test]
    fn sequence_dispatch_sources_class_from_header_rows() {
        // Regression for the pause-point diagnosis: for
        // container packages the decoded entries carry
        // unresolved `script_import:` class tokens, so
        // dispatch on entry.class never fires. With the
        // header rows carrying the real class names, the
        // same fixture must still convert.
        let (package, header_rows, mut decoded) =
            seq_fixture(frame_range(0, 90), "Track", false);
        for entry in &mut decoded {
            entry.class = "script_import:44f8e9c8ff9e589c".to_string();
        }
        let ctx = PkgCtx {
            name: "Game/Seq",
            package: &package,
            header_rows: &header_rows,
            decoded: Some(&decoded),
            script_objects: None,
        };
        assert_eq!(ctx.class_at(0), Some("MovieScene"));
        assert_eq!(ctx.class_at(1), Some("MovieSceneFloatTrack"));
        let mut losses = Losses::default();
        let mut refusals: Vec<Value> = Vec::new();
        let mut not_in_tranche: BTreeMap<String, u64> = BTreeMap::new();
        let outcome = assemble_sequence(&ctx, 0, &mut losses, &mut refusals, &mut not_in_tranche)
            .unwrap()
            .expect("the sequence converts under header-sourced dispatch");
        assert!(outcome.channels >= 1);
    }

    #[test]
    fn sequence_end_to_end() {
        let (package, header_rows, decoded) = seq_fixture(frame_range(0, 90), "Track", false);
        let ctx = PkgCtx {
            name: "Game/Seq",
            package: &package,
            header_rows: &header_rows,
            decoded: Some(&decoded),
            script_objects: None,
        };
        let mut losses = Losses::default();
        let mut refusals: Vec<Value> = Vec::new();
        let mut not_in_tranche: BTreeMap<String, u64> = BTreeMap::new();
        let outcome = assemble_sequence(&ctx, 0, &mut losses, &mut refusals, &mut not_in_tranche)
            .unwrap()
            .expect("the sequence converts");
        assert_eq!(outcome.channels, 1);
        assert_eq!(outcome.keys, 2);
        let doc = &outcome.doc;
        assert_eq!(doc["rate"], json!({"den": 1, "num": 30}));
        assert_eq!(doc["range"], json!({"end": 90, "start": 0}));
        let target = &doc["channels"][0]["target"];
        assert_eq!(
            target,
            &json!({"kind": "parameter", "name": "Hero/Track", "property": "value"})
        );
        let keys = doc["channels"][0]["keys"].as_array().unwrap();
        assert_eq!(keys[0]["frame"], json!(0));
        assert_eq!(keys[0]["value"], json!(1.0));
        assert_eq!(keys[1]["frame"], json!(30));
        assert_eq!(keys[1]["value"], json!(4.0));
        let frozen = freeze_clip(doc).unwrap();
        assert_eq!(freeze_hash(&frozen), freeze_hash(doc));
    }

    /// Remove the MovieScene's own TickResolution and
    /// optionally stamp one onto its float channel.
    fn strip_ms_rate(decoded: &mut [ZenDecodedExport], channel_rate: Option<(i64, i64)>) {
        if let Some(Value::Array(rows)) = decoded[0].properties.as_mut() {
            rows.retain(|r| r.get("name").and_then(Value::as_str) != Some("TickResolution"));
        }
        if let Some((num, den)) = channel_rate
            && let Some(Value::Array(rows)) = decoded[2].properties.as_mut()
        {
            for r in rows.iter_mut() {
                if r.get("name").and_then(Value::as_str) == Some("FloatChannel")
                    && let Some(chan_rows) = r["value"]["properties"].as_array_mut()
                {
                    chan_rows.push(row(
                        "TickResolution",
                        strukt(
                            "FrameRate",
                            vec![
                                row("Numerator", json!(num)),
                                row("Denominator", json!(den)),
                            ],
                        ),
                    ));
                }
            }
        }
    }

    #[test]
    fn sequence_tick_resolution_falls_back_to_channel_rate() {
        // The widget-MovieScene shape: no TickResolution on
        // the MovieScene itself; its channel carries
        // (60000, 1) natively. The sequence must convert at
        // the channel rate, with the fallback counted.
        let (package, header_rows, mut decoded) =
            seq_fixture(frame_range(0, 90), "Track", false);
        strip_ms_rate(&mut decoded, Some((60000, 1)));
        let ctx = PkgCtx {
            name: "Game/Seq",
            package: &package,
            header_rows: &header_rows,
            decoded: Some(&decoded),
            script_objects: None,
        };
        let mut losses = Losses::default();
        let mut refusals: Vec<Value> = Vec::new();
        let mut not_in_tranche: BTreeMap<String, u64> = BTreeMap::new();
        let outcome = assemble_sequence(&ctx, 0, &mut losses, &mut refusals, &mut not_in_tranche)
            .unwrap()
            .expect("the sequence converts on the channel rate");
        assert_eq!(outcome.doc["rate"], json!({"den": 1, "num": 60000}));
        assert_eq!(losses.counts.get("tick_resolution_from_channels"), Some(&1));
    }

    #[test]
    fn sequence_without_any_tick_resolution_refuses() {
        // Adversarial: neither the MovieScene nor any
        // channel carries a rate — fail closed, by name.
        let (package, header_rows, mut decoded) =
            seq_fixture(frame_range(0, 90), "Track", false);
        strip_ms_rate(&mut decoded, None);
        let ctx = PkgCtx {
            name: "Game/Seq",
            package: &package,
            header_rows: &header_rows,
            decoded: Some(&decoded),
            script_objects: None,
        };
        let mut losses = Losses::default();
        let mut refusals: Vec<Value> = Vec::new();
        let mut not_in_tranche: BTreeMap<String, u64> = BTreeMap::new();
        let err = match assemble_sequence(&ctx, 0, &mut losses, &mut refusals, &mut not_in_tranche)
        {
            Err(err) => err,
            Ok(_) => panic!("no rate anywhere must refuse"),
        };
        assert!(err.contains("no decodable TickResolution"), "{err}");
    }

    #[test]
    fn sequence_morph_track_names_the_morph_channel() {
        let (package, header_rows, decoded) = seq_fixture(frame_range(0, 90), "Smile", true);
        let ctx = PkgCtx {
            name: "Game/Seq",
            package: &package,
            header_rows: &header_rows,
            decoded: Some(&decoded),
            script_objects: None,
        };
        let mut losses = Losses::default();
        let mut refusals: Vec<Value> = Vec::new();
        let mut not_in_tranche: BTreeMap<String, u64> = BTreeMap::new();
        let outcome = assemble_sequence(&ctx, 0, &mut losses, &mut refusals, &mut not_in_tranche)
            .unwrap()
            .expect("the sequence converts");
        assert_eq!(
            outcome.doc["channels"][0]["target"],
            json!({"kind": "morph", "name": "Smile", "property": "weight"})
        );
    }

    #[test]
    fn sequence_open_playback_range_refuses() {
        let open_range = strukt(
            "FrameRange",
            vec![
                row("LowerBound", bound("ERangeBoundType::Inclusive", 0)),
                row("UpperBound", bound("ERangeBoundType::Open", 0)),
            ],
        );
        let (package, header_rows, decoded) = seq_fixture(open_range, "Track", false);
        let ctx = PkgCtx {
            name: "Game/Seq",
            package: &package,
            header_rows: &header_rows,
            decoded: Some(&decoded),
            script_objects: None,
        };
        let mut losses = Losses::default();
        let mut refusals: Vec<Value> = Vec::new();
        let mut not_in_tranche: BTreeMap<String, u64> = BTreeMap::new();
        assert!(
            assemble_sequence(&ctx, 0, &mut losses, &mut refusals, &mut not_in_tranche).is_err()
        );
    }
    #[test]
    fn trs_section_repeated_rows_resolve_by_occurrence() {
        // The corpus shape: nine direct channel rows, three
        // per group under one repeated name, in axis order.
        let mut rows = vec![row("SectionRange", frame_range(0, 20))];
        for _ in 0..3 {
            rows.push(row("Translation", channel(&[0], &[(1.0, STEP, 0.0, 0.0)])));
        }
        for _ in 0..3 {
            rows.push(row("Rotation", channel(&[0], &[(0.0, STEP, 0.0, 0.0)])));
        }
        for _ in 0..3 {
            rows.push(row("Scale", channel(&[0], &[(1.0, STEP, 0.0, 0.0)])));
        }
        let mut losses = Losses::default();
        let assembled = trs_section(&rows, 0, (30, 1), (0, 20), &mut losses)
            .expect("repeated rows resolve to the nine axes");
        assert_eq!(assembled[0][0].1, json!([1.0, 1.0, 1.0]));
        assert_eq!(assembled[2][0].1, json!([1.0, 1.0, 1.0]));
    }

    #[test]
    fn section_range_open_bound_folds_to_clip_range() {
        // UE section ranges commonly carry an open lower
        // bound (unbounded start); within a clip that folds
        // to the clip start, counted as a loss — while a
        // finite bound still folds exactly.
        let open_lower = strukt(
            "FrameRange",
            vec![
                row("LowerBound", bound("ERangeBoundType::Open", 0)),
                row("UpperBound", bound("ERangeBoundType::Inclusive", 50)),
            ],
        );
        let rows = vec![row("SectionRange", open_lower)];
        let mut losses = Losses::default();
        assert_eq!(section_range(&rows, (10, 90), &mut losses).unwrap(), (10, 50));
        assert_eq!(losses.counts.get("section_range_open_bound_folded"), Some(&1));
        let finite = vec![row("SectionRange", frame_range(20, 40))];
        let mut losses = Losses::default();
        assert_eq!(section_range(&finite, (10, 90), &mut losses).unwrap(), (20, 40));
        assert!(losses.counts.is_empty());
    }

    // ---------------------------------------------------------
    // Converter-surfaces rung: validation + adversarial
    // controls for the new pure surfaces machinery.
    // ---------------------------------------------------------

    #[test]
    fn surface_mapping_covers_the_gap_classes() {
        assert_eq!(surface_for_class("StaticMesh"), Some("mesh"));
        assert_eq!(surface_for_class("SkeletalMesh"), Some("mesh"));
        assert_eq!(surface_for_class("Texture2D"), Some("texture"));
        assert_eq!(surface_for_class("SoundWave"), Some("audio"));
        assert_eq!(surface_for_class("AnimSequence"), Some("anim_sequence"));
        assert_eq!(surface_for_class("MorphTarget"), Some("morph_target"));
        assert_eq!(surface_for_class("Function"), Some("blueprint_function"));
        assert_eq!(surface_for_class("CurveFloat"), None);
        assert_eq!(surface_for_class("MovieScene"), None);
    }

    #[test]
    fn texture_tail_census_closes_exactly() {
        // Synthetic tail: 32-byte header, i64 payload size
        // at byte 24, then the payload.
        let mut tail = vec![0u8; 32];
        tail[24..32].copy_from_slice(&5i64.to_le_bytes());
        tail.extend_from_slice(&[1, 2, 3, 4, 5]);
        assert_eq!(texture_tail_census(&tail), Ok((5, 0)));
        // Multi-part: bytes after the first payload are
        // reported, not dropped.
        tail.extend_from_slice(&[9, 9]);
        assert_eq!(texture_tail_census(&tail), Ok((5, 2)));
    }

    #[test]
    fn texture_tail_census_refuses_adversarial_shapes() {
        // Truncated header.
        assert!(texture_tail_census(&[0u8; 16]).is_err());
        // Negative payload size.
        let mut tail = vec![0u8; 32];
        tail[24..32].copy_from_slice(&(-1i64).to_le_bytes());
        assert!(texture_tail_census(&tail).is_err());
        // Payload size overrunning the tail.
        let mut tail = vec![0u8; 32];
        tail[24..32].copy_from_slice(&100i64.to_le_bytes());
        assert!(texture_tail_census(&tail).is_err());
    }

    #[test]
    fn function_script_census_claims_only_the_measured_shape() {
        // The corpus shape: EX_EndOfScript 13 bytes before
        // the end, 8 zero bytes at the end.
        let mut data = vec![0x10u8; 64];
        data[64 - 13] = 0x53;
        for byte in &mut data[64 - 8..] {
            *byte = 0;
        }
        assert_eq!(function_script_census(&data), vec![51]);
        // A stray 0x53 operand byte elsewhere is not claimed.
        let mut data2 = vec![0u8; 64];
        data2[10] = 0x53;
        assert!(function_script_census(&data2).is_empty());
        // Non-zero tail bytes break the shape.
        let mut data3 = vec![0x10u8; 64];
        data3[64 - 13] = 0x53;
        assert!(function_script_census(&data3).is_empty());
        // Too small to carry the shape.
        assert!(function_script_census(&[0x53u8; 8]).is_empty());
    }

    #[test]
    fn evidence_documents_are_deterministic() {
        // Twin-emission of the same evidence document
        // yields the same recorded hash (the live twin-run
        // gate covers the whole tree; this pins the unit).
        let doc = json!({
            "class": "Texture2D",
            "format": "fathom-cooked-evidence/1",
            "kind": "texture",
        });
        let dir = std::env::temp_dir().join(format!("ue-evidence-test-{}", std::process::id()));
        let mut used = BTreeMap::new();
        let mut docs: Vec<Value> = Vec::new();
        let rel = evidence_rel_path("texture", "/Game/T", "T", 0, &used).expect("path");
        let first = emit_evidence(&dir, &rel, &doc, &mut used, &mut docs, json!({})).expect("emit");
        let mut used2 = BTreeMap::new();
        let mut docs2: Vec<Value> = Vec::new();
        let second = emit_evidence(&dir, &rel, &doc, &mut used2, &mut docs2, json!({})).expect("emit");
        assert_eq!(first, second);
        assert_eq!(first, sha256_hex(canonical_json(&doc).as_bytes()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn evidence_paths_collide_by_name() {
        let mut used = BTreeMap::new();
        let first = evidence_rel_path("mesh", "/Game/M", "A", 0, &used).expect("path");
        used.insert(first.clone(), first.clone());
        let second = evidence_rel_path("mesh", "/Game/M", "B", 1, &used).expect("path");
        assert_ne!(first, second);
        assert!(second.contains("/B.evidence.json"));
    }

}
