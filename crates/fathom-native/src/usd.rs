//! USD (Pixar Universal Scene Description) time-sample census.
//!
//! Clean-room reader for the binary crate encoding (`.usdc`,
//! file format versions 0.4.0 through 0.8.x) and for `.usdz`
//! packages whose root layer is a crate file. Landed from the
//! KC6 re-scope (Owner ruling 2026-12-28): KC6's static-only USD
//! reader stopped at its brief's stop condition when 2 of the 5
//! corpus specimens proved animation-bearing; the re-scope the
//! Owner chose is this read-and-report reader — it reports which
//! prims carry animation, per-attribute time-sample counts, time
//! ranges, and frame rates, and claims nothing beyond the report:
//! no ingest, no playback, no conversion.
//!
//! The crate layout implemented here follows the format as
//! written by OpenUSD's crate writer (bootstrap, table of
//! contents, and the TOKENS / STRINGS / FIELDS / FIELDSETS /
//! PATHS / SPECS structural sections, with TfFastCompression
//! (chunked LZ4) and the crate integer coding for the index
//! streams). Format behaviour was verified against the corpus
//! specimen set of record (KEEPER-CURE-11 phase 1): five `.usdz`
//! packages, all crate 0.8.0.
//!
//! Fail-closed discipline, kept from the other census readers:
//! a payload counts as parsed only when every structural section
//! decodes within the file's bounds and the spec/field/path
//! tables reconcile. A text (`.usda`) root layer is
//! `refused_format` by name (this reader implements the crate
//! encoding only); a crate version outside 0.4.0..=0.8.x is
//! `refused_version` by name; a truncated or internally
//! inconsistent crate is `failed` with the defect named. Nothing
//! is guessed and nothing panics on hostile input: every read is
//! bounds-checked.
//!
//! BLOCH: origin_lane=kc-usd-rescope, content_label=sfw for the
//! mechanism — a public-format census parser. The corpus the
//! census was proven on does not cross; the committed fixtures
//! are synthetic stages authored for this gate with the
//! reference implementation (see tests/fixtures/usd/PROVENANCE).

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::ARCHIVE_TARGET_BYTES_MAX;
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

/// Hard caps (Tiger Style bounded work). The largest corpus
/// specimen of record carries 571 specs / 327 fields; these caps
/// sit orders of magnitude above the evidenced set while keeping
/// a hostile header from allocating unbounded memory.
const MAX_TOKENS: u64 = 1 << 22;
const MAX_SPECS: u64 = 1 << 22;
const MAX_PATHS: u64 = 1 << 22;
const MAX_FIELDS: u64 = 1 << 22;
const MAX_FIELDSET_ENTRIES: u64 = 1 << 24;
const MAX_TOKEN_BYTES: u64 = 1 << 28;
const MAX_TIME_SAMPLES: u64 = 1 << 24;

const SPEC_TYPE_ATTRIBUTE: u32 = 1;
const SPEC_TYPE_PRIM: u32 = 6;
const SPEC_TYPE_PSEUDO_ROOT: u32 = 7;

/// Crate value type enumerants (crateDataTypes.h of record).
/// Only the names this census reports are listed; the numeric
/// values are the format's and never change.
fn value_type_name(t: u8) -> String {
    let name = match t {
        0 => "Invalid",
        1 => "Bool",
        2 => "UChar",
        3 => "Int",
        4 => "UInt",
        5 => "Int64",
        6 => "UInt64",
        7 => "Half",
        8 => "Float",
        9 => "Double",
        10 => "String",
        11 => "Token",
        12 => "AssetPath",
        13 => "Matrix2d",
        14 => "Matrix3d",
        15 => "Matrix4d",
        16 => "Quatd",
        17 => "Quatf",
        18 => "Quath",
        19 => "Vec2d",
        20 => "Vec2f",
        21 => "Vec2h",
        22 => "Vec2i",
        23 => "Vec3d",
        24 => "Vec3f",
        25 => "Vec3h",
        26 => "Vec3i",
        27 => "Vec4d",
        28 => "Vec4f",
        29 => "Vec4h",
        30 => "Vec4i",
        31 => "Dictionary",
        32 => "TokenListOp",
        33 => "StringListOp",
        34 => "PathListOp",
        35 => "ReferenceListOp",
        36 => "IntListOp",
        37 => "Int64ListOp",
        38 => "UIntListOp",
        39 => "UInt64ListOp",
        40 => "PathVector",
        41 => "TokenVector",
        42 => "Specifier",
        43 => "Permission",
        44 => "Variability",
        45 => "VariantSelectionMap",
        46 => "TimeSamples",
        47 => "Payload",
        48 => "DoubleVector",
        49 => "LayerOffsetVector",
        50 => "StringVector",
        51 => "ValueBlock",
        52 => "Value",
        53 => "UnregisteredValue",
        54 => "UnregisteredValueListOp",
        55 => "PayloadListOp",
        56 => "TimeCode",
        57 => "PathExpression",
        58 => "Relocates",
        59 => "Spline",
        _ => return format!("Type{t}"),
    };
    name.to_string()
}

#[derive(Debug, Clone)]
pub struct TimeSampledAttribute {
    /// Full attribute path, e.g. `/char/skin0/Idle.translations`.
    pub path: String,
    /// The prim that carries the attribute (path minus the
    /// trailing `.attribute` element).
    pub prim_path: String,
    /// Attribute name (the trailing path element).
    pub attribute: String,
    /// Authored Sdf value type name from the attribute's
    /// `typeName` field, when present (e.g. `vector3f[]`).
    pub authored_type: Option<String>,
    /// Crate value type of the sampled values (e.g. `Quatf`).
    pub sample_value_type: String,
    pub samples: usize,
    pub first_time: f64,
    pub last_time: f64,
}

#[derive(Debug, Clone)]
pub struct LayerCensus {
    pub version: String,
    pub specs: usize,
    pub paths: usize,
    pub tokens: usize,
    pub strings: usize,
    pub fields: usize,
    pub field_set_entries: usize,
    pub prims: usize,
    /// Prim count by authored `typeName` (untyped prims counted
    /// under the empty name).
    pub prim_types: BTreeMap<String, usize>,
    pub start_time_code: Option<f64>,
    pub end_time_code: Option<f64>,
    pub time_codes_per_second: Option<f64>,
    pub frames_per_second: Option<f64>,
    /// Paths of prims whose `typeName` is `SkelAnimation`.
    pub skel_animation_prims: Vec<String>,
    pub time_sampled_attributes: Vec<TimeSampledAttribute>,
}

impl LayerCensus {
    pub fn animation_bearing(&self) -> bool {
        !self.time_sampled_attributes.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct PackageCensus {
    /// Zip entry names of a `.usdz` package, in archive order;
    /// empty for a loose `.usdc` layer.
    pub package_entries: Vec<String>,
    /// Name of the root layer entry inside the package, or the
    /// file name for a loose layer.
    pub root_layer: String,
    pub layer: LayerCensus,
}

#[derive(Debug)]
pub enum Outcome {
    Parsed(Box<PackageCensus>),
    RefusedFormat(String),
    RefusedVersion(String),
    Failed(String),
}

fn failed<T>(msg: impl Into<String>) -> Result<T, String> {
    Err(msg.into())
}

/// Bounds-checked little-endian cursor over a byte slice. Every
/// failure is a named `Err`, never a panic.
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8], pos: usize) -> Self {
        Cursor { bytes, pos }
    }
    fn take(&mut self, n: usize, what: &str) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|e| *e <= self.bytes.len())
            .ok_or_else(|| format!("crate truncated: {what} extends past end of file"))?;
        let out = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(out)
    }
    fn u64(&mut self, what: &str) -> Result<u64, String> {
        let b = self.take(8, what)?;
        Ok(u64::from_le_bytes(b.try_into().expect("8 bytes")))
    }
    fn i64(&mut self, what: &str) -> Result<i64, String> {
        Ok(self.u64(what)? as i64)
    }
    fn u32(&mut self, what: &str) -> Result<u32, String> {
        let b = self.take(4, what)?;
        Ok(u32::from_le_bytes(b.try_into().expect("4 bytes")))
    }
}

fn read_u64_at(bytes: &[u8], off: usize, what: &str) -> Result<u64, String> {
    let end = off
        .checked_add(8)
        .filter(|e| *e <= bytes.len())
        .ok_or_else(|| format!("crate truncated: {what} extends past end of file"))?;
    Ok(u64::from_le_bytes(
        bytes[off..end].try_into().expect("8 bytes"),
    ))
}

fn read_i64_at(bytes: &[u8], off: usize, what: &str) -> Result<i64, String> {
    Ok(read_u64_at(bytes, off, what)? as i64)
}

/// TfFastCompression decompression: a leading chunk-count byte;
/// zero means the remainder is a single raw LZ4 block, otherwise
/// that many (i32 size + LZ4 block) chunks follow. `max_out`
/// bounds the allocation.
fn fast_decompress(data: &[u8], max_out: usize, what: &str) -> Result<Vec<u8>, String> {
    if data.is_empty() {
        return failed(format!("crate corrupt: {what} compression stream is empty"));
    }
    let n_chunks = data[0];
    let mut out = vec![0u8; max_out];
    if n_chunks == 0 {
        let n = lz4_flex::block::decompress_into(&data[1..], &mut out)
            .map_err(|e| format!("crate corrupt: {what} LZ4 block does not decode: {e}"))?;
        out.truncate(n);
        return Ok(out);
    }
    let mut written = 0usize;
    let mut pos = 1usize;
    for _ in 0..n_chunks {
        if pos + 4 > data.len() {
            return failed(format!("crate truncated: {what} chunk header past end"));
        }
        let chunk_size = i32::from_le_bytes(data[pos..pos + 4].try_into().expect("4 bytes"));
        pos += 4;
        if chunk_size < 0 || pos + chunk_size as usize > data.len() {
            return failed(format!(
                "crate corrupt: {what} chunk size {chunk_size} out of bounds"
            ));
        }
        let n = lz4_flex::block::decompress_into(
            &data[pos..pos + chunk_size as usize],
            &mut out[written..],
        )
        .map_err(|e| format!("crate corrupt: {what} LZ4 chunk does not decode: {e}"))?;
        written += n;
        pos += chunk_size as usize;
    }
    out.truncate(written);
    Ok(out)
}

/// The crate integer coding: the encoded form is the
/// TfFastCompression of (common difference value, 2-bit codes,
/// variable-width differences); decoding reconstructs the values
/// by prefix-summing the differences. All crate index streams
/// are 32-bit; the caller wraps to the unsigned interpretation
/// where the format's index type is unsigned.
fn decode_compressed_ints(data: &[u8], count: usize, what: &str) -> Result<Vec<i64>, String> {
    if count == 0 {
        return Ok(Vec::new());
    }
    // Working-space size of record for the encoded form:
    // common value + codes + worst-case variable data.
    let max_encoded = 4 + (2 * count).div_ceil(8) + 4 * count;
    let raw = fast_decompress(data, max_encoded, what)?;
    if raw.len() < 4 {
        return failed(format!("crate corrupt: {what} integer stream too short"));
    }
    let common = i32::from_le_bytes(raw[0..4].try_into().expect("4 bytes")) as i64;
    let codes_off = 4usize;
    let vints_off = codes_off + (2 * count).div_ceil(8);
    if raw.len() < vints_off {
        return failed(format!(
            "crate corrupt: {what} integer codes extend past the decoded stream"
        ));
    }
    let mut out = Vec::with_capacity(count);
    let mut prev: i64 = 0;
    let mut vp = vints_off;
    for i in 0..count {
        let code = (raw[codes_off + i / 4] >> (2 * (i % 4))) & 3;
        let diff: i64 = match code {
            0 => common,
            1 => {
                if vp + 1 > raw.len() {
                    return failed(format!("crate corrupt: {what} integer data truncated"));
                }
                let v = raw[vp] as i8 as i64;
                vp += 1;
                v
            }
            2 => {
                if vp + 2 > raw.len() {
                    return failed(format!("crate corrupt: {what} integer data truncated"));
                }
                let v = i16::from_le_bytes(raw[vp..vp + 2].try_into().expect("2 bytes")) as i64;
                vp += 2;
                v
            }
            _ => {
                if vp + 4 > raw.len() {
                    return failed(format!("crate corrupt: {what} integer data truncated"));
                }
                let v = i32::from_le_bytes(raw[vp..vp + 4].try_into().expect("4 bytes")) as i64;
                vp += 4;
                v
            }
        };
        prev = prev.wrapping_add(diff);
        out.push(prev);
    }
    Ok(out)
}

/// One length-prefixed compressed-int stream inside a section:
/// a u64 compressed size followed by that many bytes.
fn read_int_stream(cur: &mut Cursor, count: usize, what: &str) -> Result<Vec<i64>, String> {
    let size = cur.u64(what)?;
    let size = usize::try_from(size)
        .map_err(|_| format!("crate corrupt: {what} stream size {size} out of range"))?;
    let data = cur.take(size, what)?;
    decode_compressed_ints(data, count, what)
}

struct ValueRep(u64);

impl ValueRep {
    fn ty(&self) -> u8 {
        ((self.0 >> 48) & 0xFF) as u8
    }
    fn is_inlined(&self) -> bool {
        (self.0 >> 62) & 1 != 0
    }
    fn payload(&self) -> u64 {
        self.0 & ((1u64 << 48) - 1)
    }
}

struct Field {
    token: usize,
    rep: ValueRep,
}

struct Spec {
    path: String,
    spec_type: u32,
    fields: Vec<usize>, // indexes into the fields table
}

/// Decode one crate layer's bytes into a census.
fn parse_crate(bytes: &[u8]) -> Result<LayerCensus, Outcome> {
    let fail = |m: String| Outcome::Failed(m);
    if bytes.len() < 24 {
        return Err(Outcome::RefusedFormat(
            "payload too small to be a USD crate file".to_string(),
        ));
    }
    if &bytes[0..8] != b"PXR-USDC" {
        return Err(Outcome::RefusedFormat(
            "payload does not carry the PXR-USDC crate magic".to_string(),
        ));
    }
    let (maj, min, pat) = (bytes[8], bytes[9], bytes[10]);
    if !(maj == 0 && (4..=8).contains(&min)) {
        return Err(Outcome::RefusedVersion(format!(
            "crate file version {maj}.{min}.{pat}: this reader implements 0.4.0 through 0.8.x"
        )));
    }
    let version = format!("{maj}.{min}.{pat}");
    let toc_off = match read_u64_at(bytes, 16, "bootstrap table-of-contents offset") {
        Ok(v) => v as usize,
        Err(m) => return Err(fail(m)),
    };
    // Table of contents: u64 section count, then per section a
    // 16-byte name and i64 start / i64 size.
    let mut cur = Cursor::new(bytes, toc_off);
    let n_sections = cur.u64("table of contents").map_err(fail)?;
    if n_sections > 64 {
        return Err(fail(format!(
            "crate corrupt: table of contents claims {n_sections} sections"
        )));
    }
    let mut sections: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for _ in 0..n_sections {
        let name_bytes = cur.take(16, "table of contents entry").map_err(fail)?;
        let name_end = name_bytes
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(name_bytes.len());
        let name = String::from_utf8_lossy(&name_bytes[..name_end]).into_owned();
        let start = cur.i64("section start").map_err(fail)?;
        let size = cur.i64("section size").map_err(fail)?;
        if start < 0 || size < 0 {
            return Err(fail(format!(
                "crate corrupt: section {name} has negative start or size"
            )));
        }
        let (start, size) = (start as usize, size as usize);
        if start.checked_add(size).is_none_or(|e| e > bytes.len()) {
            return Err(fail(format!(
                "crate truncated: section {name} extends past end of file"
            )));
        }
        sections.insert(name, (start, size));
    }
    let section = |name: &str| -> Result<(usize, usize), Outcome> {
        sections
            .get(name)
            .copied()
            .ok_or_else(|| fail(format!("crate corrupt: no {name} section")))
    };

    // TOKENS: u64 count, u64 uncompressed size, u64 compressed
    // size, then the TfFastCompression stream of NUL-terminated
    // token strings.
    let (start, _) = section("TOKENS")?;
    let mut cur = Cursor::new(bytes, start);
    let n_tokens = cur.u64("token count").map_err(fail)?;
    if n_tokens > MAX_TOKENS {
        return Err(fail(format!(
            "crate corrupt: token count {n_tokens} over the census cap"
        )));
    }
    let token_bytes = cur.u64("token data size").map_err(fail)?;
    if token_bytes > MAX_TOKEN_BYTES {
        return Err(fail(format!(
            "crate corrupt: token data size {token_bytes} over the census cap"
        )));
    }
    let comp_size = cur.u64("token compressed size").map_err(fail)?;
    let comp = cur
        .take(
            usize::try_from(comp_size).unwrap_or(usize::MAX),
            "token data",
        )
        .map_err(fail)?;
    let chars = fast_decompress(comp, token_bytes as usize, "tokens").map_err(fail)?;
    if chars.len() as u64 != token_bytes {
        return Err(fail(format!(
            "crate corrupt: token data decoded to {} bytes, header claims {token_bytes}",
            chars.len()
        )));
    }
    let mut tokens: Vec<String> = Vec::with_capacity(n_tokens as usize);
    let mut p = 0usize;
    for _ in 0..n_tokens {
        let rel = chars[p..]
            .iter()
            .position(|b| *b == 0)
            .ok_or_else(|| fail("crate corrupt: token string is not NUL-terminated".to_string()))?;
        tokens.push(String::from_utf8_lossy(&chars[p..p + rel]).into_owned());
        p += rel + 1;
    }

    // STRINGS: u64 count, then that many u32 token indexes.
    let (start, _) = section("STRINGS")?;
    let mut cur = Cursor::new(bytes, start);
    let n_strings = cur.u64("string count").map_err(fail)?;
    if n_strings > MAX_TOKENS {
        return Err(fail(format!(
            "crate corrupt: string count {n_strings} over the census cap"
        )));
    }
    for _ in 0..n_strings {
        cur.u32("string token index").map_err(fail)?;
    }

    // FIELDS: u64 count, one compressed-int stream of token
    // indexes, then a u64 size + TfFastCompression stream of
    // 8-byte value reps.
    let (start, _) = section("FIELDS")?;
    let mut cur = Cursor::new(bytes, start);
    let n_fields = cur.u64("field count").map_err(fail)?;
    if n_fields > MAX_FIELDS {
        return Err(fail(format!(
            "crate corrupt: field count {n_fields} over the census cap"
        )));
    }
    let field_tokens =
        read_int_stream(&mut cur, n_fields as usize, "field token indexes").map_err(fail)?;
    let reps_size = cur.u64("field value reps size").map_err(fail)?;
    let reps_size = usize::try_from(reps_size)
        .map_err(|_| fail("crate corrupt: field value reps size out of range".to_string()))?;
    let reps_raw = cur.take(reps_size, "field value reps").map_err(fail)?;
    let reps =
        fast_decompress(reps_raw, n_fields as usize * 8, "field value reps").map_err(fail)?;
    if reps.len() as u64 != n_fields * 8 {
        return Err(fail(format!(
            "crate corrupt: field value reps decoded to {} bytes for {n_fields} fields",
            reps.len()
        )));
    }
    let mut fields: Vec<Field> = Vec::with_capacity(n_fields as usize);
    for i in 0..n_fields as usize {
        let token = field_tokens[i];
        if token < 0 || token as u64 >= n_tokens {
            return Err(fail(format!(
                "crate corrupt: field {i} names token {token}, outside the token table"
            )));
        }
        let rep = u64::from_le_bytes(reps[i * 8..i * 8 + 8].try_into().expect("8 bytes"));
        fields.push(Field {
            token: token as usize,
            rep: ValueRep(rep),
        });
    }

    // FIELDSETS: u64 entry count, one compressed-int stream.
    // Entries are field indexes; 0xFFFFFFFF terminates a run.
    let (start, _) = section("FIELDSETS")?;
    let mut cur = Cursor::new(bytes, start);
    let n_entries = cur.u64("field set entry count").map_err(fail)?;
    if n_entries > MAX_FIELDSET_ENTRIES {
        return Err(fail(format!(
            "crate corrupt: field set entry count {n_entries} over the census cap"
        )));
    }
    let fieldsets =
        read_int_stream(&mut cur, n_entries as usize, "field set entries").map_err(fail)?;
    let fieldsets: Vec<u32> = fieldsets.iter().map(|v| *v as u32).collect();

    // PATHS: u64 total path count, then the compressed encoding:
    // u64 encoded count and three compressed-int streams (path
    // indexes, element token indexes — negative marks a property
    // element — and jumps).
    let (start, _) = section("PATHS")?;
    let mut cur = Cursor::new(bytes, start);
    let n_paths = cur.u64("path count").map_err(fail)?;
    if n_paths > MAX_PATHS {
        return Err(fail(format!(
            "crate corrupt: path count {n_paths} over the census cap"
        )));
    }
    let n_encoded = cur.u64("encoded path count").map_err(fail)?;
    if n_encoded > n_paths {
        return Err(fail(format!(
            "crate corrupt: encoded path count {n_encoded} exceeds path count {n_paths}"
        )));
    }
    let n_enc = n_encoded as usize;
    let path_indexes = read_int_stream(&mut cur, n_enc, "path indexes").map_err(fail)?;
    let elem_tokens = read_int_stream(&mut cur, n_enc, "path element tokens").map_err(fail)?;
    let jumps = read_int_stream(&mut cur, n_enc, "path jumps").map_err(fail)?;
    let mut paths: Vec<String> = vec![String::new(); n_paths as usize];
    fn build_paths(
        cur: usize,
        parent: &str,
        path_indexes: &[i64],
        elem_tokens: &[i64],
        jumps: &[i64],
        tokens: &[String],
        paths: &mut [String],
    ) -> Result<(), String> {
        let mut cur = cur;
        let mut parent = parent.to_string();
        loop {
            if cur >= path_indexes.len() {
                return Err(
                    "crate corrupt: path encoding walks past the encoded path table".to_string(),
                );
            }
            let this = cur;
            cur += 1;
            let slot = path_indexes[this];
            if slot < 0 || slot as usize >= paths.len() {
                return Err(format!(
                    "crate corrupt: path index {slot} outside the path table"
                ));
            }
            let new_path = if parent.is_empty() {
                "/".to_string()
            } else {
                let raw = elem_tokens[this];
                let is_property = raw < 0;
                let token_index = raw.unsigned_abs() as usize;
                let elem = tokens.get(token_index).ok_or_else(|| {
                    format!(
                        "crate corrupt: path element token {token_index} outside the token table"
                    )
                })?;
                if parent == "/" {
                    format!("/{elem}")
                } else if is_property {
                    format!("{parent}.{elem}")
                } else {
                    format!("{parent}/{elem}")
                }
            };
            paths[slot as usize] = new_path.clone();
            let jump = jumps[this];
            let has_child = jump > 0 || jump == -1;
            let has_sibling = jump >= 0;
            if has_child {
                if has_sibling {
                    let sibling = this
                        .checked_add(jump as usize)
                        .filter(|s| *s < path_indexes.len())
                        .ok_or_else(|| {
                            "crate corrupt: path sibling jump outside the encoded path table"
                                .to_string()
                        })?;
                    build_paths(
                        sibling,
                        &parent,
                        path_indexes,
                        elem_tokens,
                        jumps,
                        tokens,
                        paths,
                    )?;
                }
                parent = new_path;
            }
            if !has_child && !has_sibling {
                return Ok(());
            }
        }
    }
    if n_enc > 0 {
        build_paths(
            0,
            "",
            &path_indexes,
            &elem_tokens,
            &jumps,
            &tokens,
            &mut paths,
        )
        .map_err(fail)?;
    }

    // SPECS: u64 count, then three compressed-int streams (path
    // indexes, field set indexes, spec types).
    let (start, _) = section("SPECS")?;
    let mut cur = Cursor::new(bytes, start);
    let n_specs = cur.u64("spec count").map_err(fail)?;
    if n_specs > MAX_SPECS {
        return Err(fail(format!(
            "crate corrupt: spec count {n_specs} over the census cap"
        )));
    }
    let n_sp = n_specs as usize;
    let spec_paths = read_int_stream(&mut cur, n_sp, "spec path indexes").map_err(fail)?;
    let spec_fsets = read_int_stream(&mut cur, n_sp, "spec field set indexes").map_err(fail)?;
    let spec_types = read_int_stream(&mut cur, n_sp, "spec types").map_err(fail)?;
    let mut specs: Vec<Spec> = Vec::with_capacity(n_sp);
    for i in 0..n_sp {
        let path_index = spec_paths[i];
        if path_index < 0 || path_index as u64 >= n_paths {
            return Err(fail(format!(
                "crate corrupt: spec {i} names path {path_index}, outside the path table"
            )));
        }
        let mut field_indexes = Vec::new();
        let mut j = spec_fsets[i];
        if j < 0 {
            return Err(fail(format!(
                "crate corrupt: spec {i} has a negative field set index"
            )));
        }
        while (j as usize) < fieldsets.len() && fieldsets[j as usize] != u32::MAX {
            let fi = fieldsets[j as usize] as usize;
            if fi >= fields.len() {
                return Err(fail(format!(
                    "crate corrupt: field set names field {fi}, outside the field table"
                )));
            }
            field_indexes.push(fi);
            j += 1;
        }
        specs.push(Spec {
            path: paths[path_index as usize].clone(),
            spec_type: spec_types[i] as u32,
            fields: field_indexes,
        });
    }

    // Value helpers, closed over this layer's bytes and tables.
    let token_value = |rep: &ValueRep| -> Result<String, String> {
        if rep.ty() != 11 {
            return Err(format!(
                "crate corrupt: token value carries value type {}",
                rep.ty()
            ));
        }
        let index = if rep.is_inlined() {
            rep.payload() as usize
        } else {
            let off = usize::try_from(rep.payload())
                .map_err(|_| "crate corrupt: token value offset out of range".to_string())?;
            let mut c = Cursor::new(bytes, off);
            c.u32("token value")? as usize
        };
        tokens.get(index).cloned().ok_or_else(|| {
            format!("crate corrupt: token value names token {index}, outside the token table")
        })
    };
    let double_value = |rep: &ValueRep| -> Result<f64, String> {
        if rep.is_inlined() {
            // Inlined floating values are stored as the f32 bit
            // pattern in the low 32 payload bits (crate value
            // inliners of record).
            let bits = (rep.payload() & 0xFFFF_FFFF) as u32;
            return Ok(f32::from_bits(bits) as f64);
        }
        let off = usize::try_from(rep.payload())
            .map_err(|_| "crate corrupt: double value offset out of range".to_string())?;
        let b = bytes
            .get(off..off + 8)
            .ok_or_else(|| "crate truncated: double value extends past end of file".to_string())?;
        Ok(f64::from_le_bytes(b.try_into().expect("8 bytes")))
    };
    // A time-sampled value blob: at the rep payload sits an
    // i64 jump cell to the times rep, after which a second jump
    // cell leads to (u64 sample count, sample value reps). The
    // times rep addresses a double array (u64 count + elements;
    // pre-0.7.0 crates use a u32 count).
    let time_samples = |rep: &ValueRep| -> Result<(Vec<f64>, Vec<ValueRep>), String> {
        let base = usize::try_from(rep.payload())
            .map_err(|_| "crate corrupt: time samples offset out of range".to_string())?;
        let jump = read_i64_at(bytes, base, "time samples jump")?;
        let pos = base
            .checked_add_signed(jump as isize)
            .filter(|p| *p <= bytes.len())
            .ok_or_else(|| "crate corrupt: time samples jump leaves the file".to_string())?;
        let times_rep = ValueRep(read_u64_at(bytes, pos, "time samples times rep")?);
        if times_rep.ty() != 48 {
            return Err(format!(
                "crate corrupt: time samples times carry value type {} (expected DoubleVector, type 48)",
                times_rep.ty()
            ));
        }
        let arr_off = usize::try_from(times_rep.payload())
            .map_err(|_| "crate corrupt: time samples times offset out of range".to_string())?;
        let (count, data_off) = if min >= 7 {
            (
                read_u64_at(bytes, arr_off, "time samples times count")?,
                arr_off + 8,
            )
        } else {
            let mut c = Cursor::new(bytes, arr_off);
            (c.u32("time samples times count")? as u64, arr_off + 4)
        };
        if count > MAX_TIME_SAMPLES {
            return Err(format!(
                "crate corrupt: time samples claim {count} samples, over the census cap"
            ));
        }
        let mut times = Vec::with_capacity(count as usize);
        for i in 0..count as usize {
            let off = data_off + i * 8;
            let b = bytes.get(off..off + 8).ok_or_else(|| {
                "crate truncated: time samples times extend past end of file".to_string()
            })?;
            times.push(f64::from_le_bytes(b.try_into().expect("8 bytes")));
        }
        let cell = pos + 8;
        let jump2 = read_i64_at(bytes, cell, "time samples values jump")?;
        let vpos = cell
            .checked_add_signed(jump2 as isize)
            .filter(|p| *p <= bytes.len())
            .ok_or_else(|| "crate corrupt: time samples values jump leaves the file".to_string())?;
        let num_values = read_u64_at(bytes, vpos, "time samples value count")?;
        if num_values != count {
            return Err(format!(
                "crate corrupt: time samples carry {count} times but {num_values} values"
            ));
        }
        let mut reps = Vec::with_capacity(num_values as usize);
        for i in 0..num_values as usize {
            reps.push(ValueRep(read_u64_at(
                bytes,
                vpos + 8 + i * 8,
                "time samples value rep",
            )?));
        }
        Ok((times, reps))
    };

    let mut census = LayerCensus {
        version,
        specs: n_specs as usize,
        paths: n_paths as usize,
        tokens: n_tokens as usize,
        strings: n_strings as usize,
        fields: n_fields as usize,
        field_set_entries: n_entries as usize,
        prims: 0,
        prim_types: BTreeMap::new(),
        start_time_code: None,
        end_time_code: None,
        time_codes_per_second: None,
        frames_per_second: None,
        skel_animation_prims: Vec::new(),
        time_sampled_attributes: Vec::new(),
    };

    for spec in &specs {
        // Authored typeName of this spec, when it carries one.
        let mut type_name: Option<String> = None;
        for &fi in &spec.fields {
            let f = &fields[fi];
            if tokens[f.token] == "typeName" {
                type_name = Some(token_value(&f.rep).map_err(fail)?);
            }
        }
        match spec.spec_type {
            SPEC_TYPE_PSEUDO_ROOT => {
                for &fi in &spec.fields {
                    let f = &fields[fi];
                    let slot = match tokens[f.token].as_str() {
                        "startTimeCode" => &mut census.start_time_code,
                        "endTimeCode" => &mut census.end_time_code,
                        "timeCodesPerSecond" => &mut census.time_codes_per_second,
                        "framesPerSecond" => &mut census.frames_per_second,
                        _ => continue,
                    };
                    if f.rep.ty() == 9 || f.rep.ty() == 56 {
                        *slot = Some(double_value(&f.rep).map_err(fail)?);
                    }
                }
            }
            SPEC_TYPE_PRIM => {
                census.prims += 1;
                let name = type_name.clone().unwrap_or_default();
                if name == "SkelAnimation" {
                    census.skel_animation_prims.push(spec.path.clone());
                }
                *census.prim_types.entry(name).or_insert(0) += 1;
            }
            SPEC_TYPE_ATTRIBUTE => {
                for &fi in &spec.fields {
                    let f = &fields[fi];
                    if f.rep.ty() == 46 {
                        let (times, value_reps) = time_samples(&f.rep).map_err(fail)?;
                        let (prim_path, attribute) = match spec.path.rsplit_once('.') {
                            Some((p, a)) => (p.to_string(), a.to_string()),
                            None => (String::new(), spec.path.clone()),
                        };
                        census.time_sampled_attributes.push(TimeSampledAttribute {
                            path: spec.path.clone(),
                            prim_path,
                            attribute,
                            authored_type: type_name.clone(),
                            sample_value_type: value_type_name(
                                value_reps.first().map(|r| r.ty()).unwrap_or(0),
                            ),
                            samples: times.len(),
                            first_time: times.first().copied().unwrap_or(0.0),
                            last_time: times.last().copied().unwrap_or(0.0),
                        });
                    }
                }
            }
            _ => {}
        }
    }
    census
        .time_sampled_attributes
        .sort_by(|a, b| a.path.cmp(&b.path));
    census.skel_animation_prims.sort();
    Ok(census)
}

/// Census one payload: a `.usdz` package (zip) or a loose crate
/// layer, from raw bytes.
pub fn parse_usd_bytes(bytes: &[u8]) -> Outcome {
    if bytes.starts_with(b"PK\x03\x04") {
        return parse_package(bytes);
    }
    if bytes.starts_with(b"#usda") {
        return Outcome::RefusedFormat(
            "text USD (.usda) layer: census_usd reads the binary crate encoding only".to_string(),
        );
    }
    match parse_crate(bytes) {
        Ok(layer) => Outcome::Parsed(Box::new(PackageCensus {
            package_entries: Vec::new(),
            root_layer: String::new(),
            layer,
        })),
        Err(o) => o,
    }
}

/// Package route: the zip census lives in `archive` and works
/// on files, so packages are handled by `census_usd_file`; the
/// byte route names that limit instead of duplicating the zip
/// reader.
fn parse_package(_bytes: &[u8]) -> Outcome {
    Outcome::Failed(
        "usdz package supplied as bytes: package census runs on files (census_usd_file)"
            .to_string(),
    )
}

/// Census one USD file on disk (`.usdz` package or `.usdc`
/// layer).
pub fn census_usd_file(path: &Path) -> Outcome {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            return Outcome::Failed(format!("cannot open {}: {e}", path.display()));
        }
    };
    let file_len = match file.metadata() {
        Ok(m) => m.len(),
        Err(e) => {
            return Outcome::Failed(format!("cannot stat {}: {e}", path.display()));
        }
    };
    let mut head = [0u8; 8];
    {
        use std::io::Read;
        let mut f2 = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) => return Outcome::Failed(format!("cannot open {}: {e}", path.display())),
        };
        let _ = f2.read(&mut head);
    }
    if head.starts_with(b"PK\x03\x04") {
        let archive = match crate::archive::parse_zip(&mut file, file_len) {
            Ok(a) => a,
            Err(e) => return Outcome::Failed(format!("usdz package does not parse: {e}")),
        };
        let entries: Vec<String> = archive.entries.iter().map(|e| e.name.clone()).collect();
        let root = archive
            .entries
            .iter()
            .find(|e| {
                let n = e.name.to_lowercase();
                n.ends_with(".usdc") || n.ends_with(".usd") || n.ends_with(".usda")
            })
            .cloned();
        let Some(root) = root else {
            return Outcome::RefusedFormat(
                "usdz package carries no USD root layer (.usd/.usdc/.usda entry)".to_string(),
            );
        };
        if root.name.to_lowercase().ends_with(".usda") {
            return Outcome::RefusedFormat(format!(
                "usdz root layer {} is a text (.usda) layer: census_usd reads the binary crate encoding only",
                root.name
            ));
        }
        let layer_bytes = match crate::archive::extract_entry_bytes(&mut file, &root) {
            Ok(b) => b,
            Err(e) => {
                return Outcome::Failed(format!(
                    "usdz root layer {} does not extract: {e}",
                    root.name
                ));
            }
        };
        return match parse_crate(&layer_bytes) {
            Ok(layer) => Outcome::Parsed(Box::new(PackageCensus {
                package_entries: entries,
                root_layer: root.name.clone(),
                layer,
            })),
            Err(o) => o,
        };
    }
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => return Outcome::Failed(format!("cannot read {}: {e}", path.display())),
    };
    match parse_usd_bytes(&bytes) {
        Outcome::Parsed(mut pkg) => {
            pkg.root_layer = name;
            Outcome::Parsed(pkg)
        }
        other => other,
    }
}

pub fn census_value(outcome: &Outcome, bytes_len: usize) -> Value {
    match outcome {
        Outcome::Parsed(pkg) => {
            let layer = &pkg.layer;
            let sampled: Vec<Value> = layer
                .time_sampled_attributes
                .iter()
                .map(|a| {
                    json!({
                        "path": a.path,
                        "prim": a.prim_path,
                        "attribute": a.attribute,
                        "authored_type": a.authored_type,
                        "sample_value_type": a.sample_value_type,
                        "samples": a.samples,
                        "first_time": a.first_time,
                        "last_time": a.last_time,
                    })
                })
                .collect();
            json!({
                "format": "usd",
                "parsed": true,
                "bytes": bytes_len,
                "package_entries": pkg.package_entries,
                "root_layer": pkg.root_layer,
                "crate_version": layer.version,
                "specs": layer.specs,
                "paths": layer.paths,
                "tokens": layer.tokens,
                "strings": layer.strings,
                "fields": layer.fields,
                "field_set_entries": layer.field_set_entries,
                "prims": layer.prims,
                "prim_types": layer.prim_types,
                "stage": {
                    "start_time_code": layer.start_time_code,
                    "end_time_code": layer.end_time_code,
                    "time_codes_per_second": layer.time_codes_per_second,
                    "frames_per_second": layer.frames_per_second,
                },
                "animation": {
                    "bearing": layer.animation_bearing(),
                    "skel_animation_prims": layer.skel_animation_prims,
                    "time_sampled_attributes": sampled,
                    "time_sampled_attribute_count": layer.time_sampled_attributes.len(),
                },
            })
        }
        Outcome::RefusedFormat(why) => json!({
            "format": "usd",
            "parsed": false,
            "outcome": "refused_format",
            "reason": why,
            "bytes": bytes_len,
        }),
        Outcome::RefusedVersion(why) => json!({
            "format": "usd",
            "parsed": false,
            "outcome": "refused_version",
            "reason": why,
            "bytes": bytes_len,
        }),
        Outcome::Failed(why) => json!({
            "format": "usd",
            "parsed": false,
            "outcome": "failed",
            "reason": why,
            "bytes": bytes_len,
        }),
    }
}

pub fn census_usd(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    let metadata = std::fs::metadata(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot stat usd target {}: {error}", target.display()),
        )
    })?;
    if metadata.is_dir() {
        return Err(FathomError::new(
            ErrorCode::TargetUnavailable,
            format!(
                "usd target {} is a directory: census_usd reads one .usdz/.usdc file",
                target.display()
            ),
        ));
    }
    let outcome = census_usd_file(&target);
    let census = census_value(&outcome, metadata.len() as usize);
    let mut evidence_record = Evidence::new("census_usd", "game");
    if let Ok(subject) = subject_for_file_with_bound(&target, ARCHIVE_TARGET_BYTES_MAX) {
        evidence_record.subject = Some(subject);
    }
    evidence_record.add_finding(Finding::new(
        "usd_time_sample_census",
        Confidence::Observed,
        census,
    ));
    Ok(evidence_record.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Planted control fixtures: synthetic stages authored with
    // the reference implementation (OpenUSD 0.26.8 via Blender's
    // bundled pxr on primo, 2026-12-28) — see
    // tests/fixtures/usd/PROVENANCE. Known content: stage
    // 2..10 at 24 timeCodesPerSecond; /Root/Anim is a
    // SkelAnimation whose translations carry exactly 3 samples
    // (times 2, 5, 10) and rotations exactly 2 (times 2, 10);
    // /Root/Mesh.points is static.
    const FIXTURE_USDC: &[u8] = include_bytes!("../tests/fixtures/usd/fixture.usdc");

    fn fixture_path(name: &str) -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/usd")
            .join(name)
    }

    #[test]
    fn planted_crate_reads_back_exactly() {
        let outcome = parse_usd_bytes(FIXTURE_USDC);
        let Outcome::Parsed(pkg) = outcome else {
            panic!("planted fixture must parse, got {outcome:?}");
        };
        let layer = &pkg.layer;
        assert_eq!(layer.version, "0.8.0");
        assert_eq!(layer.specs, 7);
        assert_eq!(layer.paths, 7);
        assert_eq!(layer.tokens, 22);
        assert_eq!(layer.fields, 17);
        assert_eq!(layer.prims, 3);
        assert_eq!(layer.prim_types.get("SkelAnimation"), Some(&1));
        assert_eq!(layer.start_time_code, Some(2.0));
        assert_eq!(layer.end_time_code, Some(10.0));
        assert_eq!(layer.time_codes_per_second, Some(24.0));
        assert_eq!(layer.skel_animation_prims, vec!["/Root/Anim".to_string()]);
        assert!(layer.animation_bearing());
        assert_eq!(layer.time_sampled_attributes.len(), 2);
        let tr = layer
            .time_sampled_attributes
            .iter()
            .find(|a| a.attribute == "translations")
            .expect("translations sampled");
        assert_eq!(tr.prim_path, "/Root/Anim");
        assert_eq!(tr.samples, 3);
        assert_eq!(tr.first_time, 2.0);
        assert_eq!(tr.last_time, 10.0);
        let rot = layer
            .time_sampled_attributes
            .iter()
            .find(|a| a.attribute == "rotations")
            .expect("rotations sampled");
        assert_eq!(rot.samples, 2);
        assert_eq!(rot.sample_value_type, "Quatf");
    }

    #[test]
    fn planted_package_reads_back_exactly() {
        let Outcome::Parsed(pkg) = census_usd_file(&fixture_path("fixture.usdz")) else {
            panic!("planted package must parse");
        };
        assert_eq!(pkg.root_layer, "fixture.usdc");
        assert_eq!(pkg.package_entries, vec!["fixture.usdc".to_string()]);
        assert_eq!(pkg.layer.time_sampled_attributes.len(), 2);
        assert_eq!(pkg.layer.skel_animation_prims.len(), 1);
    }

    #[test]
    fn non_usd_payload_is_refused_by_name() {
        match parse_usd_bytes(b"this is not a usd file at all") {
            Outcome::RefusedFormat(why) => {
                assert!(why.contains("PXR-USDC"), "reason names the defect: {why}");
            }
            other => panic!("expected refused_format, got {other:?}"),
        }
    }

    #[test]
    fn text_usda_is_refused_by_name() {
        match parse_usd_bytes(b"#usda 1.0\n(\n)\n") {
            Outcome::RefusedFormat(why) => {
                assert!(why.contains(".usda"), "reason names the encoding: {why}");
            }
            other => panic!("expected refused_format, got {other:?}"),
        }
    }

    #[test]
    fn truncated_crate_fails_by_name() {
        let cut = &FIXTURE_USDC[..FIXTURE_USDC.len() / 2];
        match parse_usd_bytes(cut) {
            Outcome::Failed(why) | Outcome::RefusedFormat(why) => {
                assert!(!why.is_empty());
            }
            other => panic!("expected a named failure, got {other:?}"),
        }
    }

    #[test]
    fn newer_crate_version_is_refused_by_name() {
        let mut bytes = FIXTURE_USDC.to_vec();
        bytes[9] = 99; // version 0.99.0
        match parse_usd_bytes(&bytes) {
            Outcome::RefusedVersion(why) => {
                assert!(why.contains("0.99.0"), "reason names the version: {why}");
            }
            other => panic!("expected refused_version, got {other:?}"),
        }
    }

    #[test]
    fn corrupt_token_stream_fails_by_name() {
        let mut bytes = FIXTURE_USDC.to_vec();
        // The TOC is the last structure in this small crate; the
        // TOKENS section start is recorded there. Corrupt the
        // token count to an absurd value: the reader must refuse
        // by name (cap or truncation), never panic or misread.
        let toc_off = u64::from_le_bytes(bytes[16..24].try_into().unwrap()) as usize;
        let nsec = u64::from_le_bytes(bytes[toc_off..toc_off + 8].try_into().unwrap()) as usize;
        let mut tok_start = None;
        for i in 0..nsec {
            let e = toc_off + 8 + i * 32;
            if &bytes[e..e + 6] == b"TOKENS" {
                tok_start =
                    Some(i64::from_le_bytes(bytes[e + 16..e + 24].try_into().unwrap()) as usize);
            }
        }
        let tok_start = tok_start.expect("fixture has a TOKENS section");
        bytes[tok_start..tok_start + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        match parse_usd_bytes(&bytes) {
            Outcome::Failed(why) | Outcome::RefusedFormat(why) => {
                assert!(!why.is_empty());
            }
            other => panic!("expected a named failure, got {other:?}"),
        }
    }
}
