//! Unreal Zen cooked-value rung (commission C-06): read
//! cooked values out of IoStore `ExportBundleData` chunks
//! on top of the proven chunk layer in `iostore`.
//!
//! What a Zen package header carries, and what this rung
//! extracts (every value validated by exact closure
//! before it is claimed):
//!
//! - the package name, header size, cooked header size,
//!   and the full cooked name batch;
//! - the import map (each `FPackageObjectIndex` resolved
//!   against the global container's ScriptObjects chunk
//!   when one is present beside the target);
//! - the export map: each export's name, class / super /
//!   template / outer indices (script-object indices
//!   resolved to names), object flags, public export
//!   hash, and serial offset / size — the serial offsets
//!   arbitrated between the two placements the corpus
//!   exhibits (relative to the export-data region, or in
//!   cooked-package space based at the cooked header
//!   size) by exact fit against the chunk, never by
//!   version guesswork;
//! - `FRichCurve` keys for exports whose class resolves
//!   to `CurveFloat`: the fixed-layout key array (three
//!   mode bytes, then Time, Value, ArriveTangent,
//!   ArriveTangentWeight, LeaveTangent,
//!   LeaveTangentWeight as f32) claimed only when the
//!   layout closes exactly on the export's serial size,
//!   the terminator word is zero, every mode byte and
//!   float is in range, and key times do not decrease.
//!
//! The summary layout itself is arbitrated the same
//! way: the UE 5.3+ 52-byte summary and the pre-5.3
//! 44-byte summary, each with and without the Verse
//! cell-offset word, are tried in a fixed order and a
//! candidate is accepted only when the name batch
//! decodes, exactly one header continuation (none, a
//! bulk data map, or a padded bulk data map) lands
//! exactly on the imported-hashes offset, the import /
//! export maps are integral, and every export's data
//! fits the chunk under exactly one serial base.
//! Anything else is a named refusal — a chunk that does
//! not close is recorded `parse_refused` with the
//! reason, never guessed.
//!
//! Named limitation (recorded as an unknown on every
//! run): general property-level CDO defaults are NOT
//! decoded. Zen packages serialize properties in the
//! unversioned format, whose class schemas live in an
//! external `.usmap` file that is not shipped inside
//! the container; without it, property names and types
//! cannot be recovered from the container alone. The
//! rung extracts the header-level cooked values above
//! and `FRichCurve` keys, whose layouts are fixed by
//! the engine and close exactly.
//!
//! Oodle-compressed chunks decode through the chunk
//! layer's configured ooz decoder; without one they
//! are recorded unavailable, exactly as the gate
//! requires — counted, never guessed.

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
    ChunkOutcome, Toc, container_encrypted, extract_one_chunk, hex_lower, load_subject, parse_toc,
    read_toc_bytes, write_atomic,
};

use crate::uasset::LoadedSchema;
use crate::usmap::ZenWalker;

type Result<T> = std::result::Result<T, FathomError>;

/// The IoStore chunk type byte of an ExportBundleData
/// chunk — the chunks that carry one Zen package each.
pub(crate) const CHUNK_TYPE_EXPORT_BUNDLE_DATA: u8 = 1;
/// The IoStore chunk type byte of the ScriptObjects
/// chunk in the global container.
const CHUNK_TYPE_SCRIPT_OBJECTS: u8 = 5;
/// Name-count bound for one name batch (mirrors the
/// directory index's bound discipline).
const NAME_COUNT_MAX: i32 = 1_000_000;
/// FRichCurve key-count bound for one curve export.
const CURVE_KEY_COUNT_MAX: i32 = 1_000_000;
/// One FRichCurve key's serialized size: three mode
/// bytes plus six f32 fields.
const CURVE_KEY_BYTES: usize = 27;
/// One FScriptObjectEntry's serialized size.
const SCRIPT_OBJECT_ENTRY_BYTES: usize = 32;

// ---------------------------------------------------------------------
// Little-endian readers. Out-of-range reads are `None`;
// every parser below turns that into a named refusal.
// ---------------------------------------------------------------------

fn le_u32(bytes: &[u8], at: usize) -> Option<u32> {
    bytes
        .get(at..at + 4)
        .map(|slice| u32::from_le_bytes(slice.try_into().expect("4-byte slice")))
}

fn le_i32(bytes: &[u8], at: usize) -> Option<i32> {
    le_u32(bytes, at).map(|value| value as i32)
}

fn le_u64(bytes: &[u8], at: usize) -> Option<u64> {
    bytes
        .get(at..at + 8)
        .map(|slice| u64::from_le_bytes(slice.try_into().expect("8-byte slice")))
}

fn le_i64(bytes: &[u8], at: usize) -> Option<i64> {
    le_u64(bytes, at).map(|value| value as i64)
}

// ---------------------------------------------------------------------
// Name batch (shared by Zen packages and the
// ScriptObjects chunk).
// ---------------------------------------------------------------------

/// Decode one name batch at `at`: an i32 name count, a
/// u32 string-byte count, a u64 hash version, one u64
/// hash per name, one 2-byte header per name (high bit
/// of the first byte = UTF-16, remaining 15 bits = the
/// character length), then the strings concatenated.
/// The header lengths must sum — byte-weighted — to
/// the declared string-byte count exactly.
fn parse_name_batch(bytes: &[u8], at: usize) -> std::result::Result<(Vec<String>, usize), String> {
    if at + 16 > bytes.len() {
        return Err("name batch past end".to_string());
    }
    let count = le_i32(bytes, at).ok_or("name batch past end")?;
    if !(0..=NAME_COUNT_MAX).contains(&count) {
        return Err("name count out of range".to_string());
    }
    let count = count as usize;
    let string_bytes = le_u32(bytes, at + 4).ok_or("name batch past end")? as usize;
    let headers_at = at + 16 + count * 8;
    if headers_at + count * 2 > bytes.len() {
        return Err("name headers past end".to_string());
    }
    let mut headers: Vec<(bool, usize)> = Vec::with_capacity(count);
    let mut byte_total: usize = 0;
    for index in 0..count {
        let first = bytes[headers_at + index * 2];
        let second = bytes[headers_at + index * 2 + 1];
        let wide = first & 0x80 != 0;
        let length = (((first & 0x7f) as usize) << 8) + second as usize;
        byte_total += length * if wide { 2 } else { 1 };
        headers.push((wide, length));
    }
    if byte_total != string_bytes {
        return Err("name string bytes mismatch".to_string());
    }
    let mut cursor = headers_at + count * 2;
    let mut names: Vec<String> = Vec::with_capacity(count);
    for (wide, length) in headers {
        if wide {
            let end = cursor + length * 2;
            let slice = bytes
                .get(cursor..end)
                .ok_or("name string past end".to_string())?;
            let units: Vec<u16> = slice
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_le_bytes(*pair))
                .collect();
            let text = String::from_utf16(&units)
                .map_err(|_| "name string is not valid UTF-16".to_string())?;
            names.push(text);
            cursor = end;
        } else {
            let end = cursor + length;
            let slice = bytes
                .get(cursor..end)
                .ok_or("name string past end".to_string())?;
            let text = String::from_utf8(slice.to_vec())
                .map_err(|_| "name string is not valid UTF-8".to_string())?;
            names.push(text);
            cursor = end;
        }
    }
    Ok((names, cursor))
}

/// The display form of a mapped name: the bare text
/// when the number is 0, else `text_{number-1}` (the
/// engine's FName display rule; proven against the
/// container directory index, whose file names carry
/// the same suffixes).
pub(crate) fn display_name(names: &[String], index: u32, number: u32) -> std::result::Result<String, String> {
    let text = names
        .get(index as usize)
        .ok_or("name index out of range".to_string())?;
    if number == 0 {
        Ok(text.clone())
    } else {
        Ok(format!("{text}_{}", number - 1))
    }
}

// ---------------------------------------------------------------------
// ScriptObjects (the global container's type-5 chunk).
// ---------------------------------------------------------------------

/// The decoded ScriptObjects table: the global name
/// batch plus a map from each entry's GlobalIndex to
/// its name-batch index.
#[derive(Debug)]
pub(crate) struct ScriptObjects {
    count_field: i32,
    entries: BTreeMap<u64, u32>,
    names: Vec<String>,
}

impl ScriptObjects {
    /// Resolve one FPackageObjectIndex value to its
    /// script-object name, when the value is a global
    /// index present in the table.
    pub(crate) fn resolve(&self, value: u64) -> Option<String> {
        let name_index = self.entries.get(&value)?;
        self.names.get(*name_index as usize).cloned()
    }
}

/// Parse the ScriptObjects chunk: a name batch, an i32
/// entry-count field, then 32-byte entries (mapped
/// name, GlobalIndex, OuterIndex, CDO class index)
/// that must tile the rest of the chunk exactly. The
/// parsed entry count is what the tiling yields; the
/// count field is recorded alongside (the two disagree
/// on one held corpus — the tiling is authoritative
/// because it is the closure).
fn parse_script_objects(bytes: &[u8]) -> std::result::Result<ScriptObjects, String> {
    let (names, end) = parse_name_batch(bytes, 0)?;
    if end + 4 > bytes.len() {
        return Err("script objects: no count field".to_string());
    }
    let count_field = le_i32(bytes, end).ok_or("script objects: no count field")?;
    let start = end + 4;
    if !(bytes.len() - start).is_multiple_of(SCRIPT_OBJECT_ENTRY_BYTES) {
        return Err("script entries do not tile the chunk".to_string());
    }
    let entry_count = (bytes.len() - start) / SCRIPT_OBJECT_ENTRY_BYTES;
    let mut entries: BTreeMap<u64, u32> = BTreeMap::new();
    for index in 0..entry_count {
        let at = start + index * SCRIPT_OBJECT_ENTRY_BYTES;
        let name_word = le_u32(bytes, at).ok_or("script entry past end")?;
        let global_index = le_u64(bytes, at + 8).ok_or("script entry past end")?;
        entries.insert(global_index, name_word & 0x7fff_ffff);
    }
    Ok(ScriptObjects {
        count_field,
        entries,
        names,
    })
}

// ---------------------------------------------------------------------
// Zen package header.
// ---------------------------------------------------------------------

/// One export-map entry, with its serial offset already
/// rebased onto the chunk's export-data region.
#[derive(Clone, Debug)]
pub(crate) struct ExportEntry {
    pub(crate) class_index: u64,
    pub(crate) flags: u32,
    pub(crate) name_index: u32,
    pub(crate) name_number: u32,
    pub(crate) outer_index: u64,
    public_hash: u64,
    pub(crate) serial_offset: u64,
    pub(crate) serial_size: u64,
    pub(crate) super_index: u64,
    pub(crate) template_index: u64,
}

/// One fully closed Zen package header.
#[derive(Clone, Debug)]
pub(crate) struct ZenPackage {
    pub(crate) continuation: &'static str,
    pub(crate) cooked_header_size: u32,
    pub(crate) exports: Vec<ExportEntry>,
    pub(crate) header_size: u32,
    pub(crate) imported_hashes: Vec<u64>,
    pub(crate) imports: Vec<u64>,
    pub(crate) layout: &'static str,
    pub(crate) names: Vec<String>,
    pub(crate) package_flags: u32,
    pub(crate) package_name_index: u32,
    pub(crate) package_name_number: u32,
    pub(crate) serial_base: u64,
    pub(crate) trailing_bytes: u64,
}

/// Try one summary layout (`summary_size` bytes, then
/// the optional versioning-info block, then the name
/// batch at `cell_pad` extra bytes). Returns the closed
/// package or the reason this candidate does not close.
fn parse_zen_candidate(
    bytes: &[u8],
    summary_size: usize,
    has_versioning_info: bool,
    cell_pad: usize,
    fields: &SummaryFields,
) -> std::result::Result<ZenPackage, String> {
    let mut cursor = summary_size;
    if has_versioning_info {
        if cursor + 20 > bytes.len() {
            return Err("versioning info past end".to_string());
        }
        let custom_count = le_i32(bytes, cursor + 16).ok_or("versioning info past end")?;
        if !(0..=10_000).contains(&custom_count) {
            return Err("custom version count out of range".to_string());
        }
        cursor += 20 + custom_count as usize * 20;
    }
    let (names, batch_end) = parse_name_batch(bytes, cursor + cell_pad)?;
    // Header continuation: exactly one of {nothing, a
    // bulk data map, a padded bulk data map} may land
    // exactly on the imported-hashes offset.
    let mut continuations: Vec<(&'static str, usize)> = Vec::new();
    if batch_end == fields.hashes_offset {
        continuations.push(("none", batch_end));
    }
    if batch_end + 8 <= bytes.len()
        && let Some(size) = le_i64(bytes, batch_end)
        && size >= 0
        && batch_end + 8 + size as usize == fields.hashes_offset
    {
        continuations.push(("bulk_map", batch_end + 8 + size as usize));
    }
    if batch_end + 16 <= bytes.len()
        && let Some(pad) = le_u64(bytes, batch_end)
        && pad as usize <= bytes.len()
        && batch_end + 8 + pad as usize + 8 <= bytes.len()
        && let Some(size) = le_i64(bytes, batch_end + 8 + pad as usize)
        && size >= 0
        && batch_end + 8 + pad as usize + 8 + size as usize == fields.hashes_offset
    {
        continuations.push((
            "bulk_map_padded",
            batch_end + 8 + pad as usize + 8 + size as usize,
        ));
    }
    if continuations.len() != 1 {
        return Err(format!("continuation candidates: {}", continuations.len()));
    }
    let continuation = continuations[0].0;
    if !(fields.export_offset - fields.import_offset).is_multiple_of(8) {
        return Err("import map not integral".to_string());
    }
    if !(fields.bundle_offset - fields.export_offset).is_multiple_of(72) {
        return Err("export map not integral".to_string());
    }
    let import_count = (fields.export_offset - fields.import_offset) / 8;
    let mut imports: Vec<u64> = Vec::with_capacity(import_count);
    for index in 0..import_count {
        imports.push(
            le_u64(bytes, fields.import_offset + index * 8)
                .ok_or("import map past end".to_string())?,
        );
    }
    if !(fields.import_offset - fields.hashes_offset).is_multiple_of(8) {
        return Err("hash section not integral".to_string());
    }
    let hash_count = (fields.import_offset - fields.hashes_offset) / 8;
    let mut imported_hashes: Vec<u64> = Vec::with_capacity(hash_count);
    for index in 0..hash_count {
        imported_hashes.push(
            le_u64(bytes, fields.hashes_offset + index * 8)
                .ok_or("hash section past end".to_string())?,
        );
    }
    let export_count = (fields.bundle_offset - fields.export_offset) / 72;
    let mut raw_exports: Vec<ExportEntry> = Vec::with_capacity(export_count);
    for index in 0..export_count {
        let at = fields.export_offset + index * 72;
        let read = |offset: usize| le_u64(bytes, at + offset).ok_or("export map past end");
        raw_exports.push(ExportEntry {
            class_index: read(32)?,
            flags: le_u32(bytes, at + 64).ok_or("export map past end")?,
            name_index: le_u32(bytes, at + 16).ok_or("export map past end")?,
            name_number: le_u32(bytes, at + 20).ok_or("export map past end")?,
            outer_index: read(24)?,
            public_hash: read(56)?,
            serial_offset: read(0)?,
            serial_size: read(8)?,
            super_index: read(40)?,
            template_index: read(48)?,
        });
    }
    // Serial-base arbitration: the offsets are either
    // relative to the export-data region (base 0) or in
    // cooked-package space (base = cooked header size).
    // Exactly one base may fit every export in the
    // region.
    let region = bytes.len() - fields.header_size as usize;
    let mut bases: Vec<(u64, u64)> = Vec::new();
    for base in [0u64, u64::from(fields.cooked_header_size)] {
        let mut fits = true;
        let mut max_end: u64 = 0;
        for export in &raw_exports {
            let Some(relative) = export.serial_offset.checked_sub(base) else {
                fits = false;
                break;
            };
            let Some(end) = relative.checked_add(export.serial_size) else {
                fits = false;
                break;
            };
            if end > region as u64 {
                fits = false;
                break;
            }
            max_end = max_end.max(end);
        }
        if fits {
            bases.push((base, max_end));
        }
    }
    if bases.len() != 1 {
        return Err(format!("export serial base candidates: {}", bases.len()));
    }
    let (serial_base, max_end) = bases[0];
    if fields.package_name_index as usize >= names.len() {
        return Err("package name index out of range".to_string());
    }
    for export in &raw_exports {
        if export.name_index as usize >= names.len() {
            return Err("export name index out of range".to_string());
        }
    }
    let exports: Vec<ExportEntry> = raw_exports
        .into_iter()
        .map(|mut export| {
            export.serial_offset -= serial_base;
            export
        })
        .collect();
    Ok(ZenPackage {
        continuation,
        cooked_header_size: fields.cooked_header_size,
        exports,
        header_size: fields.header_size,
        imported_hashes,
        imports,
        layout: if summary_size == 52 {
            "ue5_3_plus"
        } else {
            "ue5_pre_5_3"
        },
        names,
        package_flags: fields.package_flags,
        package_name_index: fields.package_name_index,
        package_name_number: fields.package_name_number,
        serial_base,
        trailing_bytes: region as u64 - max_end,
    })
}

/// The summary fields both layouts share (the first
/// eleven words are identical; only what follows the
/// export-bundle offset differs).
struct SummaryFields {
    bundle_offset: usize,
    cooked_header_size: u32,
    export_offset: usize,
    hashes_offset: usize,
    header_size: u32,
    import_offset: usize,
    package_flags: u32,
    package_name_index: u32,
    package_name_number: u32,
}

/// Parse one ExportBundleData chunk's Zen package
/// header, arbitrating the summary layout by exact
/// closure. A chunk that closes under no layout is a
/// named refusal.
pub(crate) fn parse_zen_package(bytes: &[u8]) -> std::result::Result<ZenPackage, String> {
    if bytes.len() < 52 {
        return Err("chunk too small for a Zen summary".to_string());
    }
    let word = |at: usize| le_u32(bytes, at).unwrap_or(0);
    let fields = SummaryFields {
        bundle_offset: word(36) as usize,
        cooked_header_size: word(20),
        export_offset: word(32) as usize,
        hashes_offset: word(24) as usize,
        header_size: word(4),
        import_offset: word(28) as usize,
        package_flags: word(16),
        package_name_index: word(8),
        package_name_number: word(12),
    };
    if !(fields.hashes_offset <= fields.import_offset
        && fields.import_offset <= fields.export_offset
        && fields.export_offset <= fields.bundle_offset
        && fields.bundle_offset <= bytes.len()
        && (fields.header_size as usize) <= bytes.len())
    {
        return Err("summary offsets out of order".to_string());
    }
    let has_versioning_info = word(0) != 0;
    let mut last_error = String::new();
    for summary_size in [52usize, 44] {
        for cell_pad in [0usize, 8] {
            match parse_zen_candidate(bytes, summary_size, has_versioning_info, cell_pad, &fields) {
                Ok(package) => return Ok(package),
                Err(error) => last_error = error,
            }
        }
    }
    Err(format!("no Zen layout closes: {last_error}"))
}

// ---------------------------------------------------------------------
// FRichCurve keys (UCurveFloat export data).
// ---------------------------------------------------------------------

/// One decoded FRichCurve key.
#[derive(Clone, Debug, PartialEq)]
struct CurveKey {
    arrive_tangent: f32,
    arrive_tangent_weight: f32,
    interp_mode: u8,
    leave_tangent: f32,
    leave_tangent_weight: f32,
    tangent_mode: u8,
    time: f32,
    value: f32,
    weight_mode: u8,
}

/// Decode the FRichCurve key array of one CurveFloat
/// export: a 4-byte prefix (recorded by the caller, not
/// interpreted), an i32 key count, the keys, and a
/// 4-byte zero terminator. Claimed only on exact
/// closure: `8 + 27 * count + 4 == export size`.
fn parse_curve_float(
    package: &[u8],
    export: &ExportEntry,
    header_size: u32,
) -> std::result::Result<Vec<CurveKey>, String> {
    let start = header_size as usize + export.serial_offset as usize;
    let data = package
        .get(start..start + export.serial_size as usize)
        .ok_or("export data past end")?;
    if data.len() < 12 {
        return Err("export too small for a curve".to_string());
    }
    let count = le_i32(data, 4).ok_or("export too small for a curve")?;
    if !(0..=CURVE_KEY_COUNT_MAX).contains(&count) {
        return Err("curve key count out of range".to_string());
    }
    let count = count as usize;
    let needed = 8 + CURVE_KEY_BYTES * count + 4;
    if needed != data.len() {
        return Err(format!(
            "curve layout does not close: count {count} implies {needed} bytes, export is {}",
            data.len()
        ));
    }
    if data[8 + CURVE_KEY_BYTES * count..8 + CURVE_KEY_BYTES * count + 4] != [0, 0, 0, 0] {
        return Err("curve terminator is not zero".to_string());
    }
    let mut keys: Vec<CurveKey> = Vec::with_capacity(count);
    let mut previous_time: Option<f32> = None;
    for index in 0..count {
        let at = 8 + CURVE_KEY_BYTES * index;
        let (interp_mode, tangent_mode, weight_mode) = (data[at], data[at + 1], data[at + 2]);
        if interp_mode > 5 || tangent_mode > 2 || weight_mode > 2 {
            return Err("curve key mode byte out of range".to_string());
        }
        let mut fields = [0f32; 6];
        for (slot, field) in fields.iter_mut().enumerate() {
            let bits = le_u32(data, at + 3 + slot * 4).ok_or("curve key past end")?;
            *field = f32::from_bits(bits);
            if !field.is_finite() {
                return Err("curve key float is not finite".to_string());
            }
        }
        if let Some(previous) = previous_time
            && fields[0] < previous
        {
            return Err("curve key times decrease".to_string());
        }
        previous_time = Some(fields[0]);
        keys.push(CurveKey {
            arrive_tangent: fields[2],
            arrive_tangent_weight: fields[3],
            interp_mode,
            leave_tangent: fields[4],
            leave_tangent_weight: fields[5],
            tangent_mode,
            time: fields[0],
            value: fields[1],
            weight_mode,
        });
    }
    Ok(keys)
}

/// The JSON form of one curve key (field order and
/// float rendering shared with the differential
/// oracle).
fn curve_key_json(key: &CurveKey) -> Value {
    json!({
        "arrive_tangent": f64::from(key.arrive_tangent),
        "arrive_tangent_weight": f64::from(key.arrive_tangent_weight),
        "interp": key.interp_mode,
        "leave_tangent": f64::from(key.leave_tangent),
        "leave_tangent_weight": f64::from(key.leave_tangent_weight),
        "tangent": key.tangent_mode,
        "time": f64::from(key.time),
        "value": f64::from(key.value),
        "weight": key.weight_mode,
    })
}

// ---------------------------------------------------------------------
// The tool.
// ---------------------------------------------------------------------

/// The JSON form of one export: its header-level
/// cooked values, plus FRichCurve keys when its class
/// resolves to CurveFloat and the curve layout closes
/// (a curve that does not close is a named per-export
/// refusal, not a package refusal — the header values
/// stand).
pub(crate) fn export_json(
    chunk: &[u8],
    package: &ZenPackage,
    export: &ExportEntry,
    script_objects: Option<&ScriptObjects>,
    curve_key_count: &mut u64,
) -> std::result::Result<Value, String> {
    let name = display_name(&package.names, export.name_index, export.name_number)?;
    let class_name = script_objects.and_then(|table| table.resolve(export.class_index));
    let mut row = json!({
        "class_name": class_name,
        "class_raw": export.class_index,
        "flags": export.flags,
        "name": name,
        "outer_raw": export.outer_index,
        "public_hash": export.public_hash,
        "serial_offset": export.serial_offset,
        "serial_size": export.serial_size,
        "super_raw": export.super_index,
        "template_raw": export.template_index,
    });
    if class_name.as_deref() == Some("CurveFloat") {
        match parse_curve_float(chunk, export, package.header_size) {
            Ok(keys) => {
                *curve_key_count += keys.len() as u64;
                row["curve_keys"] = Value::Array(keys.iter().map(curve_key_json).collect());
            }
            Err(reason) => {
                row["curve_refusal"] = json!(reason);
            }
        }
    }
    Ok(row)
}

/// Attempt the schema decode of one export's
/// unversioned property stream, mutating its row in
/// place (mirrors census_zen_package's
/// `apply_schema_decode` for this rung's export map).
/// Class resolution order: a caller override, the
/// ScriptObjects-resolved class name when it names a
/// schema struct, or the longest schema struct name
/// that prefixes the export name at a `_` boundary.
/// Returns the outcome class and the resolved class.
fn apply_cooked_schema_decode(
    payload: &[u8],
    package: &ZenPackage,
    export: &ExportEntry,
    row: &mut Value,
    walker: &mut ZenWalker<'_>,
    loaded: &LoadedSchema,
) -> (String, Option<String>) {
    let Some(object) = row.as_object_mut() else {
        return ("unresolved".to_string(), None);
    };
    let export_name = object
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let resolved: Option<(String, &'static str)> =
        if let Some(class) = loaded.overrides.get(&export_name) {
            if loaded.schema.has_struct(class) {
                Some((class.clone(), "caller"))
            } else {
                None
            }
        } else if let Some(class) = object
            .get("class_name")
            .and_then(Value::as_str)
            .filter(|class| loaded.schema.has_struct(class))
        {
            Some((class.to_string(), "export_map"))
        } else {
            let mut best: Option<&str> = None;
            for candidate in loaded.schema.struct_names() {
                let matches = export_name == candidate
                    || export_name.strip_prefix(candidate).is_some_and(|rest| {
                        rest.len() > 1
                            && rest.starts_with('_')
                            && rest[1..].chars().all(|ch| ch.is_ascii_digit())
                    });
                if matches && best.is_none_or(|current| candidate.len() > current.len()) {
                    best = Some(candidate);
                }
            }
            best.map(|class| (class.to_string(), "name_prefix"))
        };
    let Some((class, source)) = resolved else {
        object.insert(
            "decode_refusal".to_string(),
            json!("class_unresolved: no schema class candidate for this export"),
        );
        return ("unresolved".to_string(), None);
    };
    object.insert("schema_class".to_string(), json!(class));
    object.insert("class_source".to_string(), json!(source));
    let start = package.header_size as usize + export.serial_offset as usize;
    let range = start
        .checked_add(export.serial_size as usize)
        .filter(|end| *end <= payload.len())
        .map(|end| (start, end));
    let Some((start, end)) = range else {
        object.insert(
            "decode_refusal".to_string(),
            json!("schema_mismatch: export serial range is outside the chunk payload"),
        );
        return ("refused".to_string(), Some(class));
    };
    match walker.decode(&payload[start..end], &class) {
        Ok(decoded) => {
            object.insert("properties".to_string(), decoded.properties);
            object.insert(
                "native_trailing_bytes".to_string(),
                json!(decoded.trailing_bytes),
            );
            ("decoded".to_string(), Some(class))
        }
        Err(error) => {
            object.insert(
                "decode_refusal".to_string(),
                json!(format!("schema_mismatch: {error}")),
            );
            ("refused".to_string(), Some(class))
        }
    }
}

/// Load the sibling `global.utoc`'s ScriptObjects
/// chunk, when one is present and decodes. Any failure
/// is returned as a named reason; the caller records
/// it as an unknown and proceeds with unresolved
/// script indices (raw values still reported).
pub(crate) fn load_script_objects(
    game_toc_path: &Path,
    ooz_decoder: Option<&Path>,
    scratch_dir: &Path,
    spent: &mut u64,
) -> std::result::Result<ScriptObjects, String> {
    let global_path = game_toc_path.with_file_name("global.utoc");
    if !global_path.exists() {
        return Err("no sibling global.utoc beside the target".to_string());
    }
    let bytes = read_toc_bytes(&global_path).map_err(|error| error.message.clone())?;
    let toc = parse_toc(&bytes).map_err(|error| error.message.clone())?;
    if container_encrypted(&toc.header) {
        return Err("the global container declares encrypted payloads".to_string());
    }
    let chunk = toc
        .chunks
        .iter()
        .find(|chunk| chunk.id[11] == CHUNK_TYPE_SCRIPT_OBJECTS)
        .ok_or("the global container has no ScriptObjects chunk")?;
    if spent.saturating_add(chunk.uncompressed_length) > GAME_EXTRACT_BYTES_MAX {
        return Err(
            "the extraction budget is exhausted before the ScriptObjects chunk".to_string(),
        );
    }
    let ucas_path = global_path.with_extension("ucas");
    let ucas_len = std::fs::metadata(&ucas_path)
        .map(|meta| meta.len())
        .map_err(|error| format!("cannot stat the global .ucas: {error}"))?;
    let mut ucas = std::fs::File::open(&ucas_path)
        .map_err(|error| format!("cannot open the global .ucas: {error}"))?;
    match extract_one_chunk(
        &toc,
        chunk,
        &mut ucas,
        ucas_len,
        ooz_decoder,
        scratch_dir,
        None,
    )
    .map_err(|error| error.message.clone())?
    {
        ChunkOutcome::Written(payload) => {
            *spent = spent.saturating_add(chunk.uncompressed_length);
            parse_script_objects(&payload)
        }
        ChunkOutcome::Recorded(status, detail) => Err(format!("{status}: {detail}")),
    }
}

/// Extract cooked values from one Unreal IoStore
/// container's ExportBundleData chunks: Zen package
/// headers, resolved import / class names (via the
/// sibling global container's ScriptObjects), and
/// FRichCurve keys for CurveFloat exports, written as
/// one deterministic `cooked-values.json`. Chunks that
/// cannot be decoded (Oodle without a configured
/// decoder, encrypted containers, hash mismatches) are
/// recorded unavailable; chunks whose package header
/// does not close exactly are recorded parse_refused
/// with the reason. Nothing is guessed.
pub fn extract_unreal_cooked_values(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let (path, subject) = load_subject(config, args)?;
    let subject_sha256 = subject.sha256.clone();
    let output_dir =
        paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let bytes = read_toc_bytes(&path)?;
    let toc: Toc = parse_toc(&bytes)?;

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
                        "script-object resolution unavailable ({reason}); script indices are reported raw"
                    ),
                ));
                None
            }
        }
    };

    // Optional operator-supplied .usmap schema: when
    // present, each export's unversioned property stream
    // is decoded against it (mirroring census_zen_package);
    // when absent the run is byte-identical to the
    // schema-less front-end.
    let loaded_schema = crate::uasset::load_schema(config, args)?;
    let mut schema_decoded: u64 = 0;
    let mut schema_refused: u64 = 0;
    let mut schema_unresolved: u64 = 0;
    let mut schema_class_split: BTreeMap<String, (u64, u64)> = BTreeMap::new();

    // Directory cross-check map: chunk index -> the
    // file's leaf name, from the TOC directory index.
    let directory_leaves: Option<BTreeMap<u32, String>> = toc.directory.as_ref().map(|directory| {
        directory
            .paths
            .iter()
            .zip(directory.file_chunk_indices.iter())
            .map(|(path, chunk_index)| {
                let leaf = path.rsplit('/').next().unwrap_or(path.as_str());
                (*chunk_index, leaf.to_string())
            })
            .collect()
    });
    if directory_leaves.is_none() {
        unknowns.push((
            "directory_index".to_string(),
            "the container's directory index did not decode; package names are not cross-checked"
                .to_string(),
        ));
    }

    let mut rows: Vec<Value> = Vec::with_capacity(toc.chunks.len());
    let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
    let mut packages: Vec<Value> = Vec::new();
    let mut refused: Vec<Value> = Vec::new();
    let mut unavailable_type1: u64 = 0;
    let mut directory_checked: u64 = 0;
    let mut directory_disagreements: u64 = 0;
    let mut curve_key_count: u64 = 0;
    let mut export_total: u64 = 0;

    for (index, chunk) in toc.chunks.iter().enumerate() {
        let id_hex = hex_lower(&chunk.id);
        let mut row = json!({
            "block_count": chunk.block_range.1 - chunk.block_range.0,
            "chunk_type": chunk.id[11],
            "flags": chunk.flags,
            "hash": hex_lower(&chunk.hash),
            "id": id_hex,
            "index": index,
            "serialized_length": chunk.serialized_length,
            "serialized_offset": chunk.serialized_offset,
            "uncompressed_length": chunk.uncompressed_length,
            "uncompressed_offset": chunk.uncompressed_offset,
        });
        let finish = |rows: &mut Vec<Value>,
                      counts: &mut BTreeMap<&str, u64>,
                      row: &mut Value,
                      status: &'static str| {
            row["status"] = json!(status);
            *counts.entry(status).or_insert(0) += 1;
            rows.push(row.clone());
        };
        if chunk.id[11] != CHUNK_TYPE_EXPORT_BUNDLE_DATA {
            finish(&mut rows, &mut counts, &mut row, "not_cooked_package");
            continue;
        }
        if encrypted {
            unavailable_type1 += 1;
            finish(&mut rows, &mut counts, &mut row, "encrypted");
            continue;
        }
        if spent.saturating_add(chunk.uncompressed_length) > GAME_EXTRACT_BYTES_MAX {
            unavailable_type1 += 1;
            finish(&mut rows, &mut counts, &mut row, "skipped_budget");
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
                row["payload_sha256"] = json!(hex_lower(&sha2::Sha256::digest(&payload)));
                match parse_zen_package(&payload) {
                    Ok(package) => {
                        let package_name = display_name(
                            &package.names,
                            package.package_name_index,
                            package.package_name_number,
                        )
                        .unwrap_or_default();
                        if let Some(leaves) = &directory_leaves
                            && let Some(leaf) = leaves.get(&(index as u32))
                        {
                            directory_checked += 1;
                            let expected = format!(
                                "{}.uasset",
                                package_name.rsplit('/').next().unwrap_or(&package_name)
                            );
                            if *leaf != expected {
                                directory_disagreements += 1;
                            }
                        }
                        let mut export_rows: Vec<Value> = Vec::with_capacity(package.exports.len());
                        let mut schema_walker = loaded_schema
                            .as_ref()
                            .map(|loaded| ZenWalker::new(&loaded.schema, &package.names));
                        let mut package_error: Option<String> = None;
                        for export in &package.exports {
                            match export_json(
                                &payload,
                                &package,
                                export,
                                script_objects.as_ref(),
                                &mut curve_key_count,
                            ) {
                                Ok(mut export_row) => {
                                    if let (Some(loaded), Some(walker)) =
                                        (&loaded_schema, &mut schema_walker)
                                    {
                                        let (outcome, class) = apply_cooked_schema_decode(
                                            &payload,
                                            &package,
                                            export,
                                            &mut export_row,
                                            walker,
                                            loaded,
                                        );
                                        match (outcome.as_str(), class) {
                                            ("decoded", Some(class)) => {
                                                schema_decoded += 1;
                                                schema_class_split
                                                    .entry(class)
                                                    .or_insert((0, 0))
                                                    .0 += 1;
                                            }
                                            ("refused", Some(class)) => {
                                                schema_refused += 1;
                                                schema_class_split
                                                    .entry(class)
                                                    .or_insert((0, 0))
                                                    .1 += 1;
                                            }
                                            _ => schema_unresolved += 1,
                                        }
                                    }
                                    export_rows.push(export_row);
                                }
                                Err(reason) => {
                                    package_error = Some(reason);
                                    break;
                                }
                            }
                        }
                        if let Some(reason) = package_error {
                            refused.push(json!([index, reason]));
                            finish(&mut rows, &mut counts, &mut row, "parse_refused");
                            continue;
                        }
                        export_total += package.exports.len() as u64;
                        packages.push(json!({
                            "chunk_index": index,
                            "continuation": package.continuation,
                            "cooked_header_size": package.cooked_header_size,
                            "exports": export_rows,
                            "header_size": package.header_size,
                            "imported_hashes": package.imported_hashes,
                            "imports": package.imports.iter().map(|value| {
                                script_objects
                                    .as_ref()
                                    .and_then(|table| table.resolve(*value))
                            }).collect::<Vec<_>>(),
                            "imports_raw": package.imports,
                            "layout": package.layout,
                            "names": package.names,
                            "package": package_name,
                            "package_flags": package.package_flags,
                            "serial_base": package.serial_base,
                            "trailing_bytes": package.trailing_bytes,
                        }));
                        finish(&mut rows, &mut counts, &mut row, "parsed");
                    }
                    Err(reason) => {
                        refused.push(json!([index, reason]));
                        finish(&mut rows, &mut counts, &mut row, "parse_refused");
                    }
                }
            }
            Ok(ChunkOutcome::Recorded(status, detail)) => {
                unavailable_type1 += 1;
                row["detail"] = json!(detail);
                finish(&mut rows, &mut counts, &mut row, status);
            }
            Err(error) => {
                unavailable_type1 += 1;
                row["detail"] = json!(error.message);
                finish(&mut rows, &mut counts, &mut row, "decode_failed");
            }
        }
    }
    let _ = std::fs::remove_dir_all(&scratch_dir);

    let totals: serde_json::Map<String, Value> = counts
        .iter()
        .map(|(status, count)| (status.to_string(), json!(count)))
        .collect();
    let mut document = json!({
        "chunks": rows,
        "compression_methods": toc.compression_methods,
        "curve_key_count": curve_key_count,
        "directory_checked": directory_checked,
        "directory_disagreements": directory_disagreements,
        "format": "Unreal IoStore Zen cooked values",
        "global_name_count": script_objects.as_ref().map(|table| table.names.len()),
        "mount_point": toc.mount_point,
        "oodle_decoder": ooz_decoder.map(|program| program.display().to_string()),
        "packages": packages,
        "refused": refused,
        "script_entries": script_objects.as_ref().map(|table| table.entries.len()),
        "script_entry_count_field": script_objects.as_ref().map(|table| table.count_field),
        "target_sha256": subject_sha256,
        "totals": totals,
        "unavailable_type1": unavailable_type1,
        "version": toc.header.version,
    });
    if let Some(loaded) = &loaded_schema {
        document["schema_sha256"] = json!(loaded.sha256);
        document["schema_decode"] = json!({
            "decoded": schema_decoded,
            "per_class": schema_class_split
                .iter()
                .map(|(class, (decoded, refused))| {
                    (class.clone(), json!({"decoded": decoded, "refused": refused}))
                })
                .collect::<serde_json::Map<String, Value>>(),
            "refused": schema_refused,
            "unresolved": schema_unresolved,
        });
    }
    let document_json = serde_json::to_string_pretty(&document).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("cooked-values serialisation failed: {error}"),
        )
    })?;
    write_atomic(
        &output_dir.join("cooked-values.json"),
        document_json.as_bytes(),
    )?;
    let (digest, retention_note) =
        match proof::retain_export(config, &subject_sha256, "ue_cooked_values", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    let mut evidence = Evidence::new("extract_unreal_cooked_values", "unreal_iostore");
    evidence.subject = Some(subject);
    evidence.add_finding(Finding::new(
        "ue_cooked_values",
        Confidence::Observed,
        json!({
            "chunk_count": toc.chunks.len(),
            "curve_key_count": curve_key_count,
            "directory_checked": directory_checked,
            "directory_disagreements": directory_disagreements,
            "export_count": export_total,
            "export_digest": digest,
            "oodle_decoder": ooz_decoder.map(|program| program.display().to_string()),
            "output_dir": output_dir.display().to_string(),
            "package_count": packages.len(),
            "refused_count": refused.len(),
            "script_objects_resolved": script_objects.is_some(),
            "status_counts": counts,
            "target_sha256": subject_sha256,
            "unavailable_type1": unavailable_type1,
        }),
    ));
    if let Some(loaded) = &loaded_schema {
        evidence.add_finding(Finding::new(
            "ue_cooked_schema_decode",
            Confidence::Observed,
            json!({
                "decoded": schema_decoded,
                "refused": schema_refused,
                "schema_sha256": loaded.sha256,
                "unresolved": schema_unresolved,
            }),
        ));
    }
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "cooked-value retention failed ({note}); the document stands on disk, but no proof can bind this run"
            ),
        );
    }
    if encrypted {
        evidence.add_unknown(
            "encryption",
            "the container declares encrypted payloads; chunks were recorded, never decrypted",
        );
    }
    if loaded_schema.is_some() {
        evidence.add_unknown(
            "property_schema",
            "property-level CDO defaults were decoded against the operator-supplied \
             .usmap schema; exports whose payload disagrees with the schema are named \
             decode_refusal rows in cooked-values.json, never partially decoded",
        );
    } else {
        evidence.add_unknown(
            "property_schema",
            "property-level CDO defaults are not decoded: Zen unversioned property serialization \
             requires the class schema (.usmap), which is not shipped in the container; this rung \
             extracts header-level cooked values and FRichCurve keys only",
        );
    }
    if unavailable_type1 > 0 {
        evidence.add_unknown(
            "unavailable_chunks",
            format!(
                "{unavailable_type1} ExportBundleData chunks could not be decoded (see per-chunk statuses in cooked-values.json); they are recorded unavailable, never guessed"
            ),
        );
    }
    for (name, text) in unknowns {
        evidence.add_unknown(&name, text);
    }
    Ok(evidence.to_value())
}

// ---------------------------------------------------------------------
// Tests: hand-built synthetic Zen packages. The
// positive controls prove the parse path runs end to
// end on known bytes; every adversarial control is a
// planted corruption the parser must refuse by name.
// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// The script-import value the synthetic packages
    /// use for their export class.
    const CLASS_INDEX: u64 = 0x4000_0000_0000_0001;
    /// The null FPackageObjectIndex (all ones).
    const OBJECT_INDEX_NULL: u64 = u64::MAX;

    fn name_batch(names: &[&str]) -> Vec<u8> {
        let string_bytes: usize = names.iter().map(|name| name.len()).sum();
        let mut batch = Vec::new();
        batch.extend_from_slice(&(names.len() as i32).to_le_bytes());
        batch.extend_from_slice(&(string_bytes as u32).to_le_bytes());
        batch.extend_from_slice(&0x0000_0000_c164_0000u64.to_le_bytes());
        for _ in names {
            batch.extend_from_slice(&0u64.to_le_bytes());
        }
        for name in names {
            batch.push(0);
            batch.push(name.len() as u8);
        }
        for name in names {
            batch.extend_from_slice(name.as_bytes());
        }
        batch
    }

    fn curve_payload(count: i32, keys: &[(f32, f32)]) -> Vec<u8> {
        let mut payload = vec![0u8, 3, 0, 3];
        payload.extend_from_slice(&count.to_le_bytes());
        for (time, value) in keys {
            payload.extend_from_slice(&[1, 0, 0]);
            for field in [*time, *value, 0.0, 0.0, 0.0, 0.0] {
                payload.extend_from_slice(&field.to_le_bytes());
            }
        }
        payload.extend_from_slice(&[0, 0, 0, 0]);
        payload
    }

    fn export_entry(size: u64) -> Vec<u8> {
        let mut entry = Vec::with_capacity(72);
        entry.extend_from_slice(&0u64.to_le_bytes());
        entry.extend_from_slice(&size.to_le_bytes());
        entry.extend_from_slice(&2u32.to_le_bytes());
        entry.extend_from_slice(&0u32.to_le_bytes());
        entry.extend_from_slice(&OBJECT_INDEX_NULL.to_le_bytes());
        entry.extend_from_slice(&CLASS_INDEX.to_le_bytes());
        entry.extend_from_slice(&OBJECT_INDEX_NULL.to_le_bytes());
        entry.extend_from_slice(&OBJECT_INDEX_NULL.to_le_bytes());
        entry.extend_from_slice(&0u64.to_le_bytes());
        entry.extend_from_slice(&0u32.to_le_bytes());
        entry.extend_from_slice(&[0, 0, 0, 0]);
        entry
    }

    /// A UE 5.3+-layout package: padded bulk data map,
    /// one script import, one export whose data is the
    /// given curve payload.
    fn build_package_5_3(class_name: &str, payload: &[u8]) -> Vec<u8> {
        let names = ["Pkg", class_name, "MyCurve"];
        let batch = name_batch(&names);
        let hashes_offset = 52 + batch.len() + 16;
        let import_offset = hashes_offset;
        let export_offset = import_offset + 8;
        let bundle_offset = export_offset + 72;
        let header_size = bundle_offset + 16;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&(header_size as u32).to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&9999u32.to_le_bytes());
        bytes.extend_from_slice(&(hashes_offset as u32).to_le_bytes());
        bytes.extend_from_slice(&(import_offset as u32).to_le_bytes());
        bytes.extend_from_slice(&(export_offset as u32).to_le_bytes());
        bytes.extend_from_slice(&(bundle_offset as u32).to_le_bytes());
        bytes.extend_from_slice(&(header_size as u32).to_le_bytes());
        bytes.extend_from_slice(&(header_size as u32).to_le_bytes());
        bytes.extend_from_slice(&(header_size as u32).to_le_bytes());
        assert_eq!(bytes.len(), 52);
        bytes.extend_from_slice(&batch);
        bytes.extend_from_slice(&0u64.to_le_bytes());
        bytes.extend_from_slice(&0i64.to_le_bytes());
        assert_eq!(bytes.len(), hashes_offset);
        bytes.extend_from_slice(&CLASS_INDEX.to_le_bytes());
        bytes.extend_from_slice(&export_entry(payload.len() as u64));
        bytes.extend_from_slice(&[0u8; 16]);
        assert_eq!(bytes.len(), header_size);
        bytes.extend_from_slice(payload);
        bytes
    }

    /// A pre-5.3-layout package: 44-byte summary, no
    /// bulk data map, serial offsets in cooked space
    /// (based at the cooked header size).
    fn build_package_pre_5_3(class_name: &str, payload: &[u8]) -> Vec<u8> {
        let names = ["Pkg", class_name, "MyCurve"];
        let batch = name_batch(&names);
        let hashes_offset = 44 + batch.len();
        let import_offset = hashes_offset;
        let export_offset = import_offset + 8;
        let bundle_offset = export_offset + 72;
        let header_size = bundle_offset;
        let cooked_header_size = 4096u32;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&(header_size as u32).to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&cooked_header_size.to_le_bytes());
        bytes.extend_from_slice(&(hashes_offset as u32).to_le_bytes());
        bytes.extend_from_slice(&(import_offset as u32).to_le_bytes());
        bytes.extend_from_slice(&(export_offset as u32).to_le_bytes());
        bytes.extend_from_slice(&(bundle_offset as u32).to_le_bytes());
        bytes.extend_from_slice(&(header_size as u32).to_le_bytes());
        assert_eq!(bytes.len(), 44);
        bytes.extend_from_slice(&batch);
        bytes.extend_from_slice(&CLASS_INDEX.to_le_bytes());
        let mut entry = export_entry(payload.len() as u64);
        entry[0..8].copy_from_slice(&u64::from(cooked_header_size).to_le_bytes());
        bytes.extend_from_slice(&entry);
        assert_eq!(bytes.len(), header_size);
        bytes.extend_from_slice(payload);
        bytes
    }

    fn script_objects(class_name: &str) -> ScriptObjects {
        ScriptObjects {
            count_field: 1,
            entries: BTreeMap::from([(CLASS_INDEX, 1)]),
            names: vec!["Unused".to_string(), class_name.to_string()],
        }
    }

    #[test]
    fn validation_curve_package_5_3_closes() {
        let payload = curve_payload(2, &[(0.0, 0.0), (1.0, 1.0)]);
        let bytes = build_package_5_3("CurveFloat", &payload);
        let package = parse_zen_package(&bytes).expect("synthetic package must close");
        assert_eq!(package.layout, "ue5_3_plus");
        assert_eq!(package.continuation, "bulk_map_padded");
        assert_eq!(package.serial_base, 0);
        assert_eq!(package.names.len(), 3);
        assert_eq!(package.imports, vec![CLASS_INDEX]);
        assert_eq!(package.exports.len(), 1);
        let table = script_objects("CurveFloat");
        let mut count = 0;
        let row = export_json(
            &bytes,
            &package,
            &package.exports[0],
            Some(&table),
            &mut count,
        )
        .expect("export row must build");
        assert_eq!(row["name"], json!("MyCurve"));
        assert_eq!(row["class_name"], json!("CurveFloat"));
        assert_eq!(count, 2);
        let keys = row["curve_keys"].as_array().expect("curve keys present");
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[1]["time"], json!(1.0));
        assert_eq!(keys[1]["value"], json!(1.0));
    }

    #[test]
    fn validation_package_pre_5_3_closes_with_cooked_base() {
        let payload = curve_payload(1, &[(0.5, 0.25)]);
        let bytes = build_package_pre_5_3("CurveFloat", &payload);
        let package = parse_zen_package(&bytes).expect("pre-5.3 package must close");
        assert_eq!(package.layout, "ue5_pre_5_3");
        assert_eq!(package.continuation, "none");
        assert_eq!(package.serial_base, 4096);
        assert_eq!(package.exports[0].serial_offset, 0);
        let keys = parse_curve_float(&bytes, &package.exports[0], package.header_size)
            .expect("curve must decode");
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].time, 0.5);
        assert_eq!(keys[0].value, 0.25);
    }

    #[test]
    fn validation_non_curve_export_carries_no_keys() {
        let payload = curve_payload(2, &[(0.0, 0.0), (1.0, 1.0)]);
        let bytes = build_package_5_3("BodySetup", &payload);
        let package = parse_zen_package(&bytes).expect("package must close");
        let table = script_objects("BodySetup");
        let mut count = 0;
        let row = export_json(
            &bytes,
            &package,
            &package.exports[0],
            Some(&table),
            &mut count,
        )
        .expect("export row must build");
        assert_eq!(row["class_name"], json!("BodySetup"));
        assert!(row.get("curve_keys").is_none());
        assert!(row.get("curve_refusal").is_none());
        assert_eq!(count, 0);
    }

    #[test]
    fn validation_script_objects_chunk_closes() {
        let mut bytes = name_batch(&["Alpha", "Beta"]);
        bytes.extend_from_slice(&2i32.to_le_bytes());
        for (name_index, global_index) in [(0u32, 11u64), (1u32, 22u64)] {
            bytes.extend_from_slice(&name_index.to_le_bytes());
            bytes.extend_from_slice(&0u32.to_le_bytes());
            bytes.extend_from_slice(&global_index.to_le_bytes());
            bytes.extend_from_slice(&OBJECT_INDEX_NULL.to_le_bytes());
            bytes.extend_from_slice(&OBJECT_INDEX_NULL.to_le_bytes());
        }
        let table = parse_script_objects(&bytes).expect("script objects must close");
        assert_eq!(table.count_field, 2);
        assert_eq!(table.entries.len(), 2);
        assert_eq!(table.resolve(22).as_deref(), Some("Beta"));
        assert_eq!(table.resolve(99), None);
    }

    #[test]
    fn adversarial_name_string_bytes_mismatch_refused() {
        let batch = name_batch(&["Pkg"]);
        let mut corrupted = batch.clone();
        corrupted[4] ^= 0xff;
        let error = parse_name_batch(&corrupted, 0).expect_err("mismatch must refuse");
        assert_eq!(error, "name string bytes mismatch");
    }

    #[test]
    fn adversarial_bulk_map_size_breaks_closure() {
        let payload = curve_payload(1, &[(0.0, 0.0)]);
        let mut bytes = build_package_5_3("CurveFloat", &payload);
        // The padded bulk data map's size word sits right
        // after the name batch: corrupt it so no
        // continuation lands on the hashes offset.
        let batch_len = name_batch(&["Pkg", "CurveFloat", "MyCurve"]).len();
        let size_at = 52 + batch_len + 8;
        bytes[size_at..size_at + 8].copy_from_slice(&8i64.to_le_bytes());
        let error = parse_zen_package(&bytes).expect_err("broken closure must refuse");
        assert!(error.starts_with("no Zen layout closes"), "{error}");
    }

    #[test]
    fn adversarial_truncated_chunk_refused() {
        let payload = curve_payload(2, &[(0.0, 0.0), (1.0, 1.0)]);
        let bytes = build_package_5_3("CurveFloat", &payload);
        let truncated = &bytes[..bytes.len() - 10];
        assert!(parse_zen_package(truncated).is_err());
    }

    #[test]
    fn adversarial_inflated_curve_count_refused() {
        // The count claims 3 keys; the export carries 2.
        let payload = curve_payload(3, &[(0.0, 0.0), (1.0, 1.0)]);
        let bytes = build_package_5_3("CurveFloat", &payload);
        let package = parse_zen_package(&bytes).expect("header still closes");
        let error = parse_curve_float(&bytes, &package.exports[0], package.header_size)
            .expect_err("inflated curve count must refuse");
        assert!(error.contains("curve layout does not close"), "{error}");
    }

    #[test]
    fn adversarial_script_objects_trailing_bytes_refused() {
        let mut bytes = name_batch(&["Alpha"]);
        bytes.extend_from_slice(&1i32.to_le_bytes());
        bytes.extend_from_slice(&[0u8; 40]);
        let error = parse_script_objects(&bytes).expect_err("non-tiling chunk must refuse");
        assert_eq!(error, "script entries do not tile the chunk");
    }
}
