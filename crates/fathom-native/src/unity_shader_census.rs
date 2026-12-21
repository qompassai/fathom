//! Unity Shader (class 48) payload reader and the
//! `census_unity_shaders` / `extract_unity_shaders` tools.
//!
//! History: the payload walk in `unity_payload` parses
//! Materials in full (shader pointer, keywords, disabled
//! passes, saved properties) but class 48 itself emitted
//! no document — a Shader payload existed only so a
//! Material's shader pointer could cross-validate against
//! the file's object table. A title's shader population —
//! names, property contracts, compiled-program inventory —
//! was therefore invisible to the fleet, which is the
//! Maji_Iki SS1.11 gap: 60 shaders in the 0.470 build and
//! 66 in the 0.551 build recoverable only as names and
//! property metadata through an outside oracle reader.
//!
//! Scope, stated plainly:
//! - The parsed form's property list is walked in full
//!   (name, description, attributes, type, flags, default
//!   value, default-texture name and its trailing dimension
//!   word) under the Unity 6000 generation layout, measured
//!   byte-exact against shipping artefacts (Maji_Iki
//!   0.551, Unity 6000.2.8f1: all 22 properties of the
//!   SS1.11 reference shader decode with semantically
//!   exact defaults — a Range property's (default, min,
//!   max) triple, the stencil defaults 8 / 0 / 255, the
//!   colour-mask default 15). Other generations are named
//!   in the record, never guessed at: the walk is
//!   generation-gated and a payload whose generation is
//!   not implemented still censuses at payload level.
//! - The structure after the property list (subshader /
//!   pass / state records and the program section) is NOT
//!   walked in this rung: its layout is not yet measured
//!   to the standard the property walk meets, so the
//!   census reports the section's byte count and a
//!   program-marker census instead of a structure it
//!   cannot validate.
//! - The program-marker census counts DXBC / SPIR-V
//!   magics and shader chunk fourccs in the payload and
//!   validates any standard DXBC container it finds.
//!   Unity 6000 stores D3D programs in a wrapped form
//!   whose markers (DXBC, SHDR, ISGN fourccs) are present
//!   in the payload but which is not a standard container;
//!   the census says exactly that (`unity_wrapped`) rather
//!   than reporting containers that do not validate.

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::sha256_hex;
use fathom_core::limits::{
    UNITY_EXTRACT_BYTES_MAX, UNITY_MB_OBJECTS_MAX, UNITY_SHADER_MARKERS_MAX,
    UNITY_SHADER_OBJECTS_MAX, UNITY_SHADER_PROPS_MAX, UNITY_SHADER_STRING_BYTES_MAX,
};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

use crate::shader_bytecode::dxbc_header;
use crate::unity::{ExtractState, media_sources, safe_file_name, write_extracted};
use crate::unity_payload::parse_material;

pub(crate) const CLASS_SHADER: i64 = 48;
const CLASS_MATERIAL: i64 = 21;

/// The fourccs the program-marker census counts in a
/// Shader payload (DXBC chunk names plus the DXIL and
/// platform chunk names a container can carry).
const MARKER_FOURCCS: [&str; 9] = [
    "SHDR", "SHEX", "RDEF", "ISGN", "OSGN", "DXIL", "SFI0", "STAT", "IFC4",
];

// ---------------------------------------------------------------------
// Parsed-form property walk (Unity 6000 generation)
// ---------------------------------------------------------------------

/// One decoded SerializedProperty of a Shader parsed form.
#[derive(Debug, PartialEq)]
pub(crate) struct ShaderProperty {
    pub(crate) name: String,
    pub(crate) description: String,
    pub(crate) attributes: Vec<String>,
    pub(crate) type_id: i32,
    pub(crate) flags: u32,
    pub(crate) default_value: [f32; 4],
    pub(crate) default_texture_name: String,
    /// The single word after the default-texture name in
    /// the 6000 layout (2 on texture properties, 1 on the
    /// others in every measured payload). Its semantics
    /// are not asserted; the value is carried raw.
    pub(crate) default_texture_tail: u32,
}

/// The facts the property walk establishes about one
/// Shader payload.
#[derive(Debug, PartialEq)]
pub(crate) struct ShaderProperties {
    pub(crate) outer_name: String,
    pub(crate) properties: Vec<ShaderProperty>,
    /// Offset where the property walk stopped (the end of
    /// the property list); the structure after it is the
    /// subshader/program section this rung does not walk.
    pub(crate) properties_end: usize,
}

/// Bounds-checked little/big-endian cursor over one
/// payload, in the serialized-file idiom: every read is
/// an Option, alignment is explicit, and a failed read is
/// a named refusal at the caller, never a panic.
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
    little: bool,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8], little: bool) -> Self {
        Cursor {
            bytes,
            pos: 0,
            little,
        }
    }

    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(count)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn u32(&mut self) -> Option<u32> {
        let raw: [u8; 4] = self.take(4)?.try_into().ok()?;
        Some(if self.little {
            u32::from_le_bytes(raw)
        } else {
            u32::from_be_bytes(raw)
        })
    }

    fn i32(&mut self) -> Option<i32> {
        Some(self.u32()? as i32)
    }

    fn f32(&mut self) -> Option<f32> {
        let raw: [u8; 4] = self.take(4)?.try_into().ok()?;
        Some(if self.little {
            f32::from_le_bytes(raw)
        } else {
            f32::from_be_bytes(raw)
        })
    }

    fn align4(&mut self) {
        self.pos = self.pos.div_ceil(4) * 4;
    }

    /// One Unity serialized string: u32 length, raw
    /// bytes, 4-byte alignment of the whole field.
    fn string(&mut self) -> Option<String> {
        let len = usize::try_from(self.u32()?).ok()?;
        if len > UNITY_SHADER_STRING_BYTES_MAX {
            return None;
        }
        let raw = self.take(len)?;
        let text = String::from_utf8_lossy(raw).into_owned();
        self.align4();
        Some(text)
    }
}

/// The SerializedProperty type names of the parsed form
/// (Unity's SerializedPropertyType enumeration).
fn property_type_name(type_id: i32) -> String {
    match type_id {
        0 => "Color".to_string(),
        1 => "Vector".to_string(),
        2 => "Float".to_string(),
        3 => "Range".to_string(),
        4 => "Texture".to_string(),
        5 => "Int".to_string(),
        6 => "Bool".to_string(),
        other => format!("unknown({other})"),
    }
}

/// Whether the file's Unity version names a generation
/// whose parsed-form layout this rung implements (the
/// Unity 6000 generation, measured on 6000.2.8f1).
fn layout_implemented(unity_version: Option<&str>) -> bool {
    let Some(version) = unity_version else {
        return false;
    };
    let major: String = version.chars().take_while(char::is_ascii_digit).collect();
    major.parse::<u32>().is_ok_and(|value| value >= 6000)
}

/// Walk one Shader payload's parsed-form property list
/// under the Unity 6000 layout: the outer name string,
/// then the property count and one SerializedProperty
/// per count (name, description, attribute strings,
/// type, flags, four default floats, default-texture
/// name and its trailing word). Any overrun, oversized
/// count, or oversized string is a named refusal.
pub(crate) fn parse_shader_properties(
    payload: &[u8],
    little: bool,
) -> Result<ShaderProperties, String> {
    let fail = |what: &str| format!("shader parsed-form walk ran out of payload at {what}");
    let mut cursor = Cursor::new(payload, little);
    let outer_name = cursor.string().ok_or_else(|| fail("the outer name"))?;
    let count = cursor.u32().ok_or_else(|| fail("the property count"))?;
    let count = usize::try_from(count).map_err(|_| "property count overflows usize".to_string())?;
    if count > UNITY_SHADER_PROPS_MAX {
        return Err(format!(
            "property count {count} exceeds the named bound UNITY_SHADER_PROPS_MAX ({UNITY_SHADER_PROPS_MAX})"
        ));
    }
    let mut properties = Vec::with_capacity(count);
    for index in 0..count {
        let name = cursor.string().ok_or_else(|| fail("a property name"))?;
        let description = cursor
            .string()
            .ok_or_else(|| fail("a property description"))?;
        let attr_count = cursor
            .u32()
            .ok_or_else(|| fail("a property attribute count"))?;
        let attr_count = usize::try_from(attr_count)
            .map_err(|_| "attribute count overflows usize".to_string())?;
        if attr_count > 64 {
            return Err(format!(
                "property {index} attribute count {attr_count} exceeds the named bound 64"
            ));
        }
        let mut attributes = Vec::with_capacity(attr_count);
        for _ in 0..attr_count {
            attributes.push(
                cursor
                    .string()
                    .ok_or_else(|| fail("a property attribute"))?,
            );
        }
        let type_id = cursor.i32().ok_or_else(|| fail("a property type"))?;
        let flags = cursor.u32().ok_or_else(|| fail("a property flags word"))?;
        let mut default_value = [0.0_f32; 4];
        for slot in &mut default_value {
            *slot = cursor
                .f32()
                .ok_or_else(|| fail("a property default value"))?;
        }
        let default_texture_name = cursor
            .string()
            .ok_or_else(|| fail("a default-texture name"))?;
        let default_texture_tail = cursor
            .u32()
            .ok_or_else(|| fail("a default-texture tail word"))?;
        properties.push(ShaderProperty {
            name,
            description,
            attributes,
            type_id,
            flags,
            default_value,
            default_texture_name,
            default_texture_tail,
        });
    }
    Ok(ShaderProperties {
        outer_name,
        properties,
        properties_end: cursor.pos,
    })
}

// ---------------------------------------------------------------------
// Program-marker census
// ---------------------------------------------------------------------

/// The program-section facts a payload's bytes establish
/// without a container walk: magic / fourcc counts and
/// any standard DXBC containers that validate in place.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct ProgramMarkers {
    pub(crate) dxbc_magics: usize,
    pub(crate) spirv_magics: usize,
    pub(crate) fourcc_counts: BTreeMap<String, usize>,
    pub(crate) validated_containers: Vec<Value>,
}

/// Count occurrences of one byte pattern in a payload,
/// capped at the named marker bound.
fn count_pattern(payload: &[u8], pattern: &[u8]) -> usize {
    if pattern.is_empty() || payload.len() < pattern.len() {
        return 0;
    }
    let mut count = 0_usize;
    let mut from = 0_usize;
    while from + pattern.len() <= payload.len() {
        let Some(relative) = payload[from..]
            .windows(pattern.len())
            .position(|window| window == pattern)
        else {
            break;
        };
        count += 1;
        if count >= UNITY_SHADER_MARKERS_MAX {
            break;
        }
        from += relative + pattern.len();
    }
    count
}

/// Census the program markers of one Shader payload:
/// DXBC and SPIR-V magics, the DXBC chunk fourccs, and a
/// full header validation of every DXBC magic (a magic
/// whose header does not validate is a marker, not a
/// container — the Unity-wrapped case).
pub(crate) fn program_markers(payload: &[u8], little: bool) -> ProgramMarkers {
    let mut markers = ProgramMarkers::default();
    for fourcc in MARKER_FOURCCS {
        let count = count_pattern(payload, fourcc.as_bytes());
        if count > 0 {
            markers.fourcc_counts.insert(fourcc.to_string(), count);
        }
    }
    markers.dxbc_magics = count_pattern(payload, b"DXBC");
    // SPIR-V magic 0x07230203 as stored (little-endian
    // word) — shader modules in a payload are word
    // streams, so the stored byte order is the census.
    markers.spirv_magics = count_pattern(payload, &[0x03, 0x02, 0x23, 0x07]);
    // Validate every DXBC magic as a standard container.
    let mut from = 0_usize;
    while from + 4 <= payload.len() && markers.validated_containers.len() < 256 {
        let Some(relative) = payload[from..]
            .windows(4)
            .position(|window| window == b"DXBC")
        else {
            break;
        };
        let offset = from + relative;
        if let Some(header) = dxbc_header(&payload[offset..], little) {
            markers.validated_containers.push(json!({
                "offset": offset,
                "total_bytes": header.total_bytes,
                "chunk_count": header.chunks.len(),
                "chunks": header
                    .chunks
                    .iter()
                    .map(|chunk| chunk.fourcc.clone())
                    .collect::<Vec<String>>(),
            }));
        }
        from = offset + 4;
    }
    markers
}

/// The program-format verdict a payload's markers carry:
/// validated standard containers, Unity-wrapped markers
/// (magics/fourccs present, no container validates), or
/// no program markers at all.
fn program_format(markers: &ProgramMarkers) -> &'static str {
    if !markers.validated_containers.is_empty() {
        "dxbc_containers"
    } else if markers.dxbc_magics > 0 || !markers.fourcc_counts.is_empty() {
        "unity_wrapped"
    } else if markers.spirv_magics > 0 {
        "spirv"
    } else {
        "none"
    }
}

// ---------------------------------------------------------------------
// Shared census walk
// ---------------------------------------------------------------------

/// One shader's census record (the JSON document both
/// tools emit per Shader object).
fn shader_record(
    payload: &[u8],
    little: bool,
    unity_version: Option<&str>,
    bindings: &BTreeMap<i64, Vec<String>>,
    path_id: i64,
) -> Value {
    let markers = program_markers(payload, little);
    let mut record = json!({
        "path_id": path_id,
        "payload_bytes": payload.len(),
        "sha256": sha256_hex(payload),
        "program_format": program_format(&markers),
        "program_markers": {
            "dxbc_magics": markers.dxbc_magics,
            "spirv_magics": markers.spirv_magics,
            "fourcc_counts": markers.fourcc_counts,
            "validated_containers": markers.validated_containers,
        },
        "bound_materials": bindings.get(&path_id).cloned().unwrap_or_default(),
    });
    if layout_implemented(unity_version) {
        match parse_shader_properties(payload, little) {
            Ok(facts) => {
                record["outer_name"] = json!(facts.outer_name);
                record["parsed_form"] = json!({
                    "layout": "unity6000",
                    "scope": "properties",
                    "properties": facts
                        .properties
                        .iter()
                        .map(|property| {
                            json!({
                                "name": property.name,
                                "description": property.description,
                                "attributes": property.attributes,
                                "type": property_type_name(property.type_id),
                                "type_id": property.type_id,
                                "flags": property.flags,
                                "default_value": property.default_value,
                                "default_texture_name": property.default_texture_name,
                                "default_texture_tail": property.default_texture_tail,
                            })
                        })
                        .collect::<Vec<Value>>(),
                    "property_count": facts.properties.len(),
                    "properties_end_offset": facts.properties_end,
                    "unwalked_section_bytes": payload.len() - facts.properties_end,
                    "unwalked_section": "subshader/pass/state records and the program section are not walked by this rung; their bytes are accounted here and their program markers above",
                });
            }
            Err(reason) => {
                record["parsed_form"] = json!({
                    "layout": "unity6000",
                    "scope": "unresolved",
                    "reason": reason,
                });
            }
        }
    } else {
        record["parsed_form"] = json!({
            "layout": "not_implemented",
            "scope": "payload_only",
            "reason": format!(
                "parsed-form property walk is implemented for the Unity 6000 generation; this file reports {}",
                unity_version.unwrap_or("an unknown Unity version")
            ),
        });
    }
    record
}

/// Validate the shared tool target: a Unity data
/// directory with at least one readable SerializedFile.
fn shader_target(
    config: &Config,
    args: &Value,
    tool: &str,
) -> Result<
    (
        std::path::PathBuf,
        Vec<crate::unity::MediaSource>,
        Vec<Value>,
    ),
    FathomError,
> {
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
            format!("{tool} target {} is not a directory", target.display()),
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
    Ok((target, sources, failed))
}

/// The Material -> Shader binding join of one file:
/// shader path_id -> the names of the Materials whose
/// shader pointer resolves to it in the same file.
fn material_bindings(
    summary: &crate::unity::SfSummary,
    source: &crate::unity::MediaSource,
) -> BTreeMap<i64, Vec<String>> {
    let class_of: std::collections::HashMap<i64, i64> = summary
        .payloads
        .iter()
        .map(|payload| (payload.path_id, payload.class_id))
        .collect();
    let mut bindings: BTreeMap<i64, Vec<String>> = BTreeMap::new();
    for payload in &summary.payloads {
        if payload.class_id != CLASS_MATERIAL {
            continue;
        }
        let Ok(Some(bytes)) = source.source.payload(summary, payload) else {
            continue;
        };
        let Ok(material) = parse_material(&bytes, summary.little, &class_of) else {
            continue;
        };
        // A same-file shader pointer (file id 0) is the
        // join this census asserts; cross-file pointers
        // are the payload walk's documents to carry.
        if material.shader.0 == 0 && material.shader.1 != 0 {
            bindings
                .entry(material.shader.1)
                .or_default()
                .push(material.name.clone());
        }
    }
    bindings
}

// ---------------------------------------------------------------------
// census_unity_shaders
// ---------------------------------------------------------------------

/// Census the Shader objects (class 48) of every
/// SerializedFile under a Unity data directory: payload
/// identity (bytes, SHA-256), the parsed-form property
/// contract under the implemented generation layout, the
/// program-marker census with validated-container
/// accounting, and the Material -> Shader binding join.
pub fn census_unity_shaders(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let (target, sources, failed) = shader_target(config, args, "census_unity_shaders")?;
    let mut files: Vec<Value> = Vec::new();
    let mut total_shaders = 0_usize;
    let mut total_properties = 0_usize;
    let mut format_counts: BTreeMap<String, usize> = BTreeMap::new();
    for source in &sources {
        let summary = match source.source.parse_capped(UNITY_MB_OBJECTS_MAX) {
            Ok(summary) => summary,
            Err(error) => {
                files.push(json!({
                    "file": source.display,
                    "error": error.message,
                }));
                continue;
            }
        };
        let bindings = material_bindings(&summary, source);
        let mut shaders: Vec<Value> = Vec::new();
        for payload in &summary.payloads {
            if payload.class_id != CLASS_SHADER {
                continue;
            }
            total_shaders += 1;
            let record = match source.source.payload(&summary, payload) {
                Ok(Some(bytes)) => {
                    let record = shader_record(
                        &bytes,
                        summary.little,
                        summary.unity_version.as_deref(),
                        &bindings,
                        payload.path_id,
                    );
                    if let Some(count) = record["parsed_form"]["property_count"].as_u64() {
                        total_properties += count as usize;
                    }
                    *format_counts
                        .entry(
                            record["program_format"]
                                .as_str()
                                .unwrap_or("none")
                                .to_string(),
                        )
                        .or_insert(0) += 1;
                    record
                }
                Ok(None) => json!({
                    "path_id": payload.path_id,
                    "payload_bytes": payload.byte_size,
                    "error": "payload range lies outside the serialized file",
                }),
                Err(reason) => json!({
                    "path_id": payload.path_id,
                    "payload_bytes": payload.byte_size,
                    "error": format!("payload does not read: {reason}"),
                }),
            };
            if shaders.len() < UNITY_SHADER_OBJECTS_MAX {
                shaders.push(record);
            }
        }
        source.source.release();
        files.push(json!({
            "file": source.display,
            "unity_version": summary.unity_version,
            "object_count": summary.object_count,
            "shader_count": shaders.len(),
            "shaders": shaders,
        }));
    }
    Ok(json!({
        "target": target.display().to_string(),
        "files": files,
        "failed_sources": failed,
        "totals": {
            "shaders": total_shaders,
            "properties": total_properties,
            "program_formats": format_counts,
        },
    }))
}

// ---------------------------------------------------------------------
// extract_unity_shaders
// ---------------------------------------------------------------------

/// Extract the Shader objects of a Unity data directory
/// into an output directory under a target root, with a
/// manifest: each shader's raw payload written verbatim
/// (`.bin`), its census record written as a JSON
/// document, and every validated standard DXBC container
/// carved to its own `.dxbc` file. Unity-wrapped program
/// sections are extracted as part of the payload only —
/// carving an unvalidated region would present a wrapper
/// as a container, so the manifest names the format
/// instead. Every outcome is a manifest entry.
pub fn extract_unity_shaders(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let (target, sources, failed) = shader_target(config, args, "extract_unity_shaders")?;
    let out_dir = paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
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
        let bindings = material_bindings(&summary, source);
        let file_stem = safe_file_name(
            source
                .display
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or("serialized"),
            "serialized",
        );
        for payload in &summary.payloads {
            if payload.class_id != CLASS_SHADER {
                continue;
            }
            let mut entry = json!({
                "file": source.display,
                "kind": "shader_object",
                "path_id": payload.path_id,
                "bytes": payload.byte_size,
                "status": "not_extracted",
            });
            let bytes = match source.source.payload(&summary, payload) {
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
            let record = shader_record(
                &bytes,
                summary.little,
                summary.unity_version.as_deref(),
                &bindings,
                payload.path_id,
            );
            entry["record"] = record.clone();
            // Payload, verbatim.
            let payload_name = format!("{file_stem}__shader_{}.bin", payload.path_id);
            match write_budgeted(&mut state, &out_dir, &payload_name, &bytes) {
                Ok(Some(digest)) => {
                    entry["payload_file"] = json!(payload_name);
                    entry["payload_sha256"] = json!(digest);
                }
                Ok(None) => {
                    entry["reason"] = json!("extract byte budget exhausted");
                    state.entries.push(entry);
                    continue;
                }
                Err(error) => {
                    entry["reason"] = json!(error.message);
                    state.entries.push(entry);
                    continue;
                }
            }
            // Census document.
            let document = serde_json::to_string_pretty(&record)
                .unwrap_or_else(|_| "{}".to_string())
                .into_bytes();
            let doc_name = format!("{file_stem}__shader_{}.json", payload.path_id);
            match write_budgeted(&mut state, &out_dir, &doc_name, &document) {
                Ok(Some(digest)) => {
                    entry["document_file"] = json!(doc_name);
                    entry["document_sha256"] = json!(digest);
                }
                Ok(None) => {
                    entry["reason"] = json!("extract byte budget exhausted");
                    state.entries.push(entry);
                    continue;
                }
                Err(error) => {
                    entry["reason"] = json!(error.message);
                    state.entries.push(entry);
                    continue;
                }
            }
            // Validated containers, carved exactly.
            if let Some(containers) = record["program_markers"]["validated_containers"].as_array() {
                let mut carved: Vec<Value> = Vec::new();
                for (index, container) in containers.iter().enumerate() {
                    let offset = container["offset"].as_u64().unwrap_or(0) as usize;
                    let total = container["total_bytes"].as_u64().unwrap_or(0) as usize;
                    let Some(span) = bytes.get(offset..offset.saturating_add(total)) else {
                        continue;
                    };
                    let name = format!("{file_stem}__shader_{}_prog{index}.dxbc", payload.path_id);
                    if let Ok(Some(digest)) = write_budgeted(&mut state, &out_dir, &name, span) {
                        carved.push(json!({
                            "file": name,
                            "sha256": digest,
                            "bytes": total,
                        }));
                    }
                }
                entry["carved_containers"] = json!(carved);
            }
            entry["status"] = json!("extracted");
            state.entries.push(entry);
        }
        source.source.release();
    }
    Ok(json!({
        "target": target.display().to_string(),
        "output_dir": out_dir.display().to_string(),
        "entries": state.entries,
        "notes": state.notes,
        "written_bytes": state.written_bytes,
    }))
}

/// Write one extraction artefact under the shared
/// extract budget (UNITY_EXTRACT_BYTES_MAX): Ok(None)
/// means the budget refused the write whole.
fn write_budgeted(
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

// ---------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Build one synthetic Unity 6000 Shader payload: an
    /// empty outer name, two properties (a texture with
    /// the measured default-texture tail 2, a Range with
    /// its (default, min, max) triple), and a tail of
    /// unwalked bytes.
    fn synthetic_payload() -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        let string = |out: &mut Vec<u8>, text: &str| {
            out.extend_from_slice(&(text.len() as u32).to_le_bytes());
            out.extend_from_slice(text.as_bytes());
            while !out.len().is_multiple_of(4) {
                out.push(0);
            }
        };
        string(&mut out, "");
        out.extend_from_slice(&2_u32.to_le_bytes());
        // Property 0: _MainTex, Texture.
        string(&mut out, "_MainTex");
        string(&mut out, "Sprite Texture");
        out.extend_from_slice(&0_u32.to_le_bytes()); // attributes
        out.extend_from_slice(&4_i32.to_le_bytes()); // Texture
        out.extend_from_slice(&2_u32.to_le_bytes()); // flags
        for value in [0.0_f32; 4] {
            out.extend_from_slice(&value.to_le_bytes());
        }
        string(&mut out, "white");
        out.extend_from_slice(&2_u32.to_le_bytes()); // texture tail
        // Property 1: _Strength, Range(0.2, 0..1).
        string(&mut out, "_Strength");
        string(&mut out, "Detail Strength");
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(&3_i32.to_le_bytes()); // Range
        out.extend_from_slice(&0_u32.to_le_bytes());
        for value in [0.2_f32, 0.0, 1.0, 0.0] {
            out.extend_from_slice(&value.to_le_bytes());
        }
        string(&mut out, "");
        out.extend_from_slice(&1_u32.to_le_bytes());
        out.extend_from_slice(&[0xAA; 16]);
        out
    }

    #[test]
    fn property_walk_decodes_the_measured_layout() {
        let payload = synthetic_payload();
        let facts = parse_shader_properties(&payload, true).expect("walk");
        assert_eq!(facts.outer_name, "");
        assert_eq!(facts.properties.len(), 2);
        let main_tex = &facts.properties[0];
        assert_eq!(main_tex.name, "_MainTex");
        assert_eq!(main_tex.description, "Sprite Texture");
        assert_eq!(main_tex.type_id, 4);
        assert_eq!(main_tex.default_texture_name, "white");
        assert_eq!(main_tex.default_texture_tail, 2);
        let strength = &facts.properties[1];
        assert_eq!(strength.name, "_Strength");
        assert_eq!(strength.type_id, 3);
        assert_eq!(strength.default_value, [0.2, 0.0, 1.0, 0.0]);
        assert_eq!(strength.default_texture_tail, 1);
        assert_eq!(facts.properties_end, payload.len() - 16);
    }

    #[test]
    fn property_walk_refuses_truncation_by_name() {
        let payload = synthetic_payload();
        let cut = &payload[..payload.len() - 24];
        let error = parse_shader_properties(cut, true).expect_err("must refuse");
        assert!(error.contains("ran out of payload"), "{error}");
    }

    #[test]
    fn markers_distinguish_wrapped_from_validated() {
        // A payload carrying the Unity-wrapped marker
        // pattern (DXBC magic, no valid header) censuses
        // as unity_wrapped; a bare payload as none.
        let mut wrapped: Vec<u8> = vec![0; 64];
        wrapped[16..20].copy_from_slice(b"DXBC");
        wrapped[40..44].copy_from_slice(b"ISGN");
        let markers = program_markers(&wrapped, true);
        assert_eq!(markers.dxbc_magics, 1);
        assert!(markers.validated_containers.is_empty());
        assert_eq!(program_format(&markers), "unity_wrapped");
        let bare = program_markers(&[0; 32], true);
        assert_eq!(program_format(&bare), "none");
    }
}
