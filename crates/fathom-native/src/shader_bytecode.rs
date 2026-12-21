//! Compiled shader-bytecode disassembly census: standard
//! DXBC containers (DirectX shader bytecode) and SPIR-V
//! modules, behind the `disassemble_shader_bytecode` tool.
//!
//! What this rung is: a structural disassembly — container
//! header and chunk table, the RDEF reflection record
//! (creator, constant buffers with their variables and
//! types, bound resources), the ISGN/OSGN signature
//! tables, the SHEX/SHDR token-stream census (stage,
//! shader model, opcode histogram), and for SPIR-V the
//! header, entry points, debug names, and opcode
//! histogram. That is the substrate reverse engineering
//! works from: what a compiled program consumes, produces,
//! and is made of.
//!
//! What it is not, named: an operand-rendered text listing
//! (the `spirv-dis` / HLSL-decompiler surface) is a
//! follow-on rung, and Unity-wrapped program storage —
//! the form Unity 6000 payloads carry, whose DXBC / SHDR
//! / ISGN markers appear inside a wrapper that is not a
//! standard container — is refused by name here, never
//! misread as a container. The Maji_Iki shader-resolution
//! lane's wrapper work is the route for that form.

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::sha256_hex;
use fathom_core::limits::{DXBC_TOKENS_MAX, SHADER_BYTECODE_FILES_MAX, SPIRV_INSTRUCTIONS_MAX};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

/// DXBC chunk offsets/counts past this bound are not a
/// container this rung will read.
const DXBC_CHUNKS_MAX: usize = 256;
/// RDEF records (constant buffers, variables, resources)
/// retained per chunk.
const RDEF_RECORDS_MAX: usize = 65_536;

// ---------------------------------------------------------------------
// DXBC container
// ---------------------------------------------------------------------

/// One DXBC chunk's header facts.
#[derive(Debug, PartialEq)]
pub(crate) struct DxbcChunk {
    pub(crate) fourcc: String,
    pub(crate) offset: usize,
    pub(crate) bytes: usize,
}

/// A validated DXBC container header.
#[derive(Debug, PartialEq)]
pub(crate) struct DxbcHeader {
    pub(crate) total_bytes: usize,
    pub(crate) chunks: Vec<DxbcChunk>,
}

/// Validate and read a standard DXBC container header:
/// magic, container version 1, a total size inside the
/// supplied bytes, a bounded chunk count, and chunk
/// offsets/sizes inside the container with printable
/// fourccs. Anything else is not a container (None) —
/// in particular the Unity-wrapped program form, whose
/// magic is present but whose header does not validate.
pub(crate) fn dxbc_header(bytes: &[u8], little: bool) -> Option<DxbcHeader> {
    if bytes.len() < 32 || &bytes[0..4] != b"DXBC" {
        return None;
    }
    let u32_at = |offset: usize| -> Option<u32> {
        let raw: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
        Some(if little {
            u32::from_le_bytes(raw)
        } else {
            u32::from_be_bytes(raw)
        })
    };
    if u32_at(20)? != 1 {
        return None;
    }
    let total = usize::try_from(u32_at(24)?).ok()?;
    if total < 32 || total > bytes.len() {
        return None;
    }
    let count = usize::try_from(u32_at(28)?).ok()?;
    if count == 0 || count > DXBC_CHUNKS_MAX {
        return None;
    }
    let mut chunks = Vec::with_capacity(count);
    for index in 0..count {
        let offset = usize::try_from(u32_at(32 + index * 4)?).ok()?;
        if offset + 8 > total {
            return None;
        }
        let fourcc_bytes: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
        if !fourcc_bytes
            .iter()
            .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
        {
            return None;
        }
        let size = usize::try_from(u32_at(offset + 4)?).ok()?;
        if offset + 8 + size > total {
            return None;
        }
        chunks.push(DxbcChunk {
            fourcc: String::from_utf8_lossy(&fourcc_bytes).into_owned(),
            offset,
            bytes: size,
        });
    }
    Some(DxbcHeader {
        total_bytes: total,
        chunks,
    })
}

/// Read a NUL-terminated ASCII string at a chunk-relative
/// offset (RDEF name fields), bounded and lossy.
fn chunk_string(chunk: &[u8], offset: usize) -> Option<String> {
    let rest = chunk.get(offset..)?;
    let end = rest
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(rest.len());
    if end > 4096 {
        return None;
    }
    Some(String::from_utf8_lossy(&rest[..end]).into_owned())
}

fn chunk_u32(chunk: &[u8], offset: usize, little: bool) -> Option<u32> {
    let raw: [u8; 4] = chunk.get(offset..offset + 4)?.try_into().ok()?;
    Some(if little {
        u32::from_le_bytes(raw)
    } else {
        u32::from_be_bytes(raw)
    })
}

fn chunk_u16(chunk: &[u8], offset: usize, little: bool) -> Option<u16> {
    let raw: [u8; 2] = chunk.get(offset..offset + 2)?.try_into().ok()?;
    Some(if little {
        u16::from_le_bytes(raw)
    } else {
        u16::from_be_bytes(raw)
    })
}

/// D3D11 RDEF (resource definition) decode: creator
/// string, constant buffers with variables and types,
/// and bound resources. The RD11 record layout; every
/// offset is bounds-checked and an out-of-range record
/// stops the decode with what was read so far.
fn parse_rdef(chunk: &[u8], little: bool) -> Value {
    let mut out = json!({});
    let Some(cb_count) = chunk_u32(chunk, 0, little) else {
        return out;
    };
    let Some(cb_offset) = chunk_u32(chunk, 4, little) else {
        return out;
    };
    let Some(res_count) = chunk_u32(chunk, 8, little) else {
        return out;
    };
    let Some(res_offset) = chunk_u32(chunk, 12, little) else {
        return out;
    };
    if let Some(creator_offset) = chunk_u32(chunk, 24, little)
        && let Some(creator) = chunk_string(chunk, creator_offset as usize)
    {
        out["creator"] = json!(creator);
    }
    let cb_count = (cb_count as usize).min(RDEF_RECORDS_MAX);
    let mut buffers: Vec<Value> = Vec::new();
    for index in 0..cb_count {
        let base = cb_offset as usize + index * 24;
        let (
            Some(name_off),
            Some(var_count),
            Some(var_offset),
            Some(size),
            Some(flags),
            Some(kind),
        ) = (
            chunk_u32(chunk, base, little),
            chunk_u32(chunk, base + 4, little),
            chunk_u32(chunk, base + 8, little),
            chunk_u32(chunk, base + 12, little),
            chunk_u32(chunk, base + 16, little),
            chunk_u32(chunk, base + 20, little),
        )
        else {
            break;
        };
        let var_count = (var_count as usize).min(RDEF_RECORDS_MAX);
        let mut variables: Vec<Value> = Vec::new();
        for var_index in 0..var_count {
            let vbase = var_offset as usize + var_index * 32;
            let (Some(vname_off), Some(start), Some(vsize), Some(vflags), Some(type_off)) = (
                chunk_u32(chunk, vbase, little),
                chunk_u32(chunk, vbase + 4, little),
                chunk_u32(chunk, vbase + 8, little),
                chunk_u32(chunk, vbase + 12, little),
                chunk_u32(chunk, vbase + 16, little),
            ) else {
                break;
            };
            let mut variable = json!({
                "name": chunk_string(chunk, vname_off as usize).unwrap_or_default(),
                "start_offset": start,
                "size": vsize,
                "flags": vflags,
            });
            let tbase = type_off as usize;
            if let (Some(class), Some(ty), Some(rows), Some(cols), Some(elements), Some(members)) = (
                chunk_u16(chunk, tbase, little),
                chunk_u16(chunk, tbase + 2, little),
                chunk_u16(chunk, tbase + 4, little),
                chunk_u16(chunk, tbase + 6, little),
                chunk_u16(chunk, tbase + 8, little),
                chunk_u16(chunk, tbase + 10, little),
            ) {
                variable["type"] = json!({
                    "class_id": class,
                    "type_id": ty,
                    "rows": rows,
                    "cols": cols,
                    "elements": elements,
                    "members": members,
                    "name": chunk_u32(chunk, tbase + 16, little)
                        .and_then(|off| chunk_string(chunk, off as usize))
                        .unwrap_or_default(),
                });
            }
            variables.push(variable);
        }
        buffers.push(json!({
            "name": chunk_string(chunk, name_off as usize).unwrap_or_default(),
            "size": size,
            "flags": flags,
            "type_id": kind,
            "variables": variables,
        }));
    }
    out["constant_buffers"] = json!(buffers);
    let res_count = (res_count as usize).min(RDEF_RECORDS_MAX);
    let mut resources: Vec<Value> = Vec::new();
    for index in 0..res_count {
        let base = res_offset as usize + index * 32;
        let fields: Vec<u32> = (0..8)
            .filter_map(|slot| chunk_u32(chunk, base + slot * 4, little))
            .collect();
        if fields.len() < 8 {
            break;
        }
        resources.push(json!({
            "name": chunk_string(chunk, fields[0] as usize).unwrap_or_default(),
            "type_id": fields[1],
            "return_type_id": fields[2],
            "dimension_id": fields[3],
            "num_samples": fields[4],
            "bind_point": fields[5],
            "bind_count": fields[6],
            "flags": fields[7],
        }));
    }
    out["bound_resources"] = json!(resources);
    out
}

/// ISGN / OSGN signature-table decode: one record per
/// entry (semantic name and index, system-value type,
/// component type, register, mask). The measured layout
/// (carved D3D11 programs, 2026-12-20): a count word,
/// then the elements-offset word (8 in every measured
/// container), then fixed 24-byte entries.
fn parse_signature(chunk: &[u8], little: bool) -> Value {
    let Some(count) = chunk_u32(chunk, 0, little) else {
        return json!([]);
    };
    let elements_offset = chunk_u32(chunk, 4, little)
        .map(|value| value as usize)
        .filter(|value| *value >= 8 && *value <= chunk.len())
        .unwrap_or(8);
    let count = (count as usize).min(RDEF_RECORDS_MAX);
    let element = 24_usize;
    let mut entries: Vec<Value> = Vec::new();
    for index in 0..count {
        let base = elements_offset + index * element;
        let (
            Some(name_off),
            Some(semantic_index),
            Some(system_value),
            Some(component),
            Some(register),
            Some(mask),
        ) = (
            chunk_u32(chunk, base, little),
            chunk_u32(chunk, base + 4, little),
            chunk_u32(chunk, base + 8, little),
            chunk_u32(chunk, base + 12, little),
            chunk_u32(chunk, base + 16, little),
            chunk_u32(chunk, base + 20, little),
        )
        else {
            break;
        };
        entries.push(json!({
            "semantic": chunk_string(chunk, name_off as usize).unwrap_or_default(),
            "semantic_index": semantic_index,
            "system_value_id": system_value,
            "component_type_id": component,
            "register": register,
            "mask": mask & 0xFF,
        }));
    }
    json!(entries)
}

/// The shader stage a SHEX/SHDR version token names
/// (D3D program type field, bits 16..31).
fn stage_name(program_type: u32) -> String {
    match program_type {
        0 => "pixel".to_string(),
        1 => "vertex".to_string(),
        2 => "geometry".to_string(),
        3 => "hull".to_string(),
        4 => "domain".to_string(),
        5 => "compute".to_string(),
        0xFFFE => "pixel (sm4)".to_string(),
        0xFFFF => "vertex (sm4)".to_string(),
        other => format!("type {other}"),
    }
}

/// SHEX / SHDR token-stream census: version token
/// (stage + shader model), declared length, and an
/// opcode histogram over the token walk (SM5 token
/// layout: opcode in bits 0..10, instruction length in
/// dwords in bits 24..30). The walk stops named at a
/// zero-length token or the chunk end; opcodes are
/// reported by number (the D3D10/11 tokenized-program
/// opcode space) — naming them from memory would risk
/// mislabelling a census, so numbers carry the record.
fn parse_shex(chunk: &[u8], little: bool) -> Value {
    let Some(version) = chunk_u32(chunk, 0, little) else {
        return json!({});
    };
    let program_type = (version >> 16) & 0xFFFF;
    let major = (version >> 4) & 0xF;
    let minor = version & 0xF;
    let declared = chunk_u32(chunk, 4, little).unwrap_or(0);
    let mut histogram: BTreeMap<String, usize> = BTreeMap::new();
    let mut walked = 0_usize;
    let mut stop = "chunk end";
    let mut dword = 2_usize;
    while dword * 4 < chunk.len() && walked < DXBC_TOKENS_MAX {
        let Some(token) = chunk_u32(chunk, dword * 4, little) else {
            stop = "truncated token";
            break;
        };
        let opcode = token & 0x7FF;
        let length = ((token >> 24) & 0x7F) as usize;
        *histogram.entry(opcode.to_string()).or_insert(0) += 1;
        walked += 1;
        if length == 0 {
            stop = "zero-length token";
            break;
        }
        dword += length;
    }
    json!({
        "stage": stage_name(program_type),
        "model": format!("{major}.{minor}"),
        "declared_dwords": declared,
        "tokens_walked": walked,
        "walk_stop": stop,
        "opcode_histogram": histogram,
    })
}

/// The DXBC document: header + per-chunk decode.
fn dxbc_document(bytes: &[u8], little: bool) -> Option<Value> {
    let header = dxbc_header(bytes, little)?;
    let mut chunks: Vec<Value> = Vec::new();
    let mut document = json!({
        "format": "dxbc",
        "total_bytes": header.total_bytes,
        "sha256": sha256_hex(&bytes[..header.total_bytes]),
    });
    for chunk in &header.chunks {
        let data_start = chunk.offset + 8;
        let data = bytes.get(data_start..data_start + chunk.bytes)?;
        let mut entry = json!({
            "fourcc": chunk.fourcc,
            "offset": chunk.offset,
            "bytes": chunk.bytes,
        });
        match chunk.fourcc.as_str() {
            "RDEF" => {
                entry["rdef"] = parse_rdef(data, little);
            }
            "ISGN" => {
                entry["signatures"] = parse_signature(data, little);
                document["input_signature"] = entry["signatures"].clone();
            }
            "OSGN" => {
                entry["signatures"] = parse_signature(data, little);
                document["output_signature"] = entry["signatures"].clone();
            }
            "SHEX" | "SHDR" => {
                entry["program"] = parse_shex(data, little);
                document["program"] = entry["program"].clone();
            }
            _ => {}
        }
        chunks.push(entry);
    }
    document["chunks"] = json!(chunks);
    Some(document)
}

// ---------------------------------------------------------------------
// SPIR-V
// ---------------------------------------------------------------------

/// SPIR-V opcode names for the structural core of the
/// instruction set (header, debug, types, constants,
/// functions, control flow) — the opcodes a census names
/// with certainty. Any other opcode is reported by
/// number rather than risk a mislabelled census.
fn spirv_opcode_name(opcode: u32) -> Option<&'static str> {
    Some(match opcode {
        0 => "OpNop",
        1 => "OpUndef",
        3 => "OpSource",
        4 => "OpSourceExtension",
        5 => "OpName",
        6 => "OpMemberName",
        7 => "OpString",
        8 => "OpLine",
        10 => "OpExtension",
        11 => "OpExtInstImport",
        12 => "OpExtInst",
        14 => "OpMemoryModel",
        15 => "OpEntryPoint",
        16 => "OpExecutionMode",
        17 => "OpCapability",
        19 => "OpTypeVoid",
        20 => "OpTypeBool",
        21 => "OpTypeInt",
        22 => "OpTypeFloat",
        23 => "OpTypeVector",
        24 => "OpTypeMatrix",
        25 => "OpTypeImage",
        26 => "OpTypeSampler",
        27 => "OpTypeSampledImage",
        28 => "OpTypeArray",
        29 => "OpTypeRuntimeArray",
        30 => "OpTypeStruct",
        31 => "OpTypeOpaque",
        32 => "OpTypePointer",
        33 => "OpTypeFunction",
        41 => "OpConstantTrue",
        42 => "OpConstantFalse",
        43 => "OpConstant",
        44 => "OpConstantComposite",
        45 => "OpConstantSampler",
        46 => "OpConstantNull",
        54 => "OpFunction",
        55 => "OpFunctionParameter",
        56 => "OpFunctionEnd",
        57 => "OpFunctionCall",
        59 => "OpVariable",
        61 => "OpLoad",
        62 => "OpStore",
        65 => "OpAccessChain",
        71 => "OpDecorate",
        72 => "OpMemberDecorate",
        79 => "OpVectorShuffle",
        80 => "OpCompositeConstruct",
        81 => "OpCompositeExtract",
        82 => "OpCompositeInsert",
        83 => "OpCopyObject",
        84 => "OpTranspose",
        86 => "OpSampledImage",
        87 => "OpImageSampleImplicitLod",
        169 => "OpSelect",
        245 => "OpPhi",
        246 => "OpLoopMerge",
        247 => "OpSelectionMerge",
        248 => "OpLabel",
        249 => "OpBranch",
        250 => "OpBranchConditional",
        251 => "OpSwitch",
        252 => "OpKill",
        253 => "OpReturn",
        254 => "OpReturnValue",
        255 => "OpUnreachable",
        _ => return None,
    })
}

/// Decode a word-packed SPIR-V string operand.
fn spirv_string(words: &[u32]) -> String {
    let mut bytes: Vec<u8> = Vec::new();
    for word in words {
        for byte in word.to_le_bytes() {
            if byte == 0 {
                return String::from_utf8_lossy(&bytes).into_owned();
            }
            bytes.push(byte);
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// The SPIR-V document: header, entry points, debug
/// names, and the opcode histogram.
fn spirv_document(bytes: &[u8]) -> Option<Value> {
    if bytes.len() < 20 {
        return None;
    }
    let word = |index: usize| -> Option<u32> {
        let raw: [u8; 4] = bytes.get(index * 4..index * 4 + 4)?.try_into().ok()?;
        Some(u32::from_le_bytes(raw))
    };
    if word(0)? != 0x0723_0203 {
        return None;
    }
    let version_word = word(1)?;
    let generator = word(2)?;
    let bound = word(3)?;
    let mut histogram: BTreeMap<String, usize> = BTreeMap::new();
    let mut entry_points: Vec<Value> = Vec::new();
    let mut names: Vec<Value> = Vec::new();
    let mut index = 5_usize;
    let mut walked = 0_usize;
    while index * 4 < bytes.len() && walked < SPIRV_INSTRUCTIONS_MAX {
        let first = word(index)?;
        let word_count = (first >> 16) as usize;
        let opcode = first & 0xFFFF;
        if word_count == 0 || index + word_count > bytes.len() / 4 {
            break;
        }
        let operands: Vec<u32> = (1..word_count)
            .filter_map(|slot| word(index + slot))
            .collect();
        let label = spirv_opcode_name(opcode)
            .map(str::to_string)
            .unwrap_or_else(|| format!("op {opcode}"));
        *histogram.entry(label).or_insert(0) += 1;
        match opcode {
            15 => {
                // OpEntryPoint: execution model, id, name.
                if operands.len() >= 2 {
                    entry_points.push(json!({
                        "execution_model_id": operands[0],
                        "id": operands[1],
                        "name": spirv_string(&operands[2..]),
                    }));
                }
            }
            5 => {
                // OpName: target id, name.
                if operands.len() >= 2 {
                    names.push(json!({
                        "target": operands[0],
                        "name": spirv_string(&operands[1..]),
                    }));
                }
            }
            _ => {}
        }
        index += word_count;
        walked += 1;
    }
    Some(json!({
        "format": "spirv",
        "version": format!("{}.{}", (version_word >> 16) & 0xFF, (version_word >> 8) & 0xFF),
        "generator": generator,
        "id_bound": bound,
        "total_bytes": bytes.len(),
        "sha256": sha256_hex(bytes),
        "instructions_walked": walked,
        "entry_points": entry_points,
        "names": names,
        "opcode_histogram": histogram,
    }))
}

// ---------------------------------------------------------------------
// The tool
// ---------------------------------------------------------------------

/// Analyse one bytecode artefact's bytes: a validated
/// DXBC container or a SPIR-V module becomes a document;
/// anything else is a named refusal (with the
/// Unity-wrapped case called out when a DXBC magic is
/// present but no container validates).
pub(crate) fn analyze_bytecode(bytes: &[u8]) -> Result<Value, String> {
    if bytes.starts_with(b"DXBC") {
        if let Some(document) = dxbc_document(bytes, true) {
            return Ok(document);
        }
        return Err(
            "DXBC magic present but the container header does not validate (not a standard DXBC container)"
                .to_string(),
        );
    }
    if bytes.len() >= 4 && bytes[0..4] == [0x03, 0x02, 0x23, 0x07] {
        if let Some(document) = spirv_document(bytes) {
            return Ok(document);
        }
        return Err("SPIR-V magic present but the module does not parse".to_string());
    }
    if let Some(relative) = bytes.windows(4).position(|window| window == b"DXBC") {
        return Err(format!(
            "no container at offset 0; a DXBC magic appears at offset {relative} inside a wrapper — Unity-wrapped program storage is not a standalone container and is refused by name"
        ));
    }
    Err(
        "unrecognized shader bytecode: no DXBC container or SPIR-V module magic at offset 0"
            .to_string(),
    )
}

/// Disassembly census of compiled shader bytecode: a
/// target file, or every file under a target directory,
/// analysed as a DXBC container or SPIR-V module —
/// container/chunk structure, RDEF reflection (constant
/// buffers, variables, bound resources), signature
/// tables, token-stream census, entry points and debug
/// names. Files that are neither are refused by name in
/// their own entry, never silently skipped.
pub fn disassemble_shader_bytecode(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    let metadata = std::fs::metadata(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot stat target {}: {error}", target.display()),
        )
    })?;
    let mut files: Vec<std::path::PathBuf> = Vec::new();
    if metadata.is_file() {
        files.push(target.clone());
    } else if metadata.is_dir() {
        let mut stack: Vec<std::path::PathBuf> = vec![target.clone()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if files.len() < SHADER_BYTECODE_FILES_MAX {
                    files.push(path);
                }
            }
        }
        files.sort();
    } else {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "disassemble_shader_bytecode target {} is neither a file nor a directory",
                target.display()
            ),
        ));
    }
    let mut results: Vec<Value> = Vec::new();
    let mut analysed = 0_usize;
    let mut refused = 0_usize;
    for path in &files {
        let display = path.display().to_string();
        match std::fs::read(path) {
            Ok(bytes) => match analyze_bytecode(&bytes) {
                Ok(document) => {
                    analysed += 1;
                    results.push(json!({
                        "file": display,
                        "status": "analysed",
                        "document": document,
                    }));
                }
                Err(reason) => {
                    refused += 1;
                    results.push(json!({
                        "file": display,
                        "status": "refused",
                        "reason": reason,
                    }));
                }
            },
            Err(error) => {
                refused += 1;
                results.push(json!({
                    "file": display,
                    "status": "refused",
                    "reason": format!("cannot read file: {error}"),
                }));
            }
        }
    }
    Ok(json!({
        "target": target.display().to_string(),
        "files_examined": files.len(),
        "analysed": analysed,
        "refused": refused,
        "results": results,
    }))
}

// ---------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u32(out: &mut Vec<u8>, value: u32) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    fn put_string(out: &mut Vec<u8>, text: &str) {
        out.extend_from_slice(text.as_bytes());
        out.push(0);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }

    fn patch_u32(buf: &mut [u8], at: usize, value: u32) {
        buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// Build one synthetic standard DXBC container: an
    /// RDEF chunk (creator, one constant buffer with one
    /// float4 variable, one bound texture resource), an
    /// ISGN chunk (one POSITION entry), and a SHEX chunk
    /// (vertex 5.0, three tokens). Offsets are patched
    /// from the positions the records actually land at.
    fn synthetic_dxbc() -> Vec<u8> {
        // RDEF chunk data: 7-word header, then the
        // constant-buffer table, then the resource table,
        // then strings and variable records.
        let mut rdef: Vec<u8> = Vec::new();
        put_u32(&mut rdef, 1); // constant buffer count
        let cb_off_slot = rdef.len();
        put_u32(&mut rdef, 0); // cb table offset (patched)
        put_u32(&mut rdef, 1); // bound resource count
        let res_off_slot = rdef.len();
        put_u32(&mut rdef, 0); // resource table offset (patched)
        put_u32(&mut rdef, 0x0005_0000); // version word (opaque here)
        put_u32(&mut rdef, 0); // flags
        let creator_slot = rdef.len();
        put_u32(&mut rdef, 0); // creator offset (patched)
        // Constant buffer record (24 bytes).
        {
            let at = rdef.len() as u32;
            patch_u32(&mut rdef, cb_off_slot, at);
        }
        let cb_name_slot = rdef.len();
        put_u32(&mut rdef, 0); // name offset (patched)
        put_u32(&mut rdef, 1); // variable count
        let var_off_slot = rdef.len();
        put_u32(&mut rdef, 0); // variable table offset (patched)
        put_u32(&mut rdef, 16); // size
        put_u32(&mut rdef, 0); // flags
        put_u32(&mut rdef, 0); // type
        // Bound resource record (32 bytes).
        {
            let at = rdef.len() as u32;
            patch_u32(&mut rdef, res_off_slot, at);
        }
        let res_name_slot = rdef.len();
        put_u32(&mut rdef, 0); // name offset (patched)
        put_u32(&mut rdef, 0); // type: texture
        put_u32(&mut rdef, 4); // return type: float
        put_u32(&mut rdef, 2); // dimension id (raw)
        put_u32(&mut rdef, 0); // samples
        put_u32(&mut rdef, 0); // bind point
        put_u32(&mut rdef, 1); // bind count
        put_u32(&mut rdef, 0); // flags
        // Creator string.
        {
            let at = rdef.len() as u32;
            patch_u32(&mut rdef, creator_slot, at);
        }
        put_string(&mut rdef, "estate-test");
        // "$Globals" name.
        {
            let at = rdef.len() as u32;
            patch_u32(&mut rdef, cb_name_slot, at);
        }
        put_string(&mut rdef, "$Globals");
        // Variable record (32 bytes).
        {
            let at = rdef.len() as u32;
            patch_u32(&mut rdef, var_off_slot, at);
        }
        let var_name_slot = rdef.len();
        put_u32(&mut rdef, 0); // name offset (patched)
        put_u32(&mut rdef, 0); // start offset
        put_u32(&mut rdef, 16); // size
        put_u32(&mut rdef, 0); // flags
        let var_type_slot = rdef.len();
        put_u32(&mut rdef, 0); // type offset (patched)
        put_u32(&mut rdef, 0); // default value offset
        put_u32(&mut rdef, 0);
        put_u32(&mut rdef, 0);
        {
            let at = rdef.len() as u32;
            patch_u32(&mut rdef, var_name_slot, at);
        }
        put_string(&mut rdef, "_Color");
        // Type record: class 3 (vector), type 3 (float),
        // rows 1, cols 4, then the name offset word.
        {
            let at = rdef.len() as u32;
            patch_u32(&mut rdef, var_type_slot, at);
        }
        rdef.extend_from_slice(&3_u16.to_le_bytes());
        rdef.extend_from_slice(&3_u16.to_le_bytes());
        rdef.extend_from_slice(&1_u16.to_le_bytes());
        rdef.extend_from_slice(&4_u16.to_le_bytes());
        rdef.extend_from_slice(&0_u16.to_le_bytes());
        rdef.extend_from_slice(&0_u16.to_le_bytes());
        rdef.extend_from_slice(&0_u16.to_le_bytes());
        rdef.extend_from_slice(&0_u16.to_le_bytes());
        put_u32(&mut rdef, 0); // type name offset (empty)
        // "_MainTex" resource name.
        {
            let at = rdef.len() as u32;
            patch_u32(&mut rdef, res_name_slot, at);
        }
        put_string(&mut rdef, "_MainTex");

        // ISGN chunk data: count 1, element size 24, one
        // entry whose name lives after the entry.
        let mut isgn: Vec<u8> = Vec::new();
        put_u32(&mut isgn, 1);
        put_u32(&mut isgn, 8);
        put_u32(&mut isgn, 8 + 24); // name offset
        put_u32(&mut isgn, 0); // semantic index
        put_u32(&mut isgn, 1); // system value: position
        put_u32(&mut isgn, 3); // component type: float32
        put_u32(&mut isgn, 0); // register
        put_u32(&mut isgn, 0xF); // mask
        put_string(&mut isgn, "POSITION");

        // SHEX chunk data: version token (vertex, 5.0),
        // declared dwords, then tokens: mov (length 3),
        // add (length 4), ret (length 1).
        let mut shex: Vec<u8> = Vec::new();
        put_u32(&mut shex, (1 << 16) | (5 << 4));
        put_u32(&mut shex, 2 + 3 + 4 + 1);
        put_u32(&mut shex, 54 | (3 << 24)); // opcode 54, length 3
        put_u32(&mut shex, 0);
        put_u32(&mut shex, 0);
        put_u32(&mut shex, 0 | (4 << 24)); // opcode 0, length 4
        put_u32(&mut shex, 0);
        put_u32(&mut shex, 0);
        put_u32(&mut shex, 0);
        put_u32(&mut shex, 62 | (1 << 24)); // opcode 62, length 1

        // Assemble the container.
        let chunks: [(&str, &Vec<u8>); 3] = [("RDEF", &rdef), ("ISGN", &isgn), ("SHEX", &shex)];
        let header_len = 32 + chunks.len() * 4;
        let mut offsets: Vec<usize> = Vec::new();
        let mut cursor = header_len;
        for (_, data) in &chunks {
            offsets.push(cursor);
            cursor += 8 + data.len();
        }
        let total = cursor;
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(b"DXBC");
        out.extend_from_slice(&[0; 16]);
        put_u32(&mut out, 1);
        put_u32(&mut out, total as u32);
        put_u32(&mut out, chunks.len() as u32);
        for offset in &offsets {
            put_u32(&mut out, *offset as u32);
        }
        for (index, (fourcc, data)) in chunks.iter().enumerate() {
            assert_eq!(out.len(), offsets[index]);
            out.extend_from_slice(fourcc.as_bytes());
            put_u32(&mut out, data.len() as u32);
            out.extend_from_slice(data);
        }
        assert_eq!(out.len(), total);
        out
    }

    #[test]
    fn dxbc_document_decodes_the_synthetic_container() {
        let bytes = synthetic_dxbc();
        let document = dxbc_document(&bytes, true).expect("document");
        assert_eq!(document["format"], "dxbc");
        assert_eq!(document["program"]["stage"], "vertex");
        assert_eq!(document["program"]["model"], "5.0");
        assert_eq!(document["program"]["tokens_walked"], 3);
        let signature = &document["input_signature"];
        assert_eq!(signature[0]["semantic"], "POSITION");
        assert_eq!(signature[0]["mask"], 0xF);
        let chunks = document["chunks"].as_array().expect("chunks");
        let rdef = &chunks[0]["rdef"];
        assert_eq!(rdef["creator"], "estate-test");
        assert_eq!(rdef["constant_buffers"][0]["name"], "$Globals");
        assert_eq!(
            rdef["constant_buffers"][0]["variables"][0]["name"],
            "_Color"
        );
        assert_eq!(
            rdef["constant_buffers"][0]["variables"][0]["type"]["cols"],
            4
        );
        assert_eq!(rdef["bound_resources"][0]["bind_point"], 0);
    }

    #[test]
    fn wrapped_program_storage_is_refused_by_name() {
        let mut wrapped: Vec<u8> = vec![0; 128];
        wrapped[32..36].copy_from_slice(b"DXBC");
        let error = analyze_bytecode(&wrapped).expect_err("must refuse");
        assert!(error.contains("Unity-wrapped"), "{error}");
        let bare = analyze_bytecode(&[1, 2, 3, 4]).expect_err("must refuse");
        assert!(bare.contains("unrecognized"), "{bare}");
    }

    #[test]
    fn spirv_document_reads_header_names_and_entry_points() {
        // Minimal SPIR-V: header, OpName(1, "main"),
        // OpEntryPoint(fragment=4, 1, "main"), OpNop.
        let mut words: Vec<u32> = vec![0x0723_0203, 0x0001_0600, 0, 2, 0];
        let pack = |text: &str| -> Vec<u32> {
            let mut bytes = text.as_bytes().to_vec();
            bytes.push(0);
            while !bytes.len().is_multiple_of(4) {
                bytes.push(0);
            }
            bytes
                .chunks_exact(4)
                .map(|chunk| u32::from_le_bytes(chunk.try_into().unwrap()))
                .collect()
        };
        let name_words = pack("main");
        words.push(((1 + 1 + name_words.len() as u32) << 16) | 5);
        words.push(1);
        words.extend_from_slice(&name_words);
        words.push(((1 + 2 + name_words.len() as u32) << 16) | 15);
        words.push(4);
        words.push(1);
        words.extend_from_slice(&name_words);
        words.push(1 << 16); // OpNop
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let document = spirv_document(&bytes).expect("document");
        assert_eq!(document["format"], "spirv");
        assert_eq!(document["entry_points"][0]["name"], "main");
        assert_eq!(document["entry_points"][0]["execution_model_id"], 4);
        assert_eq!(document["names"][0]["name"], "main");
        assert_eq!(document["opcode_histogram"]["OpNop"], 1);
    }
}
