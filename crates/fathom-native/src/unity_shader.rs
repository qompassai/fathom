//! Unity Shader compiled-program resolution (shader
//! resolution rung, 2026-12-20).
//!
//! A shipped Unity Shader object (class 48) carries no
//! ShaderLab source: the source text is stripped at build
//! time. What the payload DOES carry, in the Unity >= 5.5
//! layout, is the compiled-program store: a per-platform
//! table (compiler platform ids, segment offsets, compressed
//! and decompressed lengths) followed by the compressed
//! blob itself, each platform segment an LZ4-block stream
//! that decompresses to that platform's compiled programs
//! (keyword variants concatenated, each preceded by its
//! parameter block). For the D3D11 compiler platform the
//! programs are standard DXBC containers.
//!
//! This module recovers those programs and resolves them
//! to readable shader mathematics:
//!
//!   payload -> blob tables -> LZ4 segments -> DXBC carve
//!   -> vkd3d-compiler (DXBC -> SPIR-V) -> spirv-cross
//!   (SPIR-V -> HLSL, falling back to GLSL) -> and, where
//!   the SPIR-V route refuses a construct, vkd3d-compiler's
//!   own D3D assembly rendering.
//!
//! Honesty contract: decompilation recovers the compiled
//! programs' mathematics — signatures, constants, and the
//! arithmetic the GPU runs. It does NOT recover the
//! original ShaderLab source text, its identifier names, or
//! its comments; nothing in this module's output may be
//! read as the original source. The decompiler binaries
//! are the system's (vkd3d, LGPL-2.1, Wine project;
//! SPIRV-Cross, Apache-2.0/MIT, Khronos) invoked as
//! external oracles, the same posture as the Ghidra route;
//! their versions are recorded in every run's output, and
//! their output for a fixed input is deterministic.
//!
//! The blob tables are located by a validated tail scan:
//! a candidate tail is accepted only when the platform
//! table parses, every segment's LZ4 stream decompresses
//! to exactly its declared length, and (when a D3D11
//! segment is present) the decompressed stream carves at
//! least one structurally valid DXBC container. A payload
//! whose tail never validates is reported metadata-only,
//! never guessed at.

use serde_json::{Value, json};
use std::path::Path;

/// One platform segment of a shader's compressed blob:
/// a byte range of the blob plus its decompressed size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobSegment {
    pub offset: u32,
    pub compressed_len: u32,
    pub decompressed_len: u32,
}

/// One compiler platform's entry in the blob table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformBlobs {
    pub platform_id: u8,
    pub segments: Vec<BlobSegment>,
}

/// A validated shader blob tail: the shader's name (the
/// length-prefixed string immediately preceding the tail,
/// when it recovers) plus the platform table. The blob
/// bytes themselves are `payload[blob_range]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShaderTail {
    pub name: Option<String>,
    pub platforms: Vec<PlatformBlobs>,
    pub blob_range: std::ops::Range<usize>,
}

/// Unity ShaderCompilerPlatform names (the enum of record;
/// ids past the enum are reported numerically).
pub fn platform_name(id: u8) -> String {
    match id {
        0 => "OpenGL (legacy)".to_string(),
        1 => "D3D9".to_string(),
        2 => "Xbox360".to_string(),
        3 => "PS3".to_string(),
        4 => "D3D11".to_string(),
        5 => "GLES20".to_string(),
        6 => "NaCl".to_string(),
        7 => "Flash".to_string(),
        8 => "D3D11_9x".to_string(),
        9 => "GLES3Plus".to_string(),
        10 => "PSP2".to_string(),
        11 => "PS4".to_string(),
        12 => "XboxOne".to_string(),
        13 => "PSM".to_string(),
        14 => "Metal".to_string(),
        15 => "OpenGLCore".to_string(),
        16 => "N3DS".to_string(),
        17 => "WiiU".to_string(),
        18 => "Vulkan".to_string(),
        19 => "Switch".to_string(),
        20 => "XboxOneD3D12".to_string(),
        other => format!("platform_{other}"),
    }
}

fn read_u32(bytes: &[u8], at: usize, little: bool) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
    Some(if little {
        u32::from_le_bytes(raw)
    } else {
        u32::from_be_bytes(raw)
    })
}

/// Try to parse and fully validate a blob tail beginning
/// at `start`. Returns the tail on success.
fn try_tail(payload: &[u8], start: usize, little: bool) -> Option<ShaderTail> {
    let mut at = start;
    let platform_count = read_u32(payload, at, little)?;
    at += 4;
    if !(1..=32).contains(&platform_count) {
        return None;
    }
    // The platform ids are a u32 array (the single-platform
    // case reads identically to a byte plus padding, which
    // is how the layout hides in small payloads).
    let mut platform_ids: Vec<u8> = Vec::new();
    for _ in 0..platform_count {
        let id = read_u32(payload, at, little)?;
        at += 4;
        if id > 64 || platform_ids.contains(&(id as u8)) {
            return None;
        }
        platform_ids.push(id as u8);
    }
    // Three tables in order: offsets, compressed lengths,
    // decompressed lengths. Each is an outer array with one
    // inner array per platform.
    let mut tables: Vec<Vec<Vec<u32>>> = Vec::new();
    for _ in 0..3 {
        let outer = read_u32(payload, at, little)?;
        at += 4;
        if outer != platform_count {
            return None;
        }
        let mut table: Vec<Vec<u32>> = Vec::new();
        for _ in 0..platform_count {
            let inner = read_u32(payload, at, little)?;
            at += 4;
            if !(1..=256).contains(&inner) {
                return None;
            }
            let mut values = Vec::new();
            for _ in 0..inner {
                let value = read_u32(payload, at, little)?;
                at += 4;
                values.push(value);
            }
            table.push(values);
        }
        tables.push(table);
    }
    for index in 0..platform_count as usize {
        if tables[0][index].len() != tables[1][index].len()
            || tables[0][index].len() != tables[2][index].len()
        {
            return None;
        }
    }
    let blob_len = usize::try_from(read_u32(payload, at, little)?).ok()?;
    at += 4;
    if blob_len == 0 || blob_len > payload.len() {
        return None;
    }
    let blob_end = at.checked_add(blob_len)?;
    // The tail is the payload's last structure: only the
    // small fixed trailer (baked flag, asset GUID, local
    // id) may follow the blob.
    if blob_end > payload.len() || payload.len() - blob_end > 512 {
        return None;
    }
    let blob = &payload[at..blob_end];
    let mut platforms: Vec<PlatformBlobs> = Vec::new();
    for (index, platform_id) in platform_ids.iter().enumerate() {
        let mut segments = Vec::new();
        for (seg, offset) in tables[0][index].iter().enumerate() {
            let compressed_len = tables[1][index][seg];
            let decompressed_len = tables[2][index][seg];
            if compressed_len == 0 || decompressed_len == 0 || decompressed_len > 1 << 28 {
                return None;
            }
            let seg_start = usize::try_from(*offset).ok()?;
            let seg_end = seg_start.checked_add(compressed_len as usize)?;
            if seg_end > blob.len() {
                return None;
            }
            // Full validation: the segment must decompress
            // to exactly its declared length.
            let stream =
                decompress_segment(&blob[seg_start..seg_end], compressed_len, decompressed_len)?;
            if *platform_id == 4 && carve_dxbc(&stream).is_empty() {
                return None;
            }
            segments.push(BlobSegment {
                offset: *offset,
                compressed_len,
                decompressed_len,
            });
        }
        platforms.push(PlatformBlobs {
            platform_id: *platform_id,
            segments,
        });
    }
    // The shader name is recovered by the caller, which
    // knows where the tail begins (see parse_shader_tail).
    let _ = start;
    Some(ShaderTail {
        name: None,
        platforms,
        blob_range: at..blob_end,
    })
}

/// Locate and validate the compiled-blob tail of a Shader
/// payload. Deterministic: candidates are tried in payload
/// order and the first that fully validates wins.
pub fn parse_shader_tail(payload: &[u8], little: bool) -> Option<ShaderTail> {
    if payload.len() < 32 {
        return None;
    }
    for start in 0..payload.len() - 4 {
        if let Some(mut tail) = try_tail(payload, start, little) {
            tail.name = recover_name(payload, start, little);
            return Some(tail);
        }
    }
    None
}

/// Recover the shader's name: the parsed form stores it
/// (SerializedShader.m_Name) as a length-prefixed string a
/// short run of mostly-empty trailer fields before the
/// blob tail. The name of record is the LAST length-
/// prefixed printable string ending before the tail
/// begins; trailing fields after it (custom-editor and
/// fallback names) are empty in shipped builds, so the
/// last string is the name. Advisory only: a payload
/// whose name does not recover still resolves.
fn recover_name(payload: &[u8], tail_start: usize, little: bool) -> Option<String> {
    let mut best: Option<(usize, String)> = None;
    let mut at = 0_usize;
    while at + 4 <= tail_start {
        let Some(len) = read_u32(payload, at, little) else {
            break;
        };
        let len = len as usize;
        if (2..=128).contains(&len) && at + 4 + len <= tail_start {
            let bytes = &payload[at + 4..at + 4 + len];
            if let Ok(text) = std::str::from_utf8(bytes) {
                if !text.is_empty() && text.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
                    let end = at + 4 + len;
                    if best.as_ref().is_none_or(|(prev, _)| end > *prev) {
                        best = Some((end, text.to_string()));
                    }
                }
            }
        }
        at += 1;
    }
    best.map(|(_, name)| name)
}

/// Decompress one blob segment: stored verbatim when the
/// lengths agree, otherwise an LZ4 block stream that must
/// produce exactly `decompressed_len` bytes.
pub fn decompress_segment(
    segment: &[u8],
    compressed_len: u32,
    decompressed_len: u32,
) -> Option<Vec<u8>> {
    if compressed_len == decompressed_len {
        return Some(segment.to_vec());
    }
    lz4_flex::block::decompress(segment, decompressed_len as usize).ok()
}

/// A parsed DXBC container: its chunk directory and, from
/// the shader chunk's version token, its stage and model;
/// signature semantic names from ISGN/OSGN when present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DxbcInfo {
    pub total_size: usize,
    pub chunks: Vec<String>,
    pub stage: Option<&'static str>,
    pub model: Option<String>,
    pub inputs: Vec<String>,
    pub outputs: Vec<String>,
}

fn signature_names(bytes: &[u8], chunk_at: usize, chunk_size: usize) -> Vec<String> {
    let data_start = chunk_at + 8;
    let Some(data) = bytes.get(data_start..data_start + chunk_size) else {
        return Vec::new();
    };
    let Some(count) = read_u32(data, 0, true) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in 0..count.min(64) {
        let base = 8 + entry as usize * 24;
        let Some(name_off) = read_u32(data, base, true) else {
            break;
        };
        let name_off = name_off as usize;
        let Some(rest) = data.get(name_off..) else {
            continue;
        };
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        if let Ok(name) = std::str::from_utf8(&rest[..end])
            && !name.is_empty()
        {
            names.push(name.to_string());
        }
    }
    names
}

/// Parse and structurally validate one DXBC container at
/// the start of `bytes`. Returns the container's census
/// facts; the container occupies `total_size` bytes.
pub fn parse_dxbc(bytes: &[u8]) -> Option<DxbcInfo> {
    if bytes.len() < 36 || &bytes[0..4] != b"DXBC" {
        return None;
    }
    if read_u32(bytes, 20, true)? != 1 {
        return None;
    }
    let total_size = read_u32(bytes, 24, true)? as usize;
    let chunk_count = read_u32(bytes, 28, true)? as usize;
    if total_size < 36 || total_size > bytes.len() || !(1..=32).contains(&chunk_count) {
        return None;
    }
    let mut chunks = Vec::new();
    let mut stage = None;
    let mut model = None;
    let mut inputs = Vec::new();
    let mut outputs = Vec::new();
    for index in 0..chunk_count {
        let chunk_off = read_u32(bytes, 32 + index * 4, true)? as usize;
        if chunk_off + 8 > total_size {
            return None;
        }
        let fourcc = std::str::from_utf8(bytes.get(chunk_off..chunk_off + 4)?)
            .ok()?
            .to_string();
        let chunk_size = read_u32(bytes, chunk_off + 4, true)? as usize;
        if chunk_off + 8 + chunk_size > total_size {
            return None;
        }
        match fourcc.as_str() {
            "SHEX" | "SHDR" => {
                let token = read_u32(bytes, chunk_off + 8, true)?;
                stage = Some(match (token >> 16) & 0xFFFF {
                    0 => "pixel",
                    1 => "vertex",
                    2 => "geometry",
                    3 => "hull",
                    4 => "domain",
                    5 => "compute",
                    _ => "unknown",
                });
                model = Some(format!("{}.{}", (token >> 4) & 0xF, token & 0xF));
            }
            "ISGN" => inputs = signature_names(bytes, chunk_off, chunk_size),
            "OSGN" => outputs = signature_names(bytes, chunk_off, chunk_size),
            _ => {}
        }
        chunks.push(fourcc);
    }
    Some(DxbcInfo {
        total_size,
        chunks,
        stage,
        model,
        inputs,
        outputs,
    })
}

/// Carve every structurally valid DXBC container from a
/// decompressed platform stream (programs sit between
/// their parameter blocks; the scan skips those bytes).
/// Returns (offset in stream, info) pairs in stream order.
pub fn carve_dxbc(stream: &[u8]) -> Vec<(usize, DxbcInfo)> {
    let mut found = Vec::new();
    let mut at = 0_usize;
    while at + 36 <= stream.len() {
        match stream[at..].windows(4).position(|w| w == b"DXBC") {
            Some(rel) => {
                let pos = at + rel;
                if let Some(info) = parse_dxbc(&stream[pos..]) {
                    let total = info.total_size;
                    found.push((pos, info));
                    at = pos + total;
                } else {
                    at = pos + 4;
                }
            }
            None => break,
        }
    }
    found
}

/// The decompiled form a program resolved to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decompiled {
    /// spirv-cross HLSL rendering.
    Hlsl(String),
    /// spirv-cross GLSL rendering (the HLSL route refused
    /// a builtin; the mathematics is the same).
    Glsl(String),
    /// vkd3d-compiler D3D assembly rendering (the SPIR-V
    /// route refused a construct outright).
    D3dAsm(String),
}

impl Decompiled {
    pub fn route(&self) -> &'static str {
        match self {
            Decompiled::Hlsl(_) => "hlsl",
            Decompiled::Glsl(_) => "glsl",
            Decompiled::D3dAsm(_) => "d3d-asm",
        }
    }
    pub fn text(&self) -> &str {
        match self {
            Decompiled::Hlsl(text) | Decompiled::Glsl(text) | Decompiled::D3dAsm(text) => text,
        }
    }
}

fn run_capture(program: &str, args: &[&str]) -> Result<std::process::Output, String> {
    std::process::Command::new(program)
        .args(args)
        .output()
        .map_err(|error| format!("cannot run {program}: {error}"))
}

/// Probe the decompiler binaries' versions for the run
/// record. `available` is true when both binaries answer.
pub fn decompiler_versions() -> Value {
    let probe = |program: &str| -> Option<String> {
        // spirv-cross answers --version on stderr with a
        // non-zero exit; vkd3d-compiler answers on stdout.
        // Either stream's first line is the version of
        // record; a binary that cannot be spawned at all
        // is the unavailable case.
        let output = run_capture(program, &["--version"]).ok()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let text = if stdout.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        text.lines().next().map(str::to_string)
    };
    let vkd3d = probe("vkd3d-compiler");
    let spirv_cross = probe("spirv-cross");
    json!({
        "available": vkd3d.is_some() && spirv_cross.is_some(),
        "spirv_cross": spirv_cross,
        "vkd3d_compiler": vkd3d,
    })
}

/// Decompile one DXBC program through the cascade:
/// vkd3d-compiler to SPIR-V, spirv-cross to HLSL (then
/// GLSL), and vkd3d-compiler's D3D assembly as the final
/// route. The error names the last refusal.
pub fn decompile_dxbc(
    bytes: &[u8],
    model: Option<&str>,
    scratch: &Path,
) -> Result<Decompiled, String> {
    let dxbc_path = scratch.join("program.dxbc");
    let spv_path = scratch.join("program.spv");
    std::fs::write(&dxbc_path, bytes).map_err(|error| format!("cannot stage DXBC: {error}"))?;
    let dxbc_arg = dxbc_path.to_string_lossy().into_owned();
    let spv_arg = spv_path.to_string_lossy().into_owned();
    let mut last_error = String::new();
    let spirv = run_capture(
        "vkd3d-compiler",
        &[
            "-x",
            "dxbc-tpf",
            "-b",
            "spirv-binary",
            "-o",
            &spv_arg,
            &dxbc_arg,
        ],
    )?;
    if spirv.status.success() {
        let shader_model = match model {
            Some(m) if m.starts_with('5') => "50",
            Some(m) if m.starts_with('6') => "60",
            _ => "40",
        };
        for args in [
            vec!["--hlsl", "--shader-model", shader_model, &spv_arg],
            vec![&spv_arg],
        ] {
            let out = run_capture("spirv-cross", &args)?;
            if out.status.success() && !out.stdout.is_empty() {
                let text = String::from_utf8_lossy(&out.stdout).into_owned();
                return Ok(if args.len() > 1 {
                    Decompiled::Hlsl(text)
                } else {
                    Decompiled::Glsl(text)
                });
            }
            last_error = String::from_utf8_lossy(&out.stderr).trim().to_string();
        }
    } else {
        last_error = String::from_utf8_lossy(&spirv.stderr).trim().to_string();
    }
    let asm = run_capture(
        "vkd3d-compiler",
        &["-x", "dxbc-tpf", "-b", "d3d-asm", &dxbc_arg],
    )?;
    if asm.status.success() && !asm.stdout.is_empty() {
        return Ok(Decompiled::D3dAsm(
            String::from_utf8_lossy(&asm.stdout).into_owned(),
        ));
    }
    Err(if last_error.is_empty() {
        String::from_utf8_lossy(&asm.stderr).trim().to_string()
    } else {
        last_error
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_dxbc(stage_token: u32) -> Vec<u8> {
        // Container: header + ISGN + SHDR chunks.
        let mut isgn = Vec::new();
        isgn.extend_from_slice(&1_u32.to_le_bytes()); // count
        isgn.extend_from_slice(&8_u32.to_le_bytes()); // unique offsets field
        isgn.extend_from_slice(&32_u32.to_le_bytes()); // name offset (past entry)
        isgn.extend_from_slice(&0_u32.to_le_bytes()); // semantic index
        isgn.extend_from_slice(&0_u32.to_le_bytes());
        isgn.extend_from_slice(&0_u32.to_le_bytes());
        isgn.extend_from_slice(&0_u32.to_le_bytes()); // register
        isgn.extend_from_slice(&15_u32.to_le_bytes()); // mask
        isgn.extend_from_slice(b"POSITION\0");
        let mut shdr = Vec::new();
        shdr.extend_from_slice(&stage_token.to_le_bytes());
        shdr.extend_from_slice(&2_u32.to_le_bytes());
        shdr.extend_from_slice(&0xFEFE_0000_u32.to_le_bytes());
        let header_len = 32 + 2 * 4;
        let isgn_off = header_len;
        let shdr_off = isgn_off + 8 + isgn.len();
        let total = shdr_off + 8 + shdr.len();
        let mut out = Vec::new();
        out.extend_from_slice(b"DXBC");
        out.extend_from_slice(&[0_u8; 16]);
        out.extend_from_slice(&1_u32.to_le_bytes());
        out.extend_from_slice(&(total as u32).to_le_bytes());
        out.extend_from_slice(&2_u32.to_le_bytes());
        out.extend_from_slice(&(isgn_off as u32).to_le_bytes());
        out.extend_from_slice(&(shdr_off as u32).to_le_bytes());
        out.extend_from_slice(b"ISGN");
        out.extend_from_slice(&(isgn.len() as u32).to_le_bytes());
        out.extend_from_slice(&isgn);
        out.extend_from_slice(b"SHDR");
        out.extend_from_slice(&(shdr.len() as u32).to_le_bytes());
        out.extend_from_slice(&shdr);
        out
    }

    #[test]
    fn dxbc_parse_reads_stage_model_and_signatures() {
        // vs_4_0 token: type 1 (vertex) << 16 | major 4 << 4.
        let bytes = build_dxbc(0x0001_0040);
        let info = parse_dxbc(&bytes).expect("container parses");
        assert_eq!(info.stage, Some("vertex"));
        assert_eq!(info.model.as_deref(), Some("4.0"));
        assert_eq!(info.inputs, vec!["POSITION".to_string()]);
        assert_eq!(info.chunks, vec!["ISGN".to_string(), "SHDR".to_string()]);
        assert_eq!(info.total_size, bytes.len());
    }

    #[test]
    fn dxbc_parse_rejects_bad_header_word() {
        let mut bytes = build_dxbc(0x0001_0040);
        bytes[20] = 2;
        assert!(parse_dxbc(&bytes).is_none());
    }

    #[test]
    fn carve_skips_parameter_bytes_between_programs() {
        let one = build_dxbc(0x0001_0040);
        let two = build_dxbc(0x0000_0040);
        let mut stream = vec![0xAA_u8; 37];
        stream.extend_from_slice(&one);
        stream.extend_from_slice(&[0xBB_u8; 13]);
        stream.extend_from_slice(&two);
        let carved = carve_dxbc(&stream);
        assert_eq!(carved.len(), 2);
        assert_eq!(carved[0].0, 37);
        assert_eq!(carved[1].1.stage, Some("pixel"));
    }

    #[test]
    fn tail_parse_round_trips_a_synthetic_payload() {
        let program = build_dxbc(0x0000_0040);
        let stream = program.clone();
        let compressed = lz4_flex::block::compress(&stream);
        let mut payload = Vec::new();
        // Parsed-form bulk (opaque to the tail scan).
        payload.extend_from_slice(&[0x11_u8; 64]);
        // Name string.
        let name = b"Custom/Test";
        payload.extend_from_slice(&(name.len() as u32).to_le_bytes());
        payload.extend_from_slice(name);
        while payload.len() % 4 != 0 {
            payload.push(0);
        }
        // Platforms: count 1, then the id as a u32 (D3D11).
        payload.extend_from_slice(&1_u32.to_le_bytes());
        payload.extend_from_slice(&4_u32.to_le_bytes());
        // Three tables.
        for values in [
            &[0_u32][..],
            &[compressed.len() as u32][..],
            &[stream.len() as u32][..],
        ] {
            payload.extend_from_slice(&1_u32.to_le_bytes());
            payload.extend_from_slice(&1_u32.to_le_bytes());
            payload.extend_from_slice(&values[0].to_le_bytes());
        }
        payload.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        payload.extend_from_slice(&compressed);
        // Trailer.
        payload.extend_from_slice(&[0_u8; 39]);
        let tail = parse_shader_tail(&payload, true).expect("tail validates");
        assert_eq!(tail.name.as_deref(), Some("Custom/Test"));
        assert_eq!(tail.platforms.len(), 1);
        assert_eq!(tail.platforms[0].platform_id, 4);
        let segment = &tail.platforms[0].segments[0];
        let blob = &payload[tail.blob_range.clone()];
        let stream_out = decompress_segment(
            &blob[segment.offset as usize..(segment.offset + segment.compressed_len) as usize],
            segment.compressed_len,
            segment.decompressed_len,
        )
        .expect("segment decompresses");
        assert_eq!(stream_out, stream);
        assert_eq!(carve_dxbc(&stream_out).len(), 1);
    }

    #[test]
    fn tail_parse_rejects_payload_without_valid_tail() {
        let payload = vec![0x42_u8; 256];
        assert!(parse_shader_tail(&payload, true).is_none());
    }
}
