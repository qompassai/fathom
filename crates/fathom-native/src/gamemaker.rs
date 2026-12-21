//! GameMaker `data.win` census and audio extraction
//! (R6).
//!
//! A data.win file is a FORM container: an 8-byte header
//! (`FORM` + total size) and a sequence of chunks, each
//! `[4-byte name][u32 size][payload]`. The chunk walk
//! must land exactly at the end of the FORM or the file
//! is refused — a lying chunk size is the classic
//! malformed case and there is no honest partial read.
//!
//! The census reports the chunk table, the GEN8 display
//! and file names (GEN8 string pointers aim at
//! NUL-terminated character data, unlike STRG entries
//! which are length-prefixed — both proven against the
//! corpus), the STRG string count with the strings
//! themselves, and per-chunk entry counts for the
//! chunks that carry the standard count + offset-table
//! shape (SPRT, OBJT, ROOM, SOND, SCPT, FONT, TXTR,
//! BGND, PATH, TMLN, AUDO, GLOB). Chunk payloads beyond
//! those counts are binary structures whose full parse
//! is out of scope; the census says so.
//!
//! Extraction covers the AUDO chunk only: each entry is
//! `[u32 size][audio bytes]` and entry spans derived
//! from the offset table must equal size + 4 exactly.
//! Entries are written verbatim with an extension from
//! their magic (RIFF -> .wav, OggS -> .ogg).
//!
//! The SHDR chunk gets its own walker/carver below: it
//! is the one corpus class where original shader source
//! survives shipping, so the census dereferences each
//! entry's six per-target source texts from STRG and the
//! extraction writes them verbatim, and carves the
//! compiled HLSL11 DXBC containers out of the entries'
//! compiled records — validated by the disassembly
//! rung's header check, so a carved file feeds
//! disassemble_shader_bytecode directly. Chunk payloads
//! other than AUDO and SHDR stay census-only.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{
    Confidence, Evidence, Finding, sha256_hex, subject_for_file_with_bound,
};
use fathom_core::limits::{
    ARCHIVE_TARGET_BYTES_MAX, GAME_EXTRACT_BYTES_MAX, GM_CHUNKS_MAX, GM_ENTRIES_MAX,
    GM_SHADER_BLOBS_MAX, GM_SHADER_SOURCE_BYTES_MAX, GM_SHDR_BYTES_MAX, GM_STRING_BYTES_MAX,
    GM_STRINGS_MAX,
};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};

use crate::shader_bytecode::dxbc_header;
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, FathomError>;

const FORM_MAGIC: &[u8; 4] = b"FORM";
/// Chunks whose bodies open with a count + offset table.
const COUNTED_CHUNKS: [&str; 12] = [
    "AGRP", "AUDO", "BGND", "FONT", "GLOB", "OBJT", "PATH", "ROOM", "SCPT", "SOND", "SPRT", "TXTR",
];

fn mismatch(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

/// One FORM chunk.
struct Chunk {
    /// Body size in bytes (excluding the 8-byte header).
    body_size: u32,
    /// Chunk name (four ASCII bytes).
    name: String,
    /// File offset of the chunk body.
    offset: u64,
}

/// Walk the FORM chunk table, reading headers from
/// the source; the walk must end exactly at the
/// declared FORM end.
fn walk_chunks<R: Read + Seek>(file: &mut R, file_len: u64) -> Result<Vec<Chunk>> {
    let mut header = [0u8; 8];
    file.read_exact(&mut header)
        .map_err(|error| mismatch(format!("cannot read data.win header: {error}")))?;
    if &header[0..4] != FORM_MAGIC {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            "target lacks the GameMaker FORM magic",
        ));
    }
    let declared = u32::from_le_bytes(header[4..8].try_into().unwrap_or([0; 4])) as u64;
    let form_end = declared
        .checked_add(8)
        .ok_or_else(|| mismatch("data.win FORM size overflows".to_string()))?;
    if form_end > file_len {
        return Err(mismatch(format!(
            "data.win FORM declares {declared} bytes but the file is {file_len}"
        )));
    }
    let mut chunks = Vec::new();
    let mut pos: u64 = 8;
    while pos < form_end {
        file.seek(SeekFrom::Start(pos))
            .map_err(|error| mismatch(format!("cannot seek chunk header: {error}")))?;
        let mut chunk_head = [0u8; 8];
        file.read_exact(&mut chunk_head)
            .map_err(|error| mismatch(format!("cannot read chunk header: {error}")))?;
        let name = std::str::from_utf8(&chunk_head[0..4])
            .map_err(|_| mismatch("chunk name is not ASCII".into()))?
            .to_string();
        if !name.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
            return Err(mismatch(format!("chunk name {name:?} is not printable")));
        }
        let size = u32::from_le_bytes(chunk_head[4..8].try_into().unwrap_or([0; 4]));
        let next = pos
            .checked_add(8)
            .and_then(|p| p.checked_add(size as u64))
            .ok_or_else(|| mismatch("chunk size overflows".into()))?;
        if next > form_end {
            return Err(mismatch(format!("chunk {name} overruns the FORM end")));
        }
        chunks.push(Chunk {
            body_size: size,
            name,
            offset: pos + 8,
        });
        if chunks.len() > GM_CHUNKS_MAX {
            return Err(mismatch("chunk count exceeds the census bound".into()));
        }
        pos = next;
    }
    if pos != form_end {
        return Err(mismatch("chunk walk does not end at the FORM end".into()));
    }
    Ok(chunks)
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    bytes
        .get(at..at + 4)
        .map(|slice| u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
        .unwrap_or(0)
}

/// Read `count` bytes at `offset`.
fn read_at<R: Read + Seek>(file: &mut R, offset: u64, count: usize) -> Result<Vec<u8>> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|error| mismatch(format!("cannot seek data.win: {error}")))?;
    let mut buffer = vec![0u8; count];
    file.read_exact(&mut buffer)
        .map_err(|error| mismatch(format!("cannot read data.win: {error}")))?;
    Ok(buffer)
}

/// Read a u32 at `offset`.
fn read_u32<R: Read + Seek>(file: &mut R, offset: u64) -> Result<u32> {
    Ok(u32_at(&read_at(file, offset, 4)?, 0))
}

/// Read a NUL-terminated string whose characters start
/// at `offset` (the GEN8 pointer form).
fn read_c_string<R: Read + Seek>(file: &mut R, offset: u64, file_len: u64) -> Result<String> {
    if offset >= file_len {
        return Err(mismatch("GEN8 string pointer is out of file".into()));
    }
    let room = (file_len - offset).min(GM_STRING_BYTES_MAX as u64) as usize;
    let bytes = read_at(file, offset, room)?;
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8(bytes[..end].to_vec())
        .map_err(|_| mismatch("GEN8 string is not UTF-8".into()))
}

/// Read a length-prefixed string at `offset` (the STRG
/// record form): u32 length + bytes (no NUL counted).
fn read_length_string<R: Read + Seek>(file: &mut R, offset: u64, file_len: u64) -> Result<String> {
    let len = read_u32(file, offset)? as u64;
    if len > GM_STRING_BYTES_MAX as u64 || offset + 4 + len > file_len {
        return Err(mismatch("STRG string length is out of bounds".into()));
    }
    let bytes = read_at(file, offset + 4, len as usize)?;
    String::from_utf8(bytes).map_err(|_| mismatch("STRG string is not UTF-8".into()))
}

/// The count + offset table at a chunk body, validated:
/// offsets must be non-decreasing and inside the file.
fn count_table<R: Read + Seek>(
    file: &mut R,
    chunk: &Chunk,
    file_len: u64,
) -> Result<(u32, Vec<u32>)> {
    let count = read_u32(file, chunk.offset)?;
    if count as u64 > GM_ENTRIES_MAX {
        return Err(mismatch(format!(
            "chunk {} declares {count} entries, over the census bound",
            chunk.name
        )));
    }
    let mut offsets = Vec::with_capacity(count as usize);
    let mut previous = 0u32;
    for index in 0..count {
        let at = chunk
            .offset
            .checked_add(4 + (index as u64) * 4)
            .ok_or_else(|| mismatch("offset table overflows".into()))?;
        let value = read_u32(file, at)?;
        if (value as u64) > file_len || (index > 0 && value < previous) {
            return Err(mismatch(format!(
                "chunk {} offset table is not monotone in-file",
                chunk.name
            )));
        }
        previous = value;
        offsets.push(value);
    }
    Ok((count, offsets))
}

/// Facts the two handlers share from one parse.
struct Parsed {
    chunks: Vec<Chunk>,
    counts: Vec<(String, u32)>,
    display_name: Option<String>,
    file_name: Option<String>,
    strings: Vec<String>,
}

fn parse<R: Read + Seek>(file: &mut R, file_len: u64) -> Result<Parsed> {
    let chunks = walk_chunks(file, file_len)?;
    let mut counts = Vec::new();
    let mut display_name = None;
    let mut file_name = None;
    let mut strings = Vec::new();
    for chunk in &chunks {
        if chunk.name == "GEN8" {
            // GEN8: byte 0 is the debugger flag; the
            // display name pointer is at +4 and the file
            // name pointer at +8 (character-data form).
            let display_ptr = read_u32(file, chunk.offset + 4)?;
            let file_ptr = read_u32(file, chunk.offset + 8)?;
            if display_ptr > 0 {
                display_name = read_c_string(file, display_ptr as u64, file_len).ok();
            }
            if file_ptr > 0 {
                file_name = read_c_string(file, file_ptr as u64, file_len).ok();
            }
        }
        if COUNTED_CHUNKS.contains(&chunk.name.as_str()) {
            let (count, _) = count_table(file, chunk, file_len)?;
            counts.push((chunk.name.clone(), count));
        }
        if chunk.name == "STRG" {
            let (count, offsets) = count_table(file, chunk, file_len)?;
            counts.push(("STRG".to_string(), count));
            if count as u64 > GM_STRINGS_MAX {
                return Err(mismatch("STRG count exceeds the census bound".into()));
            }
            for offset in offsets {
                strings.push(read_length_string(file, offset as u64, file_len)?);
            }
        }
    }
    Ok(Parsed {
        chunks,
        counts,
        display_name,
        file_name,
        strings,
    })
}

fn chunk_rows(chunks: &[Chunk]) -> Vec<Value> {
    chunks
        .iter()
        .map(|chunk| json!({"name": chunk.name, "size": chunk.body_size}))
        .collect()
}

pub fn inspect_gamemaker_datawin(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, ARCHIVE_TARGET_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let file_len = subject.size_bytes;
    let mut evidence = Evidence::new("inspect_gamemaker_datawin", "gamemaker");
    evidence.subject = Some(subject);
    let mut file =
        File::open(&path).map_err(|error| mismatch(format!("cannot open data.win: {error}")))?;
    let parsed = parse(&mut file, file_len)?;
    let counts: Vec<Value> = parsed
        .counts
        .iter()
        .map(|(name, count)| json!({"chunk": name, "entries": count}))
        .collect();
    let document = json!({
        "chunks": chunk_rows(&parsed.chunks),
        "counts": parsed.counts.iter().map(|(n, c)| json!({"chunk": n, "entries": c})).collect::<Vec<_>>(),
        "strings": parsed.strings,
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "gamemaker_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.add_finding(Finding::new(
        "gamemaker_datawin",
        Confidence::Observed,
        json!({
            "chunks": chunk_rows(&parsed.chunks),
            "counts": counts,
            "display_name": parsed.display_name,
            "export_digest": digest,
            "file_name": parsed.file_name,
            "format": "GameMaker data.win (FORM)",
            "string_count": parsed.strings.len(),
            "target_sha256": sha256,
        }),
    ));
    evidence.add_finding(Finding::new(
        "strings",
        Confidence::Observed,
        json!({
            "entries": parsed.strings,
            "returned": parsed.strings.len(),
            "total": parsed.strings.len(),
        }),
    ));
    evidence.add_unknown(
        "chunk payloads",
        "chunk payloads beyond entry counts (sprite/object/room structures) are not parsed; \
         their full structure is out of scope for the census",
    );
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

/// Write `bytes` to `destination` atomically; returns
/// the payload SHA-256.
fn write_atomic(destination: &Path, bytes: &[u8]) -> Result<String> {
    let temp = destination.with_extension("partial");
    {
        let mut file = File::create(&temp)
            .map_err(|error| mismatch(format!("cannot create output file: {error}")))?;
        file.write_all(bytes)
            .map_err(|error| mismatch(format!("cannot write output file: {error}")))?;
    }
    std::fs::rename(&temp, destination)
        .map_err(|error| mismatch(format!("cannot finalise output file: {error}")))?;
    Ok(sha256_hex(bytes))
}

pub fn extract_gamemaker_audio(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_arg = require_str(args, "output_dir")?;
    let output_dir = paths::validate_output_dir(config, Path::new(output_arg))?;
    let subject = subject_for_file_with_bound(&path, ARCHIVE_TARGET_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let file_len = subject.size_bytes;
    let mut evidence = Evidence::new("extract_gamemaker_audio", "gamemaker");
    evidence.subject = Some(subject);
    let mut file =
        File::open(&path).map_err(|error| mismatch(format!("cannot open data.win: {error}")))?;
    let chunks = walk_chunks(&mut file, file_len)?;
    let Some(audo) = chunks.iter().find(|chunk| chunk.name == "AUDO") else {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            "data.win carries no AUDO chunk",
        ));
    };
    let (count, offsets) = count_table(&mut file, audo, file_len)?;
    let chunk_end = audo.offset + audo.body_size as u64;
    std::fs::create_dir_all(&output_dir)
        .map_err(|error| mismatch(format!("cannot create output directory: {error}")))?;
    let mut rows: Vec<Value> = Vec::new();
    let mut counts_map: std::collections::BTreeMap<&str, u64> = std::collections::BTreeMap::new();
    let mut spent: u64 = 0;
    for (index, offset) in offsets.iter().enumerate() {
        let offset = *offset as u64;
        let span_end = offsets
            .get(index + 1)
            .map(|next| *next as u64)
            .unwrap_or(chunk_end);
        let mut row = json!({"index": index, "offset": offset});
        let finish = |rows: &mut Vec<Value>,
                      counts: &mut std::collections::BTreeMap<&str, u64>,
                      row: &mut Value,
                      status: &'static str| {
            row["status"] = json!(status);
            *counts.entry(status).or_insert(0) += 1;
            rows.push(std::mem::take(row));
        };
        let declared = match read_u32(&mut file, offset) {
            Ok(value) => value as u64,
            Err(_) => {
                finish(&mut rows, &mut counts_map, &mut row, "unreadable");
                continue;
            }
        };
        if declared + 4 != span_end - offset {
            finish(&mut rows, &mut counts_map, &mut row, "size_mismatch");
            continue;
        }
        if spent + declared > GAME_EXTRACT_BYTES_MAX {
            finish(&mut rows, &mut counts_map, &mut row, "skipped_budget");
            continue;
        }
        let bytes = match read_at(&mut file, offset + 4, declared as usize) {
            Ok(bytes) => bytes,
            Err(_) => {
                finish(&mut rows, &mut counts_map, &mut row, "unreadable");
                continue;
            }
        };
        let extension = if bytes.starts_with(b"RIFF") {
            "wav"
        } else if bytes.starts_with(b"OggS") {
            "ogg"
        } else {
            "bin"
        };
        let name = format!("audio_{index:03}.{extension}");
        let destination: PathBuf = output_dir.join(&name);
        match write_atomic(&destination, &bytes) {
            Ok(digest) => {
                spent += declared;
                row["bytes"] = json!(declared);
                row["path"] = json!(name);
                row["sha256"] = json!(digest);
                finish(&mut rows, &mut counts_map, &mut row, "extracted");
            }
            Err(_) => finish(&mut rows, &mut counts_map, &mut row, "unreadable"),
        }
    }
    let manifest = json!({
        "entries": rows,
        "format": "GameMaker data.win (FORM)",
        "notes": [
            "AUDO entries are [u32 size][audio bytes]; an entry is written only when its declared size equals its offset-table span",
            "chunk payloads other than AUDO are census-only in this lane",
        ],
        "source_sha256": sha256,
        "totals": {
            "entries": count,
            "extracted": counts_map.get("extracted").copied().unwrap_or(0),
            "size_mismatch": counts_map.get("size_mismatch").copied().unwrap_or(0),
            "skipped_budget": counts_map.get("skipped_budget").copied().unwrap_or(0),
            "unreadable": counts_map.get("unreadable").copied().unwrap_or(0),
        },
    });
    let manifest_path = output_dir.join("manifest.json");
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| mismatch(format!("cannot serialise manifest: {error}")))?;
    std::fs::write(&manifest_path, &manifest_bytes)
        .map_err(|error| mismatch(format!("cannot write manifest: {error}")))?;
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "gamemaker_audio_extract", &manifest) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.add_finding(Finding::new(
        "gamemaker_audio_extract",
        Confidence::Observed,
        json!({
            "bytes_written": spent,
            "entries": count,
            "export_digest": digest,
            "extracted": counts_map.get("extracted").copied().unwrap_or(0),
            "format": "GameMaker data.win (FORM)",
            "output_dir": output_dir.display().to_string(),
        }),
    ));
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({
            "entries": manifest["entries"],
            "returned": count,
            "total": count,
        }),
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "manifest retention failed ({note}); the on-disk manifest stands, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

// ---------------------------------------------------------------------
// SHDR shader walker / carver
// ---------------------------------------------------------------------
//
// The SHDR chunk is where GameMaker ships its shaders, and
// it is the one corpus class where original shader source
// survives shipping. The layout below is documented from
// the format and proven firsthand against three corpus
// titles (SoulQuest: 53 table entries, 50 live shaders,
// 3 null slots; Monster_Girl_Assault: 5; Doujin Fever
// Night Assault: 9 — every live entry parsed, every
// compiled record carved and validated):
//
//   SHDR body: [u32 count][count x u32 absolute offsets]
//   A zero offset is an empty slot, not an error; the
//   non-zero offsets are strictly ascending and in-chunk,
//   and an entry's span runs to the next non-zero offset
//   or the chunk end. A table that breaks those rules is
//   refused by name — there is no honest partial walk.
//
//   Entry (fixed 40-byte header):
//     +0  name: STRG character pointer (the GEN8 pointer
//         form — it aims at the string's characters, so
//         the length word sits at pointer - 4 and that
//         address must be a STRG table record start)
//     +4  type word, reported verbatim (0x8000_0001 on
//         every proven title; not gated on)
//     +8..+28  six STRG character pointers: the source
//         texts by target, in the order glsl_es vertex,
//         glsl_es fragment, glsl vertex, glsl fragment,
//         hlsl9 vertex, hlsl9 fragment. A zero pointer is
//         an absent source, not an error.
//     +32 absolute offset of the compiled HLSL11 vertex
//         record; +36 of the pixel record (0 = none).
//         The vertex record spans [+32, +36), the pixel
//         record [+36, entry end).
//
//   A compiled record carries its DXBC container inside
//   a metadata frame whose sub-fields this rung does not
//   interpret; the carve is a scan of the record span for
//   DXBC candidates, each validated as a standard
//   container by the disassembly rung's own header check
//   (shader_bytecode::dxbc_header) before it is carved —
//   a magic whose header does not validate is stepped
//   over, never carved. When an entry carries no record
//   offsets, the whole entry span is scanned the same
//   way and any blob found is labelled unrecorded.

/// Source targets of a SHDR entry, in entry order.
const SHDR_SOURCE_TARGETS: [&str; 6] = [
    "glsl_es_vertex",
    "glsl_es_fragment",
    "glsl_vertex",
    "glsl_fragment",
    "hlsl9_vertex",
    "hlsl9_fragment",
];

/// One source text of a shader entry, verbatim.
struct ShaderSource {
    target: &'static str,
    text: String,
}

/// One carved DXBC container of a shader entry.
struct ShaderBlob {
    stage: &'static str,
    offset: u64,
    bytes: Vec<u8>,
    chunks: Vec<String>,
}

/// One SHDR table entry's parse outcome.
struct ShaderEntry {
    index: usize,
    status: &'static str,
    note: Option<String>,
    name: Option<String>,
    type_word: Option<u32>,
    sources: Vec<ShaderSource>,
    blobs: Vec<ShaderBlob>,
}

/// Read a length-prefixed string at `offset` with an
/// explicit byte bound (the STRG record form).
fn read_length_string_bound<R: Read + Seek>(
    file: &mut R,
    offset: u64,
    file_len: u64,
    max: u32,
) -> Result<String> {
    let len = read_u32(file, offset)? as u64;
    if len > max as u64 || offset + 4 + len > file_len {
        return Err(mismatch("STRG string length is out of bounds".into()));
    }
    let bytes = read_at(file, offset + 4, len as usize)?;
    String::from_utf8(bytes).map_err(|_| mismatch("STRG string is not UTF-8".into()))
}

/// Dereference one SHDR string pointer. The pointer aims
/// at the string's characters (GEN8 form); the record
/// start at pointer - 4 must be a STRG table record.
/// Zero is an absent string. A pointer that fails either
/// check is named in the returned note.
fn deref_shdr_string<R: Read + Seek>(
    file: &mut R,
    records: &std::collections::HashSet<u64>,
    ptr: u32,
    file_len: u64,
) -> std::result::Result<Option<String>, String> {
    if ptr == 0 {
        return Ok(None);
    }
    let ptr = ptr as u64;
    if ptr < 4 || !records.contains(&(ptr - 4)) {
        return Err(format!(
            "string pointer {ptr} does not aim at a STRG record's characters"
        ));
    }
    read_length_string_bound(file, ptr - 4, file_len, GM_SHADER_SOURCE_BYTES_MAX)
        .map(Some)
        .map_err(|error| error.message.clone())
}

/// Carve validated DXBC containers out of one span by
/// scanning for the magic and validating each candidate
/// with the disassembly rung's header check.
fn carve_dxbc(span: &[u8], abs_base: u64, stage: &'static str, out: &mut Vec<ShaderBlob>) {
    let mut pos = 0usize;
    while pos + 4 <= span.len() {
        if &span[pos..pos + 4] == b"DXBC"
            && let Some(header) = dxbc_header(&span[pos..], true)
        {
            out.push(ShaderBlob {
                stage,
                offset: abs_base + pos as u64,
                bytes: span[pos..pos + header.total_bytes].to_vec(),
                chunks: header
                    .chunks
                    .iter()
                    .map(|chunk| chunk.fourcc.clone())
                    .collect(),
            });
            pos += header.total_bytes;
            continue;
        }
        pos += 1;
    }
}

/// Parse the SHDR chunk of a data.win. The FORM walk and
/// the STRG record set come from the shared census code;
/// a file without SHDR or STRG is refused by name.
fn parse_shdr<R: Read + Seek>(
    file: &mut R,
    file_len: u64,
    chunks: &[Chunk],
) -> Result<Vec<ShaderEntry>> {
    let Some(shdr) = chunks.iter().find(|chunk| chunk.name == "SHDR") else {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            "data.win carries no SHDR chunk",
        ));
    };
    let Some(strg) = chunks.iter().find(|chunk| chunk.name == "STRG") else {
        return Err(mismatch(
            "data.win carries no STRG chunk; SHDR strings cannot be dereferenced".into(),
        ));
    };
    let (_, strg_offsets) = count_table(file, strg, file_len)?;
    let records: std::collections::HashSet<u64> =
        strg_offsets.iter().map(|offset| *offset as u64).collect();
    if shdr.body_size as u64 > GM_SHDR_BYTES_MAX {
        return Err(mismatch(format!(
            "SHDR chunk declares {} bytes, over the shader-walk bound",
            shdr.body_size
        )));
    }
    let body = read_at(file, shdr.offset, shdr.body_size as usize)?;
    let count = u32_at(&body, 0) as usize;
    if count as u64 > GM_ENTRIES_MAX {
        return Err(mismatch(format!(
            "SHDR declares {count} entries, over the census bound"
        )));
    }
    if body.len() < 4 + count * 4 {
        return Err(mismatch("SHDR body ends inside its offset table".into()));
    }
    let table: Vec<u32> = (0..count).map(|i| u32_at(&body, 4 + i * 4)).collect();
    let chunk_end = shdr.offset + shdr.body_size as u64;
    let mut previous = 0u64;
    for (index, value) in table.iter().enumerate() {
        let value = *value as u64;
        if value == 0 {
            continue;
        }
        if value < shdr.offset || value >= chunk_end || value <= previous {
            return Err(mismatch(format!(
                "SHDR offset table entry {index} ({value}) is not ascending in-chunk"
            )));
        }
        previous = value;
    }
    let mut entries = Vec::with_capacity(count);
    for (index, value) in table.iter().enumerate() {
        let start = *value as u64;
        if start == 0 {
            entries.push(ShaderEntry {
                index,
                status: "empty_slot",
                note: None,
                name: None,
                type_word: None,
                sources: Vec::new(),
                blobs: Vec::new(),
            });
            continue;
        }
        let end = table
            .iter()
            .skip(index + 1)
            .map(|next| *next as u64)
            .find(|next| *next != 0)
            .unwrap_or(chunk_end);
        let span = &body[(start - shdr.offset) as usize..(end - shdr.offset) as usize];
        entries.push(parse_shdr_entry(
            file, file_len, &records, index, start, span,
        )?);
    }
    Ok(entries)
}

/// Parse one live SHDR entry from its span. A field that
/// fails validation makes the entry malformed with the
/// reason named; the walk of the other entries stands.
fn parse_shdr_entry<R: Read + Seek>(
    file: &mut R,
    file_len: u64,
    records: &std::collections::HashSet<u64>,
    index: usize,
    start: u64,
    span: &[u8],
) -> Result<ShaderEntry> {
    let malformed = |note: String| ShaderEntry {
        index,
        status: "malformed",
        note: Some(note),
        name: None,
        type_word: None,
        sources: Vec::new(),
        blobs: Vec::new(),
    };
    if span.len() < 40 {
        return Ok(malformed(format!(
            "entry is {} bytes, shorter than the 40-byte SHDR header",
            span.len()
        )));
    }
    let name = match deref_shdr_string(file, records, u32_at(span, 0), file_len) {
        Ok(Some(text)) => text,
        Ok(None) => return Ok(malformed("live entry carries a null name pointer".into())),
        Err(note) => return Ok(malformed(format!("name: {note}"))),
    };
    let malformed = |note: String| ShaderEntry {
        index,
        status: "malformed",
        note: Some(note),
        name: Some(name.clone()),
        type_word: Some(u32_at(span, 4)),
        sources: Vec::new(),
        blobs: Vec::new(),
    };
    let type_word = u32_at(span, 4);
    let mut sources = Vec::new();
    for (slot, target) in SHDR_SOURCE_TARGETS.iter().enumerate() {
        match deref_shdr_string(file, records, u32_at(span, 8 + slot * 4), file_len) {
            Ok(Some(text)) => sources.push(ShaderSource { target, text }),
            Ok(None) => {}
            Err(note) => return Ok(malformed(format!("source {target}: {note}"))),
        }
    }
    let record_vertex = u32_at(span, 32) as u64;
    let record_pixel = u32_at(span, 36) as u64;
    let mut blobs = Vec::new();
    if record_vertex == 0 && record_pixel == 0 {
        carve_dxbc(span, start, "unrecorded", &mut blobs);
    } else {
        let end = start + span.len() as u64;
        if record_vertex < start || record_pixel <= record_vertex || record_pixel > end {
            return Ok(malformed(format!(
                "compiled record offsets ({record_vertex}, {record_pixel}) escape the entry span"
            )));
        }
        let vertex_span = &span[(record_vertex - start) as usize..(record_pixel - start) as usize];
        carve_dxbc(vertex_span, record_vertex, "hlsl11_vertex", &mut blobs);
        let pixel_span = &span[(record_pixel - start) as usize..];
        carve_dxbc(pixel_span, record_pixel, "hlsl11_pixel", &mut blobs);
    }
    if blobs.len() > GM_SHADER_BLOBS_MAX {
        return Ok(malformed(format!(
            "entry carries {} validated DXBC containers, over the carve bound",
            blobs.len()
        )));
    }
    Ok(ShaderEntry {
        index,
        status: "ok",
        note: None,
        name: Some(name),
        type_word: Some(type_word),
        sources,
        blobs,
    })
}

fn shader_source_rows(entry: &ShaderEntry) -> Vec<Value> {
    entry
        .sources
        .iter()
        .map(|source| {
            json!({
                "bytes": source.text.len(),
                "sha256": sha256_hex(source.text.as_bytes()),
                "target": source.target,
                "text": source.text,
            })
        })
        .collect()
}

fn shader_blob_rows(entry: &ShaderEntry) -> Vec<Value> {
    entry
        .blobs
        .iter()
        .map(|blob| {
            json!({
                "bytes": blob.bytes.len(),
                "chunks": blob.chunks,
                "offset": blob.offset,
                "sha256": sha256_hex(&blob.bytes),
                "stage": blob.stage,
            })
        })
        .collect()
}

fn shader_entry_row(entry: &ShaderEntry) -> Value {
    json!({
        "blobs": shader_blob_rows(entry),
        "index": entry.index,
        "name": entry.name,
        "note": entry.note,
        "sources": shader_source_rows(entry),
        "status": entry.status,
        "type_word": entry.type_word.map(|word| format!("{word:#010x}")),
    })
}

pub fn census_gamemaker_shaders(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, ARCHIVE_TARGET_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let file_len = subject.size_bytes;
    let mut evidence = Evidence::new("census_gamemaker_shaders", "gamemaker");
    evidence.subject = Some(subject);
    let mut file =
        File::open(&path).map_err(|error| mismatch(format!("cannot open data.win: {error}")))?;
    let chunks = walk_chunks(&mut file, file_len)?;
    let entries = parse_shdr(&mut file, file_len, &chunks)?;
    let rows: Vec<Value> = entries.iter().map(shader_entry_row).collect();
    let live = entries.iter().filter(|e| e.status == "ok").count();
    let empty = entries.iter().filter(|e| e.status == "empty_slot").count();
    let malformed = entries.iter().filter(|e| e.status == "malformed").count();
    let blob_total: usize = entries.iter().map(|e| e.blobs.len()).sum();
    let source_total: usize = entries.iter().map(|e| e.sources.len()).sum();
    let document = json!({
        "format": "GameMaker data.win (FORM) SHDR",
        "shaders": rows,
        "totals": {
            "dxbc_blobs": blob_total,
            "empty_slots": empty,
            "live": live,
            "malformed": malformed,
            "source_texts": source_total,
            "table_entries": entries.len(),
        },
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "gamemaker_shader_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.add_finding(Finding::new(
        "gamemaker_shaders",
        Confidence::Observed,
        json!({
            "dxbc_blobs": blob_total,
            "empty_slots": empty,
            "export_digest": digest,
            "format": "GameMaker data.win (FORM) SHDR",
            "live": live,
            "malformed": malformed,
            "source_texts": source_total,
            "table_entries": entries.len(),
            "target_sha256": sha256,
        }),
    ));
    evidence.add_finding(Finding::new(
        "shaders",
        Confidence::Observed,
        json!({
            "entries": rows,
            "returned": entries.len(),
            "total": entries.len(),
        }),
    ));
    evidence.add_unknown(
        "compiled record frames",
        "the metadata frames around the carved DXBC containers inside each compiled \
         record are inventoried by span only; their sub-fields are not interpreted",
    );
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

/// A filesystem-safe form of a shader name.
fn shader_name_safe(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "unnamed".to_string()
    } else {
        cleaned
    }
}

pub fn extract_gamemaker_shaders(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_arg = require_str(args, "output_dir")?;
    let output_dir = paths::validate_output_dir(config, Path::new(output_arg))?;
    let subject = subject_for_file_with_bound(&path, ARCHIVE_TARGET_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let file_len = subject.size_bytes;
    let mut evidence = Evidence::new("extract_gamemaker_shaders", "gamemaker");
    evidence.subject = Some(subject);
    let mut file =
        File::open(&path).map_err(|error| mismatch(format!("cannot open data.win: {error}")))?;
    let chunks = walk_chunks(&mut file, file_len)?;
    let entries = parse_shdr(&mut file, file_len, &chunks)?;
    std::fs::create_dir_all(&output_dir)
        .map_err(|error| mismatch(format!("cannot create output directory: {error}")))?;
    let mut rows: Vec<Value> = Vec::new();
    let mut counts_map: std::collections::BTreeMap<&str, u64> = std::collections::BTreeMap::new();
    let mut spent: u64 = 0;
    let write_one = |rows: &mut Vec<Value>,
                     counts_map: &mut std::collections::BTreeMap<&str, u64>,
                     spent: &mut u64,
                     entry: &ShaderEntry,
                     kind: &'static str,
                     label: String,
                     file_name: String,
                     bytes: &[u8]| {
        let mut row = json!({
            "index": entry.index,
            "kind": kind,
            "label": label,
            "name": entry.name,
        });
        let finish = |rows: &mut Vec<Value>,
                      counts: &mut std::collections::BTreeMap<&str, u64>,
                      row: &mut Value,
                      status: &'static str| {
            row["status"] = json!(status);
            *counts.entry(status).or_insert(0) += 1;
            rows.push(std::mem::take(row));
        };
        if *spent + bytes.len() as u64 > GAME_EXTRACT_BYTES_MAX {
            finish(rows, counts_map, &mut row, "skipped_budget");
            return;
        }
        let destination: PathBuf = output_dir.join(&file_name);
        match write_atomic(&destination, bytes) {
            Ok(digest) => {
                *spent += bytes.len() as u64;
                row["bytes"] = json!(bytes.len());
                row["path"] = json!(file_name);
                row["sha256"] = json!(digest);
                finish(rows, counts_map, &mut row, "extracted");
            }
            Err(_) => finish(rows, counts_map, &mut row, "unreadable"),
        }
    };
    for entry in &entries {
        if entry.status != "ok" {
            let mut row = json!({
                "index": entry.index,
                "kind": "shader",
                "name": entry.name,
                "note": entry.note,
            });
            row["status"] = json!(entry.status);
            *counts_map.entry(entry.status).or_insert(0) += 1;
            rows.push(row);
            continue;
        }
        let stem = format!(
            "shader_{:03}_{}",
            entry.index,
            shader_name_safe(entry.name.as_deref().unwrap_or("unnamed"))
        );
        for source in &entry.sources {
            let extension = if source.target.starts_with("glsl") {
                "glsl"
            } else {
                "hlsl"
            };
            write_one(
                &mut rows,
                &mut counts_map,
                &mut spent,
                entry,
                "source",
                source.target.to_string(),
                format!("{stem}.{}.{extension}", source.target),
                source.text.as_bytes(),
            );
        }
        let mut unrecorded = 0usize;
        for blob in &entry.blobs {
            let label = if blob.stage == "unrecorded" {
                unrecorded += 1;
                format!("unrecorded_{unrecorded}")
            } else {
                blob.stage.to_string()
            };
            write_one(
                &mut rows,
                &mut counts_map,
                &mut spent,
                entry,
                "blob",
                label.clone(),
                format!("{stem}.{label}.dxbc"),
                &blob.bytes,
            );
        }
    }
    let live = entries.iter().filter(|e| e.status == "ok").count();
    let manifest = json!({
        "entries": rows,
        "format": "GameMaker data.win (FORM) SHDR",
        "notes": [
            "source texts are the SHDR entry's STRG strings, written verbatim",
            "DXBC payloads are carved only when the container header validates (the disassemble_shader_bytecode check); carved files feed disassemble_shader_bytecode directly",
            "empty slots and malformed entries are recorded in the manifest, never written",
        ],
        "source_sha256": sha256,
        "totals": {
            "bytes_written": spent,
            "empty_slots": counts_map.get("empty_slot").copied().unwrap_or(0),
            "extracted": counts_map.get("extracted").copied().unwrap_or(0),
            "live": live,
            "malformed": counts_map.get("malformed").copied().unwrap_or(0),
            "skipped_budget": counts_map.get("skipped_budget").copied().unwrap_or(0),
            "table_entries": entries.len(),
            "unreadable": counts_map.get("unreadable").copied().unwrap_or(0),
        },
    });
    let manifest_path = output_dir.join("manifest.json");
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| mismatch(format!("cannot serialise manifest: {error}")))?;
    std::fs::write(&manifest_path, &manifest_bytes)
        .map_err(|error| mismatch(format!("cannot write manifest: {error}")))?;
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "gamemaker_shader_extract", &manifest) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.add_finding(Finding::new(
        "gamemaker_shader_extract",
        Confidence::Observed,
        json!({
            "bytes_written": spent,
            "export_digest": digest,
            "extracted": counts_map.get("extracted").copied().unwrap_or(0),
            "format": "GameMaker data.win (FORM) SHDR",
            "live": live,
            "output_dir": output_dir.display().to_string(),
            "table_entries": entries.len(),
        }),
    ));
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({
            "entries": manifest["entries"],
            "returned": rows.len(),
            "total": rows.len(),
        }),
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "manifest retention failed ({note}); the on-disk manifest stands, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal data.win: GEN8 with two string
    /// pointers, STRG with two strings, AUDO with one
    /// RIFF entry.
    fn build_fixture() -> Vec<u8> {
        // String area first (absolute offsets known once
        // the header size is fixed): the fixture lays out
        // FORM header (8) + GEN8 chunk (8+24) + STRG
        // chunk + AUDO chunk; strings live inside STRG.
        let wav: Vec<u8> = {
            let mut w = b"RIFF".to_vec();
            w.extend_from_slice(&20u32.to_le_bytes());
            w.extend_from_slice(b"WAVEfmt ");
            w.extend_from_slice(&[0u8; 12]);
            w
        };
        // STRG body: count 2, offsets (filled later),
        // string records. The GEN8 body carries its own
        // NUL-terminated strings after its fields (35
        // bytes total), as in real files.
        let gen8_body_len = 35usize;
        let mut strg_body: Vec<u8> = Vec::new();
        strg_body.extend_from_slice(&2u32.to_le_bytes());
        let offsets_at = strg_body.len();
        strg_body.extend_from_slice(&[0u8; 8]);
        let strg_body_start = 8 + (8 + gen8_body_len) + 8; // FORM + GEN8 + STRG header
        let s0_at = strg_body_start + strg_body.len();
        let mut s0 = Vec::new();
        s0.extend_from_slice(&4u32.to_le_bytes());
        s0.extend_from_slice(b"Game");
        let s1_at = s0_at + s0.len();
        let mut s1 = Vec::new();
        s1.extend_from_slice(&5u32.to_le_bytes());
        s1.extend_from_slice(b"Music");
        strg_body[offsets_at..offsets_at + 4].copy_from_slice(&(s0_at as u32).to_le_bytes());
        strg_body[offsets_at + 4..offsets_at + 8].copy_from_slice(&(s1_at as u32).to_le_bytes());
        strg_body.extend_from_slice(&s0);
        strg_body.extend_from_slice(&s1);
        // GEN8 body: debug byte + pad, display/file
        // pointers -> the body's own NUL-terminated
        // strings at body offsets 24 and 29.
        let gen8_body_start = 8 + 8; // FORM header + chunk header
        let mut gen8_body = vec![0u8; gen8_body_len];
        gen8_body[0] = 1;
        gen8_body[4..8].copy_from_slice(&((gen8_body_start + 24) as u32).to_le_bytes());
        gen8_body[8..12].copy_from_slice(&((gen8_body_start + 29) as u32).to_le_bytes());
        gen8_body[24..29].copy_from_slice(b"Game\0");
        gen8_body[29..35].copy_from_slice(b"Music\0");
        // AUDO body: count 1, offset, entry.
        let audo_body_start = strg_body_start + strg_body.len() + 8;
        let entry_at = audo_body_start + 4 + 4;
        let mut audo_body: Vec<u8> = Vec::new();
        audo_body.extend_from_slice(&1u32.to_le_bytes());
        audo_body.extend_from_slice(&(entry_at as u32).to_le_bytes());
        audo_body.extend_from_slice(&(wav.len() as u32).to_le_bytes());
        audo_body.extend_from_slice(&wav);
        // Assemble.
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(FORM_MAGIC);
        out.extend_from_slice(&0u32.to_le_bytes()); // patched below
        out.extend_from_slice(b"GEN8");
        out.extend_from_slice(&(gen8_body.len() as u32).to_le_bytes());
        out.extend_from_slice(&gen8_body);
        out.extend_from_slice(b"STRG");
        out.extend_from_slice(&(strg_body.len() as u32).to_le_bytes());
        out.extend_from_slice(&strg_body);
        out.extend_from_slice(b"AUDO");
        out.extend_from_slice(&(audo_body.len() as u32).to_le_bytes());
        out.extend_from_slice(&audo_body);
        let total = (out.len() - 8) as u32;
        out[4..8].copy_from_slice(&total.to_le_bytes());
        out
    }

    #[test]
    fn validation_chunk_walk_is_exact() {
        let bytes = build_fixture();
        let len = bytes.len() as u64;
        let mut cursor = std::io::Cursor::new(bytes);
        let chunks = walk_chunks(&mut cursor, len).expect("walk");
        let names: Vec<&str> = chunks.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["GEN8", "STRG", "AUDO"]);
    }

    #[test]
    fn validation_parse_reads_names_counts_and_strings() {
        let bytes = build_fixture();
        let len = bytes.len() as u64;
        let mut cursor = std::io::Cursor::new(bytes);
        let parsed = parse(&mut cursor, len).expect("parse");
        assert_eq!(parsed.display_name.as_deref(), Some("Game"));
        assert_eq!(parsed.file_name.as_deref(), Some("Music"));
        assert_eq!(parsed.strings, ["Game", "Music"]);
        assert!(parsed.counts.contains(&("AUDO".to_string(), 1)));
        assert!(parsed.counts.contains(&("STRG".to_string(), 2)));
    }

    #[test]
    fn adversarial_lying_chunk_size_is_refused() {
        let mut bytes = build_fixture();
        bytes[12] = 0xFF; // GEN8 size low byte -> huge
        bytes[13] = 0xFF;
        let len = bytes.len() as u64;
        let mut cursor = std::io::Cursor::new(bytes);
        assert!(walk_chunks(&mut cursor, len).is_err());
    }

    #[test]
    fn adversarial_bad_magic_is_refused() {
        let mut bytes = build_fixture();
        bytes[0] = b'X';
        let len = bytes.len() as u64;
        let mut cursor = std::io::Cursor::new(bytes);
        assert!(walk_chunks(&mut cursor, len).is_err());
    }

    /// A minimal valid DXBC container: one SHEX chunk of
    /// size 0. Header 32 + one table entry (4) + chunk
    /// header (8) = 44 bytes.
    fn build_dxbc() -> Vec<u8> {
        let mut blob = Vec::new();
        blob.extend_from_slice(b"DXBC");
        blob.extend_from_slice(&[0u8; 16]);
        blob.extend_from_slice(&1u32.to_le_bytes()); // container version
        blob.extend_from_slice(&44u32.to_le_bytes()); // total size
        blob.extend_from_slice(&1u32.to_le_bytes()); // chunk count
        blob.extend_from_slice(&36u32.to_le_bytes()); // chunk offset
        blob.extend_from_slice(b"SHEX");
        blob.extend_from_slice(&0u32.to_le_bytes()); // chunk size
        blob
    }

    /// Build a data.win whose STRG carries a shader name
    /// plus six source texts and whose SHDR carries three
    /// table entries: one live entry with two compiled
    /// records, one null slot, one live entry with no
    /// compiled records.
    fn build_shdr_fixture() -> Vec<u8> {
        let dxbc = build_dxbc();
        let texts: [&str; 7] = ["sh_test", "ESV", "ESF", "GLV", "GLF", "H9V", "H9F"];
        // STRG body: count + offset table + records.
        let strg_body_start = 8 + 8; // FORM header + chunk header
        let mut strg_body: Vec<u8> = Vec::new();
        strg_body.extend_from_slice(&(texts.len() as u32).to_le_bytes());
        let offsets_at = strg_body.len();
        strg_body.extend_from_slice(&vec![0u8; texts.len() * 4]);
        let mut record_offsets = Vec::new();
        for text in texts {
            record_offsets.push((strg_body_start + strg_body.len()) as u32);
            strg_body.extend_from_slice(&(text.len() as u32).to_le_bytes());
            strg_body.extend_from_slice(text.as_bytes());
        }
        for (i, offset) in record_offsets.iter().enumerate() {
            strg_body[offsets_at + i * 4..offsets_at + i * 4 + 4]
                .copy_from_slice(&offset.to_le_bytes());
        }
        // SHDR body: count 3 + table + entries.
        let shdr_body_start = strg_body_start + strg_body.len() + 8;
        let entry0 = shdr_body_start + 4 + 3 * 4;
        let record_a = entry0 + 40;
        let record_b = record_a + 8 + dxbc.len();
        let entry2 = record_b + 4 + dxbc.len();
        let char_ptr = |record: u32| record + 4;
        let entry = |with_records: bool| -> Vec<u8> {
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&char_ptr(record_offsets[0]).to_le_bytes());
            bytes.extend_from_slice(&0x8000_0001u32.to_le_bytes());
            for record in &record_offsets[1..] {
                bytes.extend_from_slice(&char_ptr(*record).to_le_bytes());
            }
            if with_records {
                bytes.extend_from_slice(&(record_a as u32).to_le_bytes());
                bytes.extend_from_slice(&(record_b as u32).to_le_bytes());
            } else {
                bytes.extend_from_slice(&0u32.to_le_bytes());
                bytes.extend_from_slice(&0u32.to_le_bytes());
            }
            bytes
        };
        let mut shdr_body: Vec<u8> = Vec::new();
        shdr_body.extend_from_slice(&3u32.to_le_bytes());
        shdr_body.extend_from_slice(&(entry0 as u32).to_le_bytes());
        shdr_body.extend_from_slice(&0u32.to_le_bytes());
        shdr_body.extend_from_slice(&(entry2 as u32).to_le_bytes());
        shdr_body.extend_from_slice(&entry(true));
        shdr_body.extend_from_slice(&[0u8; 8]);
        shdr_body.extend_from_slice(&dxbc);
        shdr_body.extend_from_slice(&[0u8; 4]);
        shdr_body.extend_from_slice(&dxbc);
        shdr_body.extend_from_slice(&entry(false));
        // Assemble.
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(FORM_MAGIC);
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(b"STRG");
        out.extend_from_slice(&(strg_body.len() as u32).to_le_bytes());
        out.extend_from_slice(&strg_body);
        out.extend_from_slice(b"SHDR");
        out.extend_from_slice(&(shdr_body.len() as u32).to_le_bytes());
        out.extend_from_slice(&shdr_body);
        let total = (out.len() - 8) as u32;
        out[4..8].copy_from_slice(&total.to_le_bytes());
        out
    }

    #[test]
    fn validation_shdr_walk_reads_entries_sources_and_blobs() {
        let bytes = build_shdr_fixture();
        let len = bytes.len() as u64;
        let mut cursor = std::io::Cursor::new(bytes);
        let chunks = walk_chunks(&mut cursor, len).expect("walk");
        let entries = parse_shdr(&mut cursor, len, &chunks).expect("parse_shdr");
        assert_eq!(entries.len(), 3);
        let first = &entries[0];
        assert_eq!(first.status, "ok");
        assert_eq!(first.name.as_deref(), Some("sh_test"));
        assert_eq!(first.type_word, Some(0x8000_0001));
        let targets: Vec<&str> = first.sources.iter().map(|s| s.target).collect();
        assert_eq!(
            targets,
            [
                "glsl_es_vertex",
                "glsl_es_fragment",
                "glsl_vertex",
                "glsl_fragment",
                "hlsl9_vertex",
                "hlsl9_fragment"
            ]
        );
        let texts: Vec<&str> = first.sources.iter().map(|s| s.text.as_str()).collect();
        assert_eq!(texts, ["ESV", "ESF", "GLV", "GLF", "H9V", "H9F"]);
        assert_eq!(first.blobs.len(), 2);
        assert_eq!(first.blobs[0].stage, "hlsl11_vertex");
        assert_eq!(first.blobs[1].stage, "hlsl11_pixel");
        assert_eq!(first.blobs[0].bytes.len(), 44);
        assert_eq!(first.blobs[0].chunks, ["SHEX"]);
        assert_eq!(entries[1].status, "empty_slot");
        let third = &entries[2];
        assert_eq!(third.status, "ok");
        assert_eq!(third.sources.len(), 6);
        assert!(third.blobs.is_empty());
    }

    #[test]
    fn adversarial_shdr_table_offset_out_of_chunk_is_refused() {
        let mut bytes = build_shdr_fixture();
        // Corrupt the third table entry to point past the
        // end of the file. The SHDR table sits after the
        // STRG chunk; find it by its chunk name.
        let shdr_at = bytes
            .windows(4)
            .position(|w| w == b"SHDR")
            .expect("SHDR chunk");
        let table_at = shdr_at + 8 + 4; // chunk header + count
        bytes[table_at + 8..table_at + 12].copy_from_slice(&u32::MAX.to_le_bytes());
        let len = bytes.len() as u64;
        let mut cursor = std::io::Cursor::new(bytes);
        let chunks = walk_chunks(&mut cursor, len).expect("walk");
        assert!(parse_shdr(&mut cursor, len, &chunks).is_err());
    }

    #[test]
    fn adversarial_shdr_record_pointer_marks_entry_malformed() {
        let mut bytes = build_shdr_fixture();
        // Aim the name pointer at the STRG record start
        // instead of its characters: pointer - 4 is then
        // not a record start, so the entry is malformed.
        let shdr_at = bytes
            .windows(4)
            .position(|w| w == b"SHDR")
            .expect("SHDR chunk");
        let table_at = shdr_at + 8 + 4;
        let entry0 = u32::from_le_bytes(bytes[table_at..table_at + 4].try_into().unwrap());
        let name_ptr = u32::from_le_bytes(
            bytes[entry0 as usize..entry0 as usize + 4]
                .try_into()
                .unwrap(),
        );
        bytes[entry0 as usize..entry0 as usize + 4].copy_from_slice(&(name_ptr - 4).to_le_bytes());
        let len = bytes.len() as u64;
        let mut cursor = std::io::Cursor::new(bytes);
        let chunks = walk_chunks(&mut cursor, len).expect("walk");
        let entries = parse_shdr(&mut cursor, len, &chunks).expect("parse_shdr");
        assert_eq!(entries[0].status, "malformed");
        assert!(entries[0].note.as_deref().unwrap_or("").contains("name:"));
    }

    #[test]
    fn adversarial_shdr_lying_dxbc_is_not_carved() {
        let mut bytes = build_shdr_fixture();
        // Inflate the first DXBC total-size field past
        // its record span: the header check refuses it
        // and the carve steps over the magic.
        let dxbc_at = bytes
            .windows(4)
            .position(|w| w == b"DXBC")
            .expect("DXBC blob");
        bytes[dxbc_at + 24..dxbc_at + 28].copy_from_slice(&9999u32.to_le_bytes());
        let len = bytes.len() as u64;
        let mut cursor = std::io::Cursor::new(bytes);
        let chunks = walk_chunks(&mut cursor, len).expect("walk");
        let entries = parse_shdr(&mut cursor, len, &chunks).expect("parse_shdr");
        assert_eq!(entries[0].status, "ok");
        assert_eq!(entries[0].blobs.len(), 1);
        assert_eq!(entries[0].blobs[0].stage, "hlsl11_pixel");
    }
}
