//! Source engine (Valve) `.vpk` archive and `.mdl` model
//! census, plus the VPK extractor (Source rung of the game
//! extraction programme, commissioned 2026-11-30).
//!
//! Clean-room basis: these readers are written from Valve's
//! published format definitions (the public Source SDK
//! `studio.h` / `optimize.h` / `compressed_vector.h` headers
//! and the public VPK layout documentation), never from any
//! decompiler's source. MDL scope is character models,
//! versions 44-49 and 54; anything outside that window is
//! refused by name rather than guessed at.
//!
//! VPK layout (all little-endian): signature `0x55AA1234`,
//! version 1 or 2, tree size; version 2 adds the four MD5
//! section sizes. The tree is three nested NUL-terminated
//! string levels (extension, path, filename), each level
//! closed by an empty string; a file entry is 18 bytes
//! (crc u32, preload bytes u16, archive index u16, entry
//! offset u32, entry length u32, terminator u16 `0xFFFF`)
//! followed by its preload bytes inline. Archive index
//! `0x7FFF` means the entry's remaining bytes live in the
//! `_dir` file itself, after header + tree; any other index
//! names the sibling `_{index:03}.vpk` chunk file. The
//! stored CRC is CRC-32 (IEEE) over preload + remainder.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{
    Confidence, Evidence, Finding, sha256_hex, subject_for_file_with_bound,
};
use fathom_core::limits::{
    GAME_EXTRACT_BYTES_MAX, MDL_BYTES_MAX, SOURCE_BONES_MAX, SOURCE_ENTRIES_MAX,
    SOURCE_SECTIONS_MAX, SOURCE_TREE_BYTES_MAX,
};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, FathomError>;

fn mismatch(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

fn unsupported(message: String) -> FathomError {
    FathomError::new(ErrorCode::UnsupportedTarget, message)
}

fn resource(message: String) -> FathomError {
    FathomError::new(ErrorCode::ResourceConstraint, message)
}

// ---------------------------------------------------------------------
// Byte cursor over a slice: every read bounds-checked, every
// failure a named format mismatch (never a panic).
// ---------------------------------------------------------------------

pub(crate) struct Cursor<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) pos: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Cursor { bytes, pos: 0 }
    }

    pub(crate) fn at(bytes: &'a [u8], pos: usize) -> Self {
        Cursor { bytes, pos }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    pub(crate) fn take(&mut self, n: usize, what: &str) -> Result<&'a [u8]> {
        if self.remaining() < n {
            return Err(mismatch(format!(
                "{what} overruns the buffer at offset {} (need {n}, have {})",
                self.pos,
                self.remaining()
            )));
        }
        let out = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    pub(crate) fn u8(&mut self, what: &str) -> Result<u8> {
        Ok(self.take(1, what)?[0])
    }

    pub(crate) fn i8(&mut self, what: &str) -> Result<i8> {
        Ok(self.u8(what)? as i8)
    }

    pub(crate) fn u16(&mut self, what: &str) -> Result<u16> {
        let b = self.take(2, what)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub(crate) fn i16(&mut self, what: &str) -> Result<i16> {
        Ok(self.u16(what)? as i16)
    }

    pub(crate) fn u32(&mut self, what: &str) -> Result<u32> {
        let b = self.take(4, what)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub(crate) fn i32(&mut self, what: &str) -> Result<i32> {
        Ok(self.u32(what)? as i32)
    }

    pub(crate) fn f32(&mut self, what: &str) -> Result<f32> {
        Ok(f32::from_bits(self.u32(what)?))
    }

    pub(crate) fn vec3(&mut self, what: &str) -> Result<[f32; 3]> {
        Ok([self.f32(what)?, self.f32(what)?, self.f32(what)?])
    }

    pub(crate) fn quat(&mut self, what: &str) -> Result<[f32; 4]> {
        Ok([
            self.f32(what)?,
            self.f32(what)?,
            self.f32(what)?,
            self.f32(what)?,
        ])
    }

    /// NUL-terminated string starting at an absolute offset.
    pub(crate) fn cstr_at(&self, offset: i32, what: &str) -> Result<String> {
        if offset < 0 || offset as usize >= self.bytes.len() {
            return Err(mismatch(format!(
                "{what} string offset {offset} is outside the buffer"
            )));
        }
        let start = offset as usize;
        let end = self.bytes[start..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| start + p)
            .unwrap_or(self.bytes.len());
        Ok(String::from_utf8_lossy(&self.bytes[start..end]).into_owned())
    }

    /// NUL-terminated string at the cursor (tree walking).
    pub(crate) fn cstr(&mut self, what: &str) -> Result<String> {
        let start = self.pos;
        let Some(rel) = self.bytes[start..].iter().position(|&b| b == 0) else {
            return Err(mismatch(format!(
                "{what} string at offset {start} is not NUL-terminated"
            )));
        };
        let raw = &self.bytes[start..start + rel];
        self.pos = start + rel + 1;
        String::from_utf8(raw.to_vec())
            .map_err(|_| mismatch(format!("{what} string at offset {start} is not UTF-8")))
    }
}

/// Fixed-size char array (e.g. the 64-byte MDL name).
pub(crate) fn fixed_string(raw: &[u8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

// ---------------------------------------------------------------------
// CRC-32 (IEEE 802.3, reflected) — the VPK entry checksum.
// ---------------------------------------------------------------------

const fn crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC_TABLE: [u32; 256] = crc_table();

pub(crate) fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = CRC_TABLE[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

/// IEEE 754 half-precision float decode (Vector48 components
/// and float16 vertex-animation deltas).
pub(crate) fn f16_to_f32(bits: u16) -> f32 {
    let sign = if bits & 0x8000 != 0 { -1.0 } else { 1.0 };
    let exp = (bits >> 10) & 0x1F;
    let frac = f32::from(bits & 0x3FF);
    match exp {
        0 => sign * (frac / 1024.0) * f32::powi(2.0, -14),
        31 => {
            if frac == 0.0 {
                sign * f32::INFINITY
            } else {
                f32::NAN
            }
        }
        e => sign * (1.0 + frac / 1024.0) * f32::powi(2.0, i32::from(e) - 15),
    }
}

// ---------------------------------------------------------------------
// File reads at absolute offsets (house read pattern).
// ---------------------------------------------------------------------

pub(crate) fn read_exact_at(file: &mut File, offset: u64, size: usize) -> Result<Vec<u8>> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|error| mismatch(format!("cannot seek to offset {offset}: {error}")))?;
    let mut buffer = vec![0u8; size];
    file.read_exact(&mut buffer).map_err(|error| {
        mismatch(format!(
            "file ends inside a {size}-byte read at offset {offset}: {error}"
        ))
    })?;
    Ok(buffer)
}

/// Write `bytes` to `destination` atomically (house pattern).
pub(crate) fn write_atomic(destination: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| mismatch(format!("cannot create output directory: {error}")))?;
    }
    let temp = destination.with_extension("partial");
    {
        let mut file = File::create(&temp)
            .map_err(|error| mismatch(format!("cannot create output file: {error}")))?;
        file.write_all(bytes)
            .map_err(|error| mismatch(format!("cannot write output file: {error}")))?;
    }
    std::fs::rename(&temp, destination)
        .map_err(|error| mismatch(format!("cannot finalise output file: {error}")))?;
    Ok(())
}

/// Validate an archive entry name into a safe relative path:
/// both separators split, absolute forms and `..` segments
/// refuse the entry (house pattern).
pub(crate) fn safe_entry_relpath(name: &str) -> Option<PathBuf> {
    let normalized = name.replace('\\', "/");
    let mut relative = PathBuf::new();
    for segment in normalized.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return None;
        }
        relative.push(segment);
    }
    if relative.as_os_str().is_empty() {
        None
    } else {
        Some(relative)
    }
}

// ---------------------------------------------------------------------
// VPK
// ---------------------------------------------------------------------

pub(crate) const VPK_SIGNATURE: u32 = 0x55AA_1234;
pub(crate) const VPK_DIR_INDEX: u16 = 0x7FFF;

#[derive(Debug, Clone)]
pub struct VpkEntry {
    /// `path/name.extension` as stored (path `" "` = root).
    pub path: String,
    pub crc: u32,
    pub preload: Vec<u8>,
    /// `0x7FFF` = bytes live in the `_dir` file itself.
    pub archive_index: u16,
    pub entry_offset: u32,
    pub entry_length: u32,
}

impl VpkEntry {
    pub fn total_size(&self) -> u64 {
        u64::from(self.entry_length) + self.preload.len() as u64
    }
}

#[derive(Debug)]
pub struct VpkArchive {
    pub version: u32,
    pub header_size: u64,
    pub tree_size: u32,
    /// Version 2 only; zero for version 1.
    pub file_data_section_size: u32,
    pub entries: Vec<VpkEntry>,
}

/// Parse a VPK `_dir` file: header + tree only, no entry
/// payloads beyond the inline preloads.
pub fn parse_vpk(path: &Path) -> Result<VpkArchive> {
    let mut file =
        File::open(path).map_err(|error| mismatch(format!("cannot open vpk: {error}")))?;
    let file_len = file
        .metadata()
        .map_err(|error| mismatch(format!("cannot stat vpk: {error}")))?
        .len();
    if file_len < 12 {
        return Err(unsupported(
            "target is too small to be a VPK archive".to_string(),
        ));
    }
    let head = read_exact_at(&mut file, 0, 28.min(file_len as usize))?;
    let mut cur = Cursor::new(&head);
    let signature = cur.u32("vpk signature")?;
    if signature != VPK_SIGNATURE {
        return Err(unsupported(
            "target lacks the VPK signature (0x55AA1234)".to_string(),
        ));
    }
    let version = cur.u32("vpk version")?;
    let tree_size = cur.u32("vpk tree size")?;
    let (header_size, file_data_section_size) = match version {
        1 => (12u64, 0u32),
        2 => {
            let fds = cur.u32("vpk file data section size")?;
            // The remaining v2 header fields (archive MD5,
            // other MD5, signature section sizes) are not
            // needed to walk the tree; the 28-byte header
            // size accounts for them.
            (28u64, fds)
        }
        other => {
            return Err(mismatch(format!(
                "unsupported VPK version {other} (expected 1 or 2)"
            )));
        }
    };
    if u64::from(tree_size) > SOURCE_TREE_BYTES_MAX {
        return Err(resource(format!(
            "vpk tree of {tree_size} bytes exceeds the {}-byte bound",
            SOURCE_TREE_BYTES_MAX
        )));
    }
    if header_size + u64::from(tree_size) > file_len {
        return Err(mismatch(format!(
            "vpk tree (header {header_size} + tree {tree_size}) overruns \
             the {file_len}-byte file"
        )));
    }
    let tree = read_exact_at(&mut file, header_size, tree_size as usize)?;
    let mut tcur = Cursor::new(&tree);
    let mut entries: Vec<VpkEntry> = Vec::new();
    'extensions: loop {
        let extension = tcur.cstr("vpk extension")?;
        if extension.is_empty() {
            break 'extensions;
        }
        'paths: loop {
            let dir = tcur.cstr("vpk path")?;
            if dir.is_empty() {
                break 'paths;
            }
            'names: loop {
                let name = tcur.cstr("vpk filename")?;
                if name.is_empty() {
                    break 'names;
                }
                if entries.len() >= SOURCE_ENTRIES_MAX {
                    return Err(resource(format!(
                        "vpk entry count exceeds the {}-entry bound",
                        SOURCE_ENTRIES_MAX
                    )));
                }
                let crc = tcur.u32("vpk entry crc")?;
                let preload_len = tcur.u16("vpk entry preload size")? as usize;
                let archive_index = tcur.u16("vpk entry archive index")?;
                let entry_offset = tcur.u32("vpk entry offset")?;
                let entry_length = tcur.u32("vpk entry length")?;
                let terminator = tcur.u16("vpk entry terminator")?;
                if terminator != 0xFFFF {
                    return Err(mismatch(format!(
                        "vpk entry {dir}/{name}.{extension} has terminator \
                         0x{terminator:04X}, expected 0xFFFF"
                    )));
                }
                let preload = tcur.take(preload_len, "vpk entry preload")?.to_vec();
                let full = if dir == " " {
                    format!("{name}.{extension}")
                } else {
                    format!("{dir}/{name}.{extension}")
                };
                entries.push(VpkEntry {
                    path: full,
                    crc,
                    preload,
                    archive_index,
                    entry_offset,
                    entry_length,
                });
            }
        }
    }
    if tcur.pos != tree.len() {
        return Err(mismatch(format!(
            "vpk tree does not tile: parsed {} of {} tree bytes",
            tcur.pos,
            tree.len()
        )));
    }
    Ok(VpkArchive {
        version,
        header_size,
        tree_size,
        file_data_section_size,
        entries,
    })
}

/// Sibling chunk path for an external archive index:
/// `pak01_dir.vpk` / `pak01.vpk` -> `pak01_003.vpk`.
fn chunk_path(dir_path: &Path, index: u16) -> Option<PathBuf> {
    let name = dir_path.file_name()?.to_str()?;
    let stem = name.strip_suffix(".vpk")?;
    let base = stem.strip_suffix("_dir").unwrap_or(stem);
    Some(dir_path.with_file_name(format!("{base}_{index:03}.vpk")))
}

/// Materialise one entry's full content (preload + remainder).
pub fn read_vpk_entry(dir_path: &Path, archive: &VpkArchive, entry: &VpkEntry) -> Result<Vec<u8>> {
    let mut content = entry.preload.clone();
    if entry.entry_length == 0 {
        return Ok(content);
    }
    if entry.archive_index == VPK_DIR_INDEX {
        let mut file =
            File::open(dir_path).map_err(|error| mismatch(format!("cannot open vpk: {error}")))?;
        let offset =
            archive.header_size + u64::from(archive.tree_size) + u64::from(entry.entry_offset);
        content.extend_from_slice(&read_exact_at(
            &mut file,
            offset,
            entry.entry_length as usize,
        )?);
    } else {
        let chunk = chunk_path(dir_path, entry.archive_index).ok_or_else(|| {
            mismatch("cannot derive the chunk file name from the _dir name".to_string())
        })?;
        let mut file = File::open(&chunk).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                mismatch(format!(
                    "external archive chunk {} is missing",
                    chunk.display()
                ))
            } else {
                mismatch(format!("cannot open chunk {}: {error}", chunk.display()))
            }
        })?;
        content.extend_from_slice(&read_exact_at(
            &mut file,
            u64::from(entry.entry_offset),
            entry.entry_length as usize,
        )?);
    }
    Ok(content)
}

fn vpk_entry_row(entry: &VpkEntry) -> Value {
    json!({
        "path": entry.path,
        "crc32": format!("{:08x}", entry.crc),
        "preload_bytes": entry.preload.len(),
        "archive_index": if entry.archive_index == VPK_DIR_INDEX {
            Value::Null
        } else {
            json!(entry.archive_index)
        },
        "entry_length": entry.entry_length,
        "total_size": entry.total_size(),
    })
}

/// `inspect_vpk_archive`: census one VPK `_dir` file.
pub fn inspect_vpk_archive(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, SOURCE_TREE_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let mut evidence = Evidence::new("inspect_vpk_archive", "source");
    evidence.subject = Some(subject);
    let archive = parse_vpk(&path)?;
    let embedded = archive
        .entries
        .iter()
        .filter(|e| e.archive_index == VPK_DIR_INDEX)
        .count();
    let mut external: Vec<u16> = archive
        .entries
        .iter()
        .map(|e| e.archive_index)
        .filter(|&i| i != VPK_DIR_INDEX)
        .collect();
    external.sort_unstable();
    external.dedup();
    let total: u64 = archive.entries.iter().map(VpkEntry::total_size).sum();
    let rows: Vec<Value> = archive.entries.iter().map(vpk_entry_row).collect();
    let document = json!({"entries": rows});
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "vpk_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.add_finding(Finding::new(
        "vpk_archive",
        Confidence::Observed,
        json!({
            "format": "Valve VPK",
            "version": archive.version,
            "tree_bytes": archive.tree_size,
            "file_data_section_bytes": archive.file_data_section_size,
            "entries": archive.entries.len(),
            "embedded_entries": embedded,
            "external_archive_indexes": external,
            "total_content_bytes": total,
            "export_digest": digest,
            "target_sha256": sha256,
        }),
    ));
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({"entries": document["entries"], "returned": rows.len(), "total": rows.len()}),
    ));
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

/// `extract_vpk_archive`: write every entry whose stored CRC
/// verifies, plus a manifest naming every outcome.
pub fn extract_vpk_archive(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_arg = require_str(args, "output_dir")?;
    let output_dir = paths::validate_output_dir(config, Path::new(output_arg))?;
    let subject = subject_for_file_with_bound(&path, SOURCE_TREE_BYTES_MAX)?;
    let mut evidence = Evidence::new("extract_vpk_archive", "source");
    evidence.subject = Some(subject);
    let archive = parse_vpk(&path)?;
    std::fs::create_dir_all(&output_dir)
        .map_err(|error| mismatch(format!("cannot create output directory: {error}")))?;

    let mut rows: Vec<Value> = Vec::new();
    let mut counts: std::collections::BTreeMap<&str, u64> = std::collections::BTreeMap::new();
    let mut written: u64 = 0;
    for entry in &archive.entries {
        let mut row = json!({
            "path": entry.path,
            "size": entry.total_size(),
            "crc32": format!("{:08x}", entry.crc),
        });
        let finish = |rows: &mut Vec<Value>,
                      counts: &mut std::collections::BTreeMap<&str, u64>,
                      row: &mut Value,
                      status: &'static str| {
            row["status"] = json!(status);
            *counts.entry(status).or_insert(0) += 1;
            rows.push(std::mem::take(row));
        };
        let Some(relative) = safe_entry_relpath(&entry.path) else {
            finish(&mut rows, &mut counts, &mut row, "refused_path");
            continue;
        };
        let content = match read_vpk_entry(&path, &archive, entry) {
            Ok(content) => content,
            Err(error) => {
                row["detail"] = json!(error.message);
                let status = if row["detail"]
                    .as_str()
                    .is_some_and(|d| d.contains("is missing"))
                {
                    "external_missing"
                } else {
                    "unreadable"
                };
                finish(&mut rows, &mut counts, &mut row, status);
                continue;
            }
        };
        let computed = crc32(&content);
        if computed != entry.crc {
            row["detail"] = json!(format!(
                "stored crc {:08x} != computed {computed:08x}; not written",
                entry.crc
            ));
            finish(&mut rows, &mut counts, &mut row, "crc_mismatch");
            continue;
        }
        if written + content.len() as u64 > GAME_EXTRACT_BYTES_MAX {
            finish(&mut rows, &mut counts, &mut row, "skipped_budget");
            continue;
        }
        match write_atomic(&output_dir.join(&relative), &content) {
            Ok(()) => {
                written += content.len() as u64;
                row["sha256"] = json!(sha256_hex(&content));
                finish(&mut rows, &mut counts, &mut row, "extracted");
            }
            Err(error) => {
                row["detail"] = json!(error.message);
                finish(&mut rows, &mut counts, &mut row, "unreadable");
            }
        }
    }
    let manifest = json!({
        "format": "fathom-vpk-extract/1",
        "vpk_version": archive.version,
        "entries": rows,
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| mismatch(format!("cannot serialise manifest: {error}")))?;
    write_atomic(&output_dir.join("manifest.json"), &manifest_bytes)?;
    let count = |status: &str| counts.get(status).copied().unwrap_or(0);
    evidence.add_finding(Finding::new(
        "vpk_extract",
        Confidence::Observed,
        json!({
            "entries": rows.len(),
            "extracted": count("extracted"),
            "crc_mismatch": count("crc_mismatch"),
            "external_missing": count("external_missing"),
            "refused_path": count("refused_path"),
            "unreadable": count("unreadable"),
            "skipped_budget": count("skipped_budget"),
            "bytes_written": written,
            "manifest": "manifest.json",
        }),
    ));
    Ok(evidence.to_value())
}

// ---------------------------------------------------------------------
// MDL (studio model) census structures. Layouts follow
// `studiohdr_t` and friends from Valve's published
// `studio.h`. Offsets inside a struct are relative to that
// struct's own start unless named otherwise.
// ---------------------------------------------------------------------

pub(crate) const MDL_MAGIC: u32 = 0x5453_4449; // "IDST"

/// MDL versions in this rung's scope (character models).
pub fn mdl_version_in_scope(version: i32) -> bool {
    (44..=49).contains(&version) || version == 54
}

#[derive(Debug, Clone)]
pub struct MdlBone {
    pub name: String,
    pub parent: i32,
    pub flags: i32,
    pub pos: [f32; 3],
    pub quat: [f32; 4],
    pub rot: [f32; 3],
    pub pos_scale: [f32; 3],
    pub rot_scale: [f32; 3],
    pub surface_prop: String,
}

#[derive(Debug, Clone)]
pub struct MdlHitboxSet {
    pub name: String,
    pub boxes: Vec<MdlHitbox>,
}

#[derive(Debug, Clone)]
pub struct MdlHitbox {
    pub bone: i32,
    pub group: i32,
    pub bbmin: [f32; 3],
    pub bbmax: [f32; 3],
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct MdlFlexController {
    pub name: String,
    pub type_name: String,
    pub min: f32,
    pub max: f32,
}

#[derive(Debug, Clone)]
pub struct MdlFlexOp {
    pub op: i32,
    /// Index operand (FETCH1/FETCH2/COMBO/DOMINATE/2WAY/NWAY).
    pub index: i32,
    /// Float operand (CONST), same bits as `index`.
    pub value: f32,
}

#[derive(Debug, Clone)]
pub struct MdlFlexRule {
    pub flex: i32,
    pub ops: Vec<MdlFlexOp>,
}

#[derive(Debug, Clone)]
pub struct MdlMesh {
    pub material: i32,
    pub num_vertices: i32,
    pub vertex_offset: i32,
    pub flexes: Vec<MdlFlex>,
}

#[derive(Debug, Clone)]
pub struct MdlFlex {
    pub flex_desc: i32,
    pub target0: f32,
    pub target1: f32,
    pub target2: f32,
    pub target3: f32,
    pub vert_anim_type: u8,
    pub vert_anims: Vec<MdlVertAnim>,
}

#[derive(Debug, Clone)]
pub struct MdlVertAnim {
    pub index: u16,
    pub speed: u8,
    pub side: u8,
    pub delta: [f32; 3],
    pub n_delta: [f32; 3],
    /// Wrinkle amount (STUDIO_VERT_ANIM_WRINKLE only).
    pub wrinkle: Option<f32>,
}

#[derive(Debug, Clone)]
pub struct MdlModel {
    pub name: String,
    pub num_meshes: i32,
    pub num_vertices: i32,
    /// On-disk vertex-data pointer value: byte offset of
    /// this model's first vertex inside the VVD file.
    pub vertex_data_offset: i32,
    pub tangent_data_offset: i32,
    pub meshes: Vec<MdlMesh>,
}

#[derive(Debug, Clone)]
pub struct MdlBodyPart {
    pub name: String,
    pub models: Vec<MdlModel>,
}

#[derive(Debug, Clone)]
pub struct MdlAnimDesc {
    pub name: String,
    /// Absolute offset of this descriptor in the MDL
    /// (anim data indexes are relative to it for block 0).
    pub file_offset: i32,
    pub fps: f32,
    pub flags: i32,
    pub num_frames: i32,
    pub anim_block: i32,
    pub anim_index: i32,
    pub section_index: i32,
    pub section_frames: i32,
    pub num_ik_rules: i32,
    pub num_movements: i32,
}

#[derive(Debug, Clone)]
pub struct MdlSeqDesc {
    pub label: String,
    pub activity_name: String,
    pub flags: i32,
    pub activity: i32,
    pub act_weight: i32,
    pub num_events: i32,
    pub num_blends: i32,
    pub group_size: [i32; 2],
    pub anim_indexes: Vec<i16>,
    pub param_index: [i32; 2],
    pub param_start: [f32; 2],
    pub param_end: [f32; 2],
    pub fade_in_time: f32,
    pub fade_out_time: f32,
    pub num_ik_rules: i32,
    pub num_auto_layers: i32,
}

#[derive(Debug)]
pub struct MdlFile {
    pub version: i32,
    pub checksum: i32,
    pub name: String,
    pub length: i32,
    pub flags: i32,
    pub eye_position: [f32; 3],
    pub hull_min: [f32; 3],
    pub hull_max: [f32; 3],
    pub mass: f32,
    pub surface_prop: String,
    /// `VertAnimFixedPointScale()`: the header field when
    /// the FIXED_POINT_SCALE flag is set, else 1/4096.
    pub vert_anim_fixed_point_scale: f32,
    pub bones: Vec<MdlBone>,
    pub bone_controllers: Vec<Value>,
    pub hitbox_sets: Vec<MdlHitboxSet>,
    pub textures: Vec<String>,
    pub cd_textures: Vec<String>,
    pub skin_ref_count: i32,
    pub skin_family_count: i32,
    pub body_parts: Vec<MdlBodyPart>,
    pub flex_desc_names: Vec<String>,
    pub flex_controllers: Vec<MdlFlexController>,
    pub flex_rules: Vec<MdlFlexRule>,
    pub pose_parameters: Vec<Value>,
    pub attachments: Vec<Value>,
    pub ik_chains: Vec<Value>,
    pub mouths: Vec<Value>,
    pub include_models: Vec<String>,
    pub anim_descs: Vec<MdlAnimDesc>,
    pub seq_descs: Vec<MdlSeqDesc>,
    pub num_anim_blocks: i32,
    pub anim_block_name: String,
    pub key_values_size: i32,
    /// Readings where a table index only resolved as an
    /// absolute file offset although studio.h defines it
    /// relative to its record (Lane B's `resolve_table`
    /// divergence accounting, carried at the 2026-12-04
    /// canonical landing; the shared fixture builder writes
    /// absolute indexes, real studiomdl output writes
    /// relative ones — both are read, the divergence is
    /// named, never silently absorbed).
    pub divergences: Vec<String>,
}

/// (count, index) header pair read at a field offset.
fn header_pair(bytes: &[u8], offset: usize) -> Result<(i32, i32)> {
    let mut cur = Cursor::at(bytes, offset);
    Ok((cur.i32("mdl header count")?, cur.i32("mdl header index")?))
}

pub(crate) fn count_guard(count: i32, max: usize, what: &str) -> Result<usize> {
    if count < 0 || count as usize > max {
        return Err(mismatch(format!(
            "{what} count {count} is outside the 0..={max} bound"
        )));
    }
    Ok(count as usize)
}

/// A struct array's absolute byte offset from a (count,
/// index) pair whose index is relative to `base`.
pub(crate) fn array_offset(base: usize, index: i32, what: &str) -> Result<usize> {
    if index < 0 {
        return Err(mismatch(format!("{what} index {index} is negative")));
    }
    Ok(base + index as usize)
}

// ---------------------------------------------------------------------
// MDL parsing. Struct strides from `studio.h`:
// bone 216, bonecontroller 56, hitboxset 12, bbox 68,
// texture 64, bodypart 16, model 148, mesh 88, flexdesc 4,
// flexcontroller 20, flex 60, vertanim 16 (wrinkle 18),
// flexrule 12, flexop 8, attachment 92, poseparam 20,
// ikchain 16, mouth 20, modelgroup 8, animdesc 100,
// seqdesc 196.
// ---------------------------------------------------------------------

const STUDIOHDR_FLAGS_VERT_ANIM_FIXED_POINT_SCALE: i32 = 0x0020_0000;

fn parse_bones(bytes: &[u8], count: i32, index: i32) -> Result<Vec<MdlBone>> {
    let n = count_guard(count, SOURCE_BONES_MAX, "bone")?;
    let base = array_offset(0, index, "bone")?;
    let mut bones = Vec::with_capacity(n);
    for i in 0..n {
        let start = base + i * 216;
        let mut cur = Cursor::at(bytes, start);
        let name_index = cur.i32("bone name index")?;
        let parent = cur.i32("bone parent")?;
        cur.take(24, "bone controllers")?;
        let pos = cur.vec3("bone pos")?;
        let quat = cur.quat("bone quat")?;
        let rot = cur.vec3("bone rot")?;
        let pos_scale = cur.vec3("bone pos scale")?;
        let rot_scale = cur.vec3("bone rot scale")?;
        cur.take(48, "bone pose-to-bone matrix")?;
        cur.take(16, "bone alignment quaternion")?;
        let flags = cur.i32("bone flags")?;
        cur.take(12, "bone proc fields")?;
        let surface_index = cur.i32("bone surface prop index")?;
        let name = cur.cstr_at(start as i32 + name_index, "bone name")?;
        let surface_prop = if surface_index != 0 {
            cur.cstr_at(start as i32 + surface_index, "bone surface prop")?
        } else {
            String::new()
        };
        bones.push(MdlBone {
            name,
            parent,
            flags,
            pos,
            quat,
            rot,
            pos_scale,
            rot_scale,
            surface_prop,
        });
    }
    Ok(bones)
}

fn parse_hitbox_sets(bytes: &[u8], count: i32, index: i32) -> Result<Vec<MdlHitboxSet>> {
    let n = count_guard(count, SOURCE_SECTIONS_MAX, "hitbox set")?;
    let base = array_offset(0, index, "hitbox set")?;
    let mut sets = Vec::with_capacity(n);
    for i in 0..n {
        let start = base + i * 12;
        let mut cur = Cursor::at(bytes, start);
        let name_index = cur.i32("hitbox set name index")?;
        let num_boxes = cur.i32("hitbox count")?;
        let box_index = cur.i32("hitbox index")?;
        let name = cur.cstr_at(start as i32 + name_index, "hitbox set name")?;
        let boxes_base = array_offset(start, box_index, "hitbox")?;
        let nb = count_guard(num_boxes, SOURCE_SECTIONS_MAX, "hitbox")?;
        let mut boxes = Vec::with_capacity(nb);
        for j in 0..nb {
            let bstart = boxes_base + j * 68;
            let mut bcur = Cursor::at(bytes, bstart);
            let bone = bcur.i32("hitbox bone")?;
            let group = bcur.i32("hitbox group")?;
            let bbmin = bcur.vec3("hitbox bbmin")?;
            let bbmax = bcur.vec3("hitbox bbmax")?;
            let bname_index = bcur.i32("hitbox name index")?;
            let bname = if bname_index != 0 {
                bcur.cstr_at(bstart as i32 + bname_index, "hitbox name")?
            } else {
                String::new()
            };
            boxes.push(MdlHitbox {
                bone,
                group,
                bbmin,
                bbmax,
                name: bname,
            });
        }
        sets.push(MdlHitboxSet { name, boxes });
    }
    Ok(sets)
}

fn parse_vert_anims(
    bytes: &[u8],
    base: usize,
    count: i32,
    wrinkle: bool,
    scale: f32,
) -> Result<Vec<MdlVertAnim>> {
    let n = count_guard(count, 100_000, "vertex anim")?;
    let stride = if wrinkle { 18 } else { 16 };
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let mut cur = Cursor::at(bytes, base + i * stride);
        let index = cur.u16("vertanim index")?;
        let speed = cur.u8("vertanim speed")?;
        let side = cur.u8("vertanim side")?;
        let mut delta = [0f32; 3];
        let mut n_delta = [0f32; 3];
        for slot in &mut delta {
            *slot = f32::from(cur.i16("vertanim delta")?) * scale;
        }
        for slot in &mut n_delta {
            *slot = f32::from(cur.i16("vertanim normal delta")?) * scale;
        }
        let wrinkle_amount = if wrinkle {
            Some(f32::from(cur.i16("vertanim wrinkle delta")?) * scale)
        } else {
            None
        };
        out.push(MdlVertAnim {
            index,
            speed,
            side,
            delta,
            n_delta,
            wrinkle: wrinkle_amount,
        });
    }
    Ok(out)
}

/// Resolve a record-relative table index (studio.h form),
/// falling back to an absolute file offset when the relative
/// reading cannot hold the table — Lane B's `resolve_table`
/// rule. The fallback is recorded in `divergences`; when
/// neither reading holds the table, the relative reading's
/// error stands.
fn resolve_table_base(
    bytes: &[u8],
    record_start: usize,
    rel_index: i32,
    count: usize,
    stride: usize,
    what: &str,
    divergences: &mut Vec<String>,
) -> Result<usize> {
    let relative = array_offset(record_start, rel_index, what)?;
    let fits = |base: usize| {
        base.checked_add(count.saturating_mul(stride))
            .is_some_and(|end| end <= bytes.len())
    };
    if fits(relative) {
        return Ok(relative);
    }
    if rel_index >= 0 && fits(rel_index as usize) {
        divergences.push(format!(
            "{what}: index read as an absolute file offset ({rel_index}); studio.h defines it relative to its record"
        ));
        return Ok(rel_index as usize);
    }
    Ok(relative)
}

fn parse_body_parts(
    bytes: &[u8],
    count: i32,
    index: i32,
    vert_anim_scale: f32,
    divergences: &mut Vec<String>,
) -> Result<Vec<MdlBodyPart>> {
    let n = count_guard(count, SOURCE_SECTIONS_MAX, "bodypart")?;
    let base = array_offset(0, index, "bodypart")?;
    let mut parts = Vec::with_capacity(n);
    for i in 0..n {
        let start = base + i * 16;
        let mut cur = Cursor::at(bytes, start);
        let name_index = cur.i32("bodypart name index")?;
        let num_models = cur.i32("bodypart model count")?;
        let _base = cur.i32("bodypart base")?;
        let model_index = cur.i32("bodypart model index")?;
        let name = cur.cstr_at(start as i32 + name_index, "bodypart name")?;
        let nm = count_guard(num_models, SOURCE_SECTIONS_MAX, "model")?;
        let models_base =
            resolve_table_base(bytes, start, model_index, nm, 148, "models", divergences)?;
        let mut models = Vec::with_capacity(nm);
        for j in 0..nm {
            let mstart = models_base + j * 148;
            let mut mcur = Cursor::at(bytes, mstart);
            let raw_name = mcur.take(64, "model name")?;
            let model_name = fixed_string(raw_name);
            mcur.take(4, "model type")?;
            mcur.take(4, "model bounding radius")?;
            let num_meshes = mcur.i32("model mesh count")?;
            let mesh_index = mcur.i32("model mesh index")?;
            let num_vertices = mcur.i32("model vertex count")?;
            mcur.take(8, "model vertex/tangent indexes")?;
            mcur.take(16, "model attachment/eyeball counts")?;
            let vertex_data_offset = mcur.i32("model vertex data offset")?;
            let tangent_data_offset = mcur.i32("model tangent data offset")?;
            let nmesh = count_guard(num_meshes, SOURCE_SECTIONS_MAX, "mesh")?;
            let meshes_base =
                resolve_table_base(bytes, mstart, mesh_index, nmesh, 88, "meshes", divergences)?;
            let mut meshes = Vec::with_capacity(nmesh);
            for k in 0..nmesh {
                let kstart = meshes_base + k * 88;
                let mut kcur = Cursor::at(bytes, kstart);
                let material = kcur.i32("mesh material")?;
                kcur.take(4, "mesh model index")?;
                let mesh_num_vertices = kcur.i32("mesh vertex count")?;
                let vertex_offset = kcur.i32("mesh vertex offset")?;
                let num_flexes = kcur.i32("mesh flex count")?;
                let flex_index = kcur.i32("mesh flex index")?;
                let flexes_base = array_offset(kstart, flex_index, "flex")?;
                let nflex = count_guard(num_flexes, SOURCE_SECTIONS_MAX, "flex")?;
                let mut flexes = Vec::with_capacity(nflex);
                for f in 0..nflex {
                    let fstart = flexes_base + f * 60;
                    let mut fcur = Cursor::at(bytes, fstart);
                    let flex_desc = fcur.i32("flex desc")?;
                    let target0 = fcur.f32("flex target0")?;
                    let target1 = fcur.f32("flex target1")?;
                    let target2 = fcur.f32("flex target2")?;
                    let target3 = fcur.f32("flex target3")?;
                    let num_verts = fcur.i32("flex vert count")?;
                    let vert_index = fcur.i32("flex vert index")?;
                    fcur.take(4, "flex pair")?;
                    let vert_anim_type = fcur.u8("flex vert anim type")?;
                    let verts_base = array_offset(fstart, vert_index, "vertanim")?;
                    let vert_anims = parse_vert_anims(
                        bytes,
                        verts_base,
                        num_verts,
                        vert_anim_type == 1,
                        vert_anim_scale,
                    )?;
                    flexes.push(MdlFlex {
                        flex_desc,
                        target0,
                        target1,
                        target2,
                        target3,
                        vert_anim_type,
                        vert_anims,
                    });
                }
                meshes.push(MdlMesh {
                    material,
                    num_vertices: mesh_num_vertices,
                    vertex_offset,
                    flexes,
                });
            }
            models.push(MdlModel {
                name: model_name,
                num_meshes,
                num_vertices,
                vertex_data_offset,
                tangent_data_offset,
                meshes,
            });
        }
        parts.push(MdlBodyPart { name, models });
    }
    Ok(parts)
}

/// Flex op names per the published `STUDIO_*` op table.
pub fn flex_op_name(op: i32) -> &'static str {
    match op {
        1 => "CONST",
        2 => "FETCH1",
        3 => "FETCH2",
        4 => "ADD",
        5 => "SUB",
        6 => "MUL",
        7 => "DIV",
        8 => "NEG",
        9 => "EXP",
        10 => "OPEN",
        11 => "CLOSE",
        12 => "COMMA",
        13 => "MAX",
        14 => "MIN",
        15 => "2WAY_0",
        16 => "2WAY_1",
        17 => "NWAY",
        18 => "COMBO",
        19 => "DOMINATE",
        20 => "DME_LOWER_EYELID",
        21 => "DME_UPPER_EYELID",
        _ => "UNKNOWN",
    }
}

/// Reconstruct a flex rule's postfix op stream as an infix
/// expression string. The reconstruction is exact for the
/// arithmetic/fetch ops; COMBO, DOMINATE, NWAY and the DME
/// eyelid ops are rendered as named calls (their stack
/// semantics are engine-side). An underflow or unknown op
/// marks the expression partial rather than inventing one.
pub fn flex_rule_expression(
    rule: &MdlFlexRule,
    flex_names: &[String],
    controller_names: &[String],
) -> (String, bool) {
    fn name_at(names: &[String], index: i32, kind: &str) -> String {
        if index >= 0 && (index as usize) < names.len() {
            names[index as usize].clone()
        } else {
            format!("{kind}[{index}]")
        }
    }
    let mut stack: Vec<String> = Vec::new();
    let mut complete = true;
    let binary = |stack: &mut Vec<String>, render: &dyn Fn(&str, &str) -> String| -> bool {
        if stack.len() < 2 {
            return false;
        }
        let b = stack.pop().unwrap_or_default();
        let a = stack.pop().unwrap_or_default();
        stack.push(render(&a, &b));
        true
    };
    for op in &rule.ops {
        match op.op {
            1 => stack.push(format!("{}", op.value)),
            2 => stack.push(name_at(controller_names, op.index, "controller")),
            3 => stack.push(name_at(flex_names, op.index, "flex")),
            4 => {
                if !binary(&mut stack, &|a, b| format!("({a} + {b})")) {
                    complete = false;
                }
            }
            5 => {
                if !binary(&mut stack, &|a, b| format!("({a} - {b})")) {
                    complete = false;
                }
            }
            6 => {
                if !binary(&mut stack, &|a, b| format!("({a} * {b})")) {
                    complete = false;
                }
            }
            7 => {
                if !binary(&mut stack, &|a, b| format!("({a} / {b})")) {
                    complete = false;
                }
            }
            8 => match stack.pop() {
                Some(a) => stack.push(format!("(-{a})")),
                None => complete = false,
            },
            9 => match stack.pop() {
                Some(a) => stack.push(format!("exp({a})")),
                None => complete = false,
            },
            13 => {
                if !binary(&mut stack, &|a, b| format!("max({a}, {b})")) {
                    complete = false;
                }
            }
            14 => {
                if !binary(&mut stack, &|a, b| format!("min({a}, {b})")) {
                    complete = false;
                }
            }
            15 => stack.push(format!(
                "2way_0({})",
                name_at(controller_names, op.index, "controller")
            )),
            16 => stack.push(format!(
                "2way_1({})",
                name_at(controller_names, op.index, "controller")
            )),
            17 => stack.push(format!(
                "nway({})",
                name_at(controller_names, op.index, "controller")
            )),
            18 | 19 => {
                // COMBO / DOMINATE consume `index` stack values.
                let n = op.index.max(0) as usize;
                if stack.len() < n {
                    complete = false;
                } else {
                    let args: Vec<String> = stack.split_off(stack.len() - n);
                    let fname = if op.op == 18 { "combo" } else { "dominate" };
                    stack.push(format!("{fname}({})", args.join(", ")));
                }
            }
            20 => stack.push("dme_lower_eyelid".to_string()),
            21 => stack.push("dme_upper_eyelid".to_string()),
            _ => {
                complete = false;
                stack.push(format!("<op {}>", op.op));
            }
        }
        if !complete {
            break;
        }
    }
    let target = name_at(flex_names, rule.flex, "flex");
    let body = if stack.len() == 1 {
        stack[0].clone()
    } else {
        complete = false;
        stack.join(" ")
    };
    (format!("{target} = {body}"), complete)
}

/// Parse a whole MDL from memory. Shared by the census tool
/// and the decompiler.
pub fn parse_mdl(bytes: &[u8]) -> Result<MdlFile> {
    if bytes.len() < 404 {
        return Err(unsupported(format!(
            "target is {} bytes, too small for an MDL header (404)",
            bytes.len()
        )));
    }
    let mut head = Cursor::new(bytes);
    let magic = head.u32("mdl magic")?;
    if magic != MDL_MAGIC {
        return Err(unsupported(
            "target lacks the MDL signature (IDST)".to_string(),
        ));
    }
    let version = head.i32("mdl version")?;
    if !mdl_version_in_scope(version) {
        return Err(mismatch(format!(
            "MDL version {version} is outside this rung's scope (44-49, 54)"
        )));
    }
    let checksum = head.i32("mdl checksum")?;
    let raw_name = head.take(64, "mdl name")?;
    let name = fixed_string(raw_name);
    let length = head.i32("mdl length")?;
    if length > 0 && length as usize > bytes.len() {
        return Err(mismatch(format!(
            "mdl header declares {length} bytes but the file has {} (truncated)",
            bytes.len()
        )));
    }
    let mut flags_cur = Cursor::at(bytes, 152);
    let flags = flags_cur.i32("mdl flags")?;
    let (numbones, boneindex) = header_pair(bytes, 156)?;
    let (numbonecontrollers, bonecontrollerindex) = header_pair(bytes, 164)?;
    let (numhitboxsets, hitboxsetindex) = header_pair(bytes, 172)?;
    let (numlocalanim, localanimindex) = header_pair(bytes, 180)?;
    let (numlocalseq, localseqindex) = header_pair(bytes, 188)?;
    let (numtextures, textureindex) = header_pair(bytes, 204)?;
    let (numcdtextures, cdtextureindex) = header_pair(bytes, 212)?;
    let (numskinref, _skinindex) = header_pair(bytes, 220)?;
    let skin_family_count = {
        let mut c = Cursor::at(bytes, 224);
        c.i32("mdl skin families")?
    };
    let (numbodyparts, bodypartindex) = header_pair(bytes, 232)?;
    let (numattachments, attachmentindex) = header_pair(bytes, 240)?;
    let (numflexdesc, flexdescindex) = header_pair(bytes, 260)?;
    let (numflexcontrollers, flexcontrollerindex) = header_pair(bytes, 268)?;
    let (numflexrules, flexruleindex) = header_pair(bytes, 276)?;
    let (numikchains, ikchainindex) = header_pair(bytes, 284)?;
    let (nummouths, mouthindex) = header_pair(bytes, 292)?;
    let (numposeparams, poseparamindex) = header_pair(bytes, 300)?;
    let surfacepropindex = {
        let mut c = Cursor::at(bytes, 308);
        c.i32("mdl surface prop index")?
    };
    let key_values_size = {
        let mut c = Cursor::at(bytes, 316);
        c.i32("mdl key values size")?
    };
    let (numincludemodels, includemodelindex) = header_pair(bytes, 336)?;
    let anim_block_name = {
        let idx = {
            let mut c = Cursor::at(bytes, 348);
            c.i32("mdl anim block name index")?
        };
        if idx != 0 {
            Cursor::new(bytes).cstr_at(idx, "anim block name")?
        } else {
            String::new()
        }
    };
    let (numanimblocks, _animblockindex) = header_pair(bytes, 352)?;
    let mass = {
        let mut c = Cursor::at(bytes, 328);
        c.f32("mdl mass")?
    };
    let mut vec_cur = Cursor::at(bytes, 80);
    let eye_position = vec_cur.vec3("mdl eye position")?;
    vec_cur.take(12, "mdl illum position")?;
    let hull_min = vec_cur.vec3("mdl hull min")?;
    let hull_max = vec_cur.vec3("mdl hull max")?;
    let fixed_point_field = {
        let mut c = Cursor::at(bytes, 392);
        c.f32("mdl vert anim fixed point scale")?
    };
    let vert_anim_fixed_point_scale = if flags & STUDIOHDR_FLAGS_VERT_ANIM_FIXED_POINT_SCALE != 0 {
        fixed_point_field
    } else {
        1.0 / 4096.0
    };
    let surface_prop = if surfacepropindex != 0 {
        Cursor::new(bytes).cstr_at(surfacepropindex, "surface prop")?
    } else {
        String::new()
    };

    let bones = parse_bones(bytes, numbones, boneindex)?;
    let hitbox_sets = parse_hitbox_sets(bytes, numhitboxsets, hitboxsetindex)?;
    let mut divergences = Vec::new();
    let body_parts = parse_body_parts(
        bytes,
        numbodyparts,
        bodypartindex,
        vert_anim_fixed_point_scale,
        &mut divergences,
    )?;

    // Bone controllers (census rows only).
    let mut bone_controllers = Vec::new();
    {
        let n = count_guard(numbonecontrollers, SOURCE_SECTIONS_MAX, "bone controller")?;
        let base = array_offset(0, bonecontrollerindex, "bone controller")?;
        for i in 0..n {
            let mut cur = Cursor::at(bytes, base + i * 56);
            bone_controllers.push(json!({
                "bone": cur.i32("bone controller bone")?,
                "type": cur.i32("bone controller type")?,
                "start": cur.f32("bone controller start")?,
                "end": cur.f32("bone controller end")?,
                "rest": cur.i32("bone controller rest")?,
                "input": cur.i32("bone controller input")?,
            }));
        }
    }

    // Textures + CD texture paths.
    let mut textures = Vec::new();
    {
        let n = count_guard(numtextures, SOURCE_SECTIONS_MAX, "texture")?;
        let base = array_offset(0, textureindex, "texture")?;
        for i in 0..n {
            let start = base + i * 64;
            let mut cur = Cursor::at(bytes, start);
            let name_index = cur.i32("texture name index")?;
            textures.push(cur.cstr_at(start as i32 + name_index, "texture name")?);
        }
    }
    let mut cd_textures = Vec::new();
    {
        let n = count_guard(numcdtextures, SOURCE_SECTIONS_MAX, "cdtexture")?;
        let base = array_offset(0, cdtextureindex, "cdtexture")?;
        for i in 0..n {
            let mut cur = Cursor::at(bytes, base + i * 4);
            let offset = cur.i32("cdtexture offset")?;
            cd_textures.push(cur.cstr_at(offset, "cdtexture path")?);
        }
    }

    // Flex descriptors / controllers / rules.
    let mut flex_desc_names = Vec::new();
    {
        let n = count_guard(numflexdesc, SOURCE_SECTIONS_MAX, "flex desc")?;
        let base = array_offset(0, flexdescindex, "flex desc")?;
        for i in 0..n {
            let start = base + i * 4;
            let mut cur = Cursor::at(bytes, start);
            let name_index = cur.i32("flex desc name index")?;
            flex_desc_names.push(cur.cstr_at(start as i32 + name_index, "flex desc name")?);
        }
    }
    let mut flex_controllers = Vec::new();
    {
        let n = count_guard(numflexcontrollers, SOURCE_SECTIONS_MAX, "flex controller")?;
        let base = array_offset(0, flexcontrollerindex, "flex controller")?;
        for i in 0..n {
            let start = base + i * 20;
            let mut cur = Cursor::at(bytes, start);
            let type_index = cur.i32("flex controller type index")?;
            let name_index = cur.i32("flex controller name index")?;
            cur.take(4, "flex controller local-to-global")?;
            let min = cur.f32("flex controller min")?;
            let max = cur.f32("flex controller max")?;
            flex_controllers.push(MdlFlexController {
                name: cur.cstr_at(start as i32 + name_index, "flex controller name")?,
                type_name: cur.cstr_at(start as i32 + type_index, "flex controller type")?,
                min,
                max,
            });
        }
    }
    let mut flex_rules = Vec::new();
    {
        let n = count_guard(numflexrules, SOURCE_SECTIONS_MAX, "flex rule")?;
        let base = array_offset(0, flexruleindex, "flex rule")?;
        for i in 0..n {
            let start = base + i * 12;
            let mut cur = Cursor::at(bytes, start);
            let flex = cur.i32("flex rule flex")?;
            let num_ops = cur.i32("flex rule op count")?;
            let op_index = cur.i32("flex rule op index")?;
            let ops_base = array_offset(start, op_index, "flex op")?;
            let nops = count_guard(num_ops, SOURCE_SECTIONS_MAX, "flex op")?;
            let mut ops = Vec::with_capacity(nops);
            for j in 0..nops {
                let mut ocur = Cursor::at(bytes, ops_base + j * 8);
                let op = ocur.i32("flex op")?;
                let operand = ocur.i32("flex op operand")?;
                ops.push(MdlFlexOp {
                    op,
                    index: operand,
                    value: f32::from_bits(operand as u32),
                });
            }
            flex_rules.push(MdlFlexRule { flex, ops });
        }
    }

    // Pose parameters, attachments, IK chains, mouths.
    let mut pose_parameters = Vec::new();
    {
        let n = count_guard(numposeparams, SOURCE_SECTIONS_MAX, "pose parameter")?;
        let base = array_offset(0, poseparamindex, "pose parameter")?;
        for i in 0..n {
            let start = base + i * 20;
            let mut cur = Cursor::at(bytes, start);
            let name_index = cur.i32("pose parameter name index")?;
            cur.take(4, "pose parameter flags")?;
            pose_parameters.push(json!({
                "name": cur.cstr_at(start as i32 + name_index, "pose parameter name")?,
                "start": cur.f32("pose parameter start")?,
                "end": cur.f32("pose parameter end")?,
                "loop": cur.f32("pose parameter loop")?,
            }));
        }
    }
    let mut attachments = Vec::new();
    {
        let n = count_guard(numattachments, SOURCE_SECTIONS_MAX, "attachment")?;
        let base = array_offset(0, attachmentindex, "attachment")?;
        for i in 0..n {
            let start = base + i * 92;
            let mut cur = Cursor::at(bytes, start);
            let name_index = cur.i32("attachment name index")?;
            let att_flags = cur.i32("attachment flags")?;
            let local_bone = cur.i32("attachment local bone")?;
            attachments.push(json!({
                "name": cur.cstr_at(start as i32 + name_index, "attachment name")?,
                "flags": att_flags,
                "local_bone": local_bone,
            }));
        }
    }
    let mut ik_chains = Vec::new();
    {
        let n = count_guard(numikchains, SOURCE_SECTIONS_MAX, "ik chain")?;
        let base = array_offset(0, ikchainindex, "ik chain")?;
        for i in 0..n {
            let start = base + i * 16;
            let mut cur = Cursor::at(bytes, start);
            let name_index = cur.i32("ik chain name index")?;
            cur.take(4, "ik chain link type")?;
            let num_links = cur.i32("ik chain link count")?;
            ik_chains.push(json!({
                "name": cur.cstr_at(start as i32 + name_index, "ik chain name")?,
                "links": num_links,
            }));
        }
    }
    let mut mouths = Vec::new();
    {
        let n = count_guard(nummouths, SOURCE_SECTIONS_MAX, "mouth")?;
        let base = array_offset(0, mouthindex, "mouth")?;
        for i in 0..n {
            let mut cur = Cursor::at(bytes, base + i * 20);
            let bone = cur.i32("mouth bone")?;
            cur.take(12, "mouth forward")?;
            let flex_desc = cur.i32("mouth flex desc")?;
            mouths.push(json!({
                "bone": bone,
                "flex_desc": flex_desc,
            }));
        }
    }
    let mut include_models = Vec::new();
    {
        let n = count_guard(numincludemodels, SOURCE_SECTIONS_MAX, "include model")?;
        let base = array_offset(0, includemodelindex, "include model")?;
        for i in 0..n {
            let start = base + i * 8;
            let mut cur = Cursor::at(bytes, start);
            cur.take(4, "include model label index")?;
            let name_index = cur.i32("include model name index")?;
            include_models.push(cur.cstr_at(start as i32 + name_index, "include model name")?);
        }
    }

    // Animation + sequence descriptors.
    let mut anim_descs = Vec::new();
    {
        let n = count_guard(numlocalanim, SOURCE_SECTIONS_MAX, "anim desc")?;
        let base = array_offset(0, localanimindex, "anim desc")?;
        for i in 0..n {
            let start = base + i * 100;
            let mut cur = Cursor::at(bytes, start);
            cur.take(4, "anim desc base ptr")?;
            let name_index = cur.i32("anim desc name index")?;
            let fps = cur.f32("anim desc fps")?;
            let aflags = cur.i32("anim desc flags")?;
            let num_frames = cur.i32("anim desc frame count")?;
            let num_movements = cur.i32("anim desc movement count")?;
            cur.take(28, "anim desc movement index + unused")?;
            let anim_block = cur.i32("anim desc block")?;
            let anim_index = cur.i32("anim desc index")?;
            let num_ik_rules = cur.i32("anim desc ik rule count")?;
            cur.take(16, "anim desc ik rule + hierarchy indexes")?;
            let section_index = cur.i32("anim desc section index")?;
            let section_frames = cur.i32("anim desc section frames")?;
            anim_descs.push(MdlAnimDesc {
                name: cur.cstr_at(start as i32 + name_index, "anim desc name")?,
                file_offset: start as i32,
                fps,
                flags: aflags,
                num_frames,
                anim_block,
                anim_index,
                section_index,
                section_frames,
                num_ik_rules,
                num_movements,
            });
        }
    }
    let mut seq_descs = Vec::new();
    {
        let n = count_guard(numlocalseq, SOURCE_SECTIONS_MAX, "seq desc")?;
        let base = array_offset(0, localseqindex, "seq desc")?;
        for i in 0..n {
            let start = base + i * 196;
            let mut cur = Cursor::at(bytes, start);
            cur.take(4, "seq desc base ptr")?;
            let label_index = cur.i32("seq desc label index")?;
            let activity_index = cur.i32("seq desc activity index")?;
            let sflags = cur.i32("seq desc flags")?;
            let activity = cur.i32("seq desc activity")?;
            let act_weight = cur.i32("seq desc act weight")?;
            let num_events = cur.i32("seq desc event count")?;
            cur.take(28, "seq desc event index + bb")?;
            let num_blends = cur.i32("seq desc blend count")?;
            let anim_index_index = cur.i32("seq desc anim index index")?;
            cur.take(4, "seq desc movement index")?;
            let group_size = [
                cur.i32("seq desc group size 0")?,
                cur.i32("seq desc group size 1")?,
            ];
            let param_index = [
                cur.i32("seq desc param index 0")?,
                cur.i32("seq desc param index 1")?,
            ];
            let param_start = [
                cur.f32("seq desc param start 0")?,
                cur.f32("seq desc param start 1")?,
            ];
            let param_end = [
                cur.f32("seq desc param end 0")?,
                cur.f32("seq desc param end 1")?,
            ];
            cur.take(4, "seq desc param parent")?;
            let fade_in_time = cur.f32("seq desc fade in")?;
            let fade_out_time = cur.f32("seq desc fade out")?;
            cur.take(32, "seq desc node + frame fields")?;
            let num_ik_rules = cur.i32("seq desc ik rule count")?;
            let num_auto_layers = cur.i32("seq desc auto layer count")?;
            let anim_base = array_offset(start, anim_index_index, "seq anim indexes")?;
            let nblends = count_guard(num_blends, SOURCE_SECTIONS_MAX, "seq blend")?;
            let mut anim_indexes = Vec::with_capacity(nblends);
            for j in 0..nblends {
                let mut acur = Cursor::at(bytes, anim_base + j * 2);
                anim_indexes.push(acur.i16("seq anim index")?);
            }
            seq_descs.push(MdlSeqDesc {
                label: cur.cstr_at(start as i32 + label_index, "seq label")?,
                activity_name: cur.cstr_at(start as i32 + activity_index, "seq activity name")?,
                flags: sflags,
                activity,
                act_weight,
                num_events,
                num_blends,
                group_size,
                anim_indexes,
                param_index,
                param_start,
                param_end,
                fade_in_time,
                fade_out_time,
                num_ik_rules,
                num_auto_layers,
            });
        }
    }

    Ok(MdlFile {
        version,
        checksum,
        name,
        length,
        flags,
        eye_position,
        hull_min,
        hull_max,
        mass,
        surface_prop,
        vert_anim_fixed_point_scale,
        bones,
        bone_controllers,
        hitbox_sets,
        textures,
        cd_textures,
        skin_ref_count: numskinref,
        skin_family_count,
        body_parts,
        flex_desc_names,
        flex_controllers,
        flex_rules,
        pose_parameters,
        attachments,
        ik_chains,
        mouths,
        include_models,
        anim_descs,
        seq_descs,
        num_anim_blocks: numanimblocks,
        anim_block_name,
        key_values_size,
        divergences,
    })
}

/// Sibling companion presence for an MDL path (`.vvd`,
/// `.vtx` variants, `.ani`, `.phy`) — census facts only.
fn companion_presence(path: &Path) -> Value {
    let stem = path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(".mdl"))
        .unwrap_or("");
    let has = |suffix: &str| path.with_file_name(format!("{stem}{suffix}")).exists();
    json!({
        "vvd": has(".vvd"),
        "vtx": has(".vtx"),
        "vtx_dx90": has(".dx90.vtx"),
        "vtx_dx80": has(".dx80.vtx"),
        "vtx_sw": has(".sw.vtx"),
        "ani": has(".ani"),
        "phy": has(".phy"),
    })
}

/// `inspect_mdl_model`: census one Source `.mdl` (header,
/// bones, hitboxes, materials, body parts, flex system,
/// pose parameters, attachments, animations, sequences).
pub fn inspect_mdl_model(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, MDL_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let mut evidence = Evidence::new("inspect_mdl_model", "source");
    evidence.subject = Some(subject);
    let bytes =
        std::fs::read(&path).map_err(|error| mismatch(format!("cannot read mdl: {error}")))?;
    let mdl = parse_mdl(&bytes)?;

    let bone_rows: Vec<Value> = mdl
        .bones
        .iter()
        .enumerate()
        .map(|(i, b)| {
            json!({
                "index": i,
                "name": b.name,
                "parent": b.parent,
                "flags": b.flags,
                "pos": b.pos,
                "rot_deg": [
                    b.rot[0].to_degrees(),
                    b.rot[1].to_degrees(),
                    b.rot[2].to_degrees(),
                ],
                "surface_prop": b.surface_prop,
            })
        })
        .collect();
    let total_meshes: usize = mdl
        .body_parts
        .iter()
        .flat_map(|p| &p.models)
        .map(|m| m.meshes.len())
        .sum();
    let total_vertices: i32 = mdl
        .body_parts
        .iter()
        .flat_map(|p| &p.models)
        .map(|m| m.num_vertices)
        .sum();
    let total_flex_anims: usize = mdl
        .body_parts
        .iter()
        .flat_map(|p| &p.models)
        .flat_map(|m| &m.meshes)
        .flat_map(|mesh| &mesh.flexes)
        .map(|f| f.vert_anims.len())
        .sum();
    let controller_names: Vec<String> = mdl
        .flex_controllers
        .iter()
        .map(|c| c.name.clone())
        .collect();
    let rule_rows: Vec<Value> = mdl
        .flex_rules
        .iter()
        .map(|rule| {
            let (expression, complete) =
                flex_rule_expression(rule, &mdl.flex_desc_names, &controller_names);
            json!({
                "flex": rule.flex,
                "flex_name": mdl.flex_desc_names.get(rule.flex as usize),
                "ops": rule.ops.iter().map(|op| json!({
                    "op": flex_op_name(op.op),
                    "index": op.index,
                    "value": op.value,
                })).collect::<Vec<_>>(),
                "expression": expression,
                "expression_complete": complete,
            })
        })
        .collect();
    let document = json!({
        "bones": bone_rows,
        "flex_rules": rule_rows,
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "mdl_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.add_finding(Finding::new(
        "mdl_model",
        Confidence::Observed,
        json!({
            "format": "Valve MDL (studio model)",
            "version": mdl.version,
            "checksum": format!("{:08x}", mdl.checksum as u32),
            "name": mdl.name,
            "declared_length": mdl.length,
            "flags": mdl.flags,
            "mass": mdl.mass,
            "surface_prop": mdl.surface_prop,
            "eye_position": mdl.eye_position,
            "hull_min": mdl.hull_min,
            "hull_max": mdl.hull_max,
            "bones": mdl.bones.len(),
            "bone_controllers": mdl.bone_controllers.len(),
            "hitbox_sets": mdl.hitbox_sets.len(),
            "hitboxes": mdl.hitbox_sets.iter().map(|s| s.boxes.len()).sum::<usize>(),
            "textures": mdl.textures.len(),
            "cd_textures": mdl.cd_textures.len(),
            "skin_refs": mdl.skin_ref_count,
            "skin_families": mdl.skin_family_count,
            "body_parts": mdl.body_parts.len(),
            "meshes": total_meshes,
            "model_vertices": total_vertices,
            "flex_descs": mdl.flex_desc_names.len(),
            "flex_controllers": mdl.flex_controllers.len(),
            "flex_rules": mdl.flex_rules.len(),
            "flex_vert_anims": total_flex_anims,
            "pose_parameters": mdl.pose_parameters.len(),
            "attachments": mdl.attachments.len(),
            "ik_chains": mdl.ik_chains.len(),
            "mouths": mdl.mouths.len(),
            "include_models": mdl.include_models.len(),
            "animations": mdl.anim_descs.len(),
            "sequences": mdl.seq_descs.len(),
            "anim_blocks": mdl.num_anim_blocks,
            "anim_block_name": mdl.anim_block_name,
            "key_values_bytes": mdl.key_values_size,
            "divergences": mdl.divergences,
            "companions": companion_presence(&path),
            "export_digest": digest,
            "target_sha256": sha256,
        }),
    ));
    evidence.add_finding(Finding::new(
        "bones",
        Confidence::Observed,
        json!({"entries": document["bones"], "returned": mdl.bones.len(), "total": mdl.bones.len()}),
    ));
    evidence.add_finding(Finding::new(
        "materials",
        Confidence::Observed,
        json!({"textures": mdl.textures, "cd_textures": mdl.cd_textures}),
    ));
    evidence.add_finding(Finding::new(
        "hitboxes",
        Confidence::Observed,
        json!(
            mdl.hitbox_sets
                .iter()
                .map(|s| json!({
                    "name": s.name,
                    "boxes": s.boxes.iter().map(|b| json!({
                        "bone": b.bone, "group": b.group,
                        "bbmin": b.bbmin, "bbmax": b.bbmax, "name": b.name,
                    })).collect::<Vec<_>>(),
                }))
                .collect::<Vec<_>>()
        ),
    ));
    evidence.add_finding(Finding::new(
        "flex_system",
        Confidence::Observed,
        json!({
            "descs": mdl.flex_desc_names,
            "controllers": mdl.flex_controllers.iter().map(|c| json!({
                "name": c.name, "type": c.type_name, "min": c.min, "max": c.max,
            })).collect::<Vec<_>>(),
            "rules": document["flex_rules"],
        }),
    ));
    evidence.add_finding(Finding::new(
        "animations",
        Confidence::Observed,
        json!(
            mdl.anim_descs
                .iter()
                .map(|a| json!({
                    "name": a.name, "fps": a.fps, "frames": a.num_frames,
                    "flags": a.flags, "anim_block": a.anim_block,
                    "ik_rules": a.num_ik_rules, "movements": a.num_movements,
                }))
                .collect::<Vec<_>>()
        ),
    ));
    evidence.add_finding(Finding::new(
        "sequences",
        Confidence::Observed,
        json!(
            mdl.seq_descs
                .iter()
                .map(|s| json!({
                    "label": s.label, "activity": s.activity_name,
                    "activity_id": s.activity, "act_weight": s.act_weight,
                    "blends": s.num_blends, "anim_indexes": s.anim_indexes,
                    "group_size": s.group_size,
                    "param_index": s.param_index,
                    "fade_in": s.fade_in_time, "fade_out": s.fade_out_time,
                    "events": s.num_events, "ik_rules": s.num_ik_rules,
                    "auto_layers": s.num_auto_layers,
                }))
                .collect::<Vec<_>>()
        ),
    ));
    evidence.add_finding(Finding::new(
        "attachments_pose_ik",
        Confidence::Observed,
        json!({
            "attachments": mdl.attachments,
            "pose_parameters": mdl.pose_parameters,
            "ik_chains": mdl.ik_chains,
            "mouths": mdl.mouths,
            "bone_controllers": mdl.bone_controllers,
            "include_models": mdl.include_models,
        }),
    ));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_the_standard_check_value() {
        // CRC-32/ISO-HDLC check value for "123456789".
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn f16_decodes_known_values() {
        assert_eq!(f16_to_f32(0x3C00), 1.0);
        assert_eq!(f16_to_f32(0xC000), -2.0);
        assert_eq!(f16_to_f32(0x0000), 0.0);
        assert_eq!(f16_to_f32(0x3555), 0.333_251_95);
    }

    /// Build the smallest valid VPK v1 in memory: one
    /// embedded entry `readme.txt` at the root, one
    /// preload-split entry, one chunk entry.
    fn build_vpk_fixture() -> (Vec<u8>, Vec<u8>) {
        let mut tree: Vec<u8> = Vec::new();
        let mut data: Vec<u8> = Vec::new();
        let push_entry = |tree: &mut Vec<u8>,
                          crc: u32,
                          preload: &[u8],
                          archive: u16,
                          offset: u32,
                          length: u32| {
            tree.extend_from_slice(&crc.to_le_bytes());
            tree.extend_from_slice(&(preload.len() as u16).to_le_bytes());
            tree.extend_from_slice(&archive.to_le_bytes());
            tree.extend_from_slice(&offset.to_le_bytes());
            tree.extend_from_slice(&length.to_le_bytes());
            tree.extend_from_slice(&0xFFFFu16.to_le_bytes());
            tree.extend_from_slice(preload);
        };
        // extension "txt"
        tree.extend_from_slice(b"txt\0");
        // path " " (root)
        tree.extend_from_slice(b" \0");
        tree.extend_from_slice(b"readme\0");
        let readme = b"hello source";
        push_entry(
            &mut tree,
            crc32(readme),
            &[],
            VPK_DIR_INDEX,
            0,
            readme.len() as u32,
        );
        data.extend_from_slice(readme);
        tree.extend_from_slice(b"split\0");
        let split_full = b"PRELOAD--rest-of-file";
        let split_offset = data.len() as u32;
        push_entry(
            &mut tree,
            crc32(split_full),
            &split_full[..9],
            VPK_DIR_INDEX,
            split_offset,
            (split_full.len() - 9) as u32,
        );
        data.extend_from_slice(&split_full[9..]);
        tree.extend_from_slice(b"\0"); // end names
        // path "models"
        tree.extend_from_slice(b"models\0");
        tree.extend_from_slice(b"chunked\0");
        let chunked = b"chunk-bytes";
        push_entry(&mut tree, crc32(chunked), &[], 0, 0, chunked.len() as u32);
        tree.extend_from_slice(b"\0"); // end names
        tree.extend_from_slice(b"\0"); // end paths
        tree.extend_from_slice(b"\0"); // end extensions

        let mut vpk: Vec<u8> = Vec::new();
        vpk.extend_from_slice(&VPK_SIGNATURE.to_le_bytes());
        vpk.extend_from_slice(&1u32.to_le_bytes());
        vpk.extend_from_slice(&(tree.len() as u32).to_le_bytes());
        vpk.extend_from_slice(&tree);
        vpk.extend_from_slice(&data);
        (vpk, chunked.to_vec())
    }

    #[test]
    fn vpk_fixture_parses_and_reads_back() {
        let dir = std::env::temp_dir().join(format!("fathom-source-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let (vpk, chunked) = build_vpk_fixture();
        let dir_path = dir.join("fx_dir.vpk");
        std::fs::write(&dir_path, &vpk).expect("write dir vpk");
        std::fs::write(dir.join("fx_000.vpk"), &chunked).expect("write chunk");
        let archive = parse_vpk(&dir_path).expect("parse");
        assert_eq!(archive.version, 1);
        assert_eq!(archive.entries.len(), 3);
        assert_eq!(archive.entries[0].path, "readme.txt");
        assert_eq!(archive.entries[1].path, "split.txt");
        assert_eq!(archive.entries[2].path, "models/chunked.txt");
        let readme = read_vpk_entry(&dir_path, &archive, &archive.entries[0]).expect("read");
        assert_eq!(readme, b"hello source");
        assert_eq!(crc32(&readme), archive.entries[0].crc);
        let split = read_vpk_entry(&dir_path, &archive, &archive.entries[1]).expect("read split");
        assert_eq!(split, b"PRELOAD--rest-of-file");
        let chunk = read_vpk_entry(&dir_path, &archive, &archive.entries[2]).expect("read chunk");
        assert_eq!(chunk, b"chunk-bytes");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn vpk_bad_signature_refuses_as_unsupported() {
        let dir = std::env::temp_dir().join(format!("fathom-source-bad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("bad.vpk");
        std::fs::write(&path, b"NOTAVPK-file-content-here").expect("write");
        let err = parse_vpk(&path).expect_err("must refuse");
        assert_eq!(err.code, ErrorCode::UnsupportedTarget);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn flex_expression_reconstructs_postfix() {
        let names = vec!["smile".to_string(), "brow".to_string()];
        let ctrls = vec!["ctrl_a".to_string(), "ctrl_b".to_string()];
        let rule = MdlFlexRule {
            flex: 1,
            ops: vec![
                MdlFlexOp {
                    op: 2,
                    index: 0,
                    value: 0.0,
                },
                MdlFlexOp {
                    op: 1,
                    index: 0,
                    value: 0.5,
                },
                MdlFlexOp {
                    op: 6,
                    index: 0,
                    value: 0.0,
                },
                MdlFlexOp {
                    op: 2,
                    index: 1,
                    value: 0.0,
                },
                MdlFlexOp {
                    op: 4,
                    index: 0,
                    value: 0.0,
                },
            ],
        };
        let (expr, complete) = flex_rule_expression(&rule, &names, &ctrls);
        assert!(complete);
        assert_eq!(expr, "brow = ((ctrl_a * 0.5) + ctrl_b)");
    }
}
