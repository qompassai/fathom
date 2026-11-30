//! Source engine `.vpk` archive and `.mdl` model census
//! (Crowbar programme Phase 1, Lane A — the split route).
//!
//! VPK layout: a signature (`0x55AA1234`), a version, and a
//! directory tree of nested NUL-terminated strings —
//! extension, then path, then file name — each file name
//! followed by an 18-byte record (CRC-32 of preload+content,
//! preload byte count, archive index, offset, length, and a
//! `0xFFFF` terminator) plus any preload bytes. Version 1
//! archives carry a 12-byte header and keep all content in
//! the directory file's data section (archive index
//! `0x7FFF`); version 2 uses a 28-byte header, may spread
//! content over numbered sibling archives (`<stem>_NNN.vpk`),
//! and appends an archive MD5 section and a 48-byte
//! other-MD5 section (tree checksum, archive-MD5-section
//! checksum, signature-section checksum) after the data
//! section. Numbered archive parts carry no header at all:
//! census targets the `_dir` file.
//!
//! MDL layout: the `studiohdr_t` header (magic `IDST`,
//! version, checksum, 64-byte internal name, declared
//! length, bounds vectors, flags, then count/index pairs).
//! The pair prefix through the pose parameters is stable
//! across versions 44–49 and 54, the slice this census
//! reads; sub-struct name fields are offsets relative to
//! the owning struct's start. Record strides used: bone
//! 216, texture 64, bodypart 16, model 148, mesh 116,
//! flexdesc 4, flexcontroller 20, pose parameter 20.
//!
//! Named limits, recorded rather than routed around:
//! sequence and animation records have version-variable
//! strides (176–212 bytes across branches), so this census
//! reads the first record's stable prefix (label, activity,
//! anim name/fps/frames) and reports the rest by count.
//! Flex rules are counted, not reconstructed: their
//! corrective expressions are a known loss class of any
//! text decompile. Companion files (VVD/VTX/PHY/ANI) are
//! censused by filesystem presence beside the `.mdl`.
//!
//! Corpus note: the estate owns no Source corpus yet
//! (Owner's Steam act), so this reader is proven by the
//! programme's synthetic fixtures built to the documented
//! layouts — see the programme's `fixtures/` tree.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{
    Confidence, Evidence, Finding, sha256_hex, subject_for_file_with_bound,
};
use fathom_core::limits::{GAME_EXTRACT_BYTES_MAX, PAK_TARGET_BYTES_MAX};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, FathomError>;

const VPK_SIGNATURE: u32 = 0x55AA_1234;
const VPK_IN_DIR: u16 = 0x7FFF;
const VPK_ENTRIES_MAX: usize = 1_000_000;

fn mismatch(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

// ------------------------------------------------------------- CRC-32
/// IEEE CRC-32 (the VPK entry checksum), table-driven.
const fn crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

fn crc32(bytes: &[u8]) -> u32 {
    const TABLE: [u32; 256] = crc32_table();
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc = TABLE[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

// ---------------------------------------------------------------- MD5
/// MD5 (RFC 1321), needed for the VPK v2 checksum sections;
/// the workspace carries no MD5 crate. Proven against the
/// RFC test vectors in this module's tests and against an
/// independent implementation over the programme fixtures.
fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
        14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
        21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xD76A_A478, 0xE8C7_B756, 0x2420_70DB, 0xC1BD_CEEE, 0xF57C_0FAF, 0x4787_C62A, 0xA830_4613,
        0xFD46_9501, 0x6980_98D8, 0x8B44_F7AF, 0xFFFF_5BB1, 0x895C_D7BE, 0x6B90_1122, 0xFD98_7193,
        0xA679_438E, 0x49B4_0821, 0xF61E_2562, 0xC040_B340, 0x265E_5A51, 0xE9B6_C7AA, 0xD62F_105D,
        0x0244_1453, 0xD8A1_E681, 0xE7D3_FBC8, 0x21E1_CDE6, 0xC337_07D6, 0xF4D5_0D87, 0x455A_14ED,
        0xA9E3_E905, 0xFCEF_A3F8, 0x676F_02D9, 0x8D2A_4C8A, 0xFFFA_3942, 0x8771_F681, 0x6D9D_6122,
        0xFDE5_380C, 0xA4BE_EA44, 0x4BDE_CFA9, 0xF6BB_4B60, 0xBEBF_BC70, 0x289B_7EC6, 0xEAA1_27FA,
        0xD4EF_3085, 0x0488_1D05, 0xD9D4_D039, 0xE6DB_99E5, 0x1FA2_7CF8, 0xC4AC_5665, 0xF429_2244,
        0x432A_FF97, 0xAB94_23A7, 0xFC93_A039, 0x655B_59C3, 0x8F0C_CC92, 0xFFEF_F47D, 0x8584_5DD1,
        0x6FA8_7E4F, 0xFE2C_E6E0, 0xA301_4314, 0x4E08_11A1, 0xF753_7E82, 0xBD3A_F235, 0x2AD7_D2BB,
        0xEB86_D391,
    ];
    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xEFCD_AB89;
    let mut c0: u32 = 0x98BA_DCFE;
    let mut d0: u32 = 0x1032_5476;
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let tmp = f
                .wrapping_add(a)
                .wrapping_add(K[i])
                .wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(tmp.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

fn md5_hex(data: &[u8]) -> String {
    md5(data).iter().map(|b| format!("{b:02x}")).collect()
}

// ------------------------------------------------------- byte helpers
fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    let s = bytes.get(at..at + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let s = bytes.get(at..at + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn i32_at(bytes: &[u8], at: usize) -> Option<i32> {
    u32_at(bytes, at).map(|v| v as i32)
}

fn f32_at(bytes: &[u8], at: usize) -> Option<f32> {
    u32_at(bytes, at).map(f32::from_bits)
}

/// A NUL-terminated ASCII string inside `bytes` at `at`.
fn cstr_at(bytes: &[u8], at: usize) -> Option<String> {
    let slice = bytes.get(at..)?;
    let end = slice.iter().position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&slice[..end]).into_owned())
}

/// A fixed-width inline name field (NUL-padded).
fn fixed_name(bytes: &[u8], at: usize, width: usize) -> Option<String> {
    let slice = bytes.get(at..at + width)?;
    let end = slice.iter().position(|&b| b == 0).unwrap_or(width);
    Some(String::from_utf8_lossy(&slice[..end]).into_owned())
}

/// A studio name field: the i32 at `struct_off + field_off`
/// is a signed offset relative to `struct_off`. The offset
/// may be negative: the string pool can sit before the
/// struct that names it (the programme fixtures place it
/// there, and the independent census reads it the same way).
fn rel_name(bytes: &[u8], struct_off: usize, field_off: usize) -> Option<String> {
    let rel = i32_at(bytes, struct_off + field_off)?;
    if rel == 0 {
        return None;
    }
    let target = (struct_off as i64).checked_add(i64::from(rel))?;
    if target < 0 {
        return None;
    }
    cstr_at(bytes, usize::try_from(target).ok()?)
}

fn read_file_bounded(path: &Path, bound: u64) -> Result<Vec<u8>> {
    let subject = subject_for_file_with_bound(path, bound)?;
    let mut file = File::open(path)
        .map_err(|error| mismatch(format!("cannot open {}: {error}", path.display())))?;
    let mut bytes = Vec::with_capacity(usize::try_from(subject.size_bytes).unwrap_or(0));
    file.read_to_end(&mut bytes)
        .map_err(|error| mismatch(format!("cannot read {}: {error}", path.display())))?;
    Ok(bytes)
}

// ---------------------------------------------------------------- VPK
struct VpkEntry {
    archive_index: u16,
    crc32: u32,
    extension: String,
    length: u32,
    name: String,
    offset: u32,
    path: String,
    preload: Vec<u8>,
}

struct ArchiveMd5 {
    archive_index: u32,
    count: u32,
    md5: String,
    starting_offset: u32,
}

struct VpkParsed {
    archive_md5_entries: Vec<ArchiveMd5>,
    archive_md5_section_ok: Option<bool>,
    data_section_offset: usize,
    entries: Vec<VpkEntry>,
    file_data_section_size: Option<u32>,
    tree_md5_ok: Option<bool>,
    tree_size: usize,
    version: u32,
}

fn parse_vpk(bytes: &[u8]) -> Result<VpkParsed> {
    if bytes.len() < 12 {
        return Err(mismatch("vpk file is shorter than a v1 header".into()));
    }
    let signature = u32_at(bytes, 0).unwrap_or(0);
    if signature != VPK_SIGNATURE {
        return Err(mismatch(format!(
            "vpk bad signature {signature:#010x} (expected {VPK_SIGNATURE:#010x})"
        )));
    }
    let version = u32_at(bytes, 4).unwrap_or(0);
    let (header_len, tree_size, file_data_section_size) = match version {
        1 => (12usize, u32_at(bytes, 8).unwrap_or(0) as usize, None),
        2 => (
            28usize,
            u32_at(bytes, 8).unwrap_or(0) as usize,
            Some(u32_at(bytes, 12).unwrap_or(0)),
        ),
        other => {
            return Err(mismatch(format!(
                "vpk unsupported version {other} (this reader covers 1 and 2)"
            )));
        }
    };
    let tree_start = header_len;
    let tree_end = tree_start.checked_add(tree_size).ok_or_else(|| {
        mismatch("vpk tree size overflows".into())
    })?;
    if tree_end > bytes.len() {
        return Err(mismatch(format!(
            "vpk truncated tree: header declares {tree_size} tree bytes, \
             file carries {}",
            bytes.len().saturating_sub(tree_start)
        )));
    }
    let tree = &bytes[tree_start..tree_end];
    let mut entries: Vec<VpkEntry> = Vec::new();
    let mut pos = 0usize;
    let read_tree_str = |pos: &mut usize| -> Result<String> {
        let slice = tree.get(*pos..).ok_or_else(|| {
            mismatch("vpk truncated tree: string overruns the tree".into())
        })?;
        let end = slice.iter().position(|&b| b == 0).ok_or_else(|| {
            mismatch("vpk truncated tree: unterminated string".into())
        })?;
        let text = String::from_utf8_lossy(&slice[..end]).into_owned();
        *pos += end + 1;
        Ok(text)
    };
    'extensions: loop {
        let extension = read_tree_str(&mut pos)?;
        if extension.is_empty() {
            break 'extensions;
        }
        loop {
            let path = read_tree_str(&mut pos)?;
            if path.is_empty() {
                break;
            }
            loop {
                let name = read_tree_str(&mut pos)?;
                if name.is_empty() {
                    break;
                }
                let record = tree.get(pos..pos + 18).ok_or_else(|| {
                    mismatch("vpk truncated tree: entry record overruns the tree".into())
                })?;
                let crc = u32_at(record, 0).unwrap_or(0);
                let preload_len = u16_at(record, 4).unwrap_or(0) as usize;
                let archive_index = u16_at(record, 6).unwrap_or(0);
                let offset = u32_at(record, 8).unwrap_or(0);
                let length = u32_at(record, 12).unwrap_or(0);
                let terminator = u16_at(record, 16).unwrap_or(0);
                if terminator != 0xFFFF {
                    return Err(mismatch(format!(
                        "vpk bad entry terminator {terminator:#06x} for \
                         {path}/{name}.{extension}"
                    )));
                }
                pos += 18;
                let preload = tree
                    .get(pos..pos + preload_len)
                    .ok_or_else(|| {
                        mismatch("vpk truncated tree: preload overruns the tree".into())
                    })?
                    .to_vec();
                pos += preload_len;
                entries.push(VpkEntry {
                    archive_index,
                    crc32: crc,
                    extension: extension.clone(),
                    length,
                    name,
                    offset,
                    path: path.clone(),
                    preload,
                });
                if entries.len() > VPK_ENTRIES_MAX {
                    return Err(mismatch("vpk entry count exceeds the census bound".into()));
                }
            }
        }
    }
    let data_section_offset = tree_end;
    let (archive_md5_entries, tree_md5_ok, archive_md5_section_ok) = if version == 2 {
        let data_size = usize::try_from(file_data_section_size.unwrap_or(0)).unwrap_or(0);
        let amd5_size = u32_at(bytes, 16).unwrap_or(0) as usize;
        let amd5_start = data_section_offset + data_size;
        let amd5 = bytes.get(amd5_start..amd5_start + amd5_size);
        let omd5 = amd5.and_then(|_| bytes.get(amd5_start + amd5_size..amd5_start + amd5_size + 48));
        let mut rows = Vec::new();
        if let Some(section) = amd5 {
            for chunk in section.as_chunks::<28>().0 {
                rows.push(ArchiveMd5 {
                    archive_index: u32_at(chunk, 0).unwrap_or(0),
                    starting_offset: u32_at(chunk, 4).unwrap_or(0),
                    count: u32_at(chunk, 8).unwrap_or(0),
                    md5: chunk[12..28]
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect(),
                });
            }
        }
        let tree_ok = omd5.map(|o| o[0..16] == md5(tree));
        let section_ok = omd5.and_then(|o| amd5.map(|a| o[16..32] == md5(a)));
        (rows, tree_ok, section_ok)
    } else {
        (Vec::new(), None, None)
    };
    Ok(VpkParsed {
        archive_md5_entries,
        archive_md5_section_ok,
        data_section_offset,
        entries,
        file_data_section_size,
        tree_md5_ok,
        tree_size,
        version,
    })
}

/// The sibling file for numbered archive `index` beside a
/// `_dir.vpk` (or single-file) directory archive.
fn archive_sibling(dir_file: &Path, index: u16) -> PathBuf {
    let name = dir_file
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stem = name
        .strip_suffix("_dir.vpk")
        .map(str::to_owned)
        .or_else(|| name.strip_suffix(".vpk").map(str::to_owned))
        .unwrap_or(name.clone());
    dir_file.with_file_name(format!("{stem}_{index:03}.vpk"))
}

/// Verify one archive-MD5 row against its sibling file.
fn verify_archive_md5(dir_file: &Path, row: &ArchiveMd5) -> Option<bool> {
    if row.archive_index > u32::from(u16::MAX) {
        return None;
    }
    let sibling = archive_sibling(dir_file, row.archive_index as u16);
    let bytes = std::fs::read(&sibling).ok()?;
    let start = row.starting_offset as usize;
    let slice = bytes.get(start..start + row.count as usize)?;
    Some(md5_hex(slice) == row.md5)
}

fn vpk_entry_row(entry: &VpkEntry) -> Value {
    json!({
        "archive_index": entry.archive_index,
        "crc32": format!("{:08x}", entry.crc32),
        "extension": entry.extension,
        "length": entry.length,
        "location": if entry.archive_index == VPK_IN_DIR {
            "in_dir".to_string()
        } else {
            format!("archive_{:03}", entry.archive_index)
        },
        "name": entry.name,
        "offset": entry.offset,
        "path": entry.path,
        "preload_bytes": entry.preload.len(),
    })
}

pub fn inspect_vpk_archive(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, PAK_TARGET_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let mut evidence = Evidence::new("inspect_vpk_archive", "source");
    evidence.subject = Some(subject);
    let bytes = read_file_bounded(&path, PAK_TARGET_BYTES_MAX)?;
    let parsed = parse_vpk(&bytes)?;
    let rows: Vec<Value> = parsed.entries.iter().map(vpk_entry_row).collect();
    let entry_count = rows.len();
    let archive_checks: Vec<Value> = parsed
        .archive_md5_entries
        .iter()
        .map(|row| {
            json!({
                "archive_index": row.archive_index,
                "count": row.count,
                "md5": row.md5,
                "starting_offset": row.starting_offset,
                "verified": verify_archive_md5(&path, row),
            })
        })
        .collect();
    let document = json!({
        "archive_md5_entries": archive_checks,
        "archive_md5_section_ok": parsed.archive_md5_section_ok,
        "entries": rows,
        "file_data_section_size": parsed.file_data_section_size,
        "format": "Source VPK",
        "tree_bytes": parsed.tree_size,
        "tree_md5_ok": parsed.tree_md5_ok,
        "version": parsed.version,
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "vpk_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.add_finding(Finding::new(
        "vpk_archive",
        Confidence::Observed,
        json!({
            "entries": parsed.entries.len(),
            "export_digest": digest,
            "format": "Source VPK",
            "target_sha256": sha256,
            "tree_md5_ok": parsed.tree_md5_ok,
            "version": parsed.version,
        }),
    ));
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({"entries": document["entries"], "returned": entry_count, "total": entry_count}),
    ));
    if parsed.version == 2 {
        evidence.add_finding(Finding::new(
            "checksum_sections",
            Confidence::Observed,
            json!({
                "archive_md5_entries": archive_checks,
                "archive_md5_section_ok": parsed.archive_md5_section_ok,
                "tree_md5_ok": parsed.tree_md5_ok,
            }),
        ));
    }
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

/// Validate an entry name into a safe relative path (the
/// kirikiri rule: both separators split, absolute forms and
/// `..` segments refuse the entry).
fn safe_entry_relpath(name: &str) -> Option<PathBuf> {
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

/// Write `bytes` to `destination` atomically.
fn write_atomic(destination: &Path, bytes: &[u8]) -> Result<()> {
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

fn read_at(path: &Path, offset: u64, count: usize) -> Result<Vec<u8>> {
    let mut file = File::open(path)
        .map_err(|error| mismatch(format!("cannot open {}: {error}", path.display())))?;
    file.seek(SeekFrom::Start(offset))
        .map_err(|error| mismatch(format!("cannot seek {}: {error}", path.display())))?;
    let mut buffer = vec![0u8; count];
    file.read_exact(&mut buffer)
        .map_err(|error| mismatch(format!("cannot read {}: {error}", path.display())))?;
    Ok(buffer)
}

pub fn extract_vpk_archive(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_arg = require_str(args, "output_dir")?;
    let output_dir = paths::validate_output_dir(config, Path::new(output_arg))?;
    let subject = subject_for_file_with_bound(&path, PAK_TARGET_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let mut evidence = Evidence::new("extract_vpk_archive", "source");
    evidence.subject = Some(subject);
    let bytes = read_file_bounded(&path, PAK_TARGET_BYTES_MAX)?;
    let parsed = parse_vpk(&bytes)?;
    std::fs::create_dir_all(&output_dir)
        .map_err(|error| mismatch(format!("cannot create output directory: {error}")))?;
    let mut rows: Vec<Value> = Vec::new();
    let mut counts: std::collections::BTreeMap<&str, u64> = std::collections::BTreeMap::new();
    let mut spent: u64 = 0;
    for entry in &parsed.entries {
        let display = format!("{}/{}.{}", entry.path, entry.name, entry.extension);
        let mut row = json!({
            "length": entry.length,
            "name": display,
        });
        let finish = |rows: &mut Vec<Value>,
                      counts: &mut std::collections::BTreeMap<&str, u64>,
                      row: &mut Value,
                      status: &'static str| {
            row["status"] = json!(status);
            *counts.entry(status).or_insert(0) += 1;
            rows.push(std::mem::take(row));
        };
        let Some(relative) = safe_entry_relpath(&display) else {
            finish(&mut rows, &mut counts, &mut row, "refused_path");
            continue;
        };
        if spent + u64::from(entry.length) + entry.preload.len() as u64 > GAME_EXTRACT_BYTES_MAX {
            finish(&mut rows, &mut counts, &mut row, "skipped_budget");
            continue;
        }
        // Resolve the entry body: preload bytes come from the
        // tree; the rest from the data section (in-dir) or the
        // numbered sibling archive.
        let body: std::result::Result<Vec<u8>, &'static str> = (|| {
            if entry.archive_index == VPK_IN_DIR {
                let start = parsed
                    .data_section_offset
                    .checked_add(entry.offset as usize)
                    .ok_or("unreadable")?;
                bytes
                    .get(start..start + entry.length as usize)
                    .map(<[u8]>::to_vec)
                    .ok_or("unreadable")
            } else {
                let sibling = archive_sibling(&path, entry.archive_index);
                if !sibling.exists() {
                    Err("missing_archive")
                } else {
                    read_at(&sibling, u64::from(entry.offset), entry.length as usize)
                        .map_err(|_| "unreadable")
                }
            }
        })();
        let body = match body {
            Ok(body) => body,
            Err(status) => {
                finish(&mut rows, &mut counts, &mut row, status);
                continue;
            }
        };
        // The entry's content is the preload bytes followed by
        // the data bytes; the CRC covers that concatenation,
        // and the concatenation is what extraction writes.
        let mut whole = entry.preload.clone();
        whole.extend_from_slice(&body);
        if crc32(&whole) != entry.crc32 {
            finish(&mut rows, &mut counts, &mut row, "crc_mismatch");
            continue;
        }
        let destination = output_dir.join(&relative);
        match write_atomic(&destination, &whole) {
            Ok(()) => {
                spent += whole.len() as u64;
                row["bytes"] = json!(whole.len());
                row["path"] = json!(relative.display().to_string());
                row["sha256"] = json!(sha256_hex(&whole));
                finish(&mut rows, &mut counts, &mut row, "extracted");
            }
            Err(_) => finish(&mut rows, &mut counts, &mut row, "unreadable"),
        }
    }
    let totals = json!({
        "crc_mismatch": counts.get("crc_mismatch").copied().unwrap_or(0),
        "entries": parsed.entries.len(),
        "extracted": counts.get("extracted").copied().unwrap_or(0),
        "missing_archive": counts.get("missing_archive").copied().unwrap_or(0),
        "refused_path": counts.get("refused_path").copied().unwrap_or(0),
        "skipped_budget": counts.get("skipped_budget").copied().unwrap_or(0),
        "unreadable": counts.get("unreadable").copied().unwrap_or(0),
    });
    let manifest = json!({
        "entries": rows,
        "format": "Source VPK",
        "notes": [
            "entry CRC-32 covers preload bytes followed by data bytes; a mismatch is recorded and the entry is never written",
            "numbered-archive entries resolve against <stem>_NNN.vpk siblings of the directory file",
        ],
        "source_sha256": sha256,
        "totals": totals,
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| mismatch(format!("cannot serialise manifest: {error}")))?;
    std::fs::write(output_dir.join("manifest.json"), &manifest_bytes)
        .map_err(|error| mismatch(format!("cannot write manifest: {error}")))?;
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "vpk_extract", &manifest) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.add_finding(Finding::new(
        "vpk_extract",
        Confidence::Observed,
        json!({
            "bytes_written": spent,
            "entries": parsed.entries.len(),
            "export_digest": digest,
            "format": "Source VPK",
            "totals": totals,
        }),
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "extract retention failed ({note}); the manifest stands, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

// ---------------------------------------------------------------- MDL
/// Header count/index pair offsets in `studiohdr_t` (the
/// version-stable prefix). Values are byte offsets of the
/// count field; the index field follows 4 bytes later.
mod hdr {
    pub const BONES: usize = 156;
    pub const BONE_CONTROLLERS: usize = 164;
    pub const HITBOX_SETS: usize = 172;
    pub const LOCAL_ANIM: usize = 180;
    pub const LOCAL_SEQ: usize = 188;
    pub const TEXTURES: usize = 204;
    pub const CDTEXTURES: usize = 212;
    pub const SKIN_REF: usize = 220;
    pub const SKIN_FAMILIES: usize = 224;
    pub const BODYPARTS: usize = 232;
    pub const ATTACHMENTS: usize = 240;
    pub const FLEXDESC: usize = 260;
    pub const FLEX_CONTROLLERS: usize = 268;
    pub const FLEX_RULES: usize = 276;
    pub const IK_CHAINS: usize = 284;
    pub const MOUTHS: usize = 292;
    pub const POSE_PARAMS: usize = 300;
}

const BONE_STRIDE: usize = 216;
const TEXTURE_STRIDE: usize = 64;
const BODYPART_STRIDE: usize = 16;
const MODEL_STRIDE: usize = 148;
const MESH_STRIDE: usize = 116;
const FLEXDESC_STRIDE: usize = 4;
const FLEX_CONTROLLER_STRIDE: usize = 20;
const POSE_PARAM_STRIDE: usize = 20;

fn pair(bytes: &[u8], at: usize) -> (i32, i32) {
    (
        i32_at(bytes, at).unwrap_or(0),
        i32_at(bytes, at + 4).unwrap_or(0),
    )
}

/// Validate that `count` records of `stride` at `index` lie
/// inside the file; refuse by section name otherwise.
fn section_bounds(
    bytes: &[u8],
    section: &str,
    count: i32,
    index: i32,
    stride: usize,
) -> Result<usize> {
    if count < 0 || index < 0 {
        return Err(mismatch(format!(
            "mdl {section} section declares a negative count or index"
        )));
    }
    let start = usize::try_from(index).unwrap_or(0);
    let span = (count as usize).checked_mul(stride).ok_or_else(|| {
        mismatch(format!("mdl {section} section size overflows"))
    })?;
    if start.checked_add(span).is_none_or(|end| end > bytes.len()) {
        return Err(mismatch(format!(
            "mdl {section} section overruns the file ({count} records of \
             {stride} bytes at offset {index}, file is {} bytes)",
            bytes.len()
        )));
    }
    Ok(start)
}

fn names_with_stride(
    bytes: &[u8],
    section: &str,
    count: i32,
    index: i32,
    stride: usize,
) -> Result<Vec<Option<String>>> {
    let start = section_bounds(bytes, section, count, index, stride)?;
    let mut names = Vec::new();
    for i in 0..count as usize {
        names.push(rel_name(bytes, start + i * stride, 0));
    }
    Ok(names)
}

pub fn inspect_mdl_model(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, PAK_TARGET_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let mut evidence = Evidence::new("inspect_mdl_model", "source");
    evidence.subject = Some(subject);
    let bytes = read_file_bounded(&path, PAK_TARGET_BYTES_MAX)?;
    if bytes.len() < 4 || &bytes[0..4] != b"IDST" {
        return Err(mismatch(
            "mdl bad magic: file does not start with IDST".into(),
        ));
    }
    if bytes.len() < 80 {
        return Err(mismatch(
            "mdl truncated: shorter than the fixed header prefix".into(),
        ));
    }
    let version = i32_at(&bytes, 4).unwrap_or(0);
    let checksum = i32_at(&bytes, 8).unwrap_or(0);
    let name = fixed_name(&bytes, 12, 64).unwrap_or_default();
    let declared_len = i32_at(&bytes, 76).unwrap_or(0);
    if declared_len < 0 || declared_len as usize > bytes.len() {
        return Err(mismatch(format!(
            "mdl truncated: header declares {declared_len} bytes, file \
             carries {}",
            bytes.len()
        )));
    }
    let flags = i32_at(&bytes, 152).unwrap_or(0);
    let vitals = json!({
        "checksum": format!("{checksum:08x}"),
        "declared_length": declared_len,
        "file_bytes": bytes.len(),
        "flags": flags,
        "format": "Source MDL",
        "name": name,
        "version": version,
    });
    if !(44..=49).contains(&version) && version != 54 {
        // Vitals are readable; the detail layout is outside
        // this census's slice and is refused by name.
        let document = json!({
            "detail": "refused: version outside the 44-49/54 census slice",
            "vitals": vitals,
        });
        let _ = proof::retain_export(config, &sha256, "mdl_census", &document);
        evidence.add_finding(Finding::new(
            "mdl_model",
            Confidence::Observed,
            json!({
                "detail_refused": format!(
                    "version {version} is outside the 44-49/54 census slice"
                ),
                "format": "Source MDL",
                "name": name,
                "target_sha256": sha256,
                "version": version,
            }),
        ));
        return Ok(evidence.to_value());
    }
    if bytes.len() < 312 {
        return Err(mismatch(
            "mdl truncated: shorter than the census header prefix".into(),
        ));
    }
    let (num_bones, bone_index) = pair(&bytes, hdr::BONES);
    let (num_bone_controllers, _) = pair(&bytes, hdr::BONE_CONTROLLERS);
    let (num_hitbox_sets, _) = pair(&bytes, hdr::HITBOX_SETS);
    let (num_anim, anim_index) = pair(&bytes, hdr::LOCAL_ANIM);
    let (num_seq, seq_index) = pair(&bytes, hdr::LOCAL_SEQ);
    let (num_textures, texture_index) = pair(&bytes, hdr::TEXTURES);
    let (num_cdtextures, cdtexture_index) = pair(&bytes, hdr::CDTEXTURES);
    let num_skin_ref = i32_at(&bytes, hdr::SKIN_REF).unwrap_or(0);
    let num_skin_families = i32_at(&bytes, hdr::SKIN_FAMILIES).unwrap_or(0);
    let (num_bodyparts, bodypart_index) = pair(&bytes, hdr::BODYPARTS);
    let (num_attachments, _) = pair(&bytes, hdr::ATTACHMENTS);
    let (num_flexdesc, flexdesc_index) = pair(&bytes, hdr::FLEXDESC);
    let (num_flex_controllers, flex_controller_index) = pair(&bytes, hdr::FLEX_CONTROLLERS);
    let (num_flex_rules, _) = pair(&bytes, hdr::FLEX_RULES);
    let (num_ik_chains, _) = pair(&bytes, hdr::IK_CHAINS);
    let (num_mouths, _) = pair(&bytes, hdr::MOUTHS);
    let (num_pose_params, pose_param_index) = pair(&bytes, hdr::POSE_PARAMS);

    let bone_names = names_with_stride(&bytes, "bone", num_bones, bone_index, BONE_STRIDE)?;
    let texture_names =
        names_with_stride(&bytes, "texture", num_textures, texture_index, TEXTURE_STRIDE)?;
    // $CDMaterials paths: an array of absolute string offsets.
    let cd_start = section_bounds(&bytes, "cdtexture", num_cdtextures, cdtexture_index, 4)?;
    let mut cdtextures = Vec::new();
    for i in 0..num_cdtextures as usize {
        let off = i32_at(&bytes, cd_start + i * 4).unwrap_or(0);
        cdtextures.push(if off > 0 {
            cstr_at(&bytes, usize::try_from(off).unwrap_or(0))
        } else {
            None
        });
    }
    // Bodyparts -> models -> meshes (counts and material refs).
    let bodypart_start =
        section_bounds(&bytes, "bodypart", num_bodyparts, bodypart_index, BODYPART_STRIDE)?;
    let mut bodyparts = Vec::new();
    for i in 0..num_bodyparts as usize {
        let bp = bodypart_start + i * BODYPART_STRIDE;
        let bp_name = rel_name(&bytes, bp, 0);
        let num_models = i32_at(&bytes, bp + 4).unwrap_or(0);
        let model_index = i32_at(&bytes, bp + 12).unwrap_or(0);
        let model_start =
            section_bounds(&bytes, "model", num_models, model_index, MODEL_STRIDE)?;
        let mut models = Vec::new();
        for j in 0..num_models as usize {
            let mo = model_start + j * MODEL_STRIDE;
            let num_meshes = i32_at(&bytes, mo + 72).unwrap_or(0);
            let mesh_index = i32_at(&bytes, mo + 76).unwrap_or(0);
            let num_vertices = i32_at(&bytes, mo + 80).unwrap_or(0);
            let mesh_start =
                section_bounds(&bytes, "mesh", num_meshes, mesh_index, MESH_STRIDE)?;
            let mut meshes = Vec::new();
            for k in 0..num_meshes as usize {
                let me = mesh_start + k * MESH_STRIDE;
                meshes.push(json!({
                    "material": i32_at(&bytes, me).unwrap_or(0),
                    "numvertices": i32_at(&bytes, me + 8).unwrap_or(0),
                }));
            }
            models.push(json!({
                "meshes": meshes,
                "name": fixed_name(&bytes, mo, 64),
                "numvertices": num_vertices,
            }));
        }
        bodyparts.push(json!({"models": models, "name": bp_name}));
    }
    // First sequence / animation records: stable prefix only
    // (record strides are version-variable; see module docs).
    let sequence0 = if num_seq > 0 {
        let start = section_bounds(&bytes, "sequence", 1, seq_index, 8)?;
        json!({
            "activity": i32_at(&bytes, start + 16).unwrap_or(0),
            "activity_name": rel_name(&bytes, start, 8),
            "label": rel_name(&bytes, start, 4),
        })
    } else {
        Value::Null
    };
    let anim0 = if num_anim > 0 {
        let start = section_bounds(&bytes, "animation", 1, anim_index, 20)?;
        json!({
            "fps": f32_at(&bytes, start + 8),
            "name": rel_name(&bytes, start, 4),
            "numframes": i32_at(&bytes, start + 16).unwrap_or(0),
        })
    } else {
        Value::Null
    };
    let flex_names = names_with_stride(
        &bytes,
        "flexdesc",
        num_flexdesc,
        flexdesc_index,
        FLEXDESC_STRIDE,
    )?;
    let flexctl_start = section_bounds(
        &bytes,
        "flexcontroller",
        num_flex_controllers,
        flex_controller_index,
        FLEX_CONTROLLER_STRIDE,
    )?;
    let mut flex_controllers = Vec::new();
    for i in 0..num_flex_controllers as usize {
        let fc = flexctl_start + i * FLEX_CONTROLLER_STRIDE;
        flex_controllers.push(json!({
            "local_to_global": i32_at(&bytes, fc + 8).unwrap_or(0),
            "max": f32_at(&bytes, fc + 16),
            "min": f32_at(&bytes, fc + 12),
            "name": rel_name(&bytes, fc, 4),
            "type": rel_name(&bytes, fc, 0),
        }));
    }
    let pose_start = section_bounds(
        &bytes,
        "poseparameter",
        num_pose_params,
        pose_param_index,
        POSE_PARAM_STRIDE,
    )?;
    let mut pose_params = Vec::new();
    for i in 0..num_pose_params as usize {
        let pp = pose_start + i * POSE_PARAM_STRIDE;
        pose_params.push(json!({
            "end": f32_at(&bytes, pp + 12),
            "name": rel_name(&bytes, pp, 0),
            "start": f32_at(&bytes, pp + 8),
        }));
    }
    // Companion set by filesystem presence beside the model.
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
    let companion = |suffix: &str| dir.join(format!("{stem}{suffix}")).exists();
    let companions = json!({
        "ani": companion(".ani"),
        "phy": companion(".phy"),
        "vtx": companion(".vtx"),
        "vtx_dx80": companion(".dx80.vtx"),
        "vtx_dx90": companion(".dx90.vtx"),
        "vtx_sw": companion(".sw.vtx"),
        "vvd": companion(".vvd"),
    });
    let counts = json!({
        "attachments": num_attachments,
        "bodyparts": num_bodyparts,
        "bone_controllers": num_bone_controllers,
        "bones": num_bones,
        "cdtextures": num_cdtextures,
        "flex_controllers": num_flex_controllers,
        "flex_rules": num_flex_rules,
        "flexdesc": num_flexdesc,
        "hitbox_sets": num_hitbox_sets,
        "ik_chains": num_ik_chains,
        "local_anim": num_anim,
        "local_seq": num_seq,
        "mouths": num_mouths,
        "pose_parameters": num_pose_params,
        "skin_families": num_skin_families,
        "skin_ref": num_skin_ref,
        "textures": num_textures,
    });
    let document = json!({
        "bodyparts": bodyparts,
        "bone_names": bone_names,
        "cdtextures": cdtextures,
        "companions": companions,
        "counts": counts.clone(),
        "first_animation": anim0,
        "first_sequence": sequence0,
        "flex_controllers": flex_controllers,
        "flex_names": flex_names,
        "pose_parameters": pose_params,
        "texture_names": texture_names,
        "vitals": vitals,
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
            "counts": counts,
            "export_digest": digest,
            "format": "Source MDL",
            "name": name,
            "target_sha256": sha256,
            "version": version,
        }),
    ));
    evidence.add_finding(Finding::new(
        "mdl_detail",
        Confidence::Observed,
        json!({
            "bodyparts": bodyparts,
            "bone_names": bone_names,
            "cdtextures": cdtextures,
            "companions": companions,
            "first_animation": document["first_animation"],
            "first_sequence": document["first_sequence"],
            "flex_controllers": flex_controllers,
            "flex_names": flex_names,
            "pose_parameters": pose_params,
            "texture_names": texture_names,
        }),
    ));
    if num_seq > 1 || num_anim > 1 {
        evidence.add_unknown(
            "sequence and animation records beyond the first",
            "record strides are version-variable (176-212 bytes across branches); \
             this census reads the first record's stable prefix and reports the \
             rest by count until the corpus pins per-version strides",
        );
    }
    if num_flex_rules > 0 {
        evidence.add_unknown(
            "flex rule expressions",
            "flex rules are counted, not reconstructed: corrective-flex \
             expressions are a documented loss class of text decompilation",
        );
    }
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

// -------------------------------------------------------------- tests
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_rfc_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"The quick brown fox jumps over the lazy dog"),
            "9e107d9d372bb6826bd81d3542a419d6"
        );
        assert_eq!(
            md5_hex(&vec![b'a'; 1_000_000]),
            "7707d6ae4e027c70eea2a935c2296f21"
        );
    }

    #[test]
    fn crc32_ieee_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    /// A minimal v1 VPK assembled in memory: one entry, no
    /// preload, in-dir.
    fn tiny_v1() -> Vec<u8> {
        let content = b"hello";
        let crc = crc32(content);
        let mut tree = Vec::new();
        tree.extend_from_slice(b"txt\0docs\0greeting\0");
        tree.extend_from_slice(&crc.to_le_bytes());
        tree.extend_from_slice(&0u16.to_le_bytes());
        tree.extend_from_slice(&VPK_IN_DIR.to_le_bytes());
        tree.extend_from_slice(&0u32.to_le_bytes());
        tree.extend_from_slice(&(content.len() as u32).to_le_bytes());
        tree.extend_from_slice(&0xFFFFu16.to_le_bytes());
        tree.extend_from_slice(b"\0\0\0");
        let mut out = Vec::new();
        out.extend_from_slice(&VPK_SIGNATURE.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&(tree.len() as u32).to_le_bytes());
        out.extend_from_slice(&tree);
        out.extend_from_slice(content);
        out
    }

    #[test]
    fn vpk_v1_round_trip() {
        let parsed = parse_vpk(&tiny_v1()).expect("tiny v1 parses");
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.entries.len(), 1);
        let entry = &parsed.entries[0];
        assert_eq!(entry.extension, "txt");
        assert_eq!(entry.path, "docs");
        assert_eq!(entry.name, "greeting");
        assert_eq!(entry.length, 5);
        assert_eq!(entry.archive_index, VPK_IN_DIR);
    }

    #[test]
    fn vpk_bad_signature_refused() {
        let mut bad = tiny_v1();
        bad[0] = 0x00;
        let error = parse_vpk(&bad).err().expect("bad signature refuses");
        assert!(error.message.contains("bad signature"), "{}", error.message);
    }

    #[test]
    fn vpk_truncated_tree_refused() {
        let mut bad = tiny_v1();
        bad.truncate(20);
        let error = parse_vpk(&bad).err().expect("truncated tree refuses");
        assert!(
            error.message.contains("truncated"),
            "{}",
            error.message
        );
    }
}
