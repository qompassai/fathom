//! Source engine formats (Crowbar programme, Phase 1 Lane B):
//! VPK archive census and extraction, MDL model census, and a
//! `decompile_mdl_model` tool that wraps the pinned Crowbar X
//! decompiler behind the server.
//!
//! The readers are clean-room, written from the published
//! format documentation only: the VPK layout from the public
//! VPK format documentation (Valve Developer Community wiki),
//! and the MDL/VVD/VTX layouts from Valve's own public
//! headers — `studio.h` (STUDIO_VERSION 48; `studiohdr_t` is
//! 408 bytes, `mstudiobone_t` 216, `mstudiotexture_t` 64,
//! `mstudioanimdesc_t` 100, `mstudioseqdesc_t` 212,
//! `mstudiobodyparts_t` 16, `mstudiomodel_t` 148,
//! `mstudiomesh_t` 116, `mstudioflexdesc_t` 4,
//! `mstudioflexcontroller_t` 20, `mstudioposeparamdesc_t` 20)
//! and `optimize.h` (OPTIMIZED_MODEL_FILE_VERSION 7) from
//! source-sdk-2013. Crowbar's source was not read; the engine
//! is a pinned external binary driven through its documented
//! command line (`crowbar "input.mdl" "output/"`), and its
//! outputs are censused by this module's own census code
//! before they are deposited — the server never takes the
//! engine's word for what it produced.
//!
//! Divergences from a plain spec reading, stated plainly:
//! (1) MDL versions outside 44–49/54 census vitals only, with
//! the detail refusal named — version 54's deeper record
//! layouts diverge from the 44–49 slice and are not claimed.
//! (2) The VPK v2 "other MD5" section's third slot is checked
//! against the MD5 of the signature section bytes present in
//! the file (zero bytes when the section is empty); the
//! shared fixture set documents the same reading.
//! (3) `mstudioanimdesc_t` is read at the 100-byte stride
//! `studio.h` sums to; the shared fixture builder wrote its
//! single anim record at 108 bytes, which changes no prefix
//! field (name, fps, frames) — the divergence is recorded in
//! the fixture README, not silently absorbed here.
//!
//! The decompile tool is Execute-class and default-deny. The
//! engine path is operator configuration (`source_engine`),
//! never a per-call argument; an unconfigured engine is an
//! unavailable backend, never a faked result. Invocations are
//! bounded by `fathom_core::process` (own process group,
//! capped output, timeout kill).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{
    Confidence, Evidence, Finding, sha256_hex, subject_for_file_with_bound,
};
use fathom_core::limits::{
    GAME_EXTRACT_BYTES_MAX, PAK_TARGET_BYTES_MAX, PROCESS_OUTPUT_BYTES_MAX,
    SOURCE_DECOMPILE_TIMEOUT_SECS, SOURCE_MDL_BYTES_MAX, SOURCE_MDL_RECORDS_MAX,
    SOURCE_OUTPUT_FILES_MAX, SOURCE_VPK_ENTRIES_MAX, SOURCE_VPK_TREE_BYTES_MAX, TARGET_BYTES_MAX,
};
use fathom_core::paths;
use fathom_core::process::{ProcessSpec, run as run_process};
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, FathomError>;

fn mismatch(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

fn operation(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactOperationFailed, message)
}

// ------------------------------------------------------------------
// CRC-32 (IEEE, reflected) — the VPK entry checksum. Table built
// at first use from the polynomial, so there is no table to
// transcribe wrong; the unit tests pin the standard check value.

fn crc32_table() -> [u32; 256] {
    let mut table = [0_u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *slot = c;
    }
    table
}

fn crc32_update(table: &[u32; 256], state: u32, bytes: &[u8]) -> u32 {
    let mut c = state;
    for &b in bytes {
        c = table[((c ^ u32::from(b)) & 0xFF) as usize] ^ (c >> 8);
    }
    c
}

fn crc32(bytes: &[u8]) -> u32 {
    let table = crc32_table();
    crc32_update(&table, 0xFFFF_FFFF, bytes) ^ 0xFFFF_FFFF
}

// ------------------------------------------------------------------
// MD5 (RFC 1321) — the VPK v2 section checksums. Implemented
// from the RFC so the rung carries no new dependency; the unit
// tests pin the RFC's own test suite values.

const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

fn md5_digest(input: &[u8]) -> [u8; 16] {
    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    for chunk in msg.chunks(64) {
        debug_assert_eq!(chunk.len(), 64);
        let mut m = [0_u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            *word = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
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
            let sum = f.wrapping_add(a).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(sum.rotate_left(MD5_S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0_u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

#[cfg(test)]
fn md5_hex(input: &[u8]) -> String {
    md5_digest(input)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// ------------------------------------------------------------------
// Shared byte-reading helpers.

/// Read exactly `len` bytes at `offset` from an open file.
fn read_exact_at(file: &mut File, offset: u64, len: usize) -> Result<Vec<u8>> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|error| mismatch(format!("cannot seek in archive: {error}")))?;
    let mut buf = vec![0_u8; len];
    file.read_exact(&mut buf)
        .map_err(|error| mismatch(format!("cannot read archive bytes: {error}")))?;
    Ok(buf)
}

/// CRC-32 of a byte range of an open file, read in chunks so a
/// large entry never has to be resident whole. `prefix` is
/// folded in first (VPK preload bytes precede the data range).
fn crc32_range(file: &mut File, offset: u64, len: u64, prefix: &[u8]) -> Result<u32> {
    let table = crc32_table();
    let mut state = crc32_update(&table, 0xFFFF_FFFF, prefix);
    file.seek(SeekFrom::Start(offset))
        .map_err(|error| mismatch(format!("cannot seek in archive: {error}")))?;
    let mut remaining = len;
    let mut chunk = [0_u8; 65_536];
    while remaining > 0 {
        let want = remaining.min(chunk.len() as u64) as usize;
        let read = file
            .read(&mut chunk[..want])
            .map_err(|error| mismatch(format!("cannot read archive bytes: {error}")))?;
        if read == 0 {
            return Err(mismatch("archive ends inside an entry's data".into()));
        }
        state = crc32_update(&table, state, &chunk[..read]);
        remaining -= read as u64;
    }
    Ok(state ^ 0xFFFF_FFFF)
}

/// Validate an entry name into a safe relative path: both
/// separators split, absolute forms and `..` segments refuse.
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

/// Write `bytes` to `destination` atomically (temp + rename).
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

// ------------------------------------------------------------------
// VPK archives.

const VPK_SIGNATURE: u32 = 0x55AA_1234;
const VPK_IN_DIR: u16 = 0x7FFF;
/// In-memory cap for verifying one archive-MD5 span.
const ARCHIVE_MD5_VERIFY_BYTES_MAX: u64 = 33_554_432;

#[derive(Debug)]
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

impl VpkEntry {
    fn full_name(&self) -> String {
        if self.path.is_empty() {
            format!("{}.{}", self.name, self.extension)
        } else {
            format!("{}/{}.{}", self.path, self.name, self.extension)
        }
    }
    fn total_bytes(&self) -> u64 {
        u64::from(self.length) + self.preload.len() as u64
    }
}

#[derive(Debug)]
struct VpkArchiveMd5 {
    archive_index: u32,
    count: u32,
    md5: [u8; 16],
    starting_offset: u32,
}

#[derive(Debug)]
struct VpkParsed {
    archive_md5_entries: Vec<VpkArchiveMd5>,
    archive_md5_verified: Vec<(u32, Option<bool>)>,
    data_start: u64,
    entries: Vec<VpkEntry>,
    other_md5_checks: Option<(bool, bool, bool)>,
    tree_bytes: u32,
    v2_sections: Option<(u32, u32, u32, u32)>,
    version: u32,
}

/// Read a NUL-terminated string from the tree cursor.
fn tree_cstr(tree: &[u8], pos: &mut usize) -> Result<String> {
    let start = *pos;
    let mut end = start;
    while end < tree.len() && tree[end] != 0 {
        end += 1;
    }
    if end >= tree.len() {
        return Err(mismatch(
            "vpk tree is truncated: unterminated string".into(),
        ));
    }
    *pos = end + 1;
    Ok(String::from_utf8_lossy(&tree[start..end]).into_owned())
}

fn parse_vpk(path: &Path, file_len: u64) -> Result<VpkParsed> {
    let mut file =
        File::open(path).map_err(|error| mismatch(format!("cannot open vpk archive: {error}")))?;
    if file_len < 12 {
        return Err(mismatch("vpk file is shorter than a v1 header".into()));
    }
    let head = read_exact_at(&mut file, 0, 28.min(file_len as usize))?;
    let u32_at = |buf: &[u8], off: usize| -> u32 {
        u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
    };
    let signature = u32_at(&head, 0);
    if signature != VPK_SIGNATURE {
        return Err(mismatch(format!(
            "vpk bad signature {signature:#010x} (expected {VPK_SIGNATURE:#010x})"
        )));
    }
    let version = u32_at(&head, 4);
    let (header_len, v2_sections) = match version {
        1 => (12_u64, None),
        2 => {
            if file_len < 28 {
                return Err(mismatch("vpk v2 file is shorter than its header".into()));
            }
            (
                28_u64,
                Some((
                    u32_at(&head, 12),
                    u32_at(&head, 16),
                    u32_at(&head, 20),
                    u32_at(&head, 24),
                )),
            )
        }
        other => {
            return Err(FathomError::new(
                ErrorCode::UnsupportedTarget,
                format!("vpk version {other} is not supported (only 1 and 2)"),
            ));
        }
    };
    let tree_bytes = u32_at(&head, 8);
    if u64::from(tree_bytes) > SOURCE_VPK_TREE_BYTES_MAX {
        return Err(mismatch(format!(
            "vpk tree declares {tree_bytes} bytes, beyond the rung cap"
        )));
    }
    let tree_start = header_len;
    let tree_end = tree_start + u64::from(tree_bytes);
    if tree_end > file_len {
        return Err(mismatch(format!(
            "vpk tree is truncated: declares {tree_bytes} bytes, file has {file_len}"
        )));
    }
    let tree = read_exact_at(&mut file, tree_start, tree_bytes as usize)?;
    let mut entries: Vec<VpkEntry> = Vec::new();
    let mut pos = 0_usize;
    'extensions: loop {
        let extension = tree_cstr(&tree, &mut pos)?;
        if extension.is_empty() {
            break 'extensions;
        }
        loop {
            let dir = tree_cstr(&tree, &mut pos)?;
            if dir.is_empty() {
                break;
            }
            loop {
                let name = tree_cstr(&tree, &mut pos)?;
                if name.is_empty() {
                    break;
                }
                if pos + 18 > tree.len() {
                    return Err(mismatch(
                        "vpk tree is truncated: entry record overruns the tree".into(),
                    ));
                }
                let crc = u32_at(&tree, pos);
                let preload_len = usize::from(u16::from_le_bytes([tree[pos + 4], tree[pos + 5]]));
                let archive_index = u16::from_le_bytes([tree[pos + 6], tree[pos + 7]]);
                let offset = u32_at(&tree, pos + 8);
                let length = u32_at(&tree, pos + 12);
                let terminator = u16::from_le_bytes([tree[pos + 16], tree[pos + 17]]);
                pos += 18;
                if terminator != 0xFFFF {
                    return Err(mismatch(format!(
                        "vpk entry {dir}/{name}.{extension} has terminator {terminator:#06x} (expected 0xffff)"
                    )));
                }
                if pos + preload_len > tree.len() {
                    return Err(mismatch(
                        "vpk tree is truncated: preload bytes overrun the tree".into(),
                    ));
                }
                let preload = tree[pos..pos + preload_len].to_vec();
                pos += preload_len;
                entries.push(VpkEntry {
                    archive_index,
                    crc32: crc,
                    extension: extension.clone(),
                    length,
                    name,
                    offset,
                    path: dir.clone(),
                    preload,
                });
                if entries.len() > SOURCE_VPK_ENTRIES_MAX {
                    return Err(mismatch(format!(
                        "vpk entry count exceeds the rung cap of {SOURCE_VPK_ENTRIES_MAX}"
                    )));
                }
            }
        }
    }
    // Version 2 trailing sections: file data, archive MD5
    // section, other MD5 section, signature section.
    let mut archive_md5_entries: Vec<VpkArchiveMd5> = Vec::new();
    let mut archive_md5_verified: Vec<(u32, Option<bool>)> = Vec::new();
    let mut other_md5_checks: Option<(bool, bool, bool)> = None;
    if let Some((data_size, amd5_size, omd5_size, sig_size)) = v2_sections {
        let amd5_start = tree_end + u64::from(data_size);
        let omd5_start = amd5_start + u64::from(amd5_size);
        let sig_start = omd5_start + u64::from(omd5_size);
        if sig_start + u64::from(sig_size) > file_len {
            return Err(mismatch(
                "vpk v2 sections overrun the file (declared sizes exceed its length)".into(),
            ));
        }
        let amd5 = read_exact_at(&mut file, amd5_start, amd5_size as usize)?;
        let mut at = 0_usize;
        while at + 28 <= amd5.len() {
            let mut digest = [0_u8; 16];
            digest.copy_from_slice(&amd5[at + 12..at + 28]);
            archive_md5_entries.push(VpkArchiveMd5 {
                archive_index: u32_at(&amd5, at),
                count: u32_at(&amd5, at + 8),
                md5: digest,
                starting_offset: u32_at(&amd5, at + 4),
            });
            at += 28;
        }
        if omd5_size >= 48 {
            let omd5 = read_exact_at(&mut file, omd5_start, 48)?;
            let signature_bytes = read_exact_at(&mut file, sig_start, sig_size as usize)?;
            other_md5_checks = Some((
                omd5[0..16] == md5_digest(&tree),
                omd5[16..32] == md5_digest(&amd5),
                omd5[32..48] == md5_digest(&signature_bytes),
            ));
        }
        for entry in &archive_md5_entries {
            if entry.archive_index == u32::from(u16::MAX) {
                continue;
            }
            let sibling = sibling_archive_path(path, entry.archive_index as u16);
            let verified =
                if sibling.exists() && u64::from(entry.count) <= ARCHIVE_MD5_VERIFY_BYTES_MAX {
                    let mut sib = File::open(&sibling)
                        .map_err(|error| mismatch(format!("cannot open archive part: {error}")))?;
                    match read_exact_at(
                        &mut sib,
                        u64::from(entry.starting_offset),
                        entry.count as usize,
                    ) {
                        Ok(bytes) => Some(md5_digest(&bytes) == entry.md5),
                        Err(_) => Some(false),
                    }
                } else {
                    None
                };
            archive_md5_verified.push((entry.archive_index, verified));
        }
    }
    Ok(VpkParsed {
        archive_md5_entries,
        archive_md5_verified,
        data_start: tree_end,
        entries,
        other_md5_checks,
        tree_bytes,
        v2_sections,
        version,
    })
}

/// The sibling part file for `archive_index`: the documented
/// `_dir.vpk` -> `_NNN.vpk` naming, with a stem-based fallback.
fn sibling_archive_path(dir_path: &Path, index: u16) -> PathBuf {
    let name = dir_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let sibling = if let Some(prefix) = name.strip_suffix("_dir.vpk") {
        format!("{prefix}_{index:03}.vpk")
    } else {
        let stem = name.strip_suffix(".vpk").unwrap_or(&name);
        format!("{stem}_{index:03}.vpk")
    };
    dir_path.with_file_name(sibling)
}

/// Where one entry's data bytes live, resolved against the
/// directory file and its sibling parts.
enum EntryData {
    /// Byte offset into the given already-open file.
    Range {
        archive_index: u16,
        offset: u64,
    },
    /// The entry lives in this archive part, which is absent.
    MissingArchive(u16),
    OutOfBounds,
}

fn resolve_entry_data(
    data_start: u64,
    entry: &VpkEntry,
    dir_len: u64,
    sibling_lens: &BTreeMap<u16, Option<u64>>,
) -> EntryData {
    let length = u64::from(entry.length);
    if entry.archive_index == VPK_IN_DIR {
        let start = data_start + u64::from(entry.offset);
        if start + length <= dir_len {
            EntryData::Range {
                archive_index: VPK_IN_DIR,
                offset: start,
            }
        } else {
            EntryData::OutOfBounds
        }
    } else {
        match sibling_lens.get(&entry.archive_index) {
            Some(Some(len)) => {
                if u64::from(entry.offset) + length <= *len {
                    EntryData::Range {
                        archive_index: entry.archive_index,
                        offset: u64::from(entry.offset),
                    }
                } else {
                    EntryData::OutOfBounds
                }
            }
            _ => EntryData::MissingArchive(entry.archive_index),
        }
    }
}

fn sibling_lens(dir_path: &Path, parsed: &VpkParsed) -> BTreeMap<u16, Option<u64>> {
    let mut map = BTreeMap::new();
    for entry in &parsed.entries {
        if entry.archive_index != VPK_IN_DIR && !map.contains_key(&entry.archive_index) {
            let sibling = sibling_archive_path(dir_path, entry.archive_index);
            let len = std::fs::metadata(&sibling).ok().map(|m| m.len());
            map.insert(entry.archive_index, len);
        }
    }
    map
}

/// Verify one entry's CRC over preload + data, if its data is
/// reachable. `Ok(None)` = not verifiable (missing archive or
/// out of bounds); the caller reports which.
fn verify_entry_crc(
    dir_path: &Path,
    entry: &VpkEntry,
    resolved: &EntryData,
    open_parts: &mut BTreeMap<u16, File>,
    dir_file: &mut File,
) -> Result<Option<bool>> {
    let EntryData::Range {
        archive_index,
        offset,
    } = resolved
    else {
        return Ok(None);
    };
    let computed = if *archive_index == VPK_IN_DIR {
        crc32_range(dir_file, *offset, u64::from(entry.length), &entry.preload)?
    } else {
        if let std::collections::btree_map::Entry::Vacant(slot) = open_parts.entry(*archive_index) {
            let sibling = sibling_archive_path(dir_path, *archive_index);
            let part = File::open(&sibling)
                .map_err(|error| mismatch(format!("cannot open archive part: {error}")))?;
            slot.insert(part);
        }
        let part = open_parts.get_mut(archive_index).expect("inserted above");
        crc32_range(part, *offset, u64::from(entry.length), &entry.preload)?
    };
    Ok(Some(computed == entry.crc32))
}

fn vpk_entry_row(entry: &VpkEntry, crc_verified: Option<bool>, data_state: &str) -> Value {
    json!({
        "archive_index": entry.archive_index,
        "crc32": format!("{:08x}", entry.crc32),
        "crc_verified": crc_verified,
        "data_state": data_state,
        "extension": entry.extension,
        "length": entry.length,
        "name": entry.full_name(),
        "offset": entry.offset,
        "preload_bytes": entry.preload.len(),
    })
}

pub fn inspect_vpk_archive(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, PAK_TARGET_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let file_len = subject.size_bytes;
    let mut evidence = Evidence::new("inspect_vpk_archive", "source");
    evidence.subject = Some(subject);
    let parsed = parse_vpk(&path, file_len)?;
    let lens = sibling_lens(&path, &parsed);
    let mut dir_file =
        File::open(&path).map_err(|error| mismatch(format!("cannot open vpk archive: {error}")))?;
    let mut open_parts: BTreeMap<u16, File> = BTreeMap::new();
    let mut rows: Vec<Value> = Vec::new();
    let mut unverified: Vec<String> = Vec::new();
    for entry in &parsed.entries {
        let resolved = resolve_entry_data(parsed.data_start, entry, file_len, &lens);
        let state = match &resolved {
            EntryData::Range { .. } => "present",
            EntryData::MissingArchive(_) => "missing_archive",
            EntryData::OutOfBounds => "out_of_bounds",
        };
        let verified = verify_entry_crc(&path, entry, &resolved, &mut open_parts, &mut dir_file)?;
        if verified != Some(true) {
            unverified.push(format!("{} ({state})", entry.full_name()));
        }
        rows.push(vpk_entry_row(entry, verified, state));
    }
    let document = json!({
        "entries": rows,
        "format": "Valve VPK",
        "version": parsed.version,
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "vpk_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    let mut summary = json!({
        "entries": parsed.entries.len(),
        "export_digest": digest,
        "format": "Valve VPK",
        "target_sha256": sha256,
        "tree_bytes": parsed.tree_bytes,
        "version": parsed.version,
    });
    if let Some((data_size, amd5_size, omd5_size, sig_size)) = parsed.v2_sections {
        summary["v2_sections"] = json!({
            "archive_md5_section_bytes": amd5_size,
            "file_data_section_bytes": data_size,
            "other_md5_section_bytes": omd5_size,
            "signature_section_bytes": sig_size,
        });
    }
    if let Some((tree_ok, amd5_ok, sig_ok)) = parsed.other_md5_checks {
        summary["other_md5_checks"] = json!({
            "archive_md5_section_md5": amd5_ok,
            "signature_section_md5": sig_ok,
            "tree_md5": tree_ok,
        });
    }
    if !parsed.archive_md5_entries.is_empty() {
        summary["archive_md5_entries"] = json!(
            parsed
                .archive_md5_entries
                .iter()
                .map(|entry| {
                    let verified = parsed
                        .archive_md5_verified
                        .iter()
                        .find(|(index, _)| *index == entry.archive_index)
                        .map(|(_, v)| *v);
                    json!({
                        "archive_index": entry.archive_index,
                        "count": entry.count,
                        "md5": entry.md5.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                        "starting_offset": entry.starting_offset,
                        "verified": verified,
                    })
                })
                .collect::<Vec<_>>()
        );
    }
    evidence.add_finding(Finding::new("vpk_archive", Confidence::Observed, summary));
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({"entries": rows, "returned": rows.len(), "total": rows.len()}),
    ));
    if !unverified.is_empty() {
        evidence.add_unknown(
            "unverified entries",
            format!(
                "entries whose stored CRC was not verified true: {}",
                unverified.join(", ")
            ),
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

pub fn extract_vpk_archive(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_arg = require_str(args, "output_dir")?;
    let output_dir = paths::validate_output_dir(config, Path::new(output_arg))?;
    let subject = subject_for_file_with_bound(&path, PAK_TARGET_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let file_len = subject.size_bytes;
    let mut evidence = Evidence::new("extract_vpk_archive", "source");
    evidence.subject = Some(subject);
    let parsed = parse_vpk(&path, file_len)?;
    let lens = sibling_lens(&path, &parsed);
    std::fs::create_dir_all(&output_dir)
        .map_err(|error| mismatch(format!("cannot create output directory: {error}")))?;
    let mut dir_file =
        File::open(&path).map_err(|error| mismatch(format!("cannot open vpk archive: {error}")))?;
    let mut open_parts: BTreeMap<u16, File> = BTreeMap::new();
    let mut rows: Vec<Value> = Vec::new();
    let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
    let mut spent: u64 = 0;
    for entry in &parsed.entries {
        let mut row = json!({
            "name": entry.full_name(),
            "original_size": entry.total_bytes(),
        });
        let finish = |rows: &mut Vec<Value>,
                      counts: &mut BTreeMap<&str, u64>,
                      row: &mut Value,
                      status: &'static str| {
            row["status"] = json!(status);
            *counts.entry(status).or_insert(0) += 1;
            rows.push(std::mem::take(row));
        };
        let Some(relative) = safe_entry_relpath(&entry.full_name()) else {
            finish(&mut rows, &mut counts, &mut row, "refused_path");
            continue;
        };
        if spent + entry.total_bytes() > GAME_EXTRACT_BYTES_MAX {
            finish(&mut rows, &mut counts, &mut row, "skipped_budget");
            continue;
        }
        let resolved = resolve_entry_data(parsed.data_start, entry, file_len, &lens);
        let EntryData::Range {
            archive_index,
            offset,
        } = resolved
        else {
            let status = match resolved {
                EntryData::MissingArchive(part) => {
                    row["missing_archive_index"] = json!(part);
                    "missing_archive"
                }
                _ => "out_of_bounds",
            };
            finish(&mut rows, &mut counts, &mut row, status);
            continue;
        };
        if archive_index != VPK_IN_DIR
            && let std::collections::btree_map::Entry::Vacant(slot) =
                open_parts.entry(archive_index)
        {
            let sibling = sibling_archive_path(&path, archive_index);
            match File::open(&sibling) {
                Ok(part) => {
                    slot.insert(part);
                }
                Err(_) => {
                    finish(&mut rows, &mut counts, &mut row, "missing_archive");
                    continue;
                }
            }
        }
        let data = if archive_index == VPK_IN_DIR {
            read_exact_at(&mut dir_file, offset, entry.length as usize)
        } else {
            let part = open_parts.get_mut(&archive_index).expect("opened above");
            read_exact_at(part, offset, entry.length as usize)
        };
        let Ok(data) = data else {
            finish(&mut rows, &mut counts, &mut row, "unreadable");
            continue;
        };
        let mut content = entry.preload.clone();
        content.extend_from_slice(&data);
        if crc32(&content) != entry.crc32 {
            finish(&mut rows, &mut counts, &mut row, "crc_mismatch");
            continue;
        }
        let destination = output_dir.join(&relative);
        match write_atomic(&destination, &content) {
            Ok(()) => {
                spent += entry.total_bytes();
                row["sha256"] = json!(sha256_hex(&content));
                finish(&mut rows, &mut counts, &mut row, "extracted");
            }
            Err(_) => finish(&mut rows, &mut counts, &mut row, "unreadable"),
        }
    }
    let totals: Value = json!(
        counts
            .iter()
            .map(|(k, v)| (k.to_string(), json!(v)))
            .collect::<serde_json::Map<String, Value>>()
    );
    let manifest = json!({
        "entries": rows,
        "format": "Valve VPK",
        "source_sha256": sha256,
        "totals": totals,
    });
    write_atomic(
        &output_dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest)
            .unwrap_or_default()
            .as_bytes(),
    )?;
    evidence.add_finding(Finding::new(
        "vpk_extract",
        Confidence::Observed,
        json!({
            "entries": parsed.entries.len(),
            "format": "Valve VPK",
            "totals": manifest["totals"].clone(),
        }),
    ));
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({
            "entries": manifest["entries"].clone(),
            "returned": parsed.entries.len(),
            "total": parsed.entries.len(),
        }),
    ));
    Ok(evidence.to_value())
}

// ------------------------------------------------------------------
// MDL models. All offsets per studio.h; every table's byte
// range is bounds-checked against the file before it is read,
// and a table that overruns is a named truncation refusal.

const MDL_HEADER_BYTES: usize = 408;
const MDL_BONE_BYTES: usize = 216;
const MDL_TEXTURE_BYTES: usize = 64;
const MDL_ANIMDESC_BYTES: usize = 100;
const MDL_SEQDESC_BYTES: usize = 212;
const MDL_BODYPART_BYTES: usize = 16;
const MDL_MODEL_BYTES: usize = 148;
const MDL_MESH_BYTES: usize = 116;
const MDL_FLEXDESC_BYTES: usize = 4;
const MDL_FLEXCONTROLLER_BYTES: usize = 20;
const MDL_POSEPARAM_BYTES: usize = 20;
const MDL_HITBOXSET_BYTES: usize = 12;
const MDL_HITBOX_BYTES: usize = 68;
const MDL_ATTACHMENT_BYTES: usize = 92;

fn rd_i32(data: &[u8], off: usize, what: &str) -> Result<i32> {
    let bytes = data
        .get(off..off + 4)
        .ok_or_else(|| mismatch(format!("mdl {what} overruns the file")))?;
    Ok(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn rd_f32(data: &[u8], off: usize, what: &str) -> Result<f32> {
    Ok(f32::from_bits(rd_i32(data, off, what)? as u32))
}

fn rd_cstr(data: &[u8], off: usize) -> Option<String> {
    if off >= data.len() {
        return None;
    }
    let slice = &data[off..];
    let end = slice.iter().position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&slice[..end]).into_owned())
}

/// A name field inside a record: an i32 at `record + field`
/// holding an offset relative to the record's own start.
fn rd_record_name(data: &[u8], record: usize, field: usize, what: &str) -> Result<Option<String>> {
    let rel = rd_i32(data, record + field, what)?;
    if rel == 0 {
        return Ok(None);
    }
    let target = (record as i64 + i64::from(rel)) as usize;
    Ok(rd_cstr(data, target))
}

/// Check that `count` records of `size` at `index` fit the
/// file; a nonzero count with a nonpositive index refuses.
fn check_table(
    data: &[u8],
    count: i32,
    index: i32,
    size: usize,
    what: &str,
) -> Result<(usize, usize)> {
    if count < 0 || count as usize > SOURCE_MDL_RECORDS_MAX {
        return Err(mismatch(format!(
            "mdl {what} count {count} is outside the sane range"
        )));
    }
    if count == 0 {
        return Ok((0, 0));
    }
    if index <= 0 {
        return Err(mismatch(format!(
            "mdl {what} declares {count} records but a nonpositive index"
        )));
    }
    let start = index as usize;
    let end = start
        .checked_add(count as usize * size)
        .filter(|end| *end <= data.len())
        .ok_or_else(|| {
            mismatch(format!(
                "mdl {what} table ({count} records at {start}) overruns the file"
            ))
        })?;
    Ok((start, end))
}

/// Resolve a record-relative table index. studio.h defines
/// these indexes relative to the owning record; if the
/// relative range does not fit but the same value read as an
/// absolute file offset fits exactly, accept the absolute
/// reading and report the divergence — a file built that way
/// deviates from the format, and the census says so rather
/// than silently absorbing it.
fn resolve_table(
    data: &[u8],
    count: i32,
    record: usize,
    rel_index: i32,
    size: usize,
    what: &str,
    divergences: &mut Vec<String>,
) -> Result<usize> {
    match check_table(data, count, record as i32 + rel_index, size, what) {
        Ok((start, _)) => Ok(start),
        Err(relative_error) => match check_table(data, count, rel_index, size, what) {
            Ok((start, _)) => {
                divergences.push(format!(
                        "{what}: index read as an absolute file offset ({rel_index});                          studio.h defines it relative to its record"
                    ));
                Ok(start)
            }
            Err(_) => Err(relative_error),
        },
    }
}

#[derive(Debug)]
struct MdlVitals {
    checksum: i32,
    declared_length: i32,
    name: String,
    version: i32,
}

#[derive(Debug)]
struct MdlCensus {
    anims: Vec<(String, f32, i32)>,
    attachments: Vec<(Option<String>, i32)>,
    bodyparts: Vec<Value>,
    bones: Vec<(Option<String>, i32)>,
    bone_controllers: i32,
    cdtextures: Vec<Option<String>>,
    companions_missing: Vec<String>,
    companions_present: Vec<String>,
    detail_refused: Option<i32>,
    divergences: Vec<String>,
    flex_controllers: Vec<(Option<String>, Option<String>, f32, f32)>,
    flex_rules: i32,
    flexdescs: Vec<Option<String>>,
    hitbox_sets: Vec<(Option<String>, i32)>,
    include_models: i32,
    mass: f32,
    pose_parameters: Vec<(Option<String>, f32, f32)>,
    sequences: Vec<Value>,
    skin_families: i32,
    skin_refs: i32,
    surface_prop: Option<String>,
    textures: Vec<Option<String>>,
    vitals: MdlVitals,
}

fn mdl_vitals(data: &[u8]) -> Result<MdlVitals> {
    if data.len() < 4 || &data[0..4] != b"IDST" {
        return Err(mismatch("mdl bad magic: missing IDST".into()));
    }
    if data.len() < 80 {
        return Err(mismatch(
            "mdl is truncated: shorter than the fixed header prefix".into(),
        ));
    }
    let version = rd_i32(data, 4, "header")?;
    let checksum = rd_i32(data, 8, "header")?;
    let name = {
        let raw = &data[12..76];
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        String::from_utf8_lossy(&raw[..end]).into_owned()
    };
    let declared_length = rd_i32(data, 76, "header")?;
    if declared_length > data.len() as i32 {
        return Err(mismatch(format!(
            "mdl is truncated: declared length {declared_length} exceeds the file's {} bytes",
            data.len()
        )));
    }
    Ok(MdlVitals {
        checksum,
        declared_length,
        name,
        version,
    })
}

/// Companion files a complete model set carries beside the
/// `.mdl`: (suffix applied to the file stem, label).
const MDL_COMPANIONS: &[(&str, &str)] = &[
    (".vvd", "vvd"),
    (".dx90.vtx", "dx90_vtx"),
    (".dx80.vtx", "dx80_vtx"),
    (".sw.vtx", "sw_vtx"),
    (".phy", "phy"),
    (".ani", "ani"),
];

fn companion_paths(mdl_path: &Path) -> Vec<(String, PathBuf)> {
    let stem = mdl_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    MDL_COMPANIONS
        .iter()
        .map(|(suffix, label)| {
            (
                label.to_string(),
                mdl_path.with_file_name(format!("{stem}{suffix}")),
            )
        })
        .collect()
}

fn parse_mdl(data: &[u8], mdl_path: &Path) -> Result<MdlCensus> {
    let vitals = mdl_vitals(data)?;
    let version = vitals.version;
    let (present, missing): (Vec<String>, Vec<String>) = {
        let mut present = Vec::new();
        let mut missing = Vec::new();
        for (label, candidate) in companion_paths(mdl_path) {
            if candidate.exists() {
                present.push(label);
            } else {
                missing.push(label);
            }
        }
        (present, missing)
    };
    let mut census = MdlCensus {
        anims: Vec::new(),
        attachments: Vec::new(),
        bodyparts: Vec::new(),
        bones: Vec::new(),
        bone_controllers: 0,
        cdtextures: Vec::new(),
        companions_missing: missing,
        companions_present: present,
        detail_refused: None,
        divergences: Vec::new(),
        flex_controllers: Vec::new(),
        flex_rules: 0,
        flexdescs: Vec::new(),
        hitbox_sets: Vec::new(),
        include_models: 0,
        mass: 0.0,
        pose_parameters: Vec::new(),
        sequences: Vec::new(),
        skin_families: 0,
        skin_refs: 0,
        surface_prop: None,
        textures: Vec::new(),
        vitals,
    };
    if !(44..=49).contains(&version) && version != 54 {
        census.detail_refused = Some(version);
        return Ok(census);
    }
    if data.len() < MDL_HEADER_BYTES {
        return Err(mismatch(
            "mdl is truncated: shorter than the 408-byte studiohdr_t".into(),
        ));
    }
    let pair = |count_off: usize, index_off: usize| -> Result<(i32, i32)> {
        Ok((
            rd_i32(data, count_off, "header")?,
            rd_i32(data, index_off, "header")?,
        ))
    };
    census.mass = rd_f32(data, 328, "header")?;
    let surface_off = rd_i32(data, 308, "header")?;
    if surface_off > 0 {
        census.surface_prop = rd_cstr(data, surface_off as usize);
    }
    // Bones.
    let (n, idx) = pair(156, 160)?;
    let (start, _) = check_table(data, n, idx, MDL_BONE_BYTES, "bones")?;
    for i in 0..n.max(0) as usize {
        let record = start + i * MDL_BONE_BYTES;
        let name = rd_record_name(data, record, 0, "bone")?;
        let parent = rd_i32(data, record + 4, "bone")?;
        census.bones.push((name, parent));
    }
    let (nbc, _) = pair(164, 168)?;
    census.bone_controllers = nbc;
    // Hitbox sets (names + box counts; box detail not claimed).
    let (n, idx) = pair(172, 176)?;
    let (start, _) = check_table(data, n, idx, MDL_HITBOXSET_BYTES, "hitbox sets")?;
    for i in 0..n.max(0) as usize {
        let record = start + i * MDL_HITBOXSET_BYTES;
        let name = rd_record_name(data, record, 0, "hitbox set")?;
        let boxes = rd_i32(data, record + 4, "hitbox set")?;
        let box_index = rd_i32(data, record + 8, "hitbox set")?;
        if boxes > 0 {
            check_table(
                data,
                boxes,
                record as i32 + box_index,
                MDL_HITBOX_BYTES,
                "hitboxes",
            )?;
        }
        census.hitbox_sets.push((name, boxes));
    }
    // Textures and CD texture paths.
    let (n, idx) = pair(204, 208)?;
    let (start, _) = check_table(data, n, idx, MDL_TEXTURE_BYTES, "textures")?;
    for i in 0..n.max(0) as usize {
        let record = start + i * MDL_TEXTURE_BYTES;
        census
            .textures
            .push(rd_record_name(data, record, 0, "texture")?);
    }
    let (n, idx) = pair(212, 216)?;
    let (start, _) = check_table(data, n, idx, 4, "cdtextures")?;
    for i in 0..n.max(0) as usize {
        let off = rd_i32(data, start + i * 4, "cdtexture")?;
        census.cdtextures.push(if off > 0 {
            rd_cstr(data, off as usize)
        } else {
            None
        });
    }
    let (skin_refs, skin_families) = (rd_i32(data, 220, "header")?, rd_i32(data, 224, "header")?);
    census.skin_refs = skin_refs;
    census.skin_families = skin_families;
    // Bodyparts -> models -> meshes.
    let (n, idx) = pair(232, 236)?;
    let (start, _) = check_table(data, n, idx, MDL_BODYPART_BYTES, "bodyparts")?;
    for i in 0..n.max(0) as usize {
        let record = start + i * MDL_BODYPART_BYTES;
        let name = rd_record_name(data, record, 0, "bodypart")?;
        let num_models = rd_i32(data, record + 4, "bodypart")?;
        let model_index = rd_i32(data, record + 12, "bodypart")?;
        let mut models = Vec::new();
        if num_models > 0 {
            let mstart = resolve_table(
                data,
                num_models,
                record,
                model_index,
                MDL_MODEL_BYTES,
                "models",
                &mut census.divergences,
            )?;
            for j in 0..num_models.max(0) as usize {
                let model = mstart + j * MDL_MODEL_BYTES;
                let model_name = {
                    let raw = &data[model..model + 64];
                    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                    String::from_utf8_lossy(&raw[..end]).into_owned()
                };
                let num_meshes = rd_i32(data, model + 72, "model")?;
                let mesh_index = rd_i32(data, model + 76, "model")?;
                let num_vertices = rd_i32(data, model + 80, "model")?;
                let mut meshes = Vec::new();
                if num_meshes > 0 {
                    let sstart = resolve_table(
                        data,
                        num_meshes,
                        model,
                        mesh_index,
                        MDL_MESH_BYTES,
                        "meshes",
                        &mut census.divergences,
                    )?;
                    for k in 0..num_meshes.max(0) as usize {
                        let mesh = sstart + k * MDL_MESH_BYTES;
                        meshes.push(json!({
                            "material": rd_i32(data, mesh, "mesh")?,
                            "numflexes": rd_i32(data, mesh + 16, "mesh")?,
                            "numvertices": rd_i32(data, mesh + 8, "mesh")?,
                        }));
                    }
                }
                models.push(json!({
                    "meshes": meshes,
                    "name": model_name,
                    "nummeshes": num_meshes,
                    "numvertices": num_vertices,
                }));
            }
        }
        census.bodyparts.push(json!({
            "models": models,
            "name": name,
            "nummodels": num_models,
        }));
    }
    // Attachments.
    let (n, idx) = pair(240, 244)?;
    let (start, _) = check_table(data, n, idx, MDL_ATTACHMENT_BYTES, "attachments")?;
    for i in 0..n.max(0) as usize {
        let record = start + i * MDL_ATTACHMENT_BYTES;
        let name = rd_record_name(data, record, 0, "attachment")?;
        let bone = rd_i32(data, record + 8, "attachment")?;
        census.attachments.push((name, bone));
    }
    // Flex descriptions, controllers, rules.
    let (n, idx) = pair(260, 264)?;
    let (start, _) = check_table(data, n, idx, MDL_FLEXDESC_BYTES, "flex descriptions")?;
    for i in 0..n.max(0) as usize {
        let record = start + i * MDL_FLEXDESC_BYTES;
        census
            .flexdescs
            .push(rd_record_name(data, record, 0, "flex description")?);
    }
    let (n, idx) = pair(268, 272)?;
    let (start, _) = check_table(data, n, idx, MDL_FLEXCONTROLLER_BYTES, "flex controllers")?;
    for i in 0..n.max(0) as usize {
        let record = start + i * MDL_FLEXCONTROLLER_BYTES;
        census.flex_controllers.push((
            rd_record_name(data, record, 4, "flex controller")?,
            rd_record_name(data, record, 0, "flex controller")?,
            rd_f32(data, record + 12, "flex controller")?,
            rd_f32(data, record + 16, "flex controller")?,
        ));
    }
    let (nfr, _) = pair(276, 280)?;
    census.flex_rules = nfr;
    let (nim, _) = pair(336, 340)?;
    census.include_models = nim;
    // Pose parameters.
    let (n, idx) = pair(300, 304)?;
    let (start, _) = check_table(data, n, idx, MDL_POSEPARAM_BYTES, "pose parameters")?;
    for i in 0..n.max(0) as usize {
        let record = start + i * MDL_POSEPARAM_BYTES;
        census.pose_parameters.push((
            rd_record_name(data, record, 0, "pose parameter")?,
            rd_f32(data, record + 8, "pose parameter")?,
            rd_f32(data, record + 12, "pose parameter")?,
        ));
    }
    // Animations (name, fps, frames).
    let (n, idx) = pair(180, 184)?;
    let (start, _) = check_table(data, n, idx, MDL_ANIMDESC_BYTES, "animations")?;
    for i in 0..n.max(0) as usize {
        let record = start + i * MDL_ANIMDESC_BYTES;
        let name = rd_record_name(data, record, 4, "animation")?.unwrap_or_default();
        let fps = rd_f32(data, record + 8, "animation")?;
        let frames = rd_i32(data, record + 16, "animation")?;
        census.anims.push((name, fps, frames));
    }
    // Sequences: label, activity, blends, and a duration from
    // the first blend's animation where it resolves.
    let (n, idx) = pair(188, 192)?;
    let (start, _) = check_table(data, n, idx, MDL_SEQDESC_BYTES, "sequences")?;
    for i in 0..n.max(0) as usize {
        let record = start + i * MDL_SEQDESC_BYTES;
        let label = rd_record_name(data, record, 4, "sequence")?;
        let activity_name = rd_record_name(data, record, 8, "sequence")?;
        let activity = rd_i32(data, record + 16, "sequence")?;
        let numblends = rd_i32(data, record + 56, "sequence")?;
        let animindexindex = rd_i32(data, record + 60, "sequence")?;
        let group = (
            rd_i32(data, record + 68, "sequence")?,
            rd_i32(data, record + 72, "sequence")?,
        );
        let mut duration: Option<f32> = None;
        if numblends > 0 && animindexindex > 0 {
            let blend_at = record as i64 + i64::from(animindexindex);
            if blend_at >= 0 && (blend_at as usize) + 2 <= data.len() {
                let bytes = &data[blend_at as usize..blend_at as usize + 2];
                let anim_i = i16::from_le_bytes([bytes[0], bytes[1]]);
                if let Some((_, fps, frames)) = census.anims.get(anim_i as usize)
                    && *fps > 0.0
                {
                    duration = Some(*frames as f32 / *fps);
                }
            }
        }
        census.sequences.push(json!({
            "activity": activity,
            "activity_name": activity_name,
            "duration_seconds": duration,
            "groupsize": [group.0, group.1],
            "label": label,
            "numblends": numblends,
        }));
    }
    Ok(census)
}

fn mdl_census_document(census: &MdlCensus) -> Value {
    json!({
        "animations": census.anims.iter().map(|(name, fps, frames)| json!({
            "fps": fps, "name": name, "numframes": frames,
        })).collect::<Vec<_>>(),
        "attachments": census.attachments.iter().map(|(name, bone)| json!({
            "bone": bone, "name": name,
        })).collect::<Vec<_>>(),
        "bodyparts": census.bodyparts,
        "bones": census.bones.iter().map(|(name, parent)| json!({
            "name": name, "parent": parent,
        })).collect::<Vec<_>>(),
        "bone_controllers": census.bone_controllers,
        "cdtextures": census.cdtextures,
        "checksum": format!("{:08x}", census.vitals.checksum as u32),
        "companions_missing": census.companions_missing,
        "companions_present": census.companions_present,
        "declared_length": census.vitals.declared_length,
        "detail_refused": census.detail_refused,
        "divergences": census.divergences,
        "flex_controllers": census.flex_controllers.iter().map(|(name, kind, min, max)| json!({
            "max": max, "min": min, "name": name, "type": kind,
        })).collect::<Vec<_>>(),
        "flex_rules": census.flex_rules,
        "flexdescs": census.flexdescs,
        "hitbox_sets": census.hitbox_sets.iter().map(|(name, boxes)| json!({
            "hitboxes": boxes, "name": name,
        })).collect::<Vec<_>>(),
        "include_models": census.include_models,
        "mass": census.mass,
        "name": census.vitals.name,
        "pose_parameters": census.pose_parameters.iter().map(|(name, start, end)| json!({
            "end": end, "name": name, "start": start,
        })).collect::<Vec<_>>(),
        "sequences": census.sequences,
        "skin_families": census.skin_families,
        "skin_refs": census.skin_refs,
        "surface_prop": census.surface_prop,
        "textures": census.textures,
        "version": census.vitals.version,
    })
}

pub fn inspect_mdl_model(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, SOURCE_MDL_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let mut evidence = Evidence::new("inspect_mdl_model", "source");
    evidence.subject = Some(subject);
    let data =
        std::fs::read(&path).map_err(|error| mismatch(format!("cannot read mdl file: {error}")))?;
    let census = parse_mdl(&data, &path)?;
    let document = mdl_census_document(&census);
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "mdl_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.add_finding(Finding::new(
        "mdl_model",
        Confidence::Observed,
        json!({
            "animations": census.anims.len(),
            "bodyparts": census.bodyparts.len(),
            "bones": census.bones.len(),
            "checksum": format!("{:08x}", census.vitals.checksum as u32),
            "companions_missing": census.companions_missing,
            "companions_present": census.companions_present,
            "detail_refused": census.detail_refused,
            "export_digest": digest,
            "flex_controllers": census.flex_controllers.len(),
            "flexdescs": census.flexdescs.len(),
            "format": "Valve MDL (studio)",
            "name": census.vitals.name,
            "sequences": census.sequences.len(),
            "target_sha256": sha256,
            "textures": census.textures.len(),
            "version": census.vitals.version,
        }),
    ));
    evidence.add_finding(Finding::new(
        "census",
        Confidence::Observed,
        json!({"census": document}),
    ));
    if !census.divergences.is_empty() {
        evidence.add_unknown("construction divergences", census.divergences.join("; "));
    }
    if let Some(version) = census.detail_refused {
        evidence.add_unknown(
            "detail refused",
            format!(
                "mdl version {version} is outside the 44-49/54 census slice; vitals only, no table detail claimed"
            ),
        );
    }
    if census.companions_missing.iter().any(|c| c == "ani") {
        evidence.add_unknown(
            "companion set",
            "the .ani companion is absent; a model set without it is incomplete for animation use"
                .to_string(),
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

// ------------------------------------------------------------------
// Decompile: the Crowbar X wrap. The engine is a pinned
// external binary (operator-configured path, hashed into the
// evidence on every run); its outputs are censused by this
// module's own code and cross-checked against the MDL census
// before anything is deposited.

struct OutputFile {
    bytes: u64,
    kind: String,
    rel: PathBuf,
    sha256: String,
}

fn census_output_tree(root: &Path) -> Result<Vec<OutputFile>> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .map_err(|error| operation(format!("cannot list engine output: {error}")))?;
        for entry in entries {
            let entry =
                entry.map_err(|error| operation(format!("cannot read engine output: {error}")))?;
            let path = entry.path();
            let kind = entry
                .file_type()
                .map_err(|error| operation(format!("cannot stat engine output: {error}")))?;
            if kind.is_dir() {
                stack.push(path);
            } else if kind.is_file() {
                let bytes = std::fs::read(&path).map_err(|error| {
                    operation(format!("cannot read engine output file: {error}"))
                })?;
                let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
                let extension = path
                    .extension()
                    .map(|e| e.to_string_lossy().to_ascii_lowercase())
                    .unwrap_or_default();
                files.push(OutputFile {
                    bytes: bytes.len() as u64,
                    kind: extension,
                    rel,
                    sha256: sha256_hex(&bytes),
                });
                if files.len() > SOURCE_OUTPUT_FILES_MAX {
                    return Err(operation(format!(
                        "engine produced more than {SOURCE_OUTPUT_FILES_MAX} files; refusing the set"
                    )));
                }
            }
        }
    }
    files.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok(files)
}

struct QcInfo {
    body_count: usize,
    modelname: Option<String>,
    sequence_count: usize,
}

fn parse_qc(text: &str) -> QcInfo {
    let mut info = QcInfo {
        body_count: 0,
        modelname: None,
        sequence_count: 0,
    };
    for line in text.lines() {
        let line = line.trim();
        let token = line.split_whitespace().next().unwrap_or("");
        match token {
            "$modelname" => {
                if let (Some(start), Some(end)) = (line.find('"'), line.rfind('"'))
                    && end > start
                {
                    info.modelname = Some(line[start + 1..end].to_string());
                }
            }
            "$sequence" => info.sequence_count += 1,
            "$body" | "$bodygroup" => info.body_count += 1,
            _ => {}
        }
    }
    info
}

/// Bone count from an SMD `nodes` section, if present.
fn smd_node_count(text: &str) -> Option<usize> {
    let mut in_nodes = false;
    let mut count = 0_usize;
    for line in text.lines() {
        let line = line.trim();
        if !in_nodes {
            if line == "nodes" {
                in_nodes = true;
            }
            continue;
        }
        if line == "end" {
            return Some(count);
        }
        if !line.is_empty() {
            count += 1;
        }
    }
    None
}

pub fn decompile_mdl_model(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_arg = require_str(args, "output_dir")?;
    let output_dir = paths::validate_output_dir(config, Path::new(output_arg))?;
    let extension = path
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if extension != "mdl" {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            format!("mdl decompile supports .mdl targets; got .{extension}"),
        ));
    }
    let subject = subject_for_file_with_bound(&path, SOURCE_MDL_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let mut evidence = Evidence::new("decompile_mdl_model", "source");
    evidence.subject = Some(subject);
    let data =
        std::fs::read(&path).map_err(|error| mismatch(format!("cannot read mdl file: {error}")))?;
    let census = parse_mdl(&data, &path)?;
    if let Some(version) = census.detail_refused {
        return Err(mismatch(format!(
            "mdl version {version} is outside the supported census slice; decompile requires a full census first"
        )));
    }
    let missing_required: Vec<&str> = ["vvd", "dx90_vtx"]
        .iter()
        .filter(|label| census.companions_missing.iter().any(|m| m == *label))
        .copied()
        .collect();
    if !missing_required.is_empty() {
        return Err(mismatch(format!(
            "incomplete model set: missing companion(s) {}; the engine is not run on an incomplete set",
            missing_required.join(", ")
        )));
    }
    let engine = config.source_engine.clone().ok_or_else(|| {
        FathomError::new(
            ErrorCode::ConfigurationInvalid,
            "source_engine is not configured; the Crowbar X decompile backend is unavailable",
        )
    })?;
    let engine_subject = subject_for_file_with_bound(&engine, TARGET_BYTES_MAX)?;
    let engine_sha256 = engine_subject.sha256.clone();
    std::fs::create_dir_all(&output_dir)
        .map_err(|error| operation(format!("cannot create output directory: {error}")))?;
    let staging = output_dir.join(format!(".crowbar-staging-{}", std::process::id()));
    if staging.exists() {
        std::fs::remove_dir_all(&staging)
            .map_err(|error| operation(format!("cannot clear staging directory: {error}")))?;
    }
    std::fs::create_dir_all(&staging)
        .map_err(|error| operation(format!("cannot create staging directory: {error}")))?;
    let mut staging_arg = staging.display().to_string();
    staging_arg.push('/');
    let spec = ProcessSpec {
        args: vec![path.display().to_string(), staging_arg],
        cwd: Some(staging.clone()),
        env: vec![("DOTNET_ROLL_FORWARD".to_string(), "LatestMajor".to_string())],
        output_cap: PROCESS_OUTPUT_BYTES_MAX,
        program: engine.display().to_string(),
        timeout: Duration::from_secs(SOURCE_DECOMPILE_TIMEOUT_SECS),
    };
    let outcome = run_process(&spec);
    let outputs = census_output_tree(&staging)?;
    // Cross-checks: the server censuses what the engine made
    // and compares it against its own MDL census.
    let mut qc_info: Option<QcInfo> = None;
    let mut smd_bone_counts: Vec<usize> = Vec::new();
    let mut smd_files = 0_usize;
    for file in &outputs {
        let full = staging.join(&file.rel);
        if file.kind == "qc"
            && qc_info.is_none()
            && let Ok(text) = std::fs::read_to_string(&full)
        {
            qc_info = Some(parse_qc(&text));
        }
        if file.kind == "smd" {
            smd_files += 1;
            if let Ok(text) = std::fs::read_to_string(&full)
                && let Some(count) = smd_node_count(&text)
            {
                smd_bone_counts.push(count);
            }
        }
    }
    let (status, exit_code, timed_out, duration_ms, stderr_tail) = match &outcome {
        Ok(out) => {
            let tail = {
                let text = String::from_utf8_lossy(&out.stderr);
                let chars: Vec<char> = text.chars().collect();
                let start = chars.len().saturating_sub(512);
                chars[start..].iter().collect::<String>()
            };
            let status = if out.timed_out {
                "engine_timeout"
            } else if out.exit_code == Some(0) && !outputs.is_empty() {
                "decompiled"
            } else {
                "engine_failed"
            };
            (status, out.exit_code, out.timed_out, out.duration_ms, tail)
        }
        Err(error) => ("engine_unavailable", None, false, 0, error.message.clone()),
    };
    let bones_agree =
        (!smd_bone_counts.is_empty()).then(|| smd_bone_counts.contains(&census.bones.len()));
    let sequences_agree = qc_info
        .as_ref()
        .map(|qc| qc.sequence_count == census.sequences.len());
    let modelname_agree = qc_info
        .as_ref()
        .and_then(|qc| qc.modelname.as_ref().map(|m| m == &census.vitals.name));
    // Deposit: verified outputs land in the output directory;
    // a failed or timed-out run's outputs are kept apart under
    // an engine-failure directory, never mixed into the set.
    let deposit_root = if status == "decompiled" {
        output_dir.clone()
    } else {
        output_dir.join(format!("engine-failure-{}", std::process::id()))
    };
    let mut rows: Vec<Value> = Vec::new();
    for file in &outputs {
        let from = staging.join(&file.rel);
        let to = deposit_root.join(&file.rel);
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| operation(format!("cannot create output directory: {error}")))?;
        }
        std::fs::rename(&from, &to)
            .or_else(|_| {
                std::fs::copy(&from, &to)
                    .map(|_| std::fs::remove_file(&from))
                    .map(|_| ())
            })
            .map_err(|error| operation(format!("cannot deposit engine output: {error}")))?;
        rows.push(json!({
            "bytes": file.bytes,
            "kind": file.kind,
            "name": file.rel.display().to_string(),
            "sha256": file.sha256,
            "status": if status == "decompiled" { "decompiled" } else { "engine_output" },
        }));
    }
    let _ = std::fs::remove_dir_all(&staging);
    let manifest = json!({
        "agreement": {
            "bones": bones_agree,
            "modelname": modelname_agree,
            "sequences": sequences_agree,
        },
        "engine_sha256": engine_sha256,
        "format": "fathom-source-decompile/1",
        "model": {
            "name": census.vitals.name,
            "sha256": sha256,
            "version": census.vitals.version,
        },
        "outputs": rows,
        "qc": qc_info.as_ref().map(|qc| json!({
            "body_declarations": qc.body_count,
            "modelname": qc.modelname,
            "sequence_declarations": qc.sequence_count,
        })),
        "smd_bone_counts": smd_bone_counts,
        "smd_files": smd_files,
        "status": status,
    });
    write_atomic(
        &output_dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest)
            .unwrap_or_default()
            .as_bytes(),
    )?;
    evidence.add_finding(Finding::new(
        "mdl_decompile",
        Confidence::Observed,
        json!({
            "agreement": manifest["agreement"].clone(),
            "duration_ms": duration_ms,
            "engine": engine.display().to_string(),
            "engine_sha256": engine_sha256,
            "exit_code": exit_code,
            "format": "Valve MDL (studio)",
            "model_name": census.vitals.name,
            "outputs": rows.len(),
            "smd_files": smd_files,
            "status": status,
            "stderr_tail": stderr_tail,
            "timed_out": timed_out,
        }),
    ));
    evidence.add_finding(Finding::new(
        "outputs",
        Confidence::Observed,
        json!({"outputs": rows, "returned": rows.len(), "total": rows.len()}),
    ));
    if status != "decompiled" {
        evidence.add_unknown(
            "engine outcome",
            format!(
                "the engine run ended as {status}; its outputs are deposited under {} for inspection, not admitted as a decompile",
                deposit_root.display()
            ),
        );
    }
    if bones_agree == Some(false) || sequences_agree == Some(false) {
        evidence.add_unknown(
            "census disagreement",
            "the engine's output census disagrees with the server's MDL census (see agreement fields); both accountings stand for comparison".to_string(),
        );
    }
    Ok(evidence.to_value())
}

// ------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_the_standard_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn md5_matches_the_rfc1321_test_suite() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            md5_hex(b"abcdefghijklmnopqrstuvwxyz"),
            "c3fcd3d76192e4007dfb496cca67e13b"
        );
    }

    fn temp_file(name: &str, bytes: &[u8]) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("fathom-source-test-{}-{name}", std::process::id()));
        std::fs::write(&path, bytes).expect("write temp fixture");
        path
    }

    fn minimal_vpk(content: &[u8], crc_override: Option<u32>) -> Vec<u8> {
        let crc = crc_override.unwrap_or_else(|| crc32(content));
        let mut tree = Vec::new();
        tree.extend_from_slice(b"txt\x00docs\x00hello\x00");
        tree.extend_from_slice(&crc.to_le_bytes());
        tree.extend_from_slice(&0_u16.to_le_bytes()); // preload len
        tree.extend_from_slice(&VPK_IN_DIR.to_le_bytes());
        tree.extend_from_slice(&0_u32.to_le_bytes()); // offset
        tree.extend_from_slice(&(content.len() as u32).to_le_bytes());
        tree.extend_from_slice(&0xFFFF_u16.to_le_bytes());
        tree.extend_from_slice(b"\x00\x00\x00");
        let mut file = Vec::new();
        file.extend_from_slice(&VPK_SIGNATURE.to_le_bytes());
        file.extend_from_slice(&1_u32.to_le_bytes());
        file.extend_from_slice(&(tree.len() as u32).to_le_bytes());
        file.extend_from_slice(&tree);
        file.extend_from_slice(content);
        file
    }

    #[test]
    fn vpk_v1_parses_and_crc_verifies() {
        let bytes = minimal_vpk(b"hello world", None);
        let path = temp_file("ok.vpk", &bytes);
        let parsed = parse_vpk(&path, bytes.len() as u64).expect("parse");
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.entries.len(), 1);
        let entry = &parsed.entries[0];
        assert_eq!(entry.full_name(), "docs/hello.txt");
        assert_eq!(entry.length, 11);
        let mut file = File::open(&path).expect("open");
        let resolved = resolve_entry_data(
            parsed.data_start,
            entry,
            bytes.len() as u64,
            &BTreeMap::new(),
        );
        let mut parts = BTreeMap::new();
        let verified =
            verify_entry_crc(&path, entry, &resolved, &mut parts, &mut file).expect("verify");
        assert_eq!(verified, Some(true));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn vpk_bad_signature_and_truncated_tree_refuse() {
        let mut bytes = minimal_vpk(b"hello world", None);
        bytes[0..4].copy_from_slice(&0xDEAD_BEEF_u32.to_le_bytes());
        let path = temp_file("bad.vpk", &bytes);
        let error = parse_vpk(&path, bytes.len() as u64).expect_err("must refuse");
        assert!(error.message.contains("bad signature"), "{}", error.message);
        let mut bytes = minimal_vpk(b"hello world", None);
        bytes[8..12].copy_from_slice(&99_999_u32.to_le_bytes());
        let path = temp_file("trunc.vpk", &bytes);
        let error = parse_vpk(&path, bytes.len() as u64).expect_err("must refuse");
        assert!(error.message.contains("truncated"), "{}", error.message);
        let _ = std::fs::remove_file(&path);
    }

    fn minimal_mdl(version: i32) -> Vec<u8> {
        // Header (408) + one bone record at 408.
        let mut data = vec![0_u8; 408 + 216];
        data[0..4].copy_from_slice(b"IDST");
        data[4..8].copy_from_slice(&version.to_le_bytes());
        data[8..12].copy_from_slice(&0x1234_i32.to_le_bytes());
        data[12..19].copy_from_slice(b"unitmdl");
        data[76..80].copy_from_slice(&(408_i32 + 216).to_le_bytes());
        data[156..160].copy_from_slice(&1_i32.to_le_bytes());
        data[160..164].copy_from_slice(&408_i32.to_le_bytes());
        // Bone name "root" stored right after the bone record.
        let name_at = 408 + 216;
        data.extend_from_slice(b"root\x00");
        data[80..84].copy_from_slice(&0_i32.to_le_bytes());
        let rel: i32 = name_at - 408;
        data[408..412].copy_from_slice(&rel.to_le_bytes());
        data[412..416].copy_from_slice(&(-1_i32).to_le_bytes());
        data
    }

    #[test]
    fn mdl_minimal_census_reads_bone() {
        let data = minimal_mdl(48);
        let path = std::env::temp_dir().join("fathom-source-test-nonexistent.mdl");
        let census = parse_mdl(&data, &path).expect("census");
        assert_eq!(census.vitals.name, "unitmdl");
        assert_eq!(census.bones.len(), 1);
        assert_eq!(census.bones[0].0.as_deref(), Some("root"));
        assert_eq!(census.bones[0].1, -1);
        assert!(census.companions_missing.iter().any(|c| c == "vvd"));
    }

    #[test]
    fn mdl_refusals_are_named() {
        let path = std::env::temp_dir().join("fathom-source-test-nonexistent.mdl");
        let error = parse_mdl(b"NOPE........", &path).expect_err("bad magic");
        assert!(error.message.contains("bad magic"), "{}", error.message);
        let census = parse_mdl(&minimal_mdl(52), &path).expect("vitals only");
        assert_eq!(census.detail_refused, Some(52));
        let mut truncated = minimal_mdl(48);
        truncated.truncate(300);
        let error = parse_mdl(&truncated, &path).expect_err("truncated");
        assert!(error.message.contains("truncated"), "{}", error.message);
    }
}
