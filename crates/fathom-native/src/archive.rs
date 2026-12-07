//! Archive container reader: ZIP census + extraction, and
//! by-name refusal of the containers fathom cannot read
//! (TOOLING-GAP-MSD-1, microSD corpus lane, 2026-12-06).
//!
//! ZIP is read directly from the format: the end-of-central-
//! directory record (with the ZIP64 locator/record when the
//! classic fields carry sentinels), the central directory
//! (per entry: name, method, CRC-32, stored/declared sizes,
//! local-header offset), and each local header (verified
//! before its entry is believed). The reader is seek-based
//! and streams entry data; a target is never materialised
//! whole, so the corpus's multi-gigabyte wrappers (15.8 GiB
//! and up) census the same way a trial-demo zip does.
//!
//! Extraction decodes the two methods this rung claims —
//! stored (0) and deflate (8, via the workspace flate2) —
//! and verifies every written file against the entry's
//! declared size and CRC-32 before it is renamed into
//! place. Encrypted entries and every other compression
//! method are refused per entry, by name, in the manifest;
//! nothing is silently skipped and nothing is shelled out
//! to an external archiver.
//!
//! 7z and RAR are refused by name, never partially
//! censused: 7z stacks LZMA/LZMA2 with optional BCJ filters
//! and AES-256, and RAR's compression is proprietary —
//! neither decoder exists in the estate, and an inventory
//! that guessed at either would be fabrication. The cure
//! scope for both is recorded in TOOLING-GAP-MSD-1's
//! record (MSD-ARCHIVE-FILL.md).
//!
//! Honesty contract: a ZIP census reports the central
//! directory's declared facts (CRC-32 included) after
//! verifying every local header and data extent; declared
//! CRCs are *verified* at extraction, and the census
//! record says so.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::{GAME_EXTRACT_BYTES_MAX, ZIP_ENTRIES_MAX, ZIP_TARGET_BYTES_MAX};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};

/// Streaming chunk for entry decode and hashing.
const CHUNK_BYTES: usize = 65_536;
/// End-of-central-directory record size without comment.
const EOCD_BYTES: u64 = 22;
/// Largest EOCD comment (u16 length field).
const EOCD_COMMENT_MAX: u64 = 65_535;
/// Central directory entry fixed part.
const CD_ENTRY_BYTES: u64 = 46;
/// Local file header fixed part.
const LOCAL_HEADER_BYTES: u64 = 30;

const SIG_LOCAL: u32 = 0x0403_4b50;
const SIG_CENTRAL: u32 = 0x0201_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;
const SIG_ZIP64_EOCD: u32 = 0x0606_4b50;
const SIG_ZIP64_LOCATOR: u32 = 0x0706_4b50;
const SEVEN_Z_SIGNATURE: [u8; 6] = [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c];
const RAR4_SIGNATURE: [u8; 7] = [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00];
const RAR5_SIGNATURE: [u8; 8] = [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00];

fn mismatch(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message.into())
        .with_target("archive container")
}

fn unsupported(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::UnsupportedTarget, message.into())
        .with_target("archive container")
}

fn truncated(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::Truncated, message.into()).with_target("archive container")
}

fn resource(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::ResourceConstraint, message.into())
        .with_target("archive container")
}

fn unavailable(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::TargetUnavailable, message.into())
        .with_target("archive container")
}

/// The container formats this rung recognises by signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContainerFormat {
    Rar,
    SevenZip,
    Zip,
}

/// Detect a container from its leading bytes. Signature
/// only — a file extension is never evidence.
pub fn detect_format(head: &[u8]) -> Option<ContainerFormat> {
    if head.starts_with(&RAR5_SIGNATURE) || head.starts_with(&RAR4_SIGNATURE) {
        return Some(ContainerFormat::Rar);
    }
    if head.starts_with(&SEVEN_Z_SIGNATURE) {
        return Some(ContainerFormat::SevenZip);
    }
    if head.len() >= 4 {
        let sig = u32::from_le_bytes(head[0..4].try_into().ok()?);
        if sig == SIG_LOCAL || sig == SIG_EOCD {
            return Some(ContainerFormat::Zip);
        }
    }
    None
}

/// Why 7z has no fathom reader (named in every refusal).
pub const SEVEN_Z_REFUSAL: &str = "7z archive: no fathom reader — the 7z container stacks LZMA/LZMA2 \
     compression with optional BCJ/BCJ2 filters and AES-256 encryption, and no decoder for that \
     stack exists in the estate; the archive is refused by name rather than partially censused \
     (TOOLING-GAP-MSD-1: a 7z cure is an LZMA decoder plus the 7z header grammar, scoped in \
     MSD-ARCHIVE-FILL.md)";

/// Why RAR has no fathom reader (named in every refusal).
pub const RAR_REFUSAL: &str = "rar archive: no fathom reader — RAR compression is proprietary \
     (win.rar GmbH) and no clean-room decoder for it exists in the estate; the archive is refused \
     by name rather than partially censused (TOOLING-GAP-MSD-1: a RAR cure is store-method-only \
     inventory at most without a licensed or clean-room-proven decoder, scoped in \
     MSD-ARCHIVE-FILL.md)";

// ----------------------------------------------------------------
// CRC-32 (IEEE 802.3, the ZIP polynomial), table-driven.

const fn crc_table() -> [u32; 256] {
    let mut table = [0_u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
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

/// Incremental CRC-32 over streamed chunks.
#[derive(Clone)]
pub struct Crc32 {
    state: u32,
}

impl Crc32 {
    pub fn new() -> Self {
        Crc32 { state: 0xffff_ffff }
    }

    pub fn update(&mut self, bytes: &[u8]) {
        let mut c = self.state;
        for byte in bytes {
            c = CRC_TABLE[((c ^ u32::from(*byte)) & 0xff) as usize] ^ (c >> 8);
        }
        self.state = c;
    }

    pub fn finish(&self) -> u32 {
        self.state ^ 0xffff_ffff
    }
}

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

/// One-shot CRC-32 of a byte slice (fixtures and tests).
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = Crc32::new();
    crc.update(bytes);
    crc.finish()
}

// ----------------------------------------------------------------
// ZIP model.

/// One central-directory entry, with its local header
/// resolved to a data offset.
#[derive(Clone, Debug)]
pub struct ZipEntry {
    pub compressed_size: u64,
    pub crc32: u32,
    pub data_offset: u64,
    pub directory: bool,
    pub encrypted: bool,
    pub flags: u16,
    pub local_header_offset: u64,
    pub method: u16,
    pub name: String,
    pub uncompressed_size: u64,
}

/// A parsed ZIP archive: the central directory's entries
/// in archive order, each local header verified.
#[derive(Clone, Debug)]
pub struct ZipArchive {
    pub comment: String,
    pub entries: Vec<ZipEntry>,
    pub zip64: bool,
}

/// Human name of a ZIP compression method number.
pub fn method_name(method: u16) -> &'static str {
    match method {
        0 => "stored",
        1 => "shrunk",
        2..=5 => "reduced",
        6 => "imploded",
        8 => "deflate",
        9 => "deflate64",
        10 => "pkware implode",
        12 => "bzip2",
        14 => "lzma",
        18 => "ibm terse",
        19 => "ibm lz77",
        93 => "zstd",
        95 => "xz",
        97 => "wavpack",
        98 => "ppmd",
        99 => "aes encryption",
        _ => "unknown",
    }
}

/// Read exactly `buf.len()` bytes at `offset`, or a
/// truncation error naming what was being read.
fn read_exact_at(
    file: &mut File,
    offset: u64,
    buf: &mut [u8],
    what: &str,
) -> Result<(), FathomError> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|error| unavailable(format!("cannot seek to {what}: {error}")))?;
    file.read_exact(buf).map_err(|_| {
        truncated(format!(
            "zip {what} is truncated (needs {} bytes at offset {offset})",
            buf.len()
        ))
    })
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

/// Locate the end-of-central-directory record by scanning
/// the file tail backwards for its signature, validating
/// the comment length against the file end. Returns the
/// EOCD offset and the record bytes.
fn find_eocd(file: &mut File, file_len: u64) -> Result<(u64, Vec<u8>), FathomError> {
    if file_len < EOCD_BYTES {
        return Err(unsupported("file too small to be a zip archive"));
    }
    let tail_len = file_len.min(EOCD_BYTES + EOCD_COMMENT_MAX);
    let tail_start = file_len - tail_len;
    let mut tail = vec![0_u8; tail_len as usize];
    read_exact_at(file, tail_start, &mut tail, "end of central directory")?;
    let mut at = tail_len as i64 - EOCD_BYTES as i64;
    while at >= 0 {
        let i = at as usize;
        if tail[i..i + 4] == SIG_EOCD.to_le_bytes() {
            let comment_len = u64::from(u16_at(&tail, i + 20));
            if tail_start + i as u64 + EOCD_BYTES + comment_len == file_len {
                return Ok((tail_start + i as u64, tail[i..i + EOCD_BYTES as usize].to_vec()));
            }
        }
        at -= 1;
    }
    Err(mismatch(
        "zip end of central directory record not found in the file tail (not a zip archive, or its central directory is truncated)",
    ))
}

/// Parse the ZIP64 extra field (0x0001) payload: values
/// appear in a fixed order for whichever classic fields
/// carry sentinels.
fn zip64_extra(
    extra: &[u8],
    uncompressed: &mut u64,
    compressed: &mut u64,
    local_offset: &mut u64,
    disk_start: &mut u32,
) {
    let mut at = 0_usize;
    while at + 4 <= extra.len() {
        let id = u16_at(extra, at);
        let size = usize::from(u16_at(extra, at + 2));
        let start = at + 4;
        if start + size > extra.len() {
            return;
        }
        if id == 0x0001 {
            let mut cursor = start;
            let end = start + size;
            let take64 = |cursor: &mut usize| -> Option<u64> {
                if *cursor + 8 <= end {
                    let value = u64_at(extra, *cursor);
                    *cursor += 8;
                    Some(value)
                } else {
                    None
                }
            };
            if *uncompressed == u64::from(u32::MAX)
                && let Some(value) = take64(&mut cursor)
            {
                *uncompressed = value;
            }
            if *compressed == u64::from(u32::MAX)
                && let Some(value) = take64(&mut cursor)
            {
                *compressed = value;
            }
            if *local_offset == u64::from(u32::MAX)
                && let Some(value) = take64(&mut cursor)
            {
                *local_offset = value;
            }
            if *disk_start == u32::from(u16::MAX) && cursor + 4 <= end {
                *disk_start = u32_at(extra, cursor);
            }
            return;
        }
        at = start + size;
    }
}

/// Parse a ZIP archive from an open file: EOCD (+ZIP64),
/// the full central directory, and every local header.
/// Fails closed: a truncated or corrupt central directory
/// is an error naming the defect, never a partial census.
pub fn parse_zip(file: &mut File, file_len: u64) -> Result<ZipArchive, FathomError> {
    if file_len > ZIP_TARGET_BYTES_MAX {
        return Err(resource(format!(
            "zip target is {file_len} bytes, over ZIP_TARGET_BYTES_MAX ({ZIP_TARGET_BYTES_MAX})"
        )));
    }
    let (eocd_offset, eocd) = find_eocd(file, file_len)?;
    let disk = u16_at(&eocd, 4);
    let cd_disk = u16_at(&eocd, 6);
    let mut entries_total = u64::from(u16_at(&eocd, 10));
    let mut cd_size = u64::from(u32_at(&eocd, 12));
    let mut cd_offset = u64::from(u32_at(&eocd, 16));
    let comment_len = usize::from(u16_at(&eocd, 20));
    let mut comment = String::new();
    if comment_len > 0 {
        let mut bytes = vec![0_u8; comment_len];
        read_exact_at(
            file,
            eocd_offset + EOCD_BYTES,
            &mut bytes,
            "archive comment",
        )?;
        comment = String::from_utf8_lossy(&bytes).into_owned();
    }
    let mut zip64 = false;
    if entries_total == u64::from(u16::MAX)
        || cd_size == u64::from(u32::MAX)
        || cd_offset == u64::from(u32::MAX)
    {
        zip64 = true;
        // The ZIP64 locator sits immediately before the EOCD.
        if eocd_offset < 20 {
            return Err(mismatch(
                "zip declares ZIP64 sentinels but has no room for a ZIP64 locator",
            ));
        }
        let mut locator = [0_u8; 20];
        read_exact_at(file, eocd_offset - 20, &mut locator, "zip64 locator")?;
        if u32_at(&locator, 0) != SIG_ZIP64_LOCATOR {
            return Err(mismatch(
                "zip declares ZIP64 sentinels but the ZIP64 locator signature is absent",
            ));
        }
        let zip64_eocd_offset = u64_at(&locator, 8);
        let mut record = [0_u8; 56];
        read_exact_at(file, zip64_eocd_offset, &mut record, "zip64 end of central directory")?;
        if u32_at(&record, 0) != SIG_ZIP64_EOCD {
            return Err(mismatch(
                "zip64 end of central directory signature is absent at the locator's offset",
            ));
        }
        entries_total = u64_at(&record, 32);
        cd_size = u64_at(&record, 40);
        cd_offset = u64_at(&record, 48);
    }
    if disk != 0 || cd_disk != 0 {
        return Err(unsupported(
            "multi-disk zip archive: this archive spans more than one disk part; fathom reads single-file archives only",
        ));
    }
    if entries_total > ZIP_ENTRIES_MAX as u64 {
        return Err(resource(format!(
            "zip central directory declares {entries_total} entries, over ZIP_ENTRIES_MAX ({ZIP_ENTRIES_MAX})"
        )));
    }
    let cd_end = cd_offset
        .checked_add(cd_size)
        .filter(|end| *end <= file_len)
        .ok_or_else(|| {
            truncated("zip central directory overruns the file (its declared size runs past the end)")
        })?;
    let mut entries: Vec<ZipEntry> = Vec::with_capacity(entries_total as usize);
    let mut position = cd_offset;
    for index in 0..entries_total {
        if position + CD_ENTRY_BYTES > cd_end {
            return Err(truncated(format!(
                "zip central directory is truncated at entry {index} of {entries_total}"
            )));
        }
        let mut head = [0_u8; CD_ENTRY_BYTES as usize];
        read_exact_at(file, position, &mut head, "central directory entry")?;
        if u32_at(&head, 0) != SIG_CENTRAL {
            return Err(mismatch(format!(
                "zip central directory entry {index} has a bad signature (the central directory is corrupt or truncated)"
            )));
        }
        let flags = u16_at(&head, 8);
        let method = u16_at(&head, 10);
        let crc = u32_at(&head, 16);
        let mut compressed = u64::from(u32_at(&head, 20));
        let mut uncompressed = u64::from(u32_at(&head, 24));
        let name_len = u64::from(u16_at(&head, 28));
        let extra_len = u64::from(u16_at(&head, 30));
        let entry_comment_len = u64::from(u16_at(&head, 32));
        let mut disk_start = u32::from(u16_at(&head, 34));
        let mut local_offset = u64::from(u32_at(&head, 42));
        let variable_len = name_len + extra_len + entry_comment_len;
        let variable_start = position + CD_ENTRY_BYTES;
        if variable_start + variable_len > cd_end {
            return Err(truncated(format!(
                "zip central directory is truncated in entry {index}'s name/extra fields"
            )));
        }
        let mut variable = vec![0_u8; variable_len as usize];
        read_exact_at(file, variable_start, &mut variable, "central directory entry name")?;
        let name_bytes = &variable[..name_len as usize];
        let extra = &variable[name_len as usize..(name_len + extra_len) as usize];
        zip64_extra(
            extra,
            &mut uncompressed,
            &mut compressed,
            &mut local_offset,
            &mut disk_start,
        );
        if disk_start != 0 {
            return Err(unsupported(format!(
                "multi-disk zip archive: entry {} starts on disk {disk_start}; fathom reads single-file archives only",
                String::from_utf8_lossy(name_bytes)
            )));
        }
        // Entry names are evidence labels: UTF-8 when the
        // flag says so, lossy otherwise (the classic code
        // page cannot be proven from the archive alone).
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        entries.push(ZipEntry {
            compressed_size: compressed,
            crc32: crc,
            data_offset: 0,
            directory: name.ends_with('/'),
            encrypted: flags & 0x0001 != 0,
            flags,
            local_header_offset: local_offset,
            method,
            name,
            uncompressed_size: uncompressed,
        });
        position = variable_start + variable_len;
    }
    if position != cd_end {
        return Err(mismatch(format!(
            "zip central directory size mismatch: walked to {position}, the directory declares its end at {cd_end}"
        )));
    }
    // Verify every local header and resolve data offsets;
    // an entry whose local header or data extent does not
    // check out fails the whole census closed.
    for entry in &mut entries {
        let mut head = [0_u8; LOCAL_HEADER_BYTES as usize];
        read_exact_at(
            file,
            entry.local_header_offset,
            &mut head,
            "local file header",
        )
        .map_err(|error| {
            truncated(format!(
                "zip entry '{}' local header is unreadable: {}",
                entry.name, error.message
            ))
        })?;
        if u32_at(&head, 0) != SIG_LOCAL {
            return Err(mismatch(format!(
                "zip entry '{}' has a bad local header signature at offset {}",
                entry.name, entry.local_header_offset
            )));
        }
        let local_name_len = u64::from(u16_at(&head, 26));
        let local_extra_len = u64::from(u16_at(&head, 28));
        let data_offset = entry
            .local_header_offset
            .checked_add(LOCAL_HEADER_BYTES + local_name_len + local_extra_len)
            .filter(|offset| *offset <= file_len)
            .ok_or_else(|| {
                truncated(format!(
                    "zip entry '{}' local header overruns the file",
                    entry.name
                ))
            })?;
        data_offset
            .checked_add(entry.compressed_size)
            .filter(|end| *end <= file_len)
            .ok_or_else(|| {
                truncated(format!(
                    "zip entry '{}' data overruns the file ({} stored bytes at offset {data_offset})",
                    entry.name, entry.compressed_size
                ))
            })?;
        entry.data_offset = data_offset;
    }
    Ok(ZipArchive {
        comment,
        entries,
        zip64,
    })
}

/// Decode one entry into `out`, verifying the decoded size
/// against the central directory as it streams. CRC
/// verification is the caller's step (it owns the running
/// CRC). Refuses encrypted entries and unimplemented
/// methods by name.
fn decode_entry<W: Write>(
    file: &mut File,
    entry: &ZipEntry,
    out: &mut W,
    crc: &mut Crc32,
) -> Result<u64, FathomError> {
    if entry.encrypted {
        return Err(unsupported(format!(
            "zip entry '{}' is encrypted (general-purpose flag bit 0); fathom does not decrypt zip entries",
            entry.name
        )));
    }
    file.seek(SeekFrom::Start(entry.data_offset))
        .map_err(|error| unavailable(format!("cannot seek to entry '{}': {error}", entry.name)))?;
    let mut produced: u64 = 0;
    let mut buffer = [0_u8; CHUNK_BYTES];
    let check_chunk = |chunk: &[u8],
                           produced: &mut u64,
                           crc: &mut Crc32,
                           out: &mut W|
     -> Result<(), FathomError> {
        *produced = produced
            .checked_add(chunk.len() as u64)
            .filter(|total| *total <= entry.uncompressed_size)
            .ok_or_else(|| {
                mismatch(format!(
                    "zip entry '{}' decodes past its declared size of {} bytes",
                    entry.name, entry.uncompressed_size
                ))
            })?;
        crc.update(chunk);
        out.write_all(chunk)
            .map_err(|error| unavailable(format!("cannot write entry '{}': {error}", entry.name)))
    };
    match entry.method {
        0 => {
            let mut source = (&*file).take(entry.compressed_size);
            loop {
                let read = source
                    .read(&mut buffer)
                    .map_err(|error| unavailable(format!("cannot read entry '{}': {error}", entry.name)))?;
                if read == 0 {
                    break;
                }
                check_chunk(&buffer[..read], &mut produced, crc, out)?;
            }
        }
        8 => {
            let source = (&*file).take(entry.compressed_size);
            let mut decoder = flate2::read::DeflateDecoder::new(source);
            loop {
                let read = decoder.read(&mut buffer).map_err(|_| {
                    mismatch(format!(
                        "zip entry '{}' deflate stream does not decode",
                        entry.name
                    ))
                })?;
                if read == 0 {
                    break;
                }
                check_chunk(&buffer[..read], &mut produced, crc, out)?;
            }
        }
        other => {
            return Err(unsupported(format!(
                "zip entry '{}' uses compression method {other} ({}); this reader decodes stored (0) and deflate (8) only",
                entry.name,
                method_name(other)
            )));
        }
    }
    if produced != entry.uncompressed_size {
        return Err(mismatch(format!(
            "zip entry '{}' decoded to {produced} bytes; the central directory declares {}",
            entry.name, entry.uncompressed_size
        )));
    }
    Ok(produced)
}

/// Decode one entry fully into memory, verifying size and
/// CRC-32 (the format's own content anchor). Used by the
/// extractor's small-entry path and the tests.
pub fn extract_entry_bytes(file: &mut File, entry: &ZipEntry) -> Result<Vec<u8>, FathomError> {
    let mut out: Vec<u8> = Vec::new();
    let mut crc = Crc32::new();
    decode_entry(file, entry, &mut out, &mut crc)?;
    if crc.finish() != entry.crc32 {
        return Err(mismatch(format!(
            "zip entry '{}' CRC-32 mismatch: decoded {:08x}, the central directory declares {:08x}",
            entry.name,
            crc.finish(),
            entry.crc32
        )));
    }
    Ok(out)
}

/// Reduce an archive entry path to a confined relative
/// path (same rule as the other extractors): no absolute
/// roots, no `..` components; backslashes are separators.
fn safe_entry_relpath(entry: &str) -> Option<PathBuf> {
    if entry.is_empty() || entry.starts_with('/') || entry.starts_with('\\') {
        return None;
    }
    let mut out = PathBuf::new();
    for part in entry.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return None;
        }
        out.push(part);
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Stream one entry to `destination` (via a `.part` temp
/// file renamed into place only after the size and CRC-32
/// verify). Returns (bytes, sha256 hex) of the written
/// content.
fn write_entry(
    file: &mut File,
    entry: &ZipEntry,
    destination: &Path,
) -> Result<(u64, String), FathomError> {
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent).map_err(|error| {
            unavailable(format!("cannot create {}: {error}", parent.display()))
        })?;
    }
    let temp = destination.with_extension("part");
    let mut sink = std::fs::File::create(&temp)
        .map_err(|error| unavailable(format!("cannot write {}: {error}", temp.display())))?;
    let mut crc = Crc32::new();
    let mut hasher = Sha256::new();
    // Decode into the temp file while hashing what lands:
    // a small adapter keeps decode_entry's single write
    // path (decode_entry owns the CRC; this writer owns
    // the SHA-256 and the file).
    struct HashingWriter<'a> {
        hasher: &'a mut Sha256,
        sink: &'a mut File,
    }
    impl Write for HashingWriter<'_> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.hasher.update(buf);
            self.sink.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.sink.flush()
        }
    }
    let decode_result = {
        let mut writer = HashingWriter {
            hasher: &mut hasher,
            sink: &mut sink,
        };
        decode_entry(file, entry, &mut writer, &mut crc)
    };
    drop(sink);
    let bytes = match decode_result {
        Ok(bytes) => bytes,
        Err(error) => {
            std::fs::remove_file(&temp).ok();
            return Err(error);
        }
    };
    if crc.finish() != entry.crc32 {
        std::fs::remove_file(&temp).ok();
        return Err(mismatch(format!(
            "zip entry '{}' CRC-32 mismatch: decoded {:08x}, the central directory declares {:08x}",
            entry.name,
            crc.finish(),
            entry.crc32
        )));
    }
    let digest = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    std::fs::rename(&temp, destination).map_err(|error| {
        unavailable(format!(
            "cannot rename to {}: {error}",
            destination.display()
        ))
    })?;
    Ok((bytes, digest))
}

/// Extract every file entry of a parsed archive under
/// `budget` total written bytes. One manifest row per
/// entry (directories included); a refused entry is a row
/// with its reason in the status, never a silent skip.
fn extract_zip_files(
    file: &mut File,
    archive: &ZipArchive,
    output_dir: &Path,
    budget: u64,
) -> Vec<Value> {
    let mut rows: Vec<Value> = Vec::with_capacity(archive.entries.len());
    let mut spent: u64 = 0;
    for entry in &archive.entries {
        let base = json!({
            "crc32": format!("{:08x}", entry.crc32),
            "declared_bytes": entry.uncompressed_size,
            "method": entry.method,
            "method_name": method_name(entry.method),
            "path": entry.name,
            "stored_bytes": entry.compressed_size,
        });
        let mut row = base;
        if entry.directory {
            row["bytes"] = json!(0);
            row["sha256"] = Value::Null;
            row["status"] = json!("directory");
            rows.push(row);
            continue;
        }
        let rel = match safe_entry_relpath(&entry.name) {
            Some(rel) => rel,
            None => {
                row["bytes"] = json!(0);
                row["sha256"] = Value::Null;
                row["status"] = json!("refused_path");
                rows.push(row);
                continue;
            }
        };
        if entry.encrypted {
            row["bytes"] = json!(0);
            row["sha256"] = Value::Null;
            row["status"] = json!("refused_encrypted");
            rows.push(row);
            continue;
        }
        if entry.method != 0 && entry.method != 8 {
            row["bytes"] = json!(0);
            row["sha256"] = Value::Null;
            row["status"] = json!("refused_method");
            rows.push(row);
            continue;
        }
        if spent + entry.uncompressed_size > budget {
            row["bytes"] = json!(0);
            row["sha256"] = Value::Null;
            row["status"] = json!("skipped_budget");
            rows.push(row);
            continue;
        }
        match write_entry(file, entry, &output_dir.join(&rel)) {
            Ok((bytes, digest)) => {
                spent += bytes;
                row["bytes"] = json!(bytes);
                row["sha256"] = json!(digest);
                row["status"] = json!("extracted");
            }
            Err(error) => {
                row["bytes"] = json!(0);
                row["sha256"] = Value::Null;
                row["reason"] = json!(error.message);
                row["status"] = json!(if error.message.contains("CRC-32 mismatch") {
                    "refused_crc"
                } else {
                    "unreadable"
                });
            }
        }
        rows.push(row);
    }
    rows
}

/// The census body shared by `inspect_zip_archive` and
/// `inspect_archive_container` (which delegates here for
/// ZIP after its signature check).
fn census_zip(
    tool: &'static str,
    config: &Config,
    path: &Path,
) -> Result<Value, FathomError> {
    let subject = subject_for_file_with_bound(path, ZIP_TARGET_BYTES_MAX)?;
    let subject_sha256 = subject.sha256.clone();
    let file_len = subject.size_bytes;
    let mut file = File::open(path)
        .map_err(|error| unavailable(format!("cannot open target: {error}")))?;
    let archive = parse_zip(&mut file, file_len)?;
    let file_count = archive.entries.iter().filter(|e| !e.directory).count();
    let dir_count = archive.entries.len() - file_count;
    let total_stored: u64 = archive.entries.iter().map(|e| e.compressed_size).sum();
    let total_declared: u64 = archive
        .entries
        .iter()
        .map(|e| e.uncompressed_size)
        .sum();
    let rows: Vec<Value> = archive
        .entries
        .iter()
        .map(|entry| {
            json!({
                "compressed_bytes": entry.compressed_size,
                "crc32": format!("{:08x}", entry.crc32),
                "data_offset": entry.data_offset,
                "directory": entry.directory,
                "encrypted": entry.encrypted,
                "flags": entry.flags,
                "key": entry.name,
                "local_header_offset": entry.local_header_offset,
                "method": entry.method,
                "method_name": method_name(entry.method),
                "name": entry.name,
                "uncompressed_bytes": entry.uncompressed_size,
            })
        })
        .collect();
    let record = json!({
        "comment": archive.comment,
        "content_anchor": "per-entry CRC-32 declared in the central directory; the census verifies every local header and data extent, and CRCs are verified at extraction",
        "directories": dir_count,
        "entries": archive.entries.len(),
        "files": file_count,
        "format": "zip",
        "total_compressed_bytes": total_stored,
        "total_uncompressed_bytes": total_declared,
        "zip64": archive.zip64,
    });
    let document = json!({
        "zip_archive": record.clone(),
        "zip_entries": rows.clone(),
        "zip_entries_total": archive.entries.len(),
        "zip_entries_truncated": false,
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &subject_sha256, "archive_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    let mut facts = record;
    facts["export_digest"] = match &digest {
        Some(digest) => json!(digest),
        None => Value::Null,
    };
    let mut evidence = Evidence::new(tool, "archive");
    evidence.subject = Some(subject);
    evidence.add_finding(Finding::new("zip_archive", Confidence::Observed, facts));
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({"entries": rows, "returned": archive.entries.len(), "total": archive.entries.len()}),
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    evidence.coverage.examined = archive.entries.len() as u64;
    evidence.coverage.total = archive.entries.len() as u64;
    evidence.coverage.exhaustive = true;
    Ok(evidence.to_value())
}

/// ZIP archive census: central directory (name, method,
/// CRC-32, sizes per entry), local headers verified.
pub fn inspect_zip_archive(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    census_zip("inspect_zip_archive", config, &path)
}

/// Archive container census by signature: ZIP is censused
/// in full; 7z and RAR are refused by name with the reason
/// and the cure scope; anything else is refused as
/// unrecognised.
pub fn inspect_archive_container(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let mut file = File::open(&path)
        .map_err(|error| unavailable(format!("cannot open target: {error}")))?;
    let mut head = [0_u8; 8];
    let read = file
        .read(&mut head)
        .map_err(|error| unavailable(format!("cannot read target: {error}")))?;
    match detect_format(&head[..read]) {
        Some(ContainerFormat::Zip) => census_zip("inspect_archive_container", config, &path),
        Some(ContainerFormat::SevenZip) => Err(unsupported(SEVEN_Z_REFUSAL)),
        Some(ContainerFormat::Rar) => Err(unsupported(RAR_REFUSAL)),
        None => Err(unsupported(
            "unrecognised archive container: the leading bytes match no zip, 7z, or rar signature",
        )),
    }
}

/// Extract one ZIP archive's files to a caller-named
/// output directory with a manifest. Reuses the census
/// reader's parse exactly, so extraction can never
/// disagree with the census about what an archive
/// declares. Every written file is size- and CRC-32-
/// verified before it lands; entry paths are confined to
/// the output directory.
pub fn extract_zip_archive(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_dir =
        paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let subject = subject_for_file_with_bound(&path, ZIP_TARGET_BYTES_MAX)?;
    let subject_sha256 = subject.sha256.clone();
    let file_len = subject.size_bytes;
    let mut file = File::open(&path)
        .map_err(|error| unavailable(format!("cannot open target: {error}")))?;
    let archive = parse_zip(&mut file, file_len)?;
    let rows = extract_zip_files(&mut file, &archive, &output_dir, GAME_EXTRACT_BYTES_MAX);
    let count_status = |status: &str| {
        rows.iter()
            .filter(|row| row["status"] == status)
            .count()
    };
    let extracted = count_status("extracted");
    let bytes_written: u64 = rows
        .iter()
        .map(|row| row["bytes"].as_u64().unwrap_or(0))
        .sum();
    let manifest = json!({
        "container": path.file_name().map(|name| name.to_string_lossy().into_owned()),
        "entries": rows,
        "format": "fathom-zip-manifest/1",
        "notes": [
            "every written file is verified against its central-directory size and CRC-32 before landing",
            "encrypted entries and compression methods other than stored (0) and deflate (8) are refused per entry, by name, in the manifest",
        ],
        "target": path.display().to_string(),
        "target_sha256": subject_sha256,
        "tool": "extract_zip_archive",
        "totals": {
            "bytes_written": bytes_written,
            "directories": count_status("directory"),
            "entries": archive.entries.len(),
            "extracted": extracted,
            "refused_crc": count_status("refused_crc"),
            "refused_encrypted": count_status("refused_encrypted"),
            "refused_method": count_status("refused_method"),
            "refused_path": count_status("refused_path"),
            "skipped_budget": count_status("skipped_budget"),
            "unreadable": count_status("unreadable"),
        },
        "zip64": archive.zip64,
    });
    // The manifest lands in the output directory (atomic
    // write via a temp sibling + rename).
    {
        let manifest_path = output_dir.join("manifest.json");
        if let Some(parent) = manifest_path.parent() {
            std::fs::create_dir_all(parent).map_err(|error| {
                unavailable(format!("cannot create {}: {error}", parent.display()))
            })?;
        }
        let temp = manifest_path.with_extension("part");
        std::fs::write(
            &temp,
            serde_json::to_string_pretty(&manifest).unwrap_or_default(),
        )
        .map_err(|error| unavailable(format!("cannot write {}: {error}", temp.display())))?;
        std::fs::rename(&temp, &manifest_path).map_err(|error| {
            unavailable(format!(
                "cannot rename to {}: {error}",
                manifest_path.display()
            ))
        })?;
    }
    let (digest, retention_note) =
        match proof::retain_export(config, &subject_sha256, "zip_extract", &manifest) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    let mut evidence = Evidence::new("extract_zip_archive", "archive");
    evidence.subject = Some(subject);
    evidence.add_finding(Finding::new(
        "zip_extract",
        Confidence::Observed,
        json!({
            "bytes_written": bytes_written,
            "entries": archive.entries.len(),
            "export_digest": digest,
            "extracted": extracted,
            "output_dir": output_dir.display().to_string(),
            "zip64": archive.zip64,
        }),
    ));
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({"entries": rows, "returned": archive.entries.len(), "total": archive.entries.len()}),
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "retention failed ({note}); the extraction facts stand, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn deflate(data: &[u8]) -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::DeflateEncoder;
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    struct FixtureEntry<'a> {
        name: &'a str,
        method: u16,
        stored: Vec<u8>,
        declared_crc: u32,
        declared_size: u64,
    }

    fn stored<'a>(name: &'a str, data: &'a [u8]) -> FixtureEntry<'a> {
        FixtureEntry {
            name,
            method: 0,
            stored: data.to_vec(),
            declared_crc: crc32(data),
            declared_size: data.len() as u64,
        }
    }

    fn deflated<'a>(name: &'a str, data: &'a [u8]) -> FixtureEntry<'a> {
        FixtureEntry {
            name,
            method: 8,
            stored: deflate(data),
            declared_crc: crc32(data),
            declared_size: data.len() as u64,
        }
    }

    /// Hand-assemble a classic ZIP (local headers, central
    /// directory, EOCD) the way a real archiver writes one.
    fn build_zip(entries: &[FixtureEntry]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        let mut centrals: Vec<u8> = Vec::new();
        for entry in entries {
            let offset = out.len() as u32;
            let name = entry.name.as_bytes();
            out.extend_from_slice(&SIG_LOCAL.to_le_bytes());
            out.extend_from_slice(&20_u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0_u16.to_le_bytes()); // flags
            out.extend_from_slice(&entry.method.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes()); // time
            out.extend_from_slice(&0_u16.to_le_bytes()); // date
            out.extend_from_slice(&entry.declared_crc.to_le_bytes());
            out.extend_from_slice(&(entry.stored.len() as u32).to_le_bytes());
            out.extend_from_slice(&(entry.declared_size as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes()); // extra len
            out.extend_from_slice(name);
            out.extend_from_slice(&entry.stored);

            centrals.extend_from_slice(&SIG_CENTRAL.to_le_bytes());
            centrals.extend_from_slice(&20_u16.to_le_bytes());
            centrals.extend_from_slice(&20_u16.to_le_bytes());
            centrals.extend_from_slice(&0_u16.to_le_bytes());
            centrals.extend_from_slice(&entry.method.to_le_bytes());
            centrals.extend_from_slice(&0_u16.to_le_bytes());
            centrals.extend_from_slice(&0_u16.to_le_bytes());
            centrals.extend_from_slice(&entry.declared_crc.to_le_bytes());
            centrals.extend_from_slice(&(entry.stored.len() as u32).to_le_bytes());
            centrals.extend_from_slice(&(entry.declared_size as u32).to_le_bytes());
            centrals.extend_from_slice(&(name.len() as u16).to_le_bytes());
            centrals.extend_from_slice(&0_u16.to_le_bytes());
            centrals.extend_from_slice(&0_u16.to_le_bytes());
            centrals.extend_from_slice(&0_u16.to_le_bytes());
            centrals.extend_from_slice(&0_u16.to_le_bytes());
            centrals.extend_from_slice(&0_u32.to_le_bytes());
            centrals.extend_from_slice(&offset.to_le_bytes());
            centrals.extend_from_slice(name);
        }
        let cd_offset = out.len() as u32;
        let cd_size = centrals.len() as u32;
        out.extend_from_slice(&centrals);
        out.extend_from_slice(&SIG_EOCD.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out
    }

    fn temp_file(tag: &str, bytes: &[u8]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fathom-archive-{tag}-{}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fixture.zip");
        fs::write(&path, bytes).unwrap();
        path
    }

    fn parse_bytes(bytes: &[u8]) -> Result<ZipArchive, FathomError> {
        let path = temp_file("parse", bytes);
        let mut file = File::open(&path).unwrap();
        let len = bytes.len() as u64;
        let result = parse_zip(&mut file, len);
        fs::remove_dir_all(path.parent().unwrap()).ok();
        result
    }

    #[test]
    fn validation_crc32_known_vector() {
        // The standard CRC-32 check value.
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn validation_census_fields_and_extraction_round_trip() {
        let bytes = build_zip(&[
            stored("readme.txt", b"hello archive world"),
            deflated("game/data.bin", &[7_u8; 4096]),
        ]);
        let archive = parse_bytes(&bytes).unwrap();
        assert_eq!(archive.entries.len(), 2);
        assert!(!archive.zip64);
        let first = &archive.entries[0];
        assert_eq!(first.name, "readme.txt");
        assert_eq!(first.method, 0);
        assert_eq!(first.crc32, crc32(b"hello archive world"));
        assert_eq!(first.uncompressed_size, 19);
        assert_eq!(first.compressed_size, 19);
        let second = &archive.entries[1];
        assert_eq!(second.method, 8);
        assert_eq!(second.uncompressed_size, 4096);
        assert!(second.compressed_size < 4096);

        let path = temp_file("extract", &bytes);
        let mut file = File::open(&path).unwrap();
        let parsed = parse_zip(&mut file, bytes.len() as u64).unwrap();
        assert_eq!(
            extract_entry_bytes(&mut file, &parsed.entries[0]).unwrap(),
            b"hello archive world"
        );
        assert_eq!(
            extract_entry_bytes(&mut file, &parsed.entries[1]).unwrap(),
            vec![7_u8; 4096]
        );
        fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn validation_zip64_eocd_and_entry_extra() {
        // One stored entry whose classic fields all carry
        // ZIP64 sentinels: sizes/offset live in the ZIP64
        // extra field, and the directory facts live in the
        // ZIP64 EOCD record behind its locator.
        let data = b"zip64 payload";
        let crc = crc32(data);
        let mut out: Vec<u8> = Vec::new();
        let name = b"big.bin";
        // Local header, classic sizes zeroed (ZIP64 in
        // local extra is optional; the CD extra governs).
        out.extend_from_slice(&SIG_LOCAL.to_le_bytes());
        out.extend_from_slice(&45_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(data);
        let cd_offset = out.len() as u64;
        // Central entry with sentinels + ZIP64 extra
        // (uncompressed, compressed, local offset).
        let mut extra: Vec<u8> = Vec::new();
        extra.extend_from_slice(&0x0001_u16.to_le_bytes());
        extra.extend_from_slice(&24_u16.to_le_bytes());
        extra.extend_from_slice(&(data.len() as u64).to_le_bytes());
        extra.extend_from_slice(&(data.len() as u64).to_le_bytes());
        extra.extend_from_slice(&0_u64.to_le_bytes());
        let cd_start = out.len();
        out.extend_from_slice(&SIG_CENTRAL.to_le_bytes());
        out.extend_from_slice(&45_u16.to_le_bytes());
        out.extend_from_slice(&45_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(&extra);
        let cd_size = (out.len() - cd_start) as u64;
        // ZIP64 EOCD record.
        let zip64_offset = out.len() as u64;
        out.extend_from_slice(&SIG_ZIP64_EOCD.to_le_bytes());
        out.extend_from_slice(&44_u64.to_le_bytes()); // record size minus 12
        out.extend_from_slice(&45_u16.to_le_bytes());
        out.extend_from_slice(&45_u16.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(&1_u64.to_le_bytes());
        out.extend_from_slice(&1_u64.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        // ZIP64 locator.
        out.extend_from_slice(&SIG_ZIP64_LOCATOR.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(&zip64_offset.to_le_bytes());
        out.extend_from_slice(&1_u32.to_le_bytes());
        // Classic EOCD with sentinels.
        out.extend_from_slice(&SIG_EOCD.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(&u16::MAX.to_le_bytes());
        out.extend_from_slice(&u16::MAX.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&u32::MAX.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());

        let archive = parse_bytes(&out).unwrap();
        assert!(archive.zip64);
        assert_eq!(archive.entries.len(), 1);
        assert_eq!(archive.entries[0].uncompressed_size, data.len() as u64);
        assert_eq!(archive.entries[0].compressed_size, data.len() as u64);
        assert_eq!(archive.entries[0].local_header_offset, 0);
    }

    #[test]
    fn adversarial_truncated_central_directory_refused() {
        let bytes = build_zip(&[stored("a.txt", b"data")]);
        // Cut the archive inside the central directory.
        let cut = &bytes[..bytes.len() - 30];
        let error = parse_bytes(cut).unwrap_err();
        assert!(
            error.message.contains("central directory")
                || error.message.contains("end of central directory"),
            "unexpected refusal: {}",
            error.message
        );
    }

    #[test]
    fn adversarial_crc_corrupted_entry_refused_by_name() {
        let mut bytes = build_zip(&[stored("victim.txt", b"integrity matters")]);
        // Flip a byte inside the stored payload (the local
        // header is 30 bytes + the 10-byte name).
        bytes[40] ^= 0xff;
        let path = temp_file("crc", &bytes);
        let mut file = File::open(&path).unwrap();
        let archive = parse_zip(&mut file, bytes.len() as u64).unwrap();
        let error = extract_entry_bytes(&mut file, &archive.entries[0]).unwrap_err();
        assert!(
            error.message.contains("victim.txt") && error.message.contains("CRC-32 mismatch"),
            "unexpected refusal: {}",
            error.message
        );
        fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn adversarial_unsupported_method_refused_by_name() {
        let mut entry = stored("song.ogg", b"not really bzip2");
        entry.method = 12;
        let bytes = build_zip(&[entry]);
        let path = temp_file("method", &bytes);
        let mut file = File::open(&path).unwrap();
        let archive = parse_zip(&mut file, bytes.len() as u64).unwrap();
        let error = extract_entry_bytes(&mut file, &archive.entries[0]).unwrap_err();
        assert!(
            error.message.contains("method 12") && error.message.contains("bzip2"),
            "unexpected refusal: {}",
            error.message
        );
        // And the extractor records the refusal per entry
        // instead of writing the file.
        let out_dir = path.parent().unwrap().join("out");
        let rows = extract_zip_files(&mut file, &archive, &out_dir, GAME_EXTRACT_BYTES_MAX);
        assert_eq!(rows[0]["status"], "refused_method");
        assert!(!out_dir.join("song.ogg").exists());
        fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn adversarial_zip_slip_path_refused() {
        let bytes = build_zip(&[stored("../evil.txt", b"nope")]);
        let path = temp_file("slip", &bytes);
        let mut file = File::open(&path).unwrap();
        let archive = parse_zip(&mut file, bytes.len() as u64).unwrap();
        let out_dir = path.parent().unwrap().join("out");
        let rows = extract_zip_files(&mut file, &archive, &out_dir, GAME_EXTRACT_BYTES_MAX);
        assert_eq!(rows[0]["status"], "refused_path");
        assert!(!path.parent().unwrap().join("evil.txt").exists());
        fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn adversarial_seven_zip_and_rar_refused_by_name() {
        let mut seven = SEVEN_Z_SIGNATURE.to_vec();
        seven.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(detect_format(&seven), Some(ContainerFormat::SevenZip));
        assert!(SEVEN_Z_REFUSAL.contains("7z archive: no fathom reader"));
        let mut rar = RAR5_SIGNATURE.to_vec();
        rar.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(detect_format(&rar), Some(ContainerFormat::Rar));
        assert!(RAR_REFUSAL.contains("rar archive: no fathom reader"));
        assert_eq!(detect_format(b"MZ and some bytes"), None);
    }
}
