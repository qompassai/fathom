//! Archive container reader: ZIP census + extraction,
//! RAR container census + stored extraction, and by-name
//! refusal of what fathom cannot read (TOOLING-GAP-MSD-1,
//! microSD corpus lane, 2026-12-06; RAR fill 2026-12-07).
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
//! RAR is read from RARLAB's published container notes
//! (RAR 3.93 for RAR4, the RAR 5.0 note for RAR5 — the
//! design proven by the clean-room spike, MSD-RAR-SPIKE):
//! the block walk validates every header CRC, and the
//! census reports each entry's declared facts (method,
//! dictionary, split/solid/encryption flags, CRC-32).
//! Extraction decodes stored entries only, verified
//! against the header CRC-32 exactly like ZIP's. The RAR
//! compression codec is not published by RARLAB and no
//! clean-room decoder for it exists in the estate yet, so
//! compressed entries are refused per entry as
//! `rar_codec_unsupported` — that refusal is the named
//! placeholder for the clean-room codec programme, and
//! encrypted headers and file-encrypted entries are
//! refused by name. 7z remains refused by name, never
//! partially censused: its LZMA/LZMA2 + BCJ stack has no
//! decoder in the estate, and an inventory that guessed
//! at it would be fabrication. The cure scopes are
//! recorded in TOOLING-GAP-MSD-1's records
//! (MSD-ARCHIVE-FILL.md, MSD-RAR-SPIKE.md).
//!
//! Honesty contract: a census reports the container's
//! declared facts (CRC-32 included) after verifying the
//! structure that carries them (ZIP local headers and
//! data extents; RAR header CRCs); declared CRCs are
//! *verified* at extraction, and the census record
//! says so.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::{
    GAME_EXTRACT_BYTES_MAX, RAR_ENTRIES_MAX, RAR_TARGET_BYTES_MAX, ZIP_ENTRIES_MAX,
    ZIP_TARGET_BYTES_MAX,
};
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
    FathomError::new(ErrorCode::UnsupportedTarget, message.into()).with_target("archive container")
}

fn truncated(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::Truncated, message.into()).with_target("archive container")
}

fn resource(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::ResourceConstraint, message.into()).with_target("archive container")
}

fn unavailable(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::TargetUnavailable, message.into()).with_target("archive container")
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

/// Why a compressed RAR entry has no decoder yet (the
/// refusal named in every codec refusal, at extraction and
/// in the manifest). This refusal is the placeholder for
/// the clean-room RAR codec programme (MSD-RAR-SPIKE
/// route B): when that fill lands it *deletes* this refusal
/// and decodes — the census and the stored path around it
/// do not change.
pub const RAR_CODEC_UNSUPPORTED: &str = "rar_codec_unsupported";

/// Why an archive with encrypted headers is refused whole
/// (named in the refusal). Header encryption seals the
/// entry table itself; no password is held, so not even a
/// census is possible.
pub const RAR_ENCRYPTED_HEADERS: &str = "rar_encrypted_headers";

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
// RAR model and container parser (RAR4 + RAR5).
//
// Ported from the clean-room spike's proven design
// (MSD-RAR-SPIKE): the parser was written there from
// RARLAB's published container notes (RAR 3.93 technote
// for RAR4, the RAR 5.0 note for RAR5) plus black-box
// observation of estate-held archives, and reconciled
// against the whole corpus (97 archives, 136,271 entries,
// zero header-CRC failures). No UnRAR, RAR/WinRAR, 7-Zip,
// or third-party decoder source informed either
// implementation. The container grammar is documented;
// the compression codec is not (see RAR_CODEC_UNSUPPORTED).

/// Largest RAR5 header body this reader will stage (the
/// documented bound the spike enforced).
const RAR5_HEADER_BYTES_MAX: u64 = 2 * 1024 * 1024;
/// Window searched for a RAR signature at parse time; an
/// SFX stub can precede the archive proper.
const RAR_SIGNATURE_SEARCH_BYTES: u64 = 1024 * 1024;

/// Which RAR container generation a signature (and the
/// header grammar that follows it) belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RarFormat {
    Rar4,
    Rar5,
}

impl RarFormat {
    /// The census label ("rar4" / "rar5").
    pub fn label(self) -> &'static str {
        match self {
            RarFormat::Rar4 => "rar4",
            RarFormat::Rar5 => "rar5",
        }
    }
}

/// One file or service header's declared facts, in archive
/// order. Sizes are `None` where the header itself leaves
/// them undeclared (a RAR5 header can omit the unpacked
/// size; a RAR4 method byte outside 0x30..=0x35 leaves the
/// method unclassifiable).
#[derive(Clone, Debug)]
pub struct RarEntry {
    pub crc32: Option<u32>,
    pub data_offset: u64,
    pub dictionary: Option<String>,
    pub directory: bool,
    pub encrypted: bool,
    pub extra_types: Vec<u64>,
    pub header_offset: u64,
    pub host_os: Option<u64>,
    pub method: Option<u8>,
    pub name: String,
    pub packed_size: Option<u64>,
    pub service: bool,
    pub solid: bool,
    pub split_after: bool,
    pub split_before: bool,
    pub unpacked_size: Option<u64>,
    pub unpack_version: Option<u64>,
}

/// A parsed RAR archive: every header CRC verified, the
/// entry table in archive order, the walk's end state
/// reported as facts (an archive whose walk reaches the
/// file end without an end-of-archive marker is censused
/// with `end_seen: false` and an evidence unknown, never
/// silently rounded up to complete).
#[derive(Clone, Debug)]
pub struct RarArchive {
    pub archive_flags: Option<u64>,
    pub end_seen: bool,
    pub entries: Vec<RarEntry>,
    pub format: RarFormat,
    pub signature_offset: u64,
    pub solid: bool,
    pub trailing_bytes: u64,
    pub volume: bool,
    pub volume_number: Option<u64>,
}

/// Human name of a RAR compression method number, in the
/// spike's labels.
pub fn rar_method_name(format: RarFormat, method: Option<u8>) -> String {
    match method {
        Some(0) => "stored".to_string(),
        Some(method) => match format {
            RarFormat::Rar5 => format!("lz-{method}"),
            RarFormat::Rar4 => format!("codec-{method}"),
        },
        None => "unknown".to_string(),
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Read exactly `buf.len()` bytes at `offset` for the RAR
/// reader, with RAR-worded errors.
fn rar_read_exact_at(
    file: &mut File,
    offset: u64,
    buf: &mut [u8],
    what: &str,
) -> Result<(), FathomError> {
    file.seek(SeekFrom::Start(offset))
        .map_err(|error| unavailable(format!("cannot seek to {what}: {error}")))?;
    file.read_exact(buf).map_err(|_| {
        truncated(format!(
            "rar {what} is truncated (needs {} bytes at offset {offset})",
            buf.len()
        ))
    })
}

/// Locate a RAR signature in the first
/// [`RAR_SIGNATURE_SEARCH_BYTES`] of the file (an SFX stub
/// can precede the archive). Signature only — a file
/// extension is never evidence.
fn find_rar_signature(file: &mut File, file_len: u64) -> Result<(RarFormat, u64), FathomError> {
    let window = file_len.min(RAR_SIGNATURE_SEARCH_BYTES);
    let mut prefix = vec![0_u8; window as usize];
    rar_read_exact_at(file, 0, &mut prefix, "signature window")?;
    let mut candidates: Vec<(usize, RarFormat)> = Vec::new();
    if let Some(at) = find_subslice(&prefix, &RAR5_SIGNATURE) {
        candidates.push((at, RarFormat::Rar5));
    }
    if let Some(at) = find_subslice(&prefix, &RAR4_SIGNATURE) {
        candidates.push((at, RarFormat::Rar4));
    }
    candidates.sort_by_key(|(at, _)| *at);
    match candidates.into_iter().next() {
        Some((at, format)) => Ok((format, at as u64)),
        None => Err(unsupported(
            "no RAR4/RAR5 signature in the first 1 MiB (not a rar archive, or its signature lies past the SFX search window)",
        )),
    }
}

/// Whether a RAR signature appears in the search window
/// (the container dispatch's SFX routing check; the census
/// itself re-validates everything).
fn rar_signature_present(file: &mut File, file_len: u64) -> bool {
    let window = file_len.min(RAR_SIGNATURE_SEARCH_BYTES) as usize;
    let mut prefix = vec![0_u8; window];
    if file.seek(SeekFrom::Start(0)).is_err() || file.read_exact(&mut prefix).is_err() {
        return false;
    }
    find_subslice(&prefix, &RAR5_SIGNATURE).is_some()
        || find_subslice(&prefix, &RAR4_SIGNATURE).is_some()
}

/// A variable-length-integer reader over a staged header
/// body (the RAR5 header grammar is vint-framed).
struct VintReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> VintReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        VintReader { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn read(&mut self, count: usize) -> Result<&'a [u8], FathomError> {
        if self.pos + count > self.data.len() {
            return Err(mismatch("rar5 header field overruns the header body"));
        }
        let out = &self.data[self.pos..self.pos + count];
        self.pos += count;
        Ok(out)
    }

    fn vint(&mut self) -> Result<u64, FathomError> {
        let mut value: u64 = 0;
        let mut shift: u32 = 0;
        let start = self.pos;
        loop {
            if self.pos >= self.data.len() {
                return Err(truncated(
                    "rar5 header ends inside a variable-length integer",
                ));
            }
            if self.pos - start >= 10 {
                return Err(mismatch(
                    "rar5 variable-length integer is longer than the documented 10-byte form",
                ));
            }
            let byte = self.data[self.pos];
            self.pos += 1;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
        }
        Ok(value)
    }

    fn u32(&mut self) -> Result<u32, FathomError> {
        let bytes = self.read(4)?;
        Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
    }
}

/// The type numbers of a RAR5 header's extra records, in
/// order (the census inventories them; the encryption
/// record, type 1, is what marks an entry file-encrypted).
fn parse_rar5_extra_records(raw: &[u8]) -> Result<Vec<u64>, FathomError> {
    let mut types: Vec<u64> = Vec::new();
    let mut reader = VintReader::new(raw);
    while reader.remaining() > 0 {
        let size = reader.vint()?;
        if size == 0 {
            return Err(mismatch("rar5 extra record declares a zero size"));
        }
        let record_start = reader.pos;
        let record_type = reader.vint()?;
        types.push(record_type);
        let consumed = (reader.pos - record_start) as u64;
        if consumed > size || size - consumed > reader.remaining() as u64 {
            return Err(mismatch("rar5 extra record overruns the extra area"));
        }
        reader.read((size - consumed) as usize)?;
    }
    Ok(types)
}

/// Parse a RAR archive from an open file: signature
/// search, then the format's header walk with every
/// header CRC verified. Fails closed: a corrupt or
/// truncated header is an error naming the defect, never
/// a partial census; encrypted headers are refused by
/// name (see [`RAR_ENCRYPTED_HEADERS`]).
pub fn parse_rar(file: &mut File, file_len: u64) -> Result<RarArchive, FathomError> {
    if file_len > RAR_TARGET_BYTES_MAX {
        return Err(resource(format!(
            "rar target is {file_len} bytes, over RAR_TARGET_BYTES_MAX ({RAR_TARGET_BYTES_MAX})"
        )));
    }
    let (format, signature_offset) = find_rar_signature(file, file_len)?;
    match format {
        RarFormat::Rar4 => parse_rar4(file, file_len, signature_offset),
        RarFormat::Rar5 => parse_rar5(file, file_len, signature_offset),
    }
}

fn parse_rar5(
    file: &mut File,
    file_len: u64,
    signature_offset: u64,
) -> Result<RarArchive, FathomError> {
    let mut entries: Vec<RarEntry> = Vec::new();
    let mut archive_flags: Option<u64> = None;
    let mut archive_solid = false;
    let mut archive_volume = false;
    let mut volume_number: Option<u64> = None;
    let mut end_seen = false;
    let mut pos = signature_offset + RAR5_SIGNATURE.len() as u64;
    while pos < file_len {
        let header_offset = pos;
        let mut crc_bytes = [0_u8; 4];
        rar_read_exact_at(file, header_offset, &mut crc_bytes, "rar5 header CRC")?;
        let stored_crc = u32::from_le_bytes(crc_bytes);
        // The header-size vint is read byte by byte: its
        // raw bytes are part of the header CRC exactly as
        // stored.
        let mut raw_size: Vec<u8> = Vec::new();
        let mut header_size: u64 = 0;
        let mut shift: u32 = 0;
        loop {
            let mut byte = [0_u8; 1];
            rar_read_exact_at(
                file,
                header_offset + 4 + raw_size.len() as u64,
                &mut byte,
                "rar5 header size",
            )?;
            raw_size.push(byte[0]);
            header_size |= u64::from(byte[0] & 0x7f) << shift;
            if byte[0] & 0x80 == 0 {
                break;
            }
            shift += 7;
            if raw_size.len() > 3 {
                return Err(mismatch(format!(
                    "rar5 header size at {header_offset} exceeds the documented 3-byte form"
                )));
            }
        }
        if header_size > RAR5_HEADER_BYTES_MAX {
            return Err(resource(format!(
                "rar5 header at {header_offset} declares {header_size} bytes, over the documented 2 MiB bound"
            )));
        }
        let mut body = vec![0_u8; header_size as usize];
        rar_read_exact_at(
            file,
            header_offset + 4 + raw_size.len() as u64,
            &mut body,
            "rar5 header body",
        )?;
        let mut crc = Crc32::new();
        crc.update(&raw_size);
        crc.update(&body);
        if crc.finish() != stored_crc {
            return Err(mismatch(format!(
                "rar5 header CRC mismatch at {header_offset}: stored {stored_crc:08x}, computed {:08x}",
                crc.finish()
            )));
        }
        let mut reader = VintReader::new(&body);
        let header_type = reader.vint()?;
        let header_flags = reader.vint()?;
        let extra_size = if header_flags & 0x0001 != 0 {
            reader.vint()?
        } else {
            0
        };
        let data_size = if header_flags & 0x0002 != 0 {
            reader.vint()?
        } else {
            0
        };
        if extra_size as usize > body.len() {
            return Err(mismatch(format!(
                "rar5 header at {header_offset} declares an extra area larger than the header"
            )));
        }
        let extra_start = body.len() - extra_size as usize;
        if reader.pos > extra_start {
            return Err(mismatch(format!(
                "rar5 header at {header_offset} has fields that overrun its extra area"
            )));
        }
        let data_offset = header_offset + 4 + raw_size.len() as u64 + header_size;
        data_offset
            .checked_add(data_size)
            .filter(|end| *end <= file_len)
            .ok_or_else(|| {
                truncated(format!(
                    "rar5 block at {header_offset} declares {data_size} data bytes, overrunning the file"
                ))
            })?;
        match header_type {
            1 => {
                let flags = reader.vint()?;
                archive_flags = Some(flags);
                archive_volume = flags & 0x0001 != 0;
                archive_solid = flags & 0x0004 != 0;
                if flags & 0x0002 != 0 {
                    volume_number = Some(reader.vint()?);
                }
            }
            2 | 3 => {
                let file_flags = reader.vint()?;
                let unpacked = reader.vint()?;
                let _attrs = reader.vint()?;
                if file_flags & 0x0002 != 0 {
                    reader.u32()?;
                }
                let data_crc = if file_flags & 0x0004 != 0 {
                    Some(reader.u32()?)
                } else {
                    None
                };
                let comp = reader.vint()?;
                let host_os = reader.vint()?;
                let name_len = reader.vint()?;
                let name_raw = reader.read(name_len as usize)?;
                let name = String::from_utf8_lossy(name_raw).into_owned();
                let extra_types = if extra_size > 0 {
                    parse_rar5_extra_records(&body[extra_start..])?
                } else {
                    Vec::new()
                };
                let comp_version = comp & 0x3f;
                let method = ((comp >> 7) & 0x7) as u8;
                let dict_code = (comp >> 10) & 0x1f;
                let dictionary = if comp_version == 0 {
                    format!(
                        "{} KiB nominal (dict code {dict_code})",
                        128 * (1_u64 << dict_code)
                    )
                } else {
                    format!("version-1 dictionary encoding, raw code {dict_code}")
                };
                entries.push(RarEntry {
                    crc32: data_crc,
                    data_offset,
                    dictionary: Some(dictionary),
                    directory: file_flags & 0x0001 != 0 && header_type == 2,
                    encrypted: extra_types.contains(&1),
                    extra_types,
                    header_offset,
                    host_os: Some(host_os),
                    method: Some(method),
                    name,
                    packed_size: Some(data_size),
                    service: header_type == 3,
                    solid: comp & 0x0040 != 0,
                    split_after: header_flags & 0x0010 != 0,
                    split_before: header_flags & 0x0008 != 0,
                    unpacked_size: if file_flags & 0x0008 != 0 {
                        None
                    } else {
                        Some(unpacked)
                    },
                    unpack_version: Some(comp_version),
                });
                if entries.len() > RAR_ENTRIES_MAX {
                    return Err(resource(format!(
                        "rar archive declares more than RAR_ENTRIES_MAX ({RAR_ENTRIES_MAX}) entries"
                    )));
                }
            }
            4 => {
                return Err(unsupported(format!(
                    "{RAR_ENCRYPTED_HEADERS}: the archive's headers are encrypted (rar5 archive encryption header at {header_offset}); fathom does not decrypt rar headers and no password is held — the archive is refused by name"
                )));
            }
            5 => {
                end_seen = true;
            }
            _ => {}
        }
        pos = data_offset + data_size;
        if header_type == 5 {
            break;
        }
    }
    let trailing_bytes = if end_seen { file_len - pos } else { 0 };
    Ok(RarArchive {
        archive_flags,
        end_seen,
        entries,
        format: RarFormat::Rar5,
        signature_offset,
        solid: archive_solid,
        trailing_bytes,
        volume: archive_volume,
        volume_number,
    })
}

/// Decode a RAR4 entry name. With the Unicode flag the
/// field carries a plain prefix, a zero byte, and an
/// encoded Unicode name whose subformat the container
/// note does not specify; the plain prefix is reported
/// with the marker the spike used, rather than an invented
/// decoder. Without the flag the spike tried UTF-8, then
/// CP932, then CP437; Rust's standard library carries no
/// legacy code pages, so non-UTF-8 names decode lossily —
/// names are evidence labels, and sizes and CRC-32 are the
/// anchors the gates reconcile.
fn decode_rar4_name(raw: &[u8], unicode_flag: bool) -> String {
    if unicode_flag {
        let plain = raw.split(|byte| *byte == 0).next().unwrap_or(&[]);
        return format!(
            "{} [unicode-encoded suffix present]",
            String::from_utf8_lossy(plain)
        );
    }
    String::from_utf8_lossy(raw).into_owned()
}

fn parse_rar4(
    file: &mut File,
    file_len: u64,
    signature_offset: u64,
) -> Result<RarArchive, FathomError> {
    let mut entries: Vec<RarEntry> = Vec::new();
    let mut archive_flags: Option<u64> = None;
    let mut archive_solid = false;
    let mut archive_volume = false;
    let mut end_seen = false;
    let mut pos = signature_offset + RAR4_SIGNATURE.len() as u64;
    while pos < file_len {
        let mut fixed = [0_u8; 7];
        rar_read_exact_at(file, pos, &mut fixed, "rar4 block header")?;
        let head_crc = u16_at(&fixed, 0);
        let head_type = fixed[2];
        let head_flags = u16_at(&fixed, 3);
        let head_size = u64::from(u16_at(&fixed, 5));
        if head_size < 7 {
            return Err(mismatch(format!(
                "rar4 header size {head_size} at {pos} is below the 7-byte fixed header"
            )));
        }
        let mut header = vec![0_u8; head_size as usize];
        header[..7].copy_from_slice(&fixed);
        if head_size > 7 {
            rar_read_exact_at(file, pos + 7, &mut header[7..], "rar4 block header")?;
        }
        let mut crc = Crc32::new();
        crc.update(&header[2..]);
        if (crc.finish() & 0xffff) as u16 != head_crc {
            return Err(mismatch(format!(
                "rar4 header CRC mismatch at {pos}: stored {head_crc:04x}, computed {:04x}",
                crc.finish() & 0xffff
            )));
        }
        let add_size = if head_flags & 0x8000 != 0 && head_size >= 11 {
            u64::from(u32_at(&header, 7))
        } else {
            0
        };
        // The walk's advance past this block's data area.
        // File headers carry their full 64-bit packed size
        // (the spike's u32 add-size advance is a latent
        // defect for >4 GiB RAR4 entries that its corpus
        // never exercised; the values agree wherever the
        // packed size fits in 32 bits, which is every
        // archive the spike reconciled).
        let mut data_size = if head_flags & 0x8000 != 0 {
            add_size
        } else {
            0
        };
        match head_type {
            0x73 => {
                archive_flags = Some(u64::from(head_flags));
                archive_volume = head_flags & 0x0001 != 0;
                archive_solid = head_flags & 0x0008 != 0;
            }
            0x74 => {
                if head_size < 32 {
                    return Err(mismatch(format!(
                        "rar4 file header at {pos} is {head_size} bytes, below the 32-byte fixed part"
                    )));
                }
                let mut pack_size = u64::from(u32_at(&header, 7));
                let mut unp_size = u64::from(u32_at(&header, 11));
                let host_os = header[15];
                let file_crc = u32_at(&header, 16);
                let unp_ver = header[24];
                let method_raw = header[25];
                let name_size = usize::from(u16_at(&header, 26));
                let mut name_start = 32_usize;
                if head_flags & 0x0100 != 0 {
                    if head_size < 40 {
                        return Err(mismatch(format!(
                            "rar4 file header at {pos} declares high size fields but is {head_size} bytes"
                        )));
                    }
                    pack_size |= u64::from(u32_at(&header, 32)) << 32;
                    unp_size |= u64::from(u32_at(&header, 36)) << 32;
                    name_start = 40;
                }
                if name_start + name_size > header.len() {
                    return Err(mismatch(format!(
                        "rar4 file name at {pos} overruns the header"
                    )));
                }
                let name_raw = &header[name_start..name_start + name_size];
                let name = decode_rar4_name(name_raw, head_flags & 0x0200 != 0);
                let method = if (0x30..=0x35).contains(&method_raw) {
                    Some(method_raw - 0x30)
                } else {
                    None
                };
                let directory = head_flags & 0x00e0 == 0x00e0;
                let dict_code = usize::from((head_flags >> 5) & 0x7);
                const DICT_SIZES: [u64; 7] = [64, 128, 256, 512, 1024, 2048, 4096];
                let dictionary = if directory {
                    "directory marker".to_string()
                } else {
                    match DICT_SIZES.get(dict_code) {
                        Some(size) => format!("{size} KiB nominal"),
                        None => format!("unknown dictionary code {dict_code}"),
                    }
                };
                entries.push(RarEntry {
                    crc32: Some(file_crc),
                    data_offset: pos + head_size,
                    dictionary: Some(dictionary),
                    directory,
                    encrypted: head_flags & 0x0004 != 0,
                    extra_types: Vec::new(),
                    header_offset: pos,
                    host_os: Some(u64::from(host_os)),
                    method,
                    name,
                    packed_size: Some(pack_size),
                    service: false,
                    solid: head_flags & 0x0010 != 0,
                    split_after: head_flags & 0x0002 != 0,
                    split_before: head_flags & 0x0001 != 0,
                    unpacked_size: Some(unp_size),
                    unpack_version: Some(u64::from(unp_ver)),
                });
                if entries.len() > RAR_ENTRIES_MAX {
                    return Err(resource(format!(
                        "rar archive declares more than RAR_ENTRIES_MAX ({RAR_ENTRIES_MAX}) entries"
                    )));
                }
                data_size = pack_size;
            }
            0x7b => {
                end_seen = true;
            }
            _ => {}
        }
        let advance = head_size.checked_add(data_size).ok_or_else(|| {
            truncated(format!(
                "rar4 block at {pos} declares an advance past the file"
            ))
        })?;
        pos = pos
            .checked_add(advance)
            .filter(|end| *end <= file_len)
            .ok_or_else(|| {
                truncated(format!(
                    "rar4 block at {pos} overruns the file (header {head_size} + data {data_size} bytes)"
                ))
            })?;
        if head_type == 0x7b {
            break;
        }
    }
    let trailing_bytes = if end_seen { file_len - pos } else { 0 };
    Ok(RarArchive {
        archive_flags,
        end_seen,
        entries,
        format: RarFormat::Rar4,
        signature_offset,
        solid: archive_solid,
        trailing_bytes,
        volume: archive_volume,
        volume_number: None,
    })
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
                return Ok((
                    tail_start + i as u64,
                    tail[i..i + EOCD_BYTES as usize].to_vec(),
                ));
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
        read_exact_at(
            file,
            zip64_eocd_offset,
            &mut record,
            "zip64 end of central directory",
        )?;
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
            truncated(
                "zip central directory overruns the file (its declared size runs past the end)",
            )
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
        read_exact_at(
            file,
            variable_start,
            &mut variable,
            "central directory entry name",
        )?;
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
                let read = source.read(&mut buffer).map_err(|error| {
                    unavailable(format!("cannot read entry '{}': {error}", entry.name))
                })?;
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
        std::fs::create_dir_all(parent)
            .map_err(|error| unavailable(format!("cannot create {}: {error}", parent.display())))?;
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
fn census_zip(tool: &'static str, config: &Config, path: &Path) -> Result<Value, FathomError> {
    let subject = subject_for_file_with_bound(path, ZIP_TARGET_BYTES_MAX)?;
    let subject_sha256 = subject.sha256.clone();
    let file_len = subject.size_bytes;
    let mut file =
        File::open(path).map_err(|error| unavailable(format!("cannot open target: {error}")))?;
    let archive = parse_zip(&mut file, file_len)?;
    let file_count = archive.entries.iter().filter(|e| !e.directory).count();
    let dir_count = archive.entries.len() - file_count;
    let total_stored: u64 = archive.entries.iter().map(|e| e.compressed_size).sum();
    let total_declared: u64 = archive.entries.iter().map(|e| e.uncompressed_size).sum();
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

/// Archive container census by signature: ZIP and RAR
/// are censused in full (see `inspect_zip_archive` and
/// `inspect_rar_archive`); 7z is refused by name with the
/// reason and the cure scope; anything else is refused as
/// unrecognised. A RAR signature past an SFX stub routes
/// to the RAR census too — signature is evidence, a file
/// extension never is.
pub fn inspect_archive_container(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let mut file =
        File::open(&path).map_err(|error| unavailable(format!("cannot open target: {error}")))?;
    let mut head = [0_u8; 8];
    let read = file
        .read(&mut head)
        .map_err(|error| unavailable(format!("cannot read target: {error}")))?;
    match detect_format(&head[..read]) {
        Some(ContainerFormat::Zip) => census_zip("inspect_archive_container", config, &path),
        Some(ContainerFormat::SevenZip) => Err(unsupported(SEVEN_Z_REFUSAL)),
        Some(ContainerFormat::Rar) => census_rar("inspect_archive_container", config, &path),
        None => {
            let file_len = file.metadata().map(|metadata| metadata.len()).unwrap_or(0);
            if rar_signature_present(&mut file, file_len) {
                census_rar("inspect_archive_container", config, &path)
            } else {
                Err(unsupported(
                    "unrecognised archive container: the leading bytes match no zip, 7z, or rar signature",
                ))
            }
        }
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
    let mut file =
        File::open(&path).map_err(|error| unavailable(format!("cannot open target: {error}")))?;
    let archive = parse_zip(&mut file, file_len)?;
    let rows = extract_zip_files(&mut file, &archive, &output_dir, GAME_EXTRACT_BYTES_MAX);
    let count_status = |status: &str| rows.iter().filter(|row| row["status"] == status).count();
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

// ----------------------------------------------------------------
// RAR stored extraction, census, and tool handlers.

/// Decode one RAR entry into `out`, verifying the decoded
/// size against the header as it streams. Only stored
/// entries decode: encrypted, volume-split, and compressed
/// entries are refused by name — compressed entries with
/// the [`RAR_CODEC_UNSUPPORTED`] placeholder refusal. CRC
/// verification is the caller's step (it owns the running
/// CRC).
fn decode_rar_entry<W: Write>(
    file: &mut File,
    format: RarFormat,
    entry: &RarEntry,
    out: &mut W,
    crc: &mut Crc32,
) -> Result<u64, FathomError> {
    if entry.encrypted {
        return Err(unsupported(format!(
            "rar entry '{}' is file-encrypted; fathom does not decrypt rar entries",
            entry.name
        )));
    }
    if entry.split_before || entry.split_after {
        return Err(unsupported(format!(
            "rar entry '{}' is split across archive volumes; extraction needs the complete volume set in one place, and this reader extracts entries whole in a single volume only",
            entry.name
        )));
    }
    let method = entry.method.ok_or_else(|| {
        mismatch(format!(
            "rar entry '{}' declares a method byte outside the documented range; the entry cannot be classified, let alone decoded",
            entry.name
        ))
    })?;
    if method != 0 {
        return Err(unsupported(format!(
            "{RAR_CODEC_UNSUPPORTED}: rar entry '{}' uses compression method {method} ({}); RARLAB does not publish the RAR codec and the estate's clean-room codec programme has not landed — the container census (inspect_rar_archive) reads this archive, but this entry's content cannot be decoded yet",
            entry.name,
            rar_method_name(format, entry.method)
        )));
    }
    let packed = entry.packed_size.ok_or_else(|| {
        mismatch(format!(
            "rar entry '{}' declares no packed size; a stored entry's extent cannot be verified",
            entry.name
        ))
    })?;
    let unpacked = entry.unpacked_size.ok_or_else(|| {
        mismatch(format!(
            "rar entry '{}' declares no unpacked size; a stored entry's size cannot be verified",
            entry.name
        ))
    })?;
    if packed != unpacked {
        return Err(mismatch(format!(
            "rar entry '{}' is stored but declares packed size {packed} != unpacked size {unpacked}; the header is inconsistent",
            entry.name
        )));
    }
    file.seek(SeekFrom::Start(entry.data_offset))
        .map_err(|error| unavailable(format!("cannot seek to entry '{}': {error}", entry.name)))?;
    let mut produced: u64 = 0;
    let mut buffer = [0_u8; CHUNK_BYTES];
    let mut source = (&*file).take(packed);
    loop {
        let read = source
            .read(&mut buffer)
            .map_err(|error| unavailable(format!("cannot read entry '{}': {error}", entry.name)))?;
        if read == 0 {
            break;
        }
        produced = produced
            .checked_add(read as u64)
            .filter(|total| *total <= unpacked)
            .ok_or_else(|| {
                mismatch(format!(
                    "rar entry '{}' decodes past its declared size of {unpacked} bytes",
                    entry.name
                ))
            })?;
        crc.update(&buffer[..read]);
        out.write_all(&buffer[..read]).map_err(|error| {
            unavailable(format!("cannot write entry '{}': {error}", entry.name))
        })?;
    }
    if produced != unpacked {
        return Err(mismatch(format!(
            "rar entry '{}' decoded to {produced} bytes; the header declares {unpacked}",
            entry.name
        )));
    }
    Ok(produced)
}

/// Decode one stored RAR entry fully into memory,
/// verifying size and (where the header declares one)
/// CRC-32. Used by the extractor's tests and gates.
pub fn extract_rar_entry_bytes(
    file: &mut File,
    format: RarFormat,
    entry: &RarEntry,
) -> Result<Vec<u8>, FathomError> {
    let mut out: Vec<u8> = Vec::new();
    let mut crc = Crc32::new();
    decode_rar_entry(file, format, entry, &mut out, &mut crc)?;
    if let Some(expected) = entry.crc32
        && crc.finish() != expected
    {
        return Err(mismatch(format!(
            "rar entry '{}' CRC-32 mismatch: decoded {:08x}, the header declares {:08x}",
            entry.name,
            crc.finish(),
            expected
        )));
    }
    Ok(out)
}

/// Stream one stored RAR entry to `destination` (via a
/// `.part` temp file renamed into place only after the
/// size and CRC-32 verify). Returns (bytes, sha256 hex)
/// of the written content.
fn write_rar_entry(
    file: &mut File,
    format: RarFormat,
    entry: &RarEntry,
    destination: &Path,
) -> Result<(u64, String), FathomError> {
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| unavailable(format!("cannot create {}: {error}", parent.display())))?;
    }
    let temp = destination.with_extension("part");
    let mut sink = std::fs::File::create(&temp)
        .map_err(|error| unavailable(format!("cannot write {}: {error}", temp.display())))?;
    let mut crc = Crc32::new();
    let mut hasher = Sha256::new();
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
        decode_rar_entry(file, format, entry, &mut writer, &mut crc)
    };
    drop(sink);
    let bytes = match decode_result {
        Ok(bytes) => bytes,
        Err(error) => {
            std::fs::remove_file(&temp).ok();
            return Err(error);
        }
    };
    if let Some(expected) = entry.crc32
        && crc.finish() != expected
    {
        std::fs::remove_file(&temp).ok();
        return Err(mismatch(format!(
            "rar entry '{}' CRC-32 mismatch: decoded {:08x}, the header declares {:08x}",
            entry.name,
            crc.finish(),
            expected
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

/// Extract every whole, stored file entry of a parsed RAR
/// archive under `budget` total written bytes. One
/// manifest row per entry (directories and service
/// entries included); a refused entry is a row with its
/// refusal in the status, never a silent skip.
fn extract_rar_files(
    file: &mut File,
    archive: &RarArchive,
    output_dir: &Path,
    budget: u64,
) -> Vec<Value> {
    let mut rows: Vec<Value> = Vec::with_capacity(archive.entries.len());
    let mut spent: u64 = 0;
    for entry in &archive.entries {
        let mut row = json!({
            "crc32": entry.crc32.map(|crc| format!("{crc:08x}")),
            "declared_bytes": entry.unpacked_size,
            "method": entry.method,
            "method_name": rar_method_name(archive.format, entry.method),
            "path": entry.name,
            "stored_bytes": entry.packed_size,
        });
        let refuse = |row: &mut Value, status: &str| {
            row["bytes"] = json!(0);
            row["sha256"] = Value::Null;
            row["status"] = json!(status);
        };
        if entry.directory {
            refuse(&mut row, "directory");
            rows.push(row);
            continue;
        }
        if entry.service {
            refuse(&mut row, "service");
            rows.push(row);
            continue;
        }
        let rel = match safe_entry_relpath(&entry.name) {
            Some(rel) => rel,
            None => {
                refuse(&mut row, "refused_path");
                rows.push(row);
                continue;
            }
        };
        if entry.encrypted {
            refuse(&mut row, "refused_encrypted");
            rows.push(row);
            continue;
        }
        if entry.split_before || entry.split_after {
            refuse(&mut row, "refused_split");
            rows.push(row);
            continue;
        }
        if entry.method != Some(0) {
            refuse(&mut row, RAR_CODEC_UNSUPPORTED);
            if entry.method.is_none() {
                row["reason"] = json!(
                    "the entry's method byte is outside the documented range; it cannot be classified as a codec stream"
                );
            }
            rows.push(row);
            continue;
        }
        let declared = entry.unpacked_size.or(entry.packed_size).unwrap_or(0);
        if spent + declared > budget {
            refuse(&mut row, "skipped_budget");
            rows.push(row);
            continue;
        }
        match write_rar_entry(file, archive.format, entry, &output_dir.join(&rel)) {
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

/// The census body shared by `inspect_rar_archive` and
/// `inspect_archive_container` (which delegates here for
/// RAR after its signature check).
fn census_rar(tool: &'static str, config: &Config, path: &Path) -> Result<Value, FathomError> {
    let subject = subject_for_file_with_bound(path, RAR_TARGET_BYTES_MAX)?;
    let subject_sha256 = subject.sha256.clone();
    let file_len = subject.size_bytes;
    let mut file =
        File::open(path).map_err(|error| unavailable(format!("cannot open target: {error}")))?;
    let archive = parse_rar(&mut file, file_len)?;
    let file_count = archive
        .entries
        .iter()
        .filter(|e| !e.directory && !e.service)
        .count();
    let dir_count = archive.entries.iter().filter(|e| e.directory).count();
    let service_count = archive.entries.iter().filter(|e| e.service).count();
    let stored_count = archive
        .entries
        .iter()
        .filter(|e| !e.directory && !e.service && e.method == Some(0))
        .count();
    let compressed_count = archive
        .entries
        .iter()
        .filter(|e| !e.directory && !e.service && matches!(e.method, Some(m) if m != 0))
        .count();
    let encrypted_count = archive.entries.iter().filter(|e| e.encrypted).count();
    let split_count = archive
        .entries
        .iter()
        .filter(|e| e.split_before || e.split_after)
        .count();
    let total_packed: u64 = archive.entries.iter().filter_map(|e| e.packed_size).sum();
    let total_unpacked: u64 = archive.entries.iter().filter_map(|e| e.unpacked_size).sum();
    let rows: Vec<Value> = archive
        .entries
        .iter()
        .map(|entry| {
            json!({
                "crc32": entry.crc32.map(|crc| format!("{crc:08x}")),
                "data_offset": entry.data_offset,
                "dictionary": entry.dictionary,
                "directory": entry.directory,
                "encrypted": entry.encrypted,
                "extra_types": entry.extra_types,
                "header_offset": entry.header_offset,
                "host_os": entry.host_os,
                "key": entry.name,
                "method": entry.method,
                "method_name": rar_method_name(archive.format, entry.method),
                "name": entry.name,
                "packed_bytes": entry.packed_size,
                "service": entry.service,
                "solid": entry.solid,
                "split_after": entry.split_after,
                "split_before": entry.split_before,
                "unpacked_bytes": entry.unpacked_size,
                "unpack_version": entry.unpack_version,
            })
        })
        .collect();
    let record = json!({
        "archive_flags": archive.archive_flags,
        "compressed_entries": compressed_count,
        "content_anchor": "per-entry CRC-32 declared in the file headers; the census verifies every header CRC, stored entries are verified against the declared CRC-32 at extraction (extract_rar_archive), and compressed entries are refused as rar_codec_unsupported until the clean-room codec programme lands",
        "directories": dir_count,
        "encrypted_entries": encrypted_count,
        "end_seen": archive.end_seen,
        "entries": archive.entries.len(),
        "files": file_count,
        "format": archive.format.label(),
        "service_entries": service_count,
        "signature_offset": archive.signature_offset,
        "solid": archive.solid,
        "split_entries": split_count,
        "stored_entries": stored_count,
        "total_packed_bytes": total_packed,
        "total_unpacked_bytes": total_unpacked,
        "trailing_bytes": archive.trailing_bytes,
        "volume": archive.volume,
        "volume_number": archive.volume_number,
    });
    let document = json!({
        "rar_archive": record.clone(),
        "rar_entries": rows.clone(),
        "rar_entries_total": archive.entries.len(),
        "rar_entries_truncated": false,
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
    evidence.add_finding(Finding::new("rar_archive", Confidence::Observed, facts));
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({"entries": rows, "returned": archive.entries.len(), "total": archive.entries.len()}),
    ));
    if !archive.end_seen {
        evidence.add_unknown(
            "end_of_archive",
            "the header walk reached the end of the file without an end-of-archive marker; the census reports every complete header it verified, and the missing terminator is recorded, not concealed",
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
    evidence.coverage.examined = archive.entries.len() as u64;
    evidence.coverage.total = archive.entries.len() as u64;
    evidence.coverage.exhaustive = true;
    Ok(evidence.to_value())
}

/// RAR archive census: the header walk per entry — name,
/// compression method and dictionary, split/solid/
/// encryption flags, CRC-32, packed and declared sizes —
/// with every header CRC verified.
pub fn inspect_rar_archive(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    census_rar("inspect_rar_archive", config, &path)
}

/// Extract one RAR archive's stored files to a
/// caller-named output directory with a manifest. Reuses
/// the census reader's parse exactly, so extraction can
/// never disagree with the census about what an archive
/// declares. Every written file is size- and CRC-32-
/// verified before it lands; entry paths are confined to
/// the output directory; compressed, encrypted, and
/// volume-split entries are refused per entry, by name,
/// in the manifest.
pub fn extract_rar_archive(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_dir =
        paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let subject = subject_for_file_with_bound(&path, RAR_TARGET_BYTES_MAX)?;
    let subject_sha256 = subject.sha256.clone();
    let file_len = subject.size_bytes;
    let mut file =
        File::open(&path).map_err(|error| unavailable(format!("cannot open target: {error}")))?;
    let archive = parse_rar(&mut file, file_len)?;
    let rows = extract_rar_files(&mut file, &archive, &output_dir, GAME_EXTRACT_BYTES_MAX);
    let count_status = |status: &str| rows.iter().filter(|row| row["status"] == status).count();
    let extracted = count_status("extracted");
    let bytes_written: u64 = rows
        .iter()
        .map(|row| row["bytes"].as_u64().unwrap_or(0))
        .sum();
    let manifest = json!({
        "container": path.file_name().map(|name| name.to_string_lossy().into_owned()),
        "entries": rows,
        "format": "fathom-rar-manifest/1",
        "notes": [
            "every written file is verified against its header size and CRC-32 (where the header declares one) before landing",
            "stored entries only: compressed entries are refused per entry as rar_codec_unsupported — the placeholder for the clean-room RAR codec programme (MSD-RAR-SPIKE); encrypted and volume-split entries are refused by name",
        ],
        "target": path.display().to_string(),
        "target_sha256": subject_sha256,
        "tool": "extract_rar_archive",
        "totals": {
            "bytes_written": bytes_written,
            "directories": count_status("directory"),
            "entries": archive.entries.len(),
            "extracted": extracted,
            "rar_codec_unsupported": count_status(RAR_CODEC_UNSUPPORTED),
            "refused_crc": count_status("refused_crc"),
            "refused_encrypted": count_status("refused_encrypted"),
            "refused_path": count_status("refused_path"),
            "refused_split": count_status("refused_split"),
            "service": count_status("service"),
            "skipped_budget": count_status("skipped_budget"),
            "unreadable": count_status("unreadable"),
        },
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
        match proof::retain_export(config, &subject_sha256, "rar_extract", &manifest) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    let mut evidence = Evidence::new("extract_rar_archive", "archive");
    evidence.subject = Some(subject);
    evidence.add_finding(Finding::new(
        "rar_extract",
        Confidence::Observed,
        json!({
            "bytes_written": bytes_written,
            "entries": archive.entries.len(),
            "export_digest": digest,
            "extracted": extracted,
            "output_dir": output_dir.display().to_string(),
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
        let dir = std::env::temp_dir().join(format!("fathom-archive-{tag}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fixture.zip");
        fs::write(&path, bytes).unwrap();
        path
    }

    fn parse_bytes(bytes: &[u8]) -> Result<ZipArchive, FathomError> {
        // A unique tag per call: the temp dir is per-tag,
        // and parallel tests sharing one would race on the
        // fixture path.
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let tag = format!(
            "zipparse{}",
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        );
        let path = temp_file(&tag, bytes);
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
    fn adversarial_seven_zip_refused_by_name_and_rar_detected() {
        let mut seven = SEVEN_Z_SIGNATURE.to_vec();
        seven.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(detect_format(&seven), Some(ContainerFormat::SevenZip));
        assert!(SEVEN_Z_REFUSAL.contains("7z archive: no fathom reader"));
        let mut rar = RAR5_SIGNATURE.to_vec();
        rar.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(detect_format(&rar), Some(ContainerFormat::Rar));
        // RAR is read, not refused: only its codec is, and
        // by this exact name.
        assert_eq!(RAR_CODEC_UNSUPPORTED, "rar_codec_unsupported");
        assert_eq!(RAR_ENCRYPTED_HEADERS, "rar_encrypted_headers");
        assert_eq!(detect_format(b"MZ and some bytes"), None);
    }

    // --------------------------------------------------
    // RAR fixtures and tests.

    fn vint_bytes(mut value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
        out
    }

    /// Assemble one RAR5 header (CRC + size vint + body)
    /// the way a real archiver writes one: the CRC covers
    /// the raw size bytes and the body.
    fn rar5_header(body: &[u8]) -> Vec<u8> {
        let size = vint_bytes(body.len() as u64);
        let mut crc_input = size.clone();
        crc_input.extend_from_slice(body);
        let mut out = crc32(&crc_input).to_le_bytes().to_vec();
        out.extend_from_slice(&size);
        out.extend_from_slice(body);
        out
    }

    fn rar5_main_header(archive_flags: u64) -> Vec<u8> {
        let mut body = vint_bytes(1);
        body.extend_from_slice(&vint_bytes(0));
        body.extend_from_slice(&vint_bytes(archive_flags));
        if archive_flags & 0x0002 != 0 {
            body.extend_from_slice(&vint_bytes(0));
        }
        rar5_header(&body)
    }

    fn rar5_end_header() -> Vec<u8> {
        let mut body = vint_bytes(5);
        body.extend_from_slice(&vint_bytes(0));
        body.extend_from_slice(&vint_bytes(0));
        rar5_header(&body)
    }

    /// A RAR5 file (type 2) or service (type 3) block:
    /// header bytes followed by the entry's data area. The
    /// compression-info field packs version 0, the given
    /// method, dictionary code 0; the data CRC is always
    /// declared.
    fn rar5_file_block(
        header_type: u64,
        name: &str,
        data: &[u8],
        method: u8,
        header_flags: u64,
        file_flags: u64,
        encrypted: bool,
    ) -> Vec<u8> {
        let mut extra: Vec<u8> = Vec::new();
        if encrypted {
            // An encryption extra record (type 1); the
            // census inventories the type number only.
            let mut payload = vint_bytes(0);
            payload.extend_from_slice(&vint_bytes(0));
            payload.push(15);
            payload.extend_from_slice(&[7_u8; 16]);
            payload.extend_from_slice(&[9_u8; 16]);
            payload.extend_from_slice(&[3_u8; 32]);
            let record_len = vint_bytes(1).len() + payload.len();
            extra.extend_from_slice(&vint_bytes(record_len as u64));
            extra.extend_from_slice(&vint_bytes(1));
            extra.extend_from_slice(&payload);
        }
        let mut flags = header_flags | 0x0002;
        if !extra.is_empty() {
            flags |= 0x0001;
        }
        let mut body = vint_bytes(header_type);
        body.extend_from_slice(&vint_bytes(flags));
        if flags & 0x0001 != 0 {
            body.extend_from_slice(&vint_bytes(extra.len() as u64));
        }
        body.extend_from_slice(&vint_bytes(data.len() as u64));
        body.extend_from_slice(&vint_bytes(file_flags | 0x0004));
        body.extend_from_slice(&vint_bytes(data.len() as u64));
        body.extend_from_slice(&vint_bytes(0));
        body.extend_from_slice(&crc32(data).to_le_bytes());
        body.extend_from_slice(&vint_bytes(u64::from(method) << 7));
        body.extend_from_slice(&vint_bytes(0));
        body.extend_from_slice(&vint_bytes(name.len() as u64));
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(&extra);
        let mut out = rar5_header(&body);
        out.extend_from_slice(data);
        out
    }

    fn build_rar5(blocks: &[Vec<u8>]) -> Vec<u8> {
        let mut out = RAR5_SIGNATURE.to_vec();
        for block in blocks {
            out.extend_from_slice(block);
        }
        out
    }

    /// Assemble one RAR4 block: HEAD_CRC is the low 16
    /// bits of the CRC-32 of everything after it.
    fn rar4_block(head_type: u8, flags: u16, fields: &[u8], data: &[u8]) -> Vec<u8> {
        let head_size = 7 + fields.len();
        let mut body = Vec::new();
        body.push(head_type);
        body.extend_from_slice(&flags.to_le_bytes());
        body.extend_from_slice(&(head_size as u16).to_le_bytes());
        body.extend_from_slice(fields);
        let crc = (crc32(&body) & 0xffff) as u16;
        let mut out = crc.to_le_bytes().to_vec();
        out.extend_from_slice(&body);
        out.extend_from_slice(data);
        out
    }

    /// A RAR4 file block for a whole (unsplit) entry; the
    /// packed size occupies the ADD_SIZE slot, as the
    /// format lays it out.
    fn rar4_file_block(name: &str, data: &[u8], method: u8, extra_flags: u16) -> Vec<u8> {
        let mut fields = Vec::new();
        fields.extend_from_slice(&(data.len() as u32).to_le_bytes());
        fields.extend_from_slice(&(data.len() as u32).to_le_bytes());
        fields.push(2);
        fields.extend_from_slice(&crc32(data).to_le_bytes());
        fields.extend_from_slice(&0_u32.to_le_bytes());
        fields.push(29);
        fields.push(0x30 + method);
        fields.extend_from_slice(&(name.len() as u16).to_le_bytes());
        fields.extend_from_slice(&0_u32.to_le_bytes());
        fields.extend_from_slice(name.as_bytes());
        rar4_block(0x74, 0x8000 | extra_flags, &fields, data)
    }

    fn build_rar4(blocks: &[Vec<u8>]) -> Vec<u8> {
        let mut out = RAR4_SIGNATURE.to_vec();
        for block in blocks {
            out.extend_from_slice(block);
        }
        out
    }

    fn parse_rar_bytes(bytes: &[u8]) -> Result<RarArchive, FathomError> {
        // A unique tag per call: the temp dir is per-tag,
        // and parallel tests sharing one would race on the
        // fixture path.
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let tag = format!(
            "rarparse{}",
            COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        );
        let path = temp_file(&tag, bytes);
        let mut file = File::open(&path).unwrap();
        let result = parse_rar(&mut file, bytes.len() as u64);
        fs::remove_dir_all(path.parent().unwrap()).ok();
        result
    }

    #[test]
    fn validation_rar5_census_fields_and_stored_extraction() {
        let bytes = build_rar5(&[
            rar5_main_header(0),
            rar5_file_block(2, "docs", &[], 0, 0, 0x0001, false),
            rar5_file_block(2, "docs/readme.txt", b"hello rar world", 0, 0, 0, false),
            rar5_end_header(),
        ]);
        let archive = parse_rar_bytes(&bytes).unwrap();
        assert_eq!(archive.format, RarFormat::Rar5);
        assert!(archive.end_seen);
        assert!(!archive.solid);
        assert_eq!(archive.entries.len(), 2);
        assert!(archive.entries[0].directory);
        let entry = &archive.entries[1];
        assert_eq!(entry.name, "docs/readme.txt");
        assert_eq!(entry.method, Some(0));
        assert_eq!(rar_method_name(archive.format, entry.method), "stored");
        assert_eq!(entry.packed_size, Some(15));
        assert_eq!(entry.unpacked_size, Some(15));
        assert_eq!(entry.crc32, Some(crc32(b"hello rar world")));
        assert_eq!(entry.unpack_version, Some(0));

        let path = temp_file("rarextract", &bytes);
        let mut file = File::open(&path).unwrap();
        let parsed = parse_rar(&mut file, bytes.len() as u64).unwrap();
        assert_eq!(
            extract_rar_entry_bytes(&mut file, parsed.format, &parsed.entries[1]).unwrap(),
            b"hello rar world"
        );
        fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn validation_rar4_census_fields_and_stored_extraction() {
        let bytes = build_rar4(&[
            rar4_block(0x73, 0, &[], &[]),
            rar4_file_block("game/data.bin", &[9_u8; 1024], 0, 0),
            rar4_block(0x7b, 0, &[], &[]),
        ]);
        let archive = parse_rar_bytes(&bytes).unwrap();
        assert_eq!(archive.format, RarFormat::Rar4);
        assert!(archive.end_seen);
        assert_eq!(archive.entries.len(), 1);
        let entry = &archive.entries[0];
        assert_eq!(entry.name, "game/data.bin");
        assert_eq!(entry.method, Some(0));
        assert_eq!(entry.packed_size, Some(1024));
        assert_eq!(entry.unpacked_size, Some(1024));
        assert_eq!(entry.crc32, Some(crc32(&[9_u8; 1024])));
        assert_eq!(entry.unpack_version, Some(29));
        assert_eq!(entry.host_os, Some(2));

        let path = temp_file("rar4extract", &bytes);
        let mut file = File::open(&path).unwrap();
        let parsed = parse_rar(&mut file, bytes.len() as u64).unwrap();
        assert_eq!(
            extract_rar_entry_bytes(&mut file, parsed.format, &parsed.entries[0]).unwrap(),
            vec![9_u8; 1024]
        );
        fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn validation_rar5_service_split_and_volume_facts() {
        let bytes = build_rar5(&[
            rar5_main_header(0x0001 | 0x0002 | 0x0004),
            rar5_file_block(3, "QO", b"quickopen", 0, 0, 0, false),
            rar5_file_block(2, "big.bin", &[1_u8; 64], 0, 0x0008 | 0x0010, 0, false),
            rar5_end_header(),
        ]);
        let archive = parse_rar_bytes(&bytes).unwrap();
        assert!(archive.volume);
        assert!(archive.solid);
        assert_eq!(archive.volume_number, Some(0));
        assert_eq!(archive.entries.len(), 2);
        assert!(archive.entries[0].service);
        assert!(!archive.entries[0].directory);
        let split = &archive.entries[1];
        assert!(split.split_before && split.split_after);
        // And a split entry is refused at extraction, by name.
        let path = temp_file("rarsplit", &bytes);
        let mut file = File::open(&path).unwrap();
        let parsed = parse_rar(&mut file, bytes.len() as u64).unwrap();
        let out_dir = path.parent().unwrap().join("out");
        let rows = extract_rar_files(&mut file, &parsed, &out_dir, GAME_EXTRACT_BYTES_MAX);
        assert_eq!(rows[0]["status"], "service");
        assert_eq!(rows[1]["status"], "refused_split");
        assert!(!out_dir.join("big.bin").exists());
        fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn adversarial_rar5_encrypted_headers_refused_by_name() {
        let mut body = vint_bytes(4);
        body.extend_from_slice(&vint_bytes(0));
        body.extend_from_slice(&vint_bytes(0));
        body.extend_from_slice(&vint_bytes(0));
        let bytes = build_rar5(&[rar5_main_header(0), rar5_header(&body)]);
        let error = parse_rar_bytes(&bytes).unwrap_err();
        assert!(
            error.message.contains(RAR_ENCRYPTED_HEADERS),
            "unexpected refusal: {}",
            error.message
        );
    }

    #[test]
    fn adversarial_rar5_header_crc_corruption_refused() {
        let mut bytes = build_rar5(&[
            rar5_main_header(0),
            rar5_file_block(2, "readme.txt", b"payload", 0, 0, 0, false),
            rar5_end_header(),
        ]);
        // Flip a byte inside the file header's name field:
        // the header CRC no longer covers the body.
        let name_at = bytes
            .windows(6)
            .position(|window| window == b"readme")
            .unwrap();
        bytes[name_at] ^= 0xff;
        let error = parse_rar_bytes(&bytes).unwrap_err();
        assert!(
            error.message.contains("header CRC mismatch"),
            "unexpected refusal: {}",
            error.message
        );
    }

    #[test]
    fn adversarial_rar_compressed_entry_refused_rar_codec_unsupported() {
        let bytes = build_rar5(&[
            rar5_main_header(0),
            rar5_file_block(2, "song.ogg", &[0xaa_u8; 50], 3, 0, 0, false),
            rar5_end_header(),
        ]);
        let archive = parse_rar_bytes(&bytes).unwrap();
        assert_eq!(archive.entries[0].method, Some(3));
        let path = temp_file("rarcodec", &bytes);
        let mut file = File::open(&path).unwrap();
        let parsed = parse_rar(&mut file, bytes.len() as u64).unwrap();
        let error =
            extract_rar_entry_bytes(&mut file, parsed.format, &parsed.entries[0]).unwrap_err();
        assert!(
            error.message.contains(RAR_CODEC_UNSUPPORTED) && error.message.contains("song.ogg"),
            "unexpected refusal: {}",
            error.message
        );
        let out_dir = path.parent().unwrap().join("out");
        let rows = extract_rar_files(&mut file, &parsed, &out_dir, GAME_EXTRACT_BYTES_MAX);
        assert_eq!(rows[0]["status"], RAR_CODEC_UNSUPPORTED);
        assert!(!out_dir.join("song.ogg").exists());
        fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn adversarial_rar_stored_crc_corruption_refused_by_name() {
        let main = rar5_main_header(0);
        let block = rar5_file_block(2, "victim.bin", b"integrity matters here", 0, 0, 0, false);
        let data_offset = RAR5_SIGNATURE.len() + main.len() + (block.len() - 22);
        let bytes = build_rar5(&[main, block, rar5_end_header()]);
        let mut corrupted = bytes.clone();
        corrupted[data_offset] ^= 0xff;
        let path = temp_file("rarcrc", &corrupted);
        let mut file = File::open(&path).unwrap();
        let parsed = parse_rar(&mut file, corrupted.len() as u64).unwrap();
        let error =
            extract_rar_entry_bytes(&mut file, parsed.format, &parsed.entries[0]).unwrap_err();
        assert!(
            error.message.contains("victim.bin") && error.message.contains("CRC-32 mismatch"),
            "unexpected refusal: {}",
            error.message
        );
        let out_dir = path.parent().unwrap().join("out");
        let rows = extract_rar_files(&mut file, &parsed, &out_dir, GAME_EXTRACT_BYTES_MAX);
        assert_eq!(rows[0]["status"], "refused_crc");
        assert!(!out_dir.join("victim.bin").exists());
        fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn adversarial_rar4_encrypted_file_entry_refused() {
        let bytes = build_rar4(&[
            rar4_block(0x73, 0, &[], &[]),
            rar4_file_block("secret.txt", b"sealed", 0, 0x0004),
            rar4_block(0x7b, 0, &[], &[]),
        ]);
        let archive = parse_rar_bytes(&bytes).unwrap();
        assert!(archive.entries[0].encrypted);
        let path = temp_file("rarenc", &bytes);
        let mut file = File::open(&path).unwrap();
        let parsed = parse_rar(&mut file, bytes.len() as u64).unwrap();
        let error =
            extract_rar_entry_bytes(&mut file, parsed.format, &parsed.entries[0]).unwrap_err();
        assert!(
            error.message.contains("secret.txt") && error.message.contains("file-encrypted"),
            "unexpected refusal: {}",
            error.message
        );
        let out_dir = path.parent().unwrap().join("out");
        let rows = extract_rar_files(&mut file, &parsed, &out_dir, GAME_EXTRACT_BYTES_MAX);
        assert_eq!(rows[0]["status"], "refused_encrypted");
        fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    #[test]
    fn adversarial_zip_mislabelled_as_rar_refused_by_signature() {
        // The planted control: a ZIP under a RAR claim is
        // not a RAR to the RAR reader — signature, not the
        // caller's label, is the evidence.
        let bytes = build_zip(&[stored("a.txt", b"data")]);
        assert_eq!(detect_format(&bytes), Some(ContainerFormat::Zip));
        let error = parse_rar_bytes(&bytes).unwrap_err();
        assert!(
            error.message.contains("no RAR4/RAR5 signature"),
            "unexpected refusal: {}",
            error.message
        );
    }
}
