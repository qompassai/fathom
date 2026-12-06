//! `list_firmware_regions` / `extract_firmware_regions`
//! (craft-anything adoption ITEM 7d, plan row 17): firmware
//! region identification with header validation and bounded
//! extraction, beside `inspect_firmware` (SPEC §9.4).
//!
//! `inspect_firmware` locates embedded signatures by magic
//! bytes and extracts nothing: a hit proves the bytes occur,
//! not that a valid structure starts there. This module is
//! the next rung for the region kinds whose headers are
//! self-describing: the header is parsed and checked (CRC,
//! checksum, declared bounds), the region's exact extent is
//! derived from the header or by walking the structure, and
//! only a region that validates may be extracted. A signature
//! whose header or bounds fail is reported `rejected` with
//! its reason and is never extracted; a signature whose
//! extent cannot be derived from its header alone (raw
//! compression streams) is reported `unbounded` and is not
//! extracted either. Mechanism adapted from the behavioural
//! spec of upstream craft-anything's firmware region scan /
//! extract surface (read as census data, never executed);
//! this is a clean implementation in fathom idiom, no
//! upstream code imported.

use serde_json::{Value, json};
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, sha256_hex};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

/// Bytes of the image read for analysis (same cap as
/// `inspect_firmware`); larger images are profiled over this
/// prefix and coverage says so.
const SCAN_BYTES_MAX: u64 = 67_108_864;
/// Region candidates retained across all kinds.
const REGIONS_MAX: usize = 512;
/// Total bytes one extraction may write.
const EXTRACT_BYTES_MAX: u64 = 268_435_456;
/// Entry names listed per walked region (tar / cpio).
const ENTRY_NAMES_LISTED_MAX: usize = 32;

/// How a candidate region fared under header validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Status {
    /// Header checked, extent derived, bounds fit the image.
    Validated,
    /// Signature present but the header or bounds failed.
    Rejected,
    /// Signature present; extent not derivable from a header.
    Unbounded,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Status::Validated => "validated",
            Status::Rejected => "rejected",
            Status::Unbounded => "unbounded",
        }
    }
}

/// One identified region (or refused candidate).
#[derive(Debug)]
struct Region {
    detail: Value,
    kind: &'static str,
    length: Option<usize>,
    offset: usize,
    reason: Option<String>,
    status: Status,
}

impl Region {
    fn to_json(&self) -> Value {
        json!({
            "detail": self.detail,
            "end": self.length.map(|len| self.offset + len),
            "kind": self.kind,
            "length": self.length,
            "offset": self.offset,
            "reason": self.reason,
            "status": self.status.as_str(),
        })
    }
}

/// The outcome of validating one candidate.
enum Verdict {
    Validated(usize, Value),
    Rejected(String),
    Unbounded(String),
}

fn be_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

fn le_u16(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

fn le_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

fn le_u64(data: &[u8], offset: usize) -> u64 {
    let mut bytes = [0_u8; 8];
    bytes.copy_from_slice(&data[offset..offset + 8]);
    u64::from_le_bytes(bytes)
}

/// CRC-32 (IEEE 802.3, reflected) as used by uImage headers.
fn crc32(data: &[u8]) -> u32 {
    static TABLE: [u32; 256] = {
        let mut table = [0_u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut crc = i as u32;
            let mut bit = 0;
            while bit < 8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
                bit += 1;
            }
            table[i] = crc;
            i += 1;
        }
        table
    };
    let mut crc = 0xffff_ffff_u32;
    for byte in data {
        crc = TABLE[((crc ^ u32::from(*byte)) & 0xff) as usize] ^ (crc >> 8);
    }
    crc ^ 0xffff_ffff
}

/// Candidate signatures: (kind, magic, magic's offset inside
/// the region). Tar's `ustar` sits 257 bytes into its header
/// block, hence the one non-zero back-off.
const CANDIDATES: &[(&str, &[u8], usize)] = &[
    ("uimage", &[0x27, 0x05, 0x19, 0x56], 0),
    ("device_tree", &[0xd0, 0x0d, 0xfe, 0xed], 0),
    ("squashfs", b"hsqs", 0),
    ("squashfs_be", b"sqsh", 0),
    ("elf", &[0x7f, b'E', b'L', b'F'], 0),
    ("trx", b"HDR0", 0),
    ("tar", b"ustar", 257),
    ("cpio_newc", b"070701", 0),
    ("cpio_newc_crc", b"070707", 0),
    ("zip", b"PK\x03\x04", 0),
    ("gzip", &[0x1f, 0x8b], 0),
    ("xz", &[0xfd, b'7', b'z', b'X', b'Z', 0x00], 0),
    ("zstd", &[0x28, 0xb5, 0x2f, 0xfd], 0),
    ("bzip2", b"BZh", 0),
    ("lz4_frame", &[0x04, 0x22, 0x4d, 0x18], 0),
];

/// Find every candidate offset, sorted, capped.
fn find_candidates(data: &[u8]) -> Vec<(&'static str, usize)> {
    let mut found: Vec<(&'static str, usize)> = Vec::new();
    for offset in 0..data.len() {
        for (kind, pattern, back_off) in CANDIDATES {
            if data[offset] == pattern[0] && data[offset..].starts_with(pattern) {
                if offset >= *back_off {
                    found.push((kind, offset - back_off));
                }
                if found.len() >= REGIONS_MAX {
                    return found;
                }
            }
        }
    }
    found
}

/// Identify and validate every region in one image buffer.
/// Candidates inside an already-validated region are part of
/// that region and are not listed separately.
fn identify_regions(data: &[u8]) -> Vec<Region> {
    let mut regions: Vec<Region> = Vec::new();
    let mut covered_until = 0_usize;
    for (kind, offset) in find_candidates(data) {
        if offset < covered_until {
            continue;
        }
        let rest = &data[offset..];
        let verdict = match kind {
            "uimage" => validate_uimage(rest),
            "device_tree" => validate_device_tree(rest),
            "squashfs" => validate_squashfs(rest, false),
            "squashfs_be" => validate_squashfs(rest, true),
            "elf" => validate_elf(rest),
            "trx" => validate_trx(rest),
            "tar" => validate_tar(rest),
            "cpio_newc" => validate_cpio(rest, false),
            "cpio_newc_crc" => validate_cpio(rest, true),
            "zip" => validate_zip(rest),
            _ => Verdict::Unbounded(
                "raw compression stream: its extent is not recorded in a header and cannot be derived without decompression"
                    .to_string(),
            ),
        };
        let region = match verdict {
            Verdict::Validated(length, detail) => {
                covered_until = covered_until.max(offset + length);
                Region {
                    detail,
                    kind,
                    length: Some(length),
                    offset,
                    reason: None,
                    status: Status::Validated,
                }
            }
            Verdict::Rejected(reason) => Region {
                detail: json!({}),
                kind,
                length: None,
                offset,
                reason: Some(reason),
                status: Status::Rejected,
            },
            Verdict::Unbounded(reason) => Region {
                detail: json!({}),
                kind,
                length: None,
                offset,
                reason: Some(reason),
                status: Status::Unbounded,
            },
        };
        regions.push(region);
    }
    regions
}

/// uImage legacy header: 64 bytes, header CRC over the header
/// with the CRC field zeroed, data CRC over the payload; the
/// extent is 64 + the declared data size.
fn validate_uimage(data: &[u8]) -> Verdict {
    if data.len() < 64 {
        return Verdict::Rejected("uImage header truncated at 64 bytes".to_string());
    }
    let stored_hcrc = be_u32(data, 4);
    let mut header = data[..64].to_vec();
    header[4..8].fill(0);
    if crc32(&header) != stored_hcrc {
        return Verdict::Rejected("uImage header CRC mismatch".to_string());
    }
    let data_size = be_u32(data, 12) as usize;
    let total = match 64_usize.checked_add(data_size) {
        Some(total) => total,
        None => return Verdict::Rejected("uImage data size overflows".to_string()),
    };
    if total > data.len() {
        return Verdict::Rejected(format!(
            "uImage declared extent {total} runs past the remaining {} bytes",
            data.len()
        ));
    }
    if crc32(&data[64..total]) != be_u32(data, 24) {
        return Verdict::Rejected("uImage data CRC mismatch".to_string());
    }
    let name_bytes = &data[32..64];
    let name_end = name_bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name_bytes.len());
    Verdict::Validated(
        total,
        json!({
            "data_size": data_size,
            "name": String::from_utf8_lossy(&name_bytes[..name_end]).into_owned(),
        }),
    )
}

/// Flattened device tree: the header's total size is the
/// extent; the structure/string block offsets must land
/// inside it and the version must be one parsers accept.
fn validate_device_tree(data: &[u8]) -> Verdict {
    if data.len() < 40 {
        return Verdict::Rejected("device tree header truncated at 40 bytes".to_string());
    }
    let total = be_u32(data, 4) as usize;
    if total < 40 {
        return Verdict::Rejected(format!(
            "device tree declared total size {total} is smaller than its header"
        ));
    }
    if total > data.len() {
        return Verdict::Rejected(format!(
            "device tree declared total size {total} runs past the remaining {} bytes",
            data.len()
        ));
    }
    let version = be_u32(data, 20);
    if version != 16 && version != 17 {
        return Verdict::Rejected(format!(
            "device tree version {version} is not a supported FDT version (16 or 17)"
        ));
    }
    let off_struct = be_u32(data, 8) as usize;
    let off_strings = be_u32(data, 12) as usize;
    if off_struct >= total || off_strings > total {
        return Verdict::Rejected(
            "device tree structure/string offsets fall outside the declared total size".to_string(),
        );
    }
    Verdict::Validated(total, json!({"total_size": total, "version": version}))
}

/// SquashFS superblock: 96 bytes; version must be 4.x and the
/// declared bytes_used (the whole filesystem's extent) must
/// fit. The big-endian form is recognised but its extent
/// fields are not read by this rung.
fn validate_squashfs(data: &[u8], big_endian: bool) -> Verdict {
    if big_endian {
        return Verdict::Unbounded(
            "big-endian squashfs: extent fields are not read by this rung".to_string(),
        );
    }
    if data.len() < 96 {
        return Verdict::Rejected("squashfs superblock truncated at 96 bytes".to_string());
    }
    let major = le_u16(data, 28);
    if major != 4 {
        return Verdict::Rejected(format!("squashfs major version {major} is not 4"));
    }
    let bytes_used = le_u64(data, 40);
    if bytes_used < 96 {
        return Verdict::Rejected(format!(
            "squashfs declared bytes_used {bytes_used} is smaller than its superblock"
        ));
    }
    if bytes_used > data.len() as u64 {
        return Verdict::Rejected(format!(
            "squashfs declared bytes_used {bytes_used} runs past the remaining {} bytes",
            data.len()
        ));
    }
    Verdict::Validated(
        bytes_used as usize,
        json!({"bytes_used": bytes_used, "version_major": major}),
    )
}

/// ELF: the extent is the furthest end of the header, the
/// program-header table, and the section-header table, all
/// read from the ELF header itself.
fn validate_elf(data: &[u8]) -> Verdict {
    if data.len() < 16 {
        return Verdict::Rejected("ELF identification truncated".to_string());
    }
    let class = data[4];
    let encoding = data[5];
    if class != 1 && class != 2 {
        return Verdict::Rejected(format!("ELF class {class} is not 1 or 2"));
    }
    if encoding != 1 && encoding != 2 {
        return Verdict::Rejected(format!("ELF data encoding {encoding} is not 1 or 2"));
    }
    let little = encoding == 1;
    let read_u16 = |offset: usize| -> Option<u16> {
        let bytes = data.get(offset..offset + 2)?;
        Some(if little {
            u16::from_le_bytes([bytes[0], bytes[1]])
        } else {
            u16::from_be_bytes([bytes[0], bytes[1]])
        })
    };
    let read_u64 = |offset: usize, width: usize| -> Option<u64> {
        let bytes = data.get(offset..offset + width)?;
        let mut padded = [0_u8; 8];
        padded[..width].copy_from_slice(bytes);
        Some(if little {
            u64::from_le_bytes(padded)
        } else {
            u64::from_be_bytes(padded)
        })
    };
    let (header_size, phoff, shoff, ehsize_at, phentsize_at, phnum_at, shentsize_at, shnum_at) =
        if class == 2 {
            (64_usize, 32_usize, 40_usize, 52, 54, 56, 58, 60)
        } else {
            (52_usize, 28_usize, 32_usize, 40, 42, 44, 46, 48)
        };
    let width = if class == 2 { 8 } else { 4 };
    let (Some(phoff), Some(shoff)) = (read_u64(phoff, width), read_u64(shoff, width)) else {
        return Verdict::Rejected("ELF header truncated before its table offsets".to_string());
    };
    let (Some(ehsize), Some(phentsize), Some(phnum), Some(shentsize), Some(shnum)) = (
        read_u16(ehsize_at),
        read_u16(phentsize_at),
        read_u16(phnum_at),
        read_u16(shentsize_at),
        read_u16(shnum_at),
    ) else {
        return Verdict::Rejected("ELF header truncated before its table sizes".to_string());
    };
    if shnum == 0 && shoff != 0 {
        return Verdict::Rejected(
            "ELF uses extended section numbering, which this rung does not read".to_string(),
        );
    }
    let mut extent = u64::from(ehsize).max(header_size as u64);
    if phnum > 0 {
        let Some(end) = phoff.checked_add(u64::from(phentsize) * u64::from(phnum)) else {
            return Verdict::Rejected("ELF program-header table extent overflows".to_string());
        };
        extent = extent.max(end);
    }
    if shnum > 0 {
        let Some(end) = shoff.checked_add(u64::from(shentsize) * u64::from(shnum)) else {
            return Verdict::Rejected("ELF section-header table extent overflows".to_string());
        };
        extent = extent.max(end);
    }
    if extent > data.len() as u64 {
        return Verdict::Rejected(format!(
            "ELF header tables end at {extent}, past the remaining {} bytes",
            data.len()
        ));
    }
    Verdict::Validated(
        extent as usize,
        json!({
            "class": if class == 2 { "elf64" } else { "elf32" },
            "little_endian": little,
        }),
    )
}

/// TRX: the header's little-endian length field is the whole
/// image extent (header included). The TRX CRC is not
/// checked by this rung; the limitation rides the finding.
fn validate_trx(data: &[u8]) -> Verdict {
    if data.len() < 28 {
        return Verdict::Rejected("TRX header truncated at 28 bytes".to_string());
    }
    let total = le_u32(data, 4) as usize;
    if total < 28 {
        return Verdict::Rejected(format!(
            "TRX declared length {total} is smaller than its header"
        ));
    }
    if total > data.len() {
        return Verdict::Rejected(format!(
            "TRX declared length {total} runs past the remaining {} bytes",
            data.len()
        ));
    }
    Verdict::Validated(total, json!({"declared_length": total}))
}

/// One tar header block's stored checksum vs its computed
/// sum (checksum field counted as spaces, per POSIX ustar).
fn tar_checksum_ok(block: &[u8]) -> bool {
    let stored = parse_octal(&block[148..156]);
    let computed: u64 = block
        .iter()
        .enumerate()
        .map(|(index, byte)| {
            if (148..156).contains(&index) {
                u64::from(b' ')
            } else {
                u64::from(*byte)
            }
        })
        .sum();
    stored == Some(computed)
}

/// Parse a tar numeric field: octal digits, space/NUL
/// terminated. Base-256 (high-bit) fields return None.
fn parse_octal(field: &[u8]) -> Option<u64> {
    if field.first().is_some_and(|byte| byte & 0x80 != 0) {
        return None;
    }
    let mut value: u64 = 0;
    let mut seen_digit = false;
    for byte in field {
        match byte {
            b'0'..=b'7' => {
                value = value.checked_mul(8)?.checked_add(u64::from(byte - b'0'))?;
                seen_digit = true;
            }
            0 | b' ' => {
                if seen_digit {
                    break;
                }
            }
            _ => return None,
        }
    }
    if seen_digit { Some(value) } else { None }
}

/// Tar: walk 512-byte header blocks (each checksum-verified,
/// each carrying `ustar`) plus their padded payloads until
/// the two zero blocks that end the archive; those two
/// blocks are part of the region.
fn validate_tar(data: &[u8]) -> Verdict {
    let mut pos = 0_usize;
    let mut names: Vec<String> = Vec::new();
    loop {
        if pos + 512 > data.len() {
            return Verdict::Rejected(
                "tar walk runs past the remaining bytes before its end blocks".to_string(),
            );
        }
        let block = &data[pos..pos + 512];
        if block.iter().all(|byte| *byte == 0) {
            if pos + 1024 <= data.len() && data[pos + 512..pos + 1024].iter().all(|byte| *byte == 0)
            {
                return Verdict::Validated(
                    pos + 1024,
                    json!({"entries": names.len(), "entry_names": names}),
                );
            }
            return Verdict::Rejected(
                "tar archive ends with a single zero block (truncated end marker)".to_string(),
            );
        }
        if &block[257..262] != b"ustar" {
            return Verdict::Rejected(format!(
                "tar header at relative offset {pos} lacks the ustar magic"
            ));
        }
        if !tar_checksum_ok(block) {
            return Verdict::Rejected(format!(
                "tar header at relative offset {pos} fails its checksum"
            ));
        }
        let Some(size) = parse_octal(&block[124..136]) else {
            return Verdict::Rejected(format!(
                "tar header at relative offset {pos} has an unreadable size field"
            ));
        };
        if names.len() < ENTRY_NAMES_LISTED_MAX {
            let name_bytes = &block[0..100];
            let name_end = name_bytes
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(name_bytes.len());
            names.push(String::from_utf8_lossy(&name_bytes[..name_end]).into_owned());
        }
        let padded = size.div_ceil(512) * 512;
        let Some(next) = pos
            .checked_add(512)
            .and_then(|value| value.checked_add(padded as usize))
        else {
            return Verdict::Rejected("tar entry extent overflows".to_string());
        };
        pos = next;
    }
}

/// Parse one newc header field (8 ASCII hex digits).
fn parse_hex_field(data: &[u8], offset: usize) -> Option<u64> {
    let text = std::str::from_utf8(data.get(offset..offset + 8)?).ok()?;
    u64::from_str_radix(text, 16).ok()
}

/// Cpio (newc): walk entries — 110-byte ASCII header, name,
/// payload, each padded to a 4-byte boundary — until the
/// TRAILER!!! entry, which ends the region. For the CRC
/// variant (070707) each entry's check field must equal the
/// payload byte sum.
fn validate_cpio(data: &[u8], crc_variant: bool) -> Verdict {
    let mut pos = 0_usize;
    let mut names: Vec<String> = Vec::new();
    loop {
        if pos + 110 > data.len() {
            return Verdict::Rejected(
                "cpio walk runs past the remaining bytes before its trailer".to_string(),
            );
        }
        let header = &data[pos..pos + 110];
        let Some(file_size) = parse_hex_field(header, 54) else {
            return Verdict::Rejected(format!(
                "cpio header at relative offset {pos} has an unreadable filesize field"
            ));
        };
        let Some(name_size) = parse_hex_field(header, 94) else {
            return Verdict::Rejected(format!(
                "cpio header at relative offset {pos} has an unreadable namesize field"
            ));
        };
        if name_size < 1 {
            return Verdict::Rejected(format!(
                "cpio header at relative offset {pos} declares a zero namesize"
            ));
        }
        let name_start = pos + 110;
        let name_end = match name_start.checked_add(name_size as usize) {
            Some(end) if end <= data.len() => end,
            _ => {
                return Verdict::Rejected(
                    "cpio entry name runs past the remaining bytes".to_string(),
                );
            }
        };
        let name_bytes = &data[name_start..name_end];
        let name = String::from_utf8_lossy(&name_bytes[..name_bytes.len() - 1]).into_owned();
        let after_name = (110 + name_size as usize).div_ceil(4) * 4;
        let data_start = pos + after_name;
        let data_end = match data_start.checked_add(file_size as usize) {
            Some(end) if end <= data.len() => end,
            _ => {
                return Verdict::Rejected(
                    "cpio entry payload runs past the remaining bytes".to_string(),
                );
            }
        };
        if crc_variant {
            let Some(check) = parse_hex_field(header, 102) else {
                return Verdict::Rejected(format!(
                    "cpio header at relative offset {pos} has an unreadable check field"
                ));
            };
            let sum: u64 = data[data_start..data_end]
                .iter()
                .map(|byte| u64::from(*byte))
                .sum::<u64>()
                % (1 << 32);
            if sum != check {
                return Verdict::Rejected(format!(
                    "cpio entry '{name}' fails its CRC-variant check field"
                ));
            }
        }
        let entry_total = after_name + (file_size as usize).div_ceil(4) * 4;
        if name == "TRAILER!!!" {
            return Verdict::Validated(
                pos + entry_total,
                json!({"entries": names.len(), "entry_names": names}),
            );
        }
        if names.len() < ENTRY_NAMES_LISTED_MAX {
            names.push(name);
        }
        pos += entry_total;
    }
}

/// ZIP: walk the local file headers (a header whose flag bit
/// 3 announces a data descriptor makes local extents
/// indeterminate), then prove the central directory and the
/// end-of-central-directory record line up exactly; the
/// EOCD's end is the region's end.
fn validate_zip(data: &[u8]) -> Verdict {
    let mut pos = 0_usize;
    let mut entries = 0_usize;
    while data[pos..].starts_with(b"PK\x03\x04") {
        if pos + 30 > data.len() {
            return Verdict::Rejected("zip local header truncated at 30 bytes".to_string());
        }
        let header = &data[pos..pos + 30];
        let flags = le_u16(header, 6);
        if flags & 0x08 != 0 {
            return Verdict::Unbounded(
                "zip entry uses a data descriptor (flag bit 3): local extents are indeterminate"
                    .to_string(),
            );
        }
        let compressed = le_u32(header, 18) as usize;
        let name_len = le_u16(header, 26) as usize;
        let extra_len = le_u16(header, 28) as usize;
        let Some(next) = pos
            .checked_add(30)
            .and_then(|value| value.checked_add(name_len))
            .and_then(|value| value.checked_add(extra_len))
            .and_then(|value| value.checked_add(compressed))
        else {
            return Verdict::Rejected("zip entry extent overflows".to_string());
        };
        if next > data.len() {
            return Verdict::Rejected(
                "zip entry payload runs past the remaining bytes".to_string(),
            );
        }
        pos = next;
        entries += 1;
    }
    if entries == 0 {
        return Verdict::Rejected("zip region has no local entries".to_string());
    }
    let cd_start = pos;
    let mut scan = pos;
    while scan + 22 <= data.len() {
        if data[scan..].starts_with(b"PK\x05\x06") {
            let eocd = &data[scan..scan + 22];
            let comment_len = le_u16(eocd, 20) as usize;
            let cd_size = le_u32(eocd, 12) as usize;
            let cd_offset = le_u32(eocd, 16) as usize;
            if cd_offset == cd_start
                && cd_start + cd_size == scan
                && data[cd_start..].starts_with(b"PK\x01\x02")
            {
                let end = scan + 22 + comment_len;
                if end > data.len() {
                    return Verdict::Rejected(
                        "zip comment runs past the remaining bytes".to_string(),
                    );
                }
                return Verdict::Validated(
                    end,
                    json!({"entries": entries, "central_directory_bytes": cd_size}),
                );
            }
        }
        scan += 1;
    }
    Verdict::Rejected(
        "zip central directory / end record not found or inconsistent with the local entries"
            .to_string(),
    )
}

/// Read the image under the shared scan cap.
fn read_image(target: &std::path::Path) -> Result<Vec<u8>, FathomError> {
    use std::io::Read;
    let file = std::fs::File::open(target).map_err(|e| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot open firmware image: {e}"),
        )
    })?;
    let mut data = Vec::new();
    file.take(SCAN_BYTES_MAX)
        .read_to_end(&mut data)
        .map_err(|e| {
            FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("cannot read firmware image: {e}"),
            )
        })?;
    Ok(data)
}

fn validate_file_target(config: &Config, args: &Value) -> Result<std::path::PathBuf, FathomError> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    if !target.is_file() {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            "firmware target must be a regular file",
        )
        .with_target(target.display().to_string()));
    }
    Ok(target)
}

fn image_size(target: &Path) -> Result<u64, FathomError> {
    std::fs::metadata(target)
        .map(|meta| meta.len())
        .map_err(|e| {
            FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("cannot stat firmware image: {e}"),
            )
        })
}

/// List the validated regions of one firmware image.
pub(crate) fn list_firmware_regions(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target = validate_file_target(config, args)?;
    let size = image_size(&target)?;
    let data = read_image(&target)?;
    let scanned = data.len() as u64;
    let regions = identify_regions(&data);
    let validated = regions
        .iter()
        .filter(|region| region.status == Status::Validated)
        .count();
    let validated_bytes: u64 = regions
        .iter()
        .filter_map(|region| region.length)
        .map(|len| len as u64)
        .sum();
    let mut evidence = Evidence::new("list_firmware_regions", "firmware");
    evidence.add_finding(Finding::new(
        "firmware_image",
        Confidence::Observed,
        json!({
            "scanned_bytes": scanned,
            "sha256": sha256_hex(&data),
            "sha256_scope": if scanned == size { "full_file" } else { "scanned_prefix" },
            "size_bytes": size,
        }),
    ));
    let mut finding = Finding::new(
        "firmware_regions",
        Confidence::Derived,
        json!({
            "regions": regions.iter().map(Region::to_json).collect::<Vec<_>>(),
            "regions_total": regions.len(),
            "validated": validated,
            "validated_bytes": validated_bytes,
        }),
    )
    .with_limitation(
        "A validated region's header parsed, its integrity field (where the format carries one) matched, and its declared extent fits the image; validation proves the structure's bounds, not that the payload is the program it claims to be.",
    )
    .with_limitation(
        "Candidates inside a validated region are part of that region and are not listed separately; rejected candidates are listed with their reason and are never extracted.",
    )
    .with_limitation(
        "TRX regions are validated on their declared length only; the TRX CRC is not checked by this rung.",
    );
    if scanned < size {
        finding = finding.with_limitation(format!(
            "Scan covers the first {scanned} of {size} bytes; regions beyond the prefix were not examined."
        ));
    }
    evidence.add_finding(finding);
    evidence.add_unknown(
        "unbounded_region_extents",
        "raw compression streams (gzip, xz, zstd, bzip2, lz4) carry no header extent; their lengths are not derived and they are not extracted",
    );
    evidence.coverage.examined = scanned;
    evidence.coverage.total = size;
    evidence.coverage.exhaustive = scanned == size;
    Ok(evidence.to_value())
}

/// Extract every validated region of one firmware image
/// into an output directory under a target root, with a
/// sha256 manifest. Rejected and unbounded candidates are
/// named in the manifest as refused and never written.
pub(crate) fn extract_firmware_regions(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target = validate_file_target(config, args)?;
    let out_dir = paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let size = image_size(&target)?;
    let data = read_image(&target)?;
    let regions = identify_regions(&data);
    let mut written: Vec<Value> = Vec::new();
    let mut refused: Vec<Value> = Vec::new();
    let mut bytes_written: u64 = 0;
    for region in &regions {
        match (region.status, region.length) {
            (Status::Validated, Some(length)) => {
                if bytes_written + length as u64 > EXTRACT_BYTES_MAX {
                    refused.push(json!({
                        "kind": region.kind,
                        "offset": region.offset,
                        "reason": "extraction byte budget exhausted",
                        "status": "refused_budget",
                    }));
                    continue;
                }
                let bytes = &data[region.offset..region.offset + length];
                let file_name = format!("{:08x}-{}.bin", region.offset, region.kind);
                std::fs::write(out_dir.join(&file_name), bytes).map_err(|e| {
                    FathomError::new(
                        ErrorCode::TargetUnavailable,
                        format!("cannot write extracted region: {e}"),
                    )
                })?;
                bytes_written += length as u64;
                written.push(json!({
                    "file": file_name,
                    "kind": region.kind,
                    "length": length,
                    "offset": region.offset,
                    "sha256": sha256_hex(bytes),
                }));
            }
            _ => refused.push(json!({
                "kind": region.kind,
                "offset": region.offset,
                "reason": region.reason,
                "status": region.status.as_str(),
            })),
        }
    }
    let manifest = json!({
        "entries": written,
        "format": "fathom-firmware-regions-manifest/1",
        "refused": refused,
        "target": target.display().to_string(),
    });
    let manifest_text = serde_json::to_string_pretty(&manifest).map_err(|e| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot serialise extraction manifest: {e}"),
        )
    })?;
    std::fs::write(out_dir.join("manifest.json"), &manifest_text).map_err(|e| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot write extraction manifest: {e}"),
        )
    })?;
    let files_written = written.len();
    let regions_total = regions.len();
    let mut evidence = Evidence::new("extract_firmware_regions", "firmware");
    let mut summary = Finding::new(
        "firmware_region_extract",
        Confidence::Observed,
        json!({
            "bytes_written": bytes_written,
            "files_written": files_written,
            "manifest_sha256": sha256_hex(manifest_text.as_bytes()),
            "output_dir": out_dir.display().to_string(),
            "refused": refused.len(),
            "regions_total": regions_total,
        }),
    );
    if !refused.is_empty() {
        summary = summary.with_limitation(
            "some candidates were not extracted; each is named with its status and reason in the manifest",
        );
    }
    if (data.len() as u64) < size {
        summary = summary.with_limitation(format!(
            "Scan covers the first {} of {size} bytes; regions beyond the prefix were not examined.",
            data.len()
        ));
    }
    evidence.add_finding(summary);
    evidence.coverage.examined = files_written as u64;
    evidence.coverage.total = regions_total as u64;
    evidence.coverage.exhaustive = refused.is_empty();
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uimage(payload: &[u8], name: &str) -> Vec<u8> {
        let mut image = vec![0_u8; 64];
        image[0..4].copy_from_slice(&[0x27, 0x05, 0x19, 0x56]);
        image[12..16].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        image[24..28].copy_from_slice(&crc32(payload).to_be_bytes());
        image[32..32 + name.len()].copy_from_slice(name.as_bytes());
        let hcrc = crc32(&image);
        image[4..8].copy_from_slice(&hcrc.to_be_bytes());
        image.extend_from_slice(payload);
        image
    }

    fn dtb(total: usize) -> Vec<u8> {
        let mut blob = vec![0_u8; total];
        blob[0..4].copy_from_slice(&[0xd0, 0x0d, 0xfe, 0xed]);
        blob[4..8].copy_from_slice(&(total as u32).to_be_bytes());
        blob[8..12].copy_from_slice(&56_u32.to_be_bytes());
        blob[12..16].copy_from_slice(&(total as u32).to_be_bytes());
        blob[20..24].copy_from_slice(&17_u32.to_be_bytes());
        blob
    }

    fn squashfs(bytes_used: u64) -> Vec<u8> {
        let mut image = vec![0_u8; 96];
        image[0..4].copy_from_slice(b"hsqs");
        image[28..30].copy_from_slice(&4_u16.to_le_bytes());
        image[40..48].copy_from_slice(&bytes_used.to_le_bytes());
        image.resize(bytes_used.min(8192) as usize, 0x5a);
        image
    }

    fn tar_entry(name: &str, payload: &[u8]) -> Vec<u8> {
        let mut block = vec![0_u8; 512];
        block[..name.len()].copy_from_slice(name.as_bytes());
        block[124..136].copy_from_slice(format!("{:011o}\0", payload.len()).as_bytes());
        block[148..156].copy_from_slice(b"        ");
        block[156] = b'0';
        block[257..263].copy_from_slice(b"ustar\0");
        let sum: u64 = block.iter().map(|byte| u64::from(*byte)).sum();
        block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        let mut entry = block;
        entry.extend_from_slice(payload);
        entry.resize(512 + payload.len().div_ceil(512) * 512, 0);
        entry
    }

    fn cpio_entry(name: &str, payload: &[u8], crc_variant: bool) -> Vec<u8> {
        let check = if crc_variant {
            payload.iter().map(|byte| u64::from(*byte)).sum::<u64>() % (1 << 32)
        } else {
            0
        };
        let header = format!(
            "{}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            if crc_variant { "070707" } else { "070701" },
            1,
            0o100644,
            0,
            0,
            1,
            0,
            payload.len(),
            0,
            0,
            0,
            0,
            name.len() + 1,
            check
        );
        let mut entry = header.into_bytes();
        assert_eq!(entry.len(), 110);
        entry.extend_from_slice(name.as_bytes());
        entry.push(0);
        while entry.len() % 4 != 0 {
            entry.push(0);
        }
        entry.extend_from_slice(payload);
        while (entry.len()) % 4 != 0 {
            entry.push(0);
        }
        entry
    }

    #[test]
    fn validation_crc32_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn validation_uimage_dtb_squashfs_regions() {
        let mut image = Vec::new();
        let kernel = uimage(b"kernel-bytes", "fixture");
        image.extend_from_slice(&kernel);
        image.resize(4096, 0);
        let tree = dtb(256);
        image.extend_from_slice(&tree);
        image.resize(8192, 0);
        let fs = squashfs(512);
        image.extend_from_slice(&fs);
        let regions = identify_regions(&image);
        let validated: Vec<&Region> = regions
            .iter()
            .filter(|region| region.status == Status::Validated)
            .collect();
        assert_eq!(validated.len(), 3);
        assert_eq!(validated[0].kind, "uimage");
        assert_eq!(validated[0].length, Some(64 + 12));
        assert_eq!(validated[1].kind, "device_tree");
        assert_eq!(validated[1].offset, 4096);
        assert_eq!(validated[1].length, Some(256));
        assert_eq!(validated[2].kind, "squashfs");
        assert_eq!(validated[2].length, Some(512));
    }

    #[test]
    fn validation_tar_and_cpio_walks() {
        let mut tar = tar_entry("hello.txt", b"hello world");
        tar.extend_from_slice(&tar_entry("data.bin", &[1, 2, 3]));
        tar.extend_from_slice(&[0_u8; 1024]);
        let regions = identify_regions(&tar);
        assert_eq!(regions.len(), 1);
        assert_eq!(regions[0].status, Status::Validated);
        assert_eq!(regions[0].length, Some(tar.len()));

        let mut cpio = cpio_entry("init", b"#!/bin/sh\n", false);
        cpio.extend_from_slice(&cpio_entry("TRAILER!!!", b"", false));
        let regions = identify_regions(&cpio);
        assert_eq!(regions.len(), 1);
        assert_eq!(regions[0].status, Status::Validated);
        assert_eq!(regions[0].length, Some(cpio.len()));
    }

    #[test]
    fn validation_cpio_crc_variant() {
        let mut cpio = cpio_entry("a.txt", b"abc", true);
        cpio.extend_from_slice(&cpio_entry("TRAILER!!!", b"", true));
        let regions = identify_regions(&cpio);
        assert_eq!(regions.len(), 1);
        assert_eq!(regions[0].status, Status::Validated);
    }

    #[test]
    fn adversarial_uimage_with_corrupt_header_crc_is_rejected() {
        let mut image = uimage(b"payload", "bad");
        image[10] ^= 0xff;
        let regions = identify_regions(&image);
        assert_eq!(regions.len(), 1);
        assert_eq!(regions[0].status, Status::Rejected);
        assert!(
            regions[0]
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("header CRC"))
        );
    }

    #[test]
    fn adversarial_squashfs_declared_past_end_is_rejected() {
        let image = squashfs(1_000_000);
        let regions = identify_regions(&image);
        assert_eq!(regions.len(), 1);
        assert_eq!(regions[0].status, Status::Rejected);
    }

    #[test]
    fn adversarial_tar_with_bad_checksum_is_rejected() {
        let mut tar = tar_entry("x", b"y");
        tar[10] = b'Z';
        tar.extend_from_slice(&[0_u8; 1024]);
        let regions = identify_regions(&tar);
        assert_eq!(regions.len(), 1);
        assert_eq!(regions[0].status, Status::Rejected);
    }

    #[test]
    fn adversarial_gzip_stream_is_unbounded_not_validated() {
        let mut image = vec![0_u8; 64];
        image[0..2].copy_from_slice(&[0x1f, 0x8b]);
        let regions = identify_regions(&image);
        assert_eq!(regions.len(), 1);
        assert_eq!(regions[0].status, Status::Unbounded);
        assert_eq!(regions[0].length, None);
    }

    #[test]
    fn validation_zip_local_entries_and_central_directory() {
        // One stored entry "a.txt" = "abc": local header (30 +
        // 5 name + 3 data), central directory entry (46 + 5),
        // end record (22). Offsets/sizes per the ZIP spec.
        let mut zip = Vec::new();
        zip.extend_from_slice(b"PK\x03\x04");
        zip.extend_from_slice(&20_u16.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&0_u32.to_le_bytes());
        zip.extend_from_slice(&3_u32.to_le_bytes());
        zip.extend_from_slice(&3_u32.to_le_bytes());
        zip.extend_from_slice(&5_u16.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(b"a.txt");
        zip.extend_from_slice(b"abc");
        let cd_start = zip.len();
        zip.extend_from_slice(b"PK\x01\x02");
        zip.resize(cd_start + 46, 0);
        zip.extend_from_slice(b"a.txt");
        let cd_size = zip.len() - cd_start;
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        zip.extend_from_slice(&1_u16.to_le_bytes());
        zip.extend_from_slice(&1_u16.to_le_bytes());
        zip.extend_from_slice(&(cd_size as u32).to_le_bytes());
        zip.extend_from_slice(&(cd_start as u32).to_le_bytes());
        zip.extend_from_slice(&0_u16.to_le_bytes());
        let regions = identify_regions(&zip);
        assert_eq!(regions.len(), 1);
        assert_eq!(regions[0].status, Status::Validated);
        assert_eq!(regions[0].length, Some(zip.len()));
    }

    #[test]
    fn validation_elf64_extent_from_section_table() {
        let mut elf = vec![0_u8; 64 + 64];
        elf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        elf[4] = 2;
        elf[5] = 1;
        elf[40..48].copy_from_slice(&64_u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64_u16.to_le_bytes());
        elf[58..60].copy_from_slice(&64_u16.to_le_bytes());
        elf[60..62].copy_from_slice(&1_u16.to_le_bytes());
        let regions = identify_regions(&elf);
        assert_eq!(regions.len(), 1);
        assert_eq!(regions[0].status, Status::Validated);
        assert_eq!(regions[0].length, Some(128));
    }

    #[test]
    fn adversarial_signature_inside_validated_region_is_not_listed() {
        let mut payload = vec![0_u8; 64];
        payload[16..20].copy_from_slice(b"hsqs");
        let image = uimage(&payload, "nested");
        let regions = identify_regions(&image);
        assert_eq!(regions.len(), 1);
        assert_eq!(regions[0].kind, "uimage");
    }
}
