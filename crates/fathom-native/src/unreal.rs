//! Unreal Engine pak reader (versions 11 and 12 in
//! the 204-byte footer, 5 in the 45-byte footer, and
//! 9 in the 222-byte footer; readers SPEC §4).
//! Version 12's footer and index are
//! layout-identical to version 11's — proven against
//! the corpus's 7.9 GB version 12 title, whose index
//! SHA-1 verifies and whose index parse lands exactly —
//! so both versions share every code path below.
//!
//! Layout: the footer is the last 204 bytes (magic, version,
//! index offset/size/SHA-1, five compression-method name
//! slots). The index — mount point, file count, path-hash
//! seed, optional path-hash and full-directory indexes, and
//! the encoded-entries blob — is trusted only after its
//! SHA-1 matches the footer. Entry paths are
//! full-directory-index authoritative; each encoded entry
//! (two layouts, §4.3) is cross-checked against the per-entry
//! header in the data area, which is the authoritative source
//! for the encrypted flag. Stored bytes are SHA-1-verified
//! for every entry; zlib blocks are additionally decompressed
//! and size-checked.
//!
//! The reader also carries the pre-v4 footer shape
//! (TOOLING-GAP-fathom-pak-footer45): a 45-byte footer —
//! index-encryption flag, magic, version, index
//! offset/size/SHA-1, no compression-method name slots —
//! proven against the corpus's Mahou Arms repack, whose
//! fifteen paks all carry version field 5 in this shape
//! with index offset + size = file size − 45 exactly.
//! A footer45 index is the legacy shape: mount point, file
//! count, then one record per entry (path, offset,
//! stored/uncompressed sizes, method index, SHA-1,
//! compression-block table, encrypted flag, block size),
//! with paths index-authoritative — there is no path-hash
//! seed, no aux index, and no encoded blob. The data-area
//! header is the same record again and is cross-checked
//! against the index copy field for field, block table
//! included; its block offsets are relative to the entry
//! offset (the version 5 convention) and must tile the
//! stored span exactly. Legacy method indices name only
//! the methods a fixture proves (0 None, 1 Zlib); any
//! other index is reported numerically and its content
//! is never claimed. An encrypted legacy index refuses
//! by name: no fixture establishes its hash convention.
//!
//! The reader also carries the version 9 footer
//! shape (the pak9 fold-in): a 222-byte footer — a
//! 16-byte encryption GUID and the encrypted-index
//! flag ahead of the magic, then the 204-byte layout
//! plus one extra byte between the index SHA-1 and
//! the five compression-method name slots — located
//! by scanning the file tail for the magic, because
//! the fixed 204-byte window lands one byte short of
//! this build's magic. Proven against the corpus's
//! Project_Ark title (UE 4.25), whose index SHA-1
//! verifies and whose 65,895 entries hash-verify in
//! full. A version 9 index is the legacy record
//! layout with two writer quirks: the per-entry
//! record carries the compression block size BEFORE
//! the encrypted flag (the version 5 record carries
//! them the other way round), and the block-size
//! field is stored shifted left by 8 — the raw field
//! is not the block size; the reader shifts it back
//! in both the index record and its data-area twin,
//! which stores the same shifted value. An encrypted
//! version 9 index refuses by name, on the legacy
//! rule: no fixture establishes its hash convention.
//!
//! Honesty contract: decryption happens only with a
//! caller-supplied pak encryption key. With a key, an
//! encrypted index is trusted only after the decrypted
//! plaintext's SHA-1 matches the footer (or, under the
//! hash-over-ciphertext convention, after the stored
//! hash verifies and the decryption parses). An
//! encrypted entry's storage integrity is verified by
//! SHA-1 over its stored bytes (ciphertext) against
//! the data-area header — the header hash covers the
//! stored span, never the plaintext — and its content
//! is claimed only when the key is proven against the
//! pak (by the index hash, or by an encrypted Zlib
//! entry whose decrypted blocks inflate to the
//! declared size) and the entry's own decrypted
//! content verifies. Without a proven key, encrypted
//! entries are reported with a storage-integrity fact
//! only. The
//! path-hash index is hash-verified and recorded, never
//! decoded — paths come from the full directory index,
//! which is exactly the level the estate's oracle
//! established. Versions other than 11 and 12 in the
//! 204-byte footer, other than 5 in the 45-byte
//! footer, and other than 9 in the 222-byte footer
//! refuse by name (readers SPEC §4.8).
//!
//! The write half (G-27) mirrors the reader for the
//! 204-byte layouts: `write_unreal_pak` builds a pak at
//! version 11 or 12 from a JSON build spec (stored
//! entries — the ini/config-class surface), and
//! `repack_unreal_pak` rebuilds a verified pak of record
//! at a chosen version with every stored payload carried
//! verbatim. The writer emits no path-hash index: the
//! hash function UE's writer seeds into it matched no
//! standard candidate in the G-27 census, so written paks
//! carry the full directory index only, and every report
//! names the omission. Runtime mount acceptance of a
//! written pak is an Owner-session check, never claimed
//! by these tools.

use serde_json::{Value, json};
use sha1::{Digest, Sha1};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::aes;
use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::{GAME_EXTRACT_BYTES_MAX, PAK_ENTRIES_MAX, PAK_TARGET_BYTES_MAX};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, optional_str, require_str};

/// The pak footer is the file's last 204 bytes.
const FOOTER_BYTES: u64 = 204;
/// The pre-v4 footer is the file's last 45 bytes:
/// index-encryption flag, magic, version, index
/// offset/size, index SHA-1 — no method name slots,
/// no key GUID.
const FOOTER45_BYTES: u64 = 45;
/// The pak version the 45-byte footer carries in scope:
/// it joined with a fixture (the Mahou Arms repack,
/// TOOLING-GAP-fathom-pak-footer45), on the same terms
/// on which version 12 joined the 204-byte path.
const PAK_VERSION_FOOTER45: u32 = 5;
/// The pak version the 222-byte footer carries in
/// scope: version 9, which joined with a fixture (the
/// Project_Ark corpus pak, the pak9 fold-in), on the
/// same terms on which version 12 joined the 204-byte
/// path and version 5 the 45-byte path.
const PAK_VERSION_V9: u32 = 9;
/// The 222-byte footer is located by scanning this
/// many tail bytes for the footer magic (the pak9
/// reader's proven window).
const FOOTER9_SCAN_BYTES: u64 = 1 << 20;
/// Streaming chunk for stored-byte hashing.
const HASH_CHUNK_BYTES: usize = 65_536;
/// Footer magic `E1 12 6F 5A`.
const PAK_MAGIC: [u8; 4] = [0xe1, 0x12, 0x6f, 0x5a];
/// The pak versions this reader implements (readers
/// SPEC §4.8: other versions join scope only with a
/// fixture; version 12 joined on the corpus title whose
/// index verifies under the version 11 layout).
const PAK_VERSIONS_SUPPORTED: [u32; 2] = [11, 12];
/// Sanity bound on one data-area header's block count, so a
/// lying header cannot size an unbounded read.
const HEADER_BLOCKS_MAX: i32 = 1_000_000;

fn mismatch(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message.into())
        .with_target("unreal pak archive")
}

fn truncated(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::Truncated, message.into()).with_target("unreal pak archive")
}

fn unsupported(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::UnsupportedTarget, message.into()).with_target("unreal pak archive")
}

/// Upper bound on one encrypted entry's stored bytes for
/// the census's in-memory decryption. Past it the entry
/// is storage-verified only, key or no key; extraction
/// streams block by block and is not bound by this.
const ENTRY_DECRYPT_BYTES_MAX: u64 = 67_108_864;

/// Parse a pak encryption key: 64 hexadecimal characters
/// (an optional `0x` prefix is accepted) or base64
/// decoding to exactly 32 bytes. The key text is never
/// echoed into an error or a record.
pub fn parse_pak_key(text: &str) -> Result<[u8; 32], FathomError> {
    use base64::Engine;
    let invalid = |message: &str| {
        FathomError::new(ErrorCode::InvalidRequest, message.to_string())
            .with_target("unreal pak archive")
    };
    let trimmed = text.trim();
    let hex = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let mut key = [0_u8; 32];
        for (index, pair) in hex.as_bytes().chunks(2).enumerate() {
            let digits = std::str::from_utf8(pair)
                .map_err(|_| invalid("pak encryption key is not hexadecimal"))?;
            key[index] = u8::from_str_radix(digits, 16)
                .map_err(|_| invalid("pak encryption key is not hexadecimal"))?;
        }
        return Ok(key);
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .map_err(|_| {
            invalid("pak encryption key must be 64 hex characters or base64 for 32 bytes")
        })?;
    <[u8; 32]>::try_from(decoded.as_slice())
        .map_err(|_| invalid("pak encryption key must decode to exactly 32 bytes"))
}

/// The stored span one compression block occupies when
/// its entry is encrypted: the stored length rounded up
/// to the AES block size. Writers zero-pad each block
/// before encrypting it (ECB, per block).
fn encrypted_span(stored_len: u64) -> u64 {
    stored_len.div_ceil(16) * 16
}

/// Seek-based region reads over the target, opened once.
/// Every read is sized by a declared length checked against
/// the file before the read (readers SPEC §2.2).
struct RegionReader {
    file: File,
    len: u64,
}

impl RegionReader {
    fn read_range(&mut self, offset: u64, count: u64) -> Result<Vec<u8>, FathomError> {
        let end = offset
            .checked_add(count)
            .ok_or_else(|| truncated("pak region offset + size overflows".to_string()))?;
        if end > self.len {
            return Err(truncated(format!(
                "pak region [{offset}, {end}) overruns the file ({} bytes)",
                self.len
            )));
        }
        self.file.seek(SeekFrom::Start(offset)).map_err(|error| {
            FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("cannot seek pak target: {error}"),
            )
        })?;
        let mut buffer = vec![0_u8; usize::try_from(count).unwrap_or(usize::MAX)];
        self.file.read_exact(&mut buffer).map_err(|error| {
            FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("cannot read pak target: {error}"),
            )
        })?;
        Ok(buffer)
    }

    fn sha1_range(&mut self, offset: u64, count: u64) -> Result<String, FathomError> {
        let end = offset
            .checked_add(count)
            .ok_or_else(|| truncated("pak hash range offset + size overflows".to_string()))?;
        if end > self.len {
            return Err(truncated(format!(
                "pak hash range [{offset}, {end}) overruns the file ({} bytes)",
                self.len
            )));
        }
        self.file.seek(SeekFrom::Start(offset)).map_err(|error| {
            FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("cannot seek pak target: {error}"),
            )
        })?;
        let mut hasher = Sha1::new();
        let mut remaining = count;
        let mut buffer = [0_u8; HASH_CHUNK_BYTES];
        while remaining > 0 {
            let want =
                usize::try_from(remaining.min(HASH_CHUNK_BYTES as u64)).unwrap_or(HASH_CHUNK_BYTES);
            let read = self.file.read(&mut buffer[..want]).map_err(|error| {
                FathomError::new(
                    ErrorCode::TargetUnavailable,
                    format!("cannot read pak target: {error}"),
                )
            })?;
            if read == 0 {
                return Err(truncated("pak hash range ends early".to_string()));
            }
            hasher.update(&buffer[..read]);
            remaining -= read as u64;
        }
        Ok(hex_bytes(&hasher.finalize()))
    }
}

/// Bounds-checked little-endian cursor over a hash-verified
/// region (index, FDI). Every failed read is an integrity
/// mismatch: the region's hash verified, so a structure that
/// does not parse is a lying region, not a short file.
struct RegionCursor<'a> {
    bytes: &'a [u8],
    position: usize,
    region: &'static str,
}

impl<'a> RegionCursor<'a> {
    fn new(bytes: &'a [u8], region: &'static str) -> Self {
        RegionCursor {
            bytes,
            position: 0,
            region,
        }
    }

    fn read_bytes(&mut self, count: usize) -> Result<&'a [u8], FathomError> {
        let end = self
            .position
            .checked_add(count)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| {
                mismatch(format!(
                    "pak {} ends mid-structure at byte {}",
                    self.region, self.position
                ))
            })?;
        let slice = &self.bytes[self.position..end];
        self.position = end;
        Ok(slice)
    }

    fn read_i32(&mut self) -> Result<i32, FathomError> {
        Ok(i32::from_le_bytes(self.read_bytes(4)?.try_into().unwrap()))
    }

    fn read_i64(&mut self) -> Result<i64, FathomError> {
        Ok(i64::from_le_bytes(self.read_bytes(8)?.try_into().unwrap()))
    }

    fn read_u32(&mut self) -> Result<u32, FathomError> {
        Ok(u32::from_le_bytes(self.read_bytes(4)?.try_into().unwrap()))
    }

    fn read_u64(&mut self) -> Result<u64, FathomError> {
        Ok(u64::from_le_bytes(self.read_bytes(8)?.try_into().unwrap()))
    }

    /// An Unreal `FString`: i32 length; positive counts UTF-8
    /// bytes including a terminating NUL, negative counts
    /// UTF-16LE code units (× 2 bytes) including the NUL.
    fn read_fstring(&mut self) -> Result<String, FathomError> {
        let length = self.read_i32()?;
        if length == 0 {
            return Ok(String::new());
        }
        if length > 0 {
            let bytes = self.read_bytes(
                usize::try_from(length)
                    .map_err(|_| mismatch("pak FString length does not fit this platform"))?,
            )?;
            let text = std::str::from_utf8(bytes)
                .map_err(|_| mismatch("pak FString is not valid UTF-8"))?;
            return Ok(text.strip_suffix('\0').unwrap_or(text).to_string());
        }
        let units = usize::try_from(length.unsigned_abs())
            .map_err(|_| mismatch("pak FString length does not fit this platform"))?;
        let bytes = self.read_bytes(
            units
                .checked_mul(2)
                .ok_or_else(|| mismatch("pak FString length overflows"))?,
        )?;
        let code_units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        let text = String::from_utf16(&code_units)
            .map_err(|_| mismatch("pak FString is not valid UTF-16"))?;
        Ok(text.strip_suffix('\0').unwrap_or(&text).to_string())
    }
}

/// The parsed pak footer, either layout.
struct Footer {
    /// True when the footer is the 45-byte pre-v4 shape:
    /// its index is the legacy record layout and its
    /// method indices resolve against the legacy table,
    /// not `method_slots`.
    footer45: bool,
    /// True when the footer is the 222-byte version 9
    /// shape: its index is the legacy record layout in
    /// the version 9 record order, and its method
    /// indices resolve through `method_slots`.
    footer9: bool,
    index_offset: u64,
    version: u32,
    index_sha1: [u8; 20],
    index_size: u64,
    /// The footer's index-encryption flag. Only the
    /// 45-byte layout carries one inside the parsed
    /// window; the 204-byte path detects an encrypted
    /// index empirically in `load_index`, so this is
    /// false there.
    index_encrypted: bool,
    /// The five compression-method name slots (indices 1–5);
    /// an empty string is an unnamed slot. Empty for the
    /// 45-byte layout, which carries no slots.
    method_slots: Vec<String>,
}

impl Footer {
    /// The recorded name of one compression-method index.
    /// Index 0 is always `None`. The 204-byte layout
    /// resolves 1–5 through the footer's name slots (an
    /// empty slot is unnamed); the 45-byte layout carries
    /// no slots, so it resolves through the legacy table —
    /// only the indices a fixture proves (1 is Zlib,
    /// proven against the Mahou Arms corpus pak, whose
    /// method-1 entries decompress and size-verify).
    /// Anything else is unnamed: the entry is reported
    /// with its numeric index and its content is never
    /// claimed.
    fn method_name(&self, method_index: u32) -> Option<String> {
        if method_index == 0 {
            return Some("None".to_string());
        }
        if self.footer45 {
            return match method_index {
                1 => Some("Zlib".to_string()),
                _ => None,
            };
        }
        let name = self.method_slots.get((method_index - 1) as usize)?;
        if name.is_empty() {
            None
        } else {
            Some(name.clone())
        }
    }
}

fn parse_footer(bytes: &[u8]) -> Result<Footer, FathomError> {
    if bytes.len() < FOOTER_BYTES as usize {
        return Err(unsupported("file too small to carry a pak footer"));
    }
    let footer = &bytes[bytes.len() - FOOTER_BYTES as usize..];
    if footer[..4] != PAK_MAGIC {
        return Err(unsupported(format!(
            "missing pak footer magic (expected {})",
            hex_bytes(&PAK_MAGIC)
        )));
    }
    let version = u32::from_le_bytes(footer[4..8].try_into().unwrap());
    if !PAK_VERSIONS_SUPPORTED.contains(&version) {
        return Err(unsupported(format!(
            "pak version {version} is not implemented (supported: 11, 12)"
        )));
    }
    let index_offset = i64::from_le_bytes(footer[8..16].try_into().unwrap());
    let index_size = i64::from_le_bytes(footer[16..24].try_into().unwrap());
    if index_offset < 0 || index_size < 0 {
        return Err(truncated(
            "pak footer declares a negative index offset/size",
        ));
    }
    let mut index_sha1 = [0_u8; 20];
    index_sha1.copy_from_slice(&footer[24..44]);
    let mut method_slots = Vec::with_capacity(5);
    for slot in 0..5 {
        let raw = &footer[44 + slot * 32..44 + (slot + 1) * 32];
        let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
        method_slots.push(String::from_utf8_lossy(&raw[..end]).into_owned());
    }
    Ok(Footer {
        footer45: false,
        footer9: false,
        index_encrypted: false,
        index_offset: index_offset as u64,
        index_sha1,
        index_size: index_size as u64,
        method_slots,
        version,
    })
}

/// Parse the 45-byte pre-v4 footer: index-encryption
/// flag, magic, version, index offset/size, index SHA-1.
/// The version gate is this layout's own: version 5 is
/// the only version a fixture establishes here.
fn parse_footer45(bytes: &[u8]) -> Result<Footer, FathomError> {
    if bytes.len() < FOOTER45_BYTES as usize {
        return Err(unsupported("file too small to carry a pak footer"));
    }
    let footer = &bytes[bytes.len() - FOOTER45_BYTES as usize..];
    if footer[1..5] != PAK_MAGIC {
        return Err(unsupported(format!(
            "missing pak footer magic (expected {})",
            hex_bytes(&PAK_MAGIC)
        )));
    }
    let version = u32::from_le_bytes(footer[5..9].try_into().unwrap());
    if version != PAK_VERSION_FOOTER45 {
        return Err(unsupported(format!(
            "pak version {version} in a 45-byte footer is not implemented (supported: 5)"
        )));
    }
    let index_offset = i64::from_le_bytes(footer[9..17].try_into().unwrap());
    let index_size = i64::from_le_bytes(footer[17..25].try_into().unwrap());
    if index_offset < 0 || index_size < 0 {
        return Err(truncated(
            "pak footer declares a negative index offset/size",
        ));
    }
    let mut index_sha1 = [0_u8; 20];
    index_sha1.copy_from_slice(&footer[25..45]);
    Ok(Footer {
        footer45: true,
        footer9: false,
        index_encrypted: footer[0] != 0,
        index_offset: index_offset as u64,
        index_sha1,
        index_size: index_size as u64,
        method_slots: Vec::new(),
        version,
    })
}

/// Parse the 222-byte version 9 footer whose magic
/// sits at `magic_pos`: the encrypted-index flag 17
/// bytes ahead of the magic (after the 16-byte
/// encryption GUID), then version, index offset/size,
/// index SHA-1, one extra byte, and the five
/// compression-method name slots.
fn parse_footer9(reader: &mut RegionReader, magic_pos: u64) -> Result<Footer, FathomError> {
    let pre = reader.read_range(magic_pos - 17, 17)?;
    let fixed = reader.read_range(magic_pos, 205)?;
    let version = u32::from_le_bytes(fixed[4..8].try_into().unwrap());
    if version != PAK_VERSION_V9 {
        return Err(unsupported(format!(
            "pak version {version} in a 222-byte footer is not implemented (supported: 9)"
        )));
    }
    let index_offset = i64::from_le_bytes(fixed[8..16].try_into().unwrap());
    let index_size = i64::from_le_bytes(fixed[16..24].try_into().unwrap());
    if index_offset < 0 || index_size < 0 {
        return Err(truncated(
            "pak footer declares a negative index offset/size",
        ));
    }
    let mut index_sha1 = [0_u8; 20];
    index_sha1.copy_from_slice(&fixed[24..44]);
    let mut method_slots = Vec::with_capacity(5);
    for slot in 0..5 {
        let raw = &fixed[45 + slot * 32..45 + (slot + 1) * 32];
        let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
        method_slots.push(String::from_utf8_lossy(&raw[..end]).into_owned());
    }
    Ok(Footer {
        footer45: false,
        footer9: true,
        index_encrypted: pre[16] != 0,
        index_offset: index_offset as u64,
        index_sha1,
        index_size: index_size as u64,
        method_slots,
        version,
    })
}

/// Read and parse the pak footer in any layout. The
/// 204-byte layout is tried first whenever the file can
/// carry it and its magic is present; the 222-byte
/// version 9 layout is tried next, located by a tail
/// scan for the magic (a candidate counts only when
/// the footer's 205 post-magic bytes land exactly on
/// EOF); the 45-byte layout is tried last. A file
/// matching none refuses with the missing-magic error,
/// exactly as the single-layout reader did.
fn load_footer(reader: &mut RegionReader) -> Result<Footer, FathomError> {
    if reader.len < FOOTER45_BYTES {
        return Err(unsupported("file too small to carry a pak footer"));
    }
    if reader.len >= FOOTER_BYTES {
        let tail = reader.read_range(reader.len - FOOTER_BYTES, FOOTER_BYTES)?;
        if tail[..4] == PAK_MAGIC {
            return parse_footer(&tail);
        }
    }
    let window = reader.len.min(FOOTER9_SCAN_BYTES);
    let tail = reader.read_range(reader.len - window, window)?;
    if let Some(rel) = tail.windows(4).rposition(|w| w == PAK_MAGIC) {
        let magic_pos = reader.len - window + rel as u64;
        if magic_pos >= 17 && magic_pos + 205 == reader.len {
            let version_bytes = reader.read_range(magic_pos + 4, 4)?;
            let version = u32::from_le_bytes(version_bytes.try_into().unwrap());
            if version == PAK_VERSION_V9 {
                return parse_footer9(reader, magic_pos);
            }
            return Err(unsupported(format!(
                "pak version {version} is not implemented (supported: 11, 12, 9, 5)"
            )));
        }
    }
    let tail = reader.read_range(reader.len - FOOTER45_BYTES, FOOTER45_BYTES)?;
    parse_footer45(&tail)
}

/// One auxiliary index (path-hash or full-directory): its
/// declared position and the SHA-1 the index states for it.
struct AuxIndex {
    offset: u64,
    sha1: [u8; 20],
    size: u64,
}

/// The parsed index region.
struct Index {
    encoded_entries: Vec<u8>,
    fdi: Option<AuxIndex>,
    file_count: u32,
    /// The legacy (45-byte footer) per-entry records, in
    /// index order; empty on the encoded-entries path.
    legacy_entries: Vec<LegacyEntry>,
    legacy_file_count: i32,
    /// True when the index is the legacy record layout
    /// (45-byte footer): paths are index-authoritative
    /// and there are no aux indexes and no encoded blob.
    legacy_layout: bool,
    mount_point: String,
    path_hash_seed: u64,
    phi: Option<AuxIndex>,
    /// True when the legacy records are the version 9
    /// record order (block size before the encrypted
    /// flag, block size stored shifted left by 8).
    v9_records: bool,
}

fn read_aux(cursor: &mut RegionCursor) -> Result<Option<AuxIndex>, FathomError> {
    let present = cursor.read_u32()?;
    if present == 0 {
        return Ok(None);
    }
    let offset = cursor.read_i64()?;
    let size = cursor.read_i64()?;
    if offset < 0 || size < 0 {
        return Err(mismatch(
            "pak index declares a negative aux-index offset/size",
        ));
    }
    let mut sha1 = [0_u8; 20];
    sha1.copy_from_slice(cursor.read_bytes(20)?);
    Ok(Some(AuxIndex {
        offset: offset as u64,
        sha1,
        size: size as u64,
    }))
}

/// Parse an index region under the exact-consumption
/// rule: the modelled fields must land exactly on the
/// region's end. This is the parse for every path that
/// has not established hash trust in the region's exact
/// bytes (and for the hash-covers-ciphertext convention,
/// whose plaintext is itself unverified).
fn parse_index(bytes: &[u8]) -> Result<Index, FathomError> {
    parse_index_impl(bytes, false)
}

/// Parse an index region whose SHA-1 has ALREADY verified
/// against the hash its container states for it (the
/// footer's, for the primary index), tolerating trailing
/// bytes past the last modelled field. UE's writer leaves
/// such a remainder in hash-verified regions — AES block
/// padding, or an echo of the region's own head — and
/// UE's own reader does not require exact consumption
/// (FATHOM-PAK-TAIL-REFUSAL: Sitri's primary index ends
/// 6 bytes short of its declared 316,528; #140's patch
/// primary 9 short, its FDI 11). The tolerance is
/// reachable ONLY through this entry point, whose sole
/// caller is the keyed path in [`load_index`] after the
/// candidate's SHA-1 matched the footer's: the hash is
/// the trust boundary, not the remainder's length, so no
/// bound is placed on the remainder's size. Every other
/// check — counts, lengths, field overruns, truncation —
/// is exactly as strict as [`parse_index`].
fn parse_index_verified(bytes: &[u8]) -> Result<Index, FathomError> {
    parse_index_impl(bytes, true)
}

fn parse_index_impl(bytes: &[u8], tolerate_trailing: bool) -> Result<Index, FathomError> {
    let mut cursor = RegionCursor::new(bytes, "index");
    let mount_point = cursor.read_fstring()?;
    let file_count_raw = cursor.read_i32()?;
    if file_count_raw < 0 {
        return Err(mismatch("pak index declares a negative file count"));
    }
    let file_count = file_count_raw as u32;
    if file_count as usize > PAK_ENTRIES_MAX {
        return Err(FathomError::new(
            ErrorCode::ResourceConstraint,
            format!("pak declares {file_count} entries, over PAK_ENTRIES_MAX ({PAK_ENTRIES_MAX})"),
        )
        .with_target("unreal pak archive"));
    }
    let path_hash_seed = cursor.read_u64()?;
    let phi = read_aux(&mut cursor)?;
    let fdi = read_aux(&mut cursor)?;
    let blob_len = cursor.read_i32()?;
    if blob_len < 0 {
        return Err(mismatch(
            "pak index declares a negative encoded-entries length",
        ));
    }
    let encoded_entries = cursor
        .read_bytes(
            usize::try_from(blob_len)
                .map_err(|_| mismatch("pak encoded-entries length does not fit this platform"))?,
        )?
        .to_vec();
    let legacy_file_count = cursor.read_i32()?;
    if cursor.position != bytes.len() && !tolerate_trailing {
        return Err(mismatch(format!(
            "pak index parse ends at byte {} of {} declared — the hash-verified region is structurally lying",
            cursor.position,
            bytes.len()
        )));
    }
    Ok(Index {
        encoded_entries,
        fdi,
        file_count,
        legacy_entries: Vec::new(),
        legacy_file_count,
        legacy_layout: false,
        mount_point,
        path_hash_seed,
        phi,
        v9_records: false,
    })
}

/// One legacy index entry: the record the 45-byte
/// footer's index carries per file. The data area
/// repeats the same record as the entry's header; the
/// two copies are cross-checked at census time. Block
/// offsets are relative to the entry's own offset (the
/// version 5 convention).
struct LegacyEntry {
    block_size: u64,
    /// (start, end) stored spans, relative to `offset`.
    blocks: Vec<(u64, u64)>,
    compressed_size: u64,
    encrypted: bool,
    method_index: u32,
    offset: u64,
    path: String,
    sha1: [u8; 20],
    uncompressed_size: u64,
    /// True when this record is the version 9 order
    /// (block size before the encrypted flag) with the
    /// block size stored shifted left by 8; `block_size`
    /// holds the raw field as read either way.
    v9: bool,
}

/// Read one legacy entry record (the path is the
/// caller's read; this reads everything after it) from
/// a cursor over the hash-verified index.
fn read_legacy_entry(
    cursor: &mut RegionCursor,
    path: String,
    v9: bool,
) -> Result<LegacyEntry, FathomError> {
    let offset = cursor.read_i64()?;
    let compressed_size = cursor.read_i64()?;
    let uncompressed_size = cursor.read_i64()?;
    if offset < 0 || compressed_size < 0 || uncompressed_size < 0 {
        return Err(mismatch(
            "pak legacy entry declares a negative offset or size",
        ));
    }
    let method_index_raw = cursor.read_i32()?;
    if method_index_raw < 0 {
        return Err(mismatch(
            "pak legacy entry declares a negative method index",
        ));
    }
    let method_index = method_index_raw as u32;
    let mut sha1 = [0_u8; 20];
    sha1.copy_from_slice(cursor.read_bytes(20)?);
    let mut blocks = Vec::new();
    if method_index != 0 {
        let count = cursor.read_i32()?;
        if !(0..=HEADER_BLOCKS_MAX).contains(&count) {
            return Err(mismatch(format!(
                "pak legacy entry declares an implausible block count {count}"
            )));
        }
        for _ in 0..count {
            let start = cursor.read_i64()?;
            let end = cursor.read_i64()?;
            if start < 0 || end < start {
                return Err(mismatch(
                    "pak legacy entry declares a negative or inverted block span",
                ));
            }
            blocks.push((start as u64, end as u64));
        }
    }
    // The two record orders: version 5 carries the
    // encrypted flag before the block size; version 9
    // carries the block size first. The block size is
    // stored raw here; the version 9 shift is applied
    // where the value is used (see `effective_block_size`).
    let (encrypted, block_size) = if v9 {
        let block_size = u64::from(cursor.read_u32()?);
        (cursor.read_bytes(1)?[0] != 0, block_size)
    } else {
        let encrypted = cursor.read_bytes(1)?[0] != 0;
        (encrypted, u64::from(cursor.read_u32()?))
    };
    Ok(LegacyEntry {
        block_size,
        blocks,
        compressed_size: compressed_size as u64,
        encrypted,
        method_index,
        offset: offset as u64,
        path,
        sha1,
        uncompressed_size: uncompressed_size as u64,
        v9,
    })
}

/// Parse a legacy index region (the 45-byte footer's,
/// or the 222-byte version 9 footer's when `v9`): mount
/// point, file count, then one path + record per entry,
/// landing exactly on the region's end — the same
/// structural-exactness rule the encoded index is held
/// to, since the region's SHA-1 has already verified.
fn parse_index_legacy(bytes: &[u8], v9: bool) -> Result<Index, FathomError> {
    let mut cursor = RegionCursor::new(bytes, "index");
    let mount_point = cursor.read_fstring()?;
    let file_count_raw = cursor.read_i32()?;
    if file_count_raw < 0 {
        return Err(mismatch("pak index declares a negative file count"));
    }
    let file_count = file_count_raw as u32;
    if file_count as usize > PAK_ENTRIES_MAX {
        return Err(FathomError::new(
            ErrorCode::ResourceConstraint,
            format!("pak declares {file_count} entries, over PAK_ENTRIES_MAX ({PAK_ENTRIES_MAX})"),
        )
        .with_target("unreal pak archive"));
    }
    let mut legacy_entries = Vec::with_capacity(file_count as usize);
    for _ in 0..file_count {
        let path = cursor.read_fstring()?;
        legacy_entries.push(read_legacy_entry(&mut cursor, path, v9)?);
    }
    if cursor.position != bytes.len() {
        return Err(mismatch(format!(
            "pak index parse ends at byte {} of {} declared — the hash-verified region is structurally lying",
            cursor.position,
            bytes.len()
        )));
    }
    Ok(Index {
        encoded_entries: Vec::new(),
        fdi: None,
        file_count,
        legacy_entries,
        legacy_file_count: file_count_raw,
        legacy_layout: true,
        mount_point,
        path_hash_seed: 0,
        phi: None,
        v9_records: v9,
    })
}

/// Read the index region and establish trust in it,
/// returning the parsed index and whether it was
/// encrypted. The trust rules, in order:
///
/// 1. The stored bytes' SHA-1 matches the footer and
///    they parse: a plain index (the only path without
///    a key, byte-identical to the pre-decryption
///    reader).
/// 2. With a key: ECB-decrypt the region and accept a
///    prefix (the plaintext may carry up to 15 trailing
///    zero padding bytes) whose SHA-1 matches the footer
///    and which parses. A hash-verified prefix may also
///    carry trailing bytes past the last modelled field
///    (see [`parse_index_verified`]); no other path
///    tolerates a remainder.
/// 3. With a key, when the footer hash covers the stored
///    ciphertext instead: accept a decrypted prefix that
///    parses.
///
/// Anything else keeps the existing typed refusals: a
/// hash mismatch with no working decryption, or the
/// structural mismatch of a hash-verified region that
/// does not parse. The 45-byte footer dispatches to
/// `load_index_legacy` and the 222-byte footer to
/// `load_index_v9`, whose rules are the plain one.
fn load_index(
    reader: &mut RegionReader,
    footer: &Footer,
    key: Option<&[u8; 32]>,
) -> Result<(Index, bool), FathomError> {
    if footer.footer45 {
        return load_index_legacy(reader, footer);
    }
    if footer.footer9 {
        return load_index_v9(reader, footer);
    }
    let stored = reader.read_range(footer.index_offset, footer.index_size)?;
    let stored_hash_ok = hex_bytes(&Sha1::digest(&stored)) == hex_bytes(&footer.index_sha1);
    if stored_hash_ok && let Ok(index) = parse_index(&stored) {
        return Ok((index, false));
    }
    let Some(key) = key else {
        if !stored_hash_ok {
            return Err(mismatch(
                "pak index SHA-1 does not match the footer; nothing is claimed from the index",
            ));
        }
        return parse_index(&stored).map(|index| (index, false));
    };
    if stored.len() % 16 == 0 && !stored.is_empty() {
        let decrypted = aes::ecb_decrypt(key, &stored)?;
        for trim in 0..=15_usize {
            if trim > decrypted.len() {
                break;
            }
            if trim > 0
                && decrypted[decrypted.len() - trim..]
                    .iter()
                    .any(|byte| *byte != 0)
            {
                continue;
            }
            let candidate = &decrypted[..decrypted.len() - trim];
            if hex_bytes(&Sha1::digest(candidate)) == hex_bytes(&footer.index_sha1) {
                return parse_index_verified(candidate).map(|index| (index, true));
            }
            if stored_hash_ok && let Ok(index) = parse_index(candidate) {
                return Ok((index, true));
            }
        }
    }
    if stored_hash_ok {
        return parse_index(&stored).map(|index| (index, false));
    }
    Err(mismatch(
        "pak index SHA-1 does not match the footer, and the supplied key's \
         decryption does not verify either; the key is wrong or the index \
         is corrupt — nothing is claimed from the index",
    ))
}

/// The legacy index's trust rule is the plain one: the
/// stored bytes' SHA-1 must match the footer, and then
/// they must parse exactly. An encrypted legacy index
/// refuses by name — no fixture establishes whether its
/// footer hash covers the plaintext or the ciphertext,
/// so no keyed path is offered (the 204-byte layout's
/// dual-convention decryption was fixture-proven; this
/// one is not).
fn load_index_legacy(
    reader: &mut RegionReader,
    footer: &Footer,
) -> Result<(Index, bool), FathomError> {
    if footer.index_encrypted {
        return Err(unsupported(
            "pak index is flagged encrypted in a 45-byte footer; legacy index decryption is not implemented",
        ));
    }
    let stored = reader.read_range(footer.index_offset, footer.index_size)?;
    if hex_bytes(&Sha1::digest(&stored)) != hex_bytes(&footer.index_sha1) {
        return Err(mismatch(
            "pak index SHA-1 does not match the footer; nothing is claimed from the index",
        ));
    }
    parse_index_legacy(&stored, false).map(|index| (index, false))
}

/// The version 9 index's trust rule is the plain one,
/// on the legacy terms: the stored bytes' SHA-1 must
/// match the footer, and then they must parse exactly.
/// An encrypted version 9 index refuses by name — no
/// fixture establishes whether its footer hash covers
/// the plaintext or the ciphertext, so no keyed path
/// is offered.
fn load_index_v9(reader: &mut RegionReader, footer: &Footer) -> Result<(Index, bool), FathomError> {
    if footer.index_encrypted {
        return Err(unsupported(
            "pak index is flagged encrypted in a version 9 footer; version 9 index decryption is not implemented",
        ));
    }
    let stored = reader.read_range(footer.index_offset, footer.index_size)?;
    if hex_bytes(&Sha1::digest(&stored)) != hex_bytes(&footer.index_sha1) {
        return Err(mismatch(
            "pak index SHA-1 does not match the footer; nothing is claimed from the index",
        ));
    }
    parse_index_legacy(&stored, true).map(|index| (index, false))
}

/// Establish trust in one auxiliary index region
/// (path-hash or full-directory), returning the bytes
/// the index's stated SHA-1 covers, or None when no
/// trusted form exists. The stored bytes are trusted
/// when their SHA-1 matches the stated hash — the only
/// path a plain pak takes, byte-identical to the reader
/// before this helper. When the primary index was
/// itself decrypted (`index_encrypted`) and a key is in
/// hand, the region may be stored encrypted the same
/// way — UE encrypts the aux regions with the index,
/// and both Sitri and #140 store them so, their
/// decrypted SHA-1s matching the stated hashes — so
/// accept a decryption whose SHA-1, over the full
/// region or a zero-padding-trimmed prefix of it,
/// matches the stated hash. The accepted bytes may
/// carry trailing bytes past the last modelled field
/// (the FDI signature of record); `parse_fdi` does not
/// require exact consumption, and the path-hash region
/// is never structurally parsed. On None the caller
/// refuses with its region-specific mismatch message,
/// exactly as before this path existed.
fn verified_aux_region(
    reader: &mut RegionReader,
    aux: &AuxIndex,
    key: Option<&[u8; 32]>,
    index_encrypted: bool,
) -> Result<Option<Vec<u8>>, FathomError> {
    let stored = reader.read_range(aux.offset, aux.size)?;
    if hex_bytes(&Sha1::digest(&stored)) == hex_bytes(&aux.sha1) {
        return Ok(Some(stored));
    }
    if index_encrypted
        && !stored.is_empty()
        && stored.len() % 16 == 0
        && let Some(key) = key
    {
        let decrypted = aes::ecb_decrypt(key, &stored)?;
        for trim in 0..=15_usize {
            if trim > decrypted.len() {
                break;
            }
            if trim > 0
                && decrypted[decrypted.len() - trim..]
                    .iter()
                    .any(|byte| *byte != 0)
            {
                continue;
            }
            let candidate = &decrypted[..decrypted.len() - trim];
            if hex_bytes(&Sha1::digest(candidate)) == hex_bytes(&aux.sha1) {
                return Ok(Some(candidate.to_vec()));
            }
        }
    }
    Ok(None)
}

/// Whether `key` demonstrably decrypts the pak at
/// `path`: an encrypted index whose decrypted plaintext
/// verifies (hash or parse, per [`load_index`]'s keyed
/// rules), or — when the index is plain — an encrypted
/// Zlib entry that proves the key ([`entry_proves_key`]:
/// its stored bytes SHA-1-verify against its data-area
/// header and its decrypted blocks inflate to the
/// declared size). A method-None entry cannot prove a
/// key — its decryption has no checkable structure —
/// so the scan continues past such entries. A plain
/// pak with no encrypted content proves nothing and
/// returns false, as does any read or parse failure:
/// this is a verification oracle for the key-hunt
/// scanner, so it fails closed.
pub(crate) fn key_decrypts_pak(path: &Path, key: &[u8; 32]) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    let Ok(metadata) = file.metadata() else {
        return false;
    };
    let mut reader = RegionReader {
        file,
        len: metadata.len(),
    };
    let Ok(footer) = load_footer(&mut reader) else {
        return false;
    };
    let Ok((index, index_encrypted)) = load_index(&mut reader, &footer, Some(key)) else {
        return false;
    };
    if index_encrypted {
        return true;
    }
    // Plain index: the key proves itself only on an
    // encrypted entry.
    let Some(fdi) = &index.fdi else {
        return false;
    };
    let Ok(fdi_bytes) = reader.read_range(fdi.offset, fdi.size) else {
        return false;
    };
    if hex_bytes(&Sha1::digest(&fdi_bytes)) != hex_bytes(&fdi.sha1) {
        return false;
    }
    let Ok((files, _, _)) = parse_fdi(&fdi_bytes, &index) else {
        return false;
    };
    let mut boundaries: Vec<u32> = files.iter().map(|(_, offset)| *offset).collect();
    boundaries.sort_unstable();
    boundaries.dedup();
    let mut candidates = 0_usize;
    for (_, blob_offset) in &files {
        if candidates >= 8 {
            break;
        }
        let start = *blob_offset as usize;
        let next = boundaries
            .iter()
            .copied()
            .find(|bound| *bound > *blob_offset)
            .map(|bound| bound as usize)
            .unwrap_or(index.encoded_entries.len());
        let Some(segment) = index.encoded_entries.get(start..next) else {
            continue;
        };
        let Ok(decoded) = decode_entry(segment) else {
            continue;
        };
        if !decoded.encrypted || decoded.compressed_size > 16_777_216 {
            continue;
        }
        if footer.method_name(decoded.method_index).as_deref() != Some("Zlib") {
            continue;
        }
        candidates += 1;
        if entry_proves_key(&mut reader, &decoded, key) {
            return true;
        }
    }
    false
}

/// Read one entry's stored block: the plaintext span
/// directly, or — with a key — its padded span ECB-
/// decrypted and truncated back to the stored length.
fn read_stored_block(
    reader: &mut RegionReader,
    at: u64,
    stored_len: u64,
    key: Option<&[u8; 32]>,
) -> Result<Vec<u8>, FathomError> {
    let Some(key) = key else {
        return reader.read_range(at, stored_len);
    };
    let cipher = reader.read_range(at, encrypted_span(stored_len))?;
    let mut plain = aes::ecb_decrypt(key, &cipher)?;
    plain.truncate(usize::try_from(stored_len).unwrap_or(usize::MAX));
    Ok(plain)
}

/// One encrypted entry's full plaintext stored bytes:
/// every block decrypted and concatenated. Callers bound
/// the total before calling (the census caps it at
/// ENTRY_DECRYPT_BYTES_MAX).
fn decrypted_entry_bytes(
    reader: &mut RegionReader,
    data_start: u64,
    block_sizes: &[u64],
    key: &[u8; 32],
) -> Result<Vec<u8>, FathomError> {
    let mut plain = Vec::new();
    let mut at = data_start;
    for size in block_sizes {
        let block = read_stored_block(reader, at, *size, Some(key))?;
        at += encrypted_span(*size);
        plain.extend_from_slice(&block);
    }
    Ok(plain)
}

/// Split decrypted stored bytes back into their blocks
/// for content verification.
fn split_blocks<'a>(plain: &'a [u8], block_sizes: &[u64]) -> Vec<&'a [u8]> {
    let mut blocks = Vec::with_capacity(block_sizes.len());
    let mut at = 0_usize;
    for size in block_sizes {
        let size = usize::try_from(*size).unwrap_or(0);
        let end = (at + size).min(plain.len());
        blocks.push(&plain[at..end]);
        at = end;
    }
    blocks
}

/// Whether one encrypted entry proves `key` for its
/// pak: the entry's stored bytes SHA-1-verify against
/// the data-area header (the header hash covers the
/// stored ciphertext span) and the decrypted Zlib
/// blocks inflate to exactly the declared uncompressed
/// size. Only a Zlib entry can prove a key this way —
/// a stored (method-None) entry's decryption has no
/// checkable structure, and an Oodle entry's proof
/// would need the external decoder — so callers scan
/// for a Zlib entry. Any disagreement or read failure
/// is a non-proof: this fails closed.
fn entry_proves_key(reader: &mut RegionReader, decoded: &DecodedEntry, key: &[u8; 32]) -> bool {
    if decoded.compressed_size > ENTRY_DECRYPT_BYTES_MAX {
        return false;
    }
    let Ok(header) = parse_entry_header(reader, decoded) else {
        return false;
    };
    if !header.encrypted
        || header.compressed_size != decoded.compressed_size
        || header.uncompressed_size != decoded.uncompressed_size
        || header.method_index != decoded.method_index
    {
        return false;
    }
    let data_start = decoded.offset + header.header_size;
    match reader.sha1_range(data_start, decoded.compressed_size) {
        Ok(digest) if digest == header.sha1 => {}
        _ => return false,
    }
    let effective: Vec<u64> = if decoded.block_sizes.is_empty() {
        vec![decoded.compressed_size]
    } else {
        decoded.block_sizes.clone()
    };
    let Ok(plain) = decrypted_entry_bytes(reader, data_start, &effective, key) else {
        return false;
    };
    let blocks = split_blocks(&plain, &effective);
    matches!(
        zlib_blocks_verify(&blocks, decoded.uncompressed_size),
        Ok(true)
    )
}

/// Whether any entry proves `key` for the pak (see
/// [`entry_proves_key`]): the scan considers encrypted
/// Zlib entries only and stops after the first few
/// candidates, so an unproven key costs a bounded
/// number of entry reads.
fn key_proven_by_entries<'a>(
    reader: &mut RegionReader,
    entries: impl Iterator<Item = &'a DecodedEntry>,
    footer: &Footer,
    key: &[u8; 32],
) -> bool {
    entries
        .filter(|decoded| {
            decoded.encrypted && footer.method_name(decoded.method_index).as_deref() == Some("Zlib")
        })
        .take(8)
        .any(|decoded| entry_proves_key(reader, decoded, key))
}

/// The full directory index, decoded: (path, blob offset)
/// pairs in FDI order, plus the directory count.
/// Walk the full directory index: directories, then
/// each directory's files with their encoded-blob
/// offsets. A file offset of `i32::MIN` is UE's
/// deleted-entry marker — a patch pak records a file
/// it deletes from its base pak with that offset
/// (#140's patch pak carries two, a .uasset/.uexp
/// pair) — so such entries are carried separately as
/// deleted paths, not refused and not decoded. The
/// walk carries no exact-consumption rule: a
/// hash-verified FDI may carry trailing bytes past
/// the last directory (the signature of record).
/// The FDI walk's yield: the live files with their
/// encoded-blob offsets, the directory count, and
/// the paths the pak marks deleted.
type FdiWalk = (Vec<(String, u32)>, u32, Vec<String>);

fn parse_fdi(bytes: &[u8], index: &Index) -> Result<FdiWalk, FathomError> {
    let mut cursor = RegionCursor::new(bytes, "full directory index");
    let directory_count_raw = cursor.read_i32()?;
    if directory_count_raw < 0 || directory_count_raw as usize > PAK_ENTRIES_MAX {
        return Err(mismatch("pak FDI declares an implausible directory count"));
    }
    let directory_count = directory_count_raw as u32;
    let mut files: Vec<(String, u32)> = Vec::new();
    let mut deleted_paths: Vec<String> = Vec::new();
    for _ in 0..directory_count {
        let directory = cursor.read_fstring()?;
        let count_raw = cursor.read_i32()?;
        if count_raw < 0 {
            return Err(mismatch("pak FDI declares a negative file count"));
        }
        for _ in 0..count_raw {
            let name = cursor.read_fstring()?;
            let offset = cursor.read_i32()?;
            if offset == i32::MIN {
                deleted_paths.push(format!("{directory}{name}"));
                continue;
            }
            if offset < 0 || offset as usize >= index.encoded_entries.len().max(1) {
                return Err(truncated(format!(
                    "pak FDI file offset {offset} overruns the encoded-entries blob ({} bytes)",
                    index.encoded_entries.len()
                )));
            }
            files.push((format!("{directory}{name}"), offset as u32));
        }
    }
    let carried = files.len() + deleted_paths.len();
    if carried as u32 != index.file_count {
        return Err(mismatch(format!(
            "pak FDI carries {} files but the index declares {}",
            carried, index.file_count
        )));
    }
    Ok((files, directory_count, deleted_paths))
}

/// The index-side facts of one legacy entry: the SHA-1,
/// block table, and block size the index states, which
/// the data-area header must repeat exactly (the legacy
/// format states every fact twice).
struct LegacyIndexFacts {
    block_size: u64,
    blocks: Vec<(u64, u64)>,
    encrypted: bool,
    sha1: String,
    /// True when the record is the version 9 order
    /// with the block size stored shifted left by 8;
    /// `block_size` here is the effective (shifted
    /// back) value the header twin must also produce.
    v9: bool,
}

/// One decoded encoded entry, before the data-area
/// cross-check.
struct DecodedEntry {
    block_size: Option<u64>,
    block_sizes: Vec<u64>,
    blocks: u64,
    compressed_size: u64,
    /// Set when the decode itself is inconsistent (block
    /// sizes not summing to the compressed size).
    inconsistent: bool,
    /// The encoded bitfield's encrypted flag (bit 22),
    /// carried for the extraction path. The data-area
    /// header remains the authoritative encrypted source
    /// for the census row.
    #[allow(dead_code)]
    encrypted: bool,
    layout: &'static str,
    /// The legacy index facts to cross-check the
    /// data-area header against; `None` on the encoded
    /// path, whose index states no per-entry twin.
    legacy: Option<LegacyIndexFacts>,
    method_index: u32,
    offset: u64,
    uncompressed_size: u64,
}

/// Bounds-checked cursor over one encoded-entry segment.
/// Overruns are `truncated`: the segment boundary came from
/// the FDI, and an entry that does not fit its segment is a
/// structural overrun.
struct SegmentCursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> SegmentCursor<'a> {
    fn read_u32(&mut self) -> Result<u32, FathomError> {
        let end = self
            .position
            .checked_add(4)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| truncated("encoded pak entry overruns its segment"))?;
        let value = u32::from_le_bytes(self.bytes[self.position..end].try_into().unwrap());
        self.position = end;
        Ok(value)
    }

    fn read_wide(&mut self, wide: bool) -> Result<u64, FathomError> {
        if wide {
            let end = self
                .position
                .checked_add(8)
                .filter(|end| *end <= self.bytes.len())
                .ok_or_else(|| truncated("encoded pak entry overruns its segment"))?;
            let value = u64::from_le_bytes(self.bytes[self.position..end].try_into().unwrap());
            self.position = end;
            Ok(value)
        } else {
            Ok(u64::from(self.read_u32()?))
        }
    }
}

fn decode_entry(segment: &[u8]) -> Result<DecodedEntry, FathomError> {
    let mut cursor = SegmentCursor {
        bytes: segment,
        position: 0,
    };
    let bitfield = cursor.read_u32()?;
    let method_index = (bitfield >> 23) & 0x3F;
    // The encoded bitfield (UE `FPakFile::DecodePakEntry`):
    // bits 0–5 the block-size code, bits 6–21 the block
    // count (16 bits), bit 22 the encrypted flag, bits
    // 23–28 the compression method index, bits 29/30/31
    // the compressed / uncompressed / offset u32-fit
    // flags. The count never includes bit 22.
    let blocks = u64::from((bitfield >> 6) & 0xFFFF);
    let encrypted = bitfield & (1 << 22) != 0;
    let block_size_code = bitfield & 0x3F;
    // The 0x3F escape: a full u32 block size follows the
    // bitfield immediately, before every other field,
    // whatever the block count; otherwise the block size
    // is the code shifted up.
    let escaped_block_size = if block_size_code == 0x3F {
        Some(u64::from(cursor.read_u32()?))
    } else {
        None
    };
    let coded_block_size = escaped_block_size.unwrap_or(u64::from(block_size_code) << 11);
    // Layout P — single-block escaped (readers SPEC §4.3):
    // entered only when all four conditions hold; segment
    // length is the disambiguator. The escape is already
    // consumed, so the fields that follow are the offset,
    // the uncompressed size, and the compressed size, all
    // u32 (a 20-byte segment holds nothing wider). On the
    // estate specimen the escaped value equals the
    // uncompressed size, which the inconsistency check
    // below states.
    if method_index != 0 && block_size_code == 63 && blocks == 1 && segment.len() == 20 {
        let offset = u64::from(cursor.read_u32()?);
        let uncompressed_size = u64::from(cursor.read_u32()?);
        let compressed_size = u64::from(cursor.read_u32()?);
        let block_size = coded_block_size;
        return Ok(DecodedEntry {
            block_size: Some(block_size),
            block_sizes: vec![compressed_size],
            blocks,
            compressed_size,
            encrypted,
            inconsistent: block_size != uncompressed_size,
            layout: "encoded_single_block",
            legacy: None,
            method_index,
            offset,
            uncompressed_size,
        });
    }
    // Layout N — standard.
    let offset = cursor.read_wide(bitfield & (1 << 31) == 0)?;
    let uncompressed_size = cursor.read_wide(bitfield & (1 << 30) == 0)?;
    let compressed_size = if method_index != 0 {
        cursor.read_wide(bitfield & (1 << 29) == 0)?
    } else {
        uncompressed_size
    };
    let (block_size, block_sizes, inconsistent) = if method_index == 0 {
        (None, Vec::new(), false)
    } else if blocks > 1 || encrypted {
        // The block-size list is stored when the block
        // count is greater than one OR the entry is
        // encrypted — an encrypted single-block entry
        // stores its one block size, which the decryption
        // path's per-block spans derive from.
        let mut sizes = Vec::with_capacity(usize::try_from(blocks).unwrap_or(0));
        for _ in 0..blocks {
            sizes.push(u64::from(cursor.read_u32()?));
        }
        // The block list records unpadded block sizes.
        // For an encrypted entry the encoded compressed
        // size counts each block's AES-padded span, so
        // the comparison is made in stored spans; for a
        // plain entry the raw sum is the stored size.
        let stored_sum: u64 = if encrypted {
            sizes.iter().map(|size| encrypted_span(*size)).sum()
        } else {
            sizes.iter().sum()
        };
        (Some(coded_block_size), sizes, stored_sum != compressed_size)
    } else {
        // blocks <= 1 and not encrypted: no block sizes
        // are stored in the segment, so the recorded list
        // is empty; the single block's size is the
        // compressed size (SPEC §4.3) and is derived
        // again at verification time.
        (Some(coded_block_size), Vec::new(), false)
    };
    Ok(DecodedEntry {
        block_size,
        block_sizes,
        blocks: if method_index == 0 { 0 } else { blocks },
        compressed_size,
        encrypted,
        inconsistent,
        layout: "encoded_standard",
        legacy: None,
        method_index,
        offset,
        uncompressed_size,
    })
}

/// The data-area header's cross-check facts for one entry.
struct DataHeader {
    compressed_size: u64,
    encrypted: bool,
    header_size: u64,
    method_index: u32,
    offset: u64,
    sha1: String,
    uncompressed_size: u64,
}

fn parse_data_header(
    reader: &mut RegionReader,
    entry_offset: u64,
) -> Result<DataHeader, FathomError> {
    let head = reader.read_range(entry_offset, 48)?;
    let offset = i64::from_le_bytes(head[0..8].try_into().unwrap());
    let compressed_size = i64::from_le_bytes(head[8..16].try_into().unwrap());
    let uncompressed_size = i64::from_le_bytes(head[16..24].try_into().unwrap());
    let method_index = u32::from_le_bytes(head[24..28].try_into().unwrap());
    let sha1 = hex_bytes(&head[28..48]);
    if offset < 0 || compressed_size < 0 || uncompressed_size < 0 {
        return Err(mismatch("pak data-area header declares negative sizes"));
    }
    let (header_size, encrypted) = if method_index != 0 {
        let count_bytes = reader.read_range(entry_offset + 48, 4)?;
        let block_count = i32::from_le_bytes(count_bytes.try_into().unwrap());
        if !(0..=HEADER_BLOCKS_MAX).contains(&block_count) {
            return Err(mismatch(format!(
                "pak data-area header declares an implausible block count {block_count}"
            )));
        }
        let tail_at = entry_offset + 52 + 16 * u64::try_from(block_count).unwrap_or(0);
        let tail = reader.read_range(tail_at, 1)?;
        (tail_at - entry_offset + 1 + 4, tail[0] != 0)
    } else {
        let tail = reader.read_range(entry_offset + 48, 1)?;
        (53, tail[0] != 0)
    };
    Ok(DataHeader {
        compressed_size: compressed_size as u64,
        encrypted,
        header_size,
        method_index,
        offset: offset as u64,
        sha1,
        uncompressed_size: uncompressed_size as u64,
    })
}

/// Synthesize the shared decoded-entry shape from one
/// legacy index record, so the census and extraction run
/// their one verification pipeline over both index
/// layouts. Block sizes derive from the record's block
/// table (end − start per span); a table whose spans do
/// not sum to the stored size is index-inconsistent, the
/// same verdict the encoded path gives its own lying
/// segments.
/// The block size a legacy record means: the version
/// 9 writer stores the field shifted left by 8 (the
/// pak9 finding, proven on the Project_Ark pak: the
/// raw field shifted back equals the entry's
/// uncompressed size for single-block entries and
/// 65,536 for every multi-block entry, whose blocks
/// inflate to exactly that many bytes). The version 5
/// record stores the value plainly.
fn effective_block_size(entry: &LegacyEntry) -> u64 {
    if entry.v9 {
        entry.block_size >> 8
    } else {
        entry.block_size
    }
}

fn decode_legacy_entry(entry: &LegacyEntry) -> DecodedEntry {
    let block_sizes: Vec<u64> = entry
        .blocks
        .iter()
        .map(|(start, end)| end - start)
        .collect();
    let sum: u64 = block_sizes.iter().sum();
    DecodedEntry {
        block_size: if entry.method_index == 0 {
            None
        } else {
            Some(effective_block_size(entry))
        },
        block_sizes,
        blocks: if entry.method_index == 0 {
            0
        } else {
            entry.blocks.len() as u64
        },
        compressed_size: entry.compressed_size,
        encrypted: entry.encrypted,
        inconsistent: entry.method_index != 0 && sum != entry.compressed_size,
        layout: "legacy_index",
        legacy: Some(LegacyIndexFacts {
            block_size: effective_block_size(entry),
            blocks: entry.blocks.clone(),
            encrypted: entry.encrypted,
            sha1: hex_bytes(&entry.sha1),
            v9: entry.v9,
        }),
        method_index: entry.method_index,
        offset: entry.offset,
        uncompressed_size: entry.uncompressed_size,
    }
}

/// The data-area header for one decoded entry. Encoded
/// entries read the established header parse; legacy
/// entries read the legacy header parse, which also
/// cross-checks the header against the index record.
fn parse_entry_header(
    reader: &mut RegionReader,
    decoded: &DecodedEntry,
) -> Result<DataHeader, FathomError> {
    match &decoded.legacy {
        Some(facts) => parse_legacy_header(reader, decoded.offset, facts),
        None => parse_data_header(reader, decoded.offset),
    }
}

/// The legacy data-area header: the index record's twin.
/// Layout: offset, stored size, uncompressed size,
/// method index, SHA-1, the block table when the method
/// is not None, the encrypted flag, and the block size.
/// Beyond the shared checks (no negative sizes), the
/// header must repeat the index record exactly — SHA-1,
/// block table, and block size — and its block spans
/// must tile the stored span: the first span at the
/// header's own size, each span starting where the last
/// ended, the last ending at header size + stored size
/// (the version 5 relative-offset convention, proven
/// against the corpus pak, whose spans tile exactly).
fn parse_legacy_header(
    reader: &mut RegionReader,
    entry_offset: u64,
    facts: &LegacyIndexFacts,
) -> Result<DataHeader, FathomError> {
    let head = reader.read_range(entry_offset, 48)?;
    let offset = i64::from_le_bytes(head[0..8].try_into().unwrap());
    let compressed_size = i64::from_le_bytes(head[8..16].try_into().unwrap());
    let uncompressed_size = i64::from_le_bytes(head[16..24].try_into().unwrap());
    let method_index = u32::from_le_bytes(head[24..28].try_into().unwrap());
    let sha1 = hex_bytes(&head[28..48]);
    if offset < 0 || compressed_size < 0 || uncompressed_size < 0 {
        return Err(mismatch("pak data-area header declares negative sizes"));
    }
    let compressed_size = compressed_size as u64;
    let uncompressed_size = uncompressed_size as u64;
    let mut position = entry_offset + 48;
    let mut blocks: Vec<(u64, u64)> = Vec::new();
    if method_index != 0 {
        let count_bytes = reader.read_range(position, 4)?;
        let block_count = i32::from_le_bytes(count_bytes.try_into().unwrap());
        if !(0..=HEADER_BLOCKS_MAX).contains(&block_count) {
            return Err(mismatch(format!(
                "pak data-area header declares an implausible block count {block_count}"
            )));
        }
        position += 4;
        for _ in 0..block_count {
            let pair = reader.read_range(position, 16)?;
            let start = i64::from_le_bytes(pair[0..8].try_into().unwrap());
            let end = i64::from_le_bytes(pair[8..16].try_into().unwrap());
            if start < 0 || end < start {
                return Err(mismatch(
                    "pak data-area header declares a negative or inverted block span",
                ));
            }
            blocks.push((start as u64, end as u64));
            position += 16;
        }
    }
    let tail = reader.read_range(position, 5)?;
    // The header twin carries the index record's
    // order: version 5 flag-then-size, version 9
    // size-then-flag, the version 9 size stored under
    // the same left-by-8 shift as the index's.
    let (encrypted, block_size) = if facts.v9 {
        (
            tail[4] != 0,
            u64::from(u32::from_le_bytes(tail[0..4].try_into().unwrap())) >> 8,
        )
    } else {
        (
            tail[0] != 0,
            u64::from(u32::from_le_bytes(tail[1..5].try_into().unwrap())),
        )
    };
    let header_size = position - entry_offset + 5;
    if sha1 != facts.sha1
        || blocks != facts.blocks
        || block_size != facts.block_size
        || encrypted != facts.encrypted
    {
        return Err(mismatch(
            "pak data-area header disagrees with the legacy index record (SHA-1, block table, block size, or encryption flag)",
        ));
    }
    let mut expected_start = header_size;
    for (start, end) in &blocks {
        if *start != expected_start {
            return Err(mismatch(
                "pak legacy block spans do not tile the stored span from the header size",
            ));
        }
        expected_start = *end;
    }
    if !blocks.is_empty() && expected_start != header_size + compressed_size {
        return Err(mismatch(
            "pak legacy block spans do not end at the stored size",
        ));
    }
    Ok(DataHeader {
        compressed_size,
        encrypted,
        header_size,
        method_index,
        offset: offset as u64,
        sha1,
        uncompressed_size,
    })
}

/// Decompress one entry's zlib blocks and report whether the
/// total equals the declared uncompressed size. Stored bytes
/// are read per block; decompression output is bounded by
/// the declared size plus one byte.
fn verify_zlib_content(
    reader: &mut RegionReader,
    data_start: u64,
    block_sizes: &[u64],
    uncompressed_size: u64,
) -> Result<bool, FathomError> {
    let mut blocks: Vec<Vec<u8>> = Vec::with_capacity(block_sizes.len());
    let mut at = data_start;
    for size in block_sizes {
        blocks.push(reader.read_range(at, *size)?);
        at += size;
    }
    let refs: Vec<&[u8]> = blocks.iter().map(Vec::as_slice).collect();
    zlib_blocks_verify(&refs, uncompressed_size)
}

/// The block-wise zlib check over in-memory blocks (the
/// decrypted-entry path verifies through here).
fn zlib_blocks_verify(blocks: &[&[u8]], uncompressed_size: u64) -> Result<bool, FathomError> {
    use flate2::read::ZlibDecoder;
    let mut produced: u64 = 0;
    for stored in blocks {
        let decoder = ZlibDecoder::new(&stored[..]);
        let mut sink = Vec::new();
        let read = decoder
            .take(uncompressed_size - produced + 1)
            .read_to_end(&mut sink)
            .map_err(|_| mismatch("pak zlib block does not decompress"))?;
        produced += read as u64;
        if produced > uncompressed_size {
            return Ok(false);
        }
    }
    Ok(produced == uncompressed_size)
}

/// Lowercase hex for a byte string (SHA-1 digests, magics).
fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[allow(clippy::too_many_lines)]
pub fn inspect_unreal_pak(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let key = match optional_str(args, "encryption_key") {
        Some(text) => Some(parse_pak_key(text)?),
        None => None,
    };
    let subject = subject_for_file_with_bound(&path, PAK_TARGET_BYTES_MAX)?;
    let subject_sha256 = subject.sha256.clone();
    let file = File::open(&path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot open target: {error}"),
        )
    })?;
    let mut reader = RegionReader {
        file,
        len: subject.size_bytes,
    };
    let footer = load_footer(&mut reader)?;
    // The index is trusted only after its SHA-1 verifies —
    // over the plaintext, when a key decrypts it.
    let (index, index_encrypted) = load_index(&mut reader, &footer, key.as_ref())?;
    let mut phi_facts = (false, None, None, None, false);
    if let Some(phi) = &index.phi {
        if verified_aux_region(&mut reader, phi, key.as_ref(), index_encrypted)?.is_none() {
            return Err(mismatch(
                "pak path-hash index SHA-1 does not match the index; nothing is claimed from it",
            ));
        }
        phi_facts = (
            true,
            Some(phi.offset),
            Some(phi.size),
            Some(hex_bytes(&phi.sha1)),
            true,
        );
    }
    // The decoded entry list both layouts feed the one
    // verification loop below: FDI + encoded blob on the
    // 204-byte path (paths FDI-authoritative), the legacy
    // records themselves on the 45-byte path (paths
    // index-authoritative — the legacy index has no FDI).
    let (entries, directory_count, fdi_facts, deleted_paths) = if index.legacy_layout {
        let entries = index
            .legacy_entries
            .iter()
            .map(|entry| (entry.path.clone(), decode_legacy_entry(entry)))
            .collect::<Vec<_>>();
        (entries, 0_u32, None, Vec::new())
    } else {
        let Some(fdi) = &index.fdi else {
            return Err(unsupported(
                "pak carries no full directory index; entry paths cannot be established",
            ));
        };
        let Some(fdi_bytes) = verified_aux_region(&mut reader, fdi, key.as_ref(), index_encrypted)?
        else {
            return Err(mismatch(
                "pak full directory index SHA-1 does not match the index; paths are FDI-authoritative, so nothing is claimed",
            ));
        };
        let (files, directory_count, deleted_paths) = parse_fdi(&fdi_bytes, &index)?;
        // Segment boundaries: the sorted distinct FDI offsets.
        let mut boundaries: Vec<u32> = files.iter().map(|(_, offset)| *offset).collect();
        boundaries.sort_unstable();
        boundaries.dedup();
        let mut entries = Vec::with_capacity(files.len());
        for (path_entry, blob_offset) in &files {
            let start = *blob_offset as usize;
            let next = boundaries
                .iter()
                .copied()
                .find(|bound| *bound > *blob_offset)
                .map(|bound| bound as usize)
                .unwrap_or(index.encoded_entries.len());
            let segment = &index.encoded_entries[start..next];
            entries.push((path_entry.clone(), decode_entry(segment)?));
        }
        (
            entries,
            directory_count,
            Some((fdi.offset, fdi.size, hex_bytes(&fdi.sha1))),
            deleted_paths,
        )
    };
    let total = (entries.len() + deleted_paths.len()) as u64;
    let mut rows: Vec<Value> = Vec::with_capacity(total as usize);
    let mut examined: u64 = 0;
    let mut decrypted_count: u64 = 0;
    let mut encrypted_count: u64 = 0;
    let mut encrypted_flagged_count: u64 = 0;
    let mut header_mismatch_count: u64 = 0;
    let mut inconsistent_count: u64 = 0;
    let mut layout_p_count: u64 = 0;
    let mut layout_n_count: u64 = 0;
    let mut method_counts: std::collections::BTreeMap<String, u64> = Default::default();
    let mut sha1_mismatch_count: u64 = 0;
    let mut stored_total: u64 = 0;
    let mut uncompressed_total: u64 = 0;
    let mut unverifiable_methods: Vec<String> = Vec::new();
    let mut content_failed_count: u64 = 0;
    let mut unproven_count: u64 = 0;
    // The key is a pak-level fact: it is proven by the
    // encrypted index's own verification in load_index,
    // or — for a plain index — by an encrypted Zlib
    // entry whose content verifies under it. Entry
    // content is claimed only under a proven key; an
    // unproven key leaves every entry at its
    // storage-integrity fact.
    let key_proven = match key.as_ref() {
        Some(candidate) => {
            index_encrypted
                || key_proven_by_entries(
                    &mut reader,
                    entries.iter().map(|(_, decoded)| decoded),
                    &footer,
                    candidate,
                )
        }
        None => false,
    };
    for (path_entry, decoded) in entries {
        match decoded.layout {
            "encoded_single_block" => layout_p_count += 1,
            _ => layout_n_count += 1,
        }
        stored_total += decoded.compressed_size;
        uncompressed_total += decoded.uncompressed_size;
        let method_name: Option<String> = footer.method_name(decoded.method_index);
        if let Some(name) = &method_name {
            *method_counts.entry(name.clone()).or_insert(0) += 1;
        }
        let mut row = json!({
            "block_size": decoded.block_size,
            "block_sizes": decoded.block_sizes,
            "blocks": decoded.blocks,
            "compressed_size": decoded.compressed_size,
            "content_verified": Value::Null,
            "decrypted": false,
            "encrypted": false,
            "header_offset": Value::Null,
            "layout": decoded.layout,
            "method": method_name,
            "method_index": decoded.method_index,
            "offset": decoded.offset,
            "path": path_entry,
            "sha1": Value::Null,
            "sha1_verified": Value::Null,
            "status": "unread",
            "stored_sha1_verified": Value::Null,
            "uncompressed_size": decoded.uncompressed_size,
        });
        if decoded.inconsistent || (decoded.method_index != 0 && method_name.is_none()) {
            row["status"] = json!("index_inconsistent");
            inconsistent_count += 1;
            rows.push(row);
            continue;
        }
        let header = match parse_entry_header(&mut reader, &decoded) {
            Ok(header) => header,
            Err(_) => {
                row["status"] = json!("header_mismatch");
                header_mismatch_count += 1;
                rows.push(row);
                continue;
            }
        };
        row["sha1"] = json!(header.sha1);
        row["encrypted"] = json!(header.encrypted);
        row["header_offset"] = json!(header.offset);
        // The header Offset field is recorded as a reported
        // fact, not cross-checked when zero: the shipping
        // writer zeroes it (writer-omitted), and the data
        // location derives from the index. A nonzero header
        // offset must agree (readers SPEC §4.4, as amended
        // by ruling D-176).
        if (header.offset != 0 && header.offset != decoded.offset)
            || header.compressed_size != decoded.compressed_size
            || header.uncompressed_size != decoded.uncompressed_size
            || header.method_index != decoded.method_index
        {
            row["status"] = json!("header_mismatch");
            header_mismatch_count += 1;
            rows.push(row);
            continue;
        }
        let data_start = decoded.offset + header.header_size;
        if header.encrypted {
            encrypted_flagged_count += 1;
            // Storage gate first, key or no key: the
            // data-area header's SHA-1 covers the stored
            // ciphertext span, so it verifies (or fails)
            // exactly as for a plain entry.
            match reader.sha1_range(data_start, decoded.compressed_size) {
                Ok(digest) => {
                    row["stored_sha1_verified"] = json!(digest == header.sha1);
                }
                Err(_) => {
                    row["status"] = json!("unreadable");
                    rows.push(row);
                    continue;
                }
            }
            if row["stored_sha1_verified"] == json!(false) {
                row["status"] = json!("sha1_mismatch");
                sha1_mismatch_count += 1;
                rows.push(row);
                continue;
            }
            examined += 1;
            // The content fact needs a pak-proven key and
            // an entry inside the in-memory decrypt bound;
            // anything else stays at the storage fact,
            // reported with the storage-only status (the
            // stored bytes are hashed, never decrypted,
            // never claimed as content — readers SPEC §4.5).
            let mut content_checked = false;
            if key_proven
                && decoded.compressed_size <= ENTRY_DECRYPT_BYTES_MAX
                && let Some(key) = key.as_ref()
            {
                let effective: Vec<u64> = if decoded.block_sizes.is_empty() {
                    vec![decoded.compressed_size]
                } else {
                    decoded.block_sizes.clone()
                };
                if let Ok(plain) = decrypted_entry_bytes(&mut reader, data_start, &effective, key) {
                    content_checked = true;
                    row["decrypted"] = json!(true);
                    decrypted_count += 1;
                    match method_name.as_deref() {
                        Some("None") => {
                            row["content_verified"] = json!(true);
                        }
                        Some("Zlib") => {
                            let blocks = split_blocks(&plain, &effective);
                            let ok = zlib_blocks_verify(&blocks, decoded.uncompressed_size)?;
                            row["content_verified"] = json!(ok);
                            if !ok {
                                content_failed_count += 1;
                            }
                        }
                        Some(other) if !unverifiable_methods.contains(&other.to_string()) => {
                            unverifiable_methods.push(other.to_string());
                        }
                        _ => {}
                    }
                }
            }
            if content_checked {
                row["status"] = json!("verified");
            } else {
                row["status"] = json!("encrypted");
                if key.is_some() && !key_proven {
                    unproven_count += 1;
                } else {
                    encrypted_count += 1;
                }
            }
            rows.push(row);
            continue;
        }
        match reader.sha1_range(data_start, decoded.compressed_size) {
            Ok(digest) => {
                let verified = digest == header.sha1;
                row["sha1_verified"] = json!(verified);
                if !verified {
                    row["status"] = json!("sha1_mismatch");
                    sha1_mismatch_count += 1;
                    rows.push(row);
                    continue;
                }
            }
            Err(_) => {
                row["status"] = json!("unreadable");
                rows.push(row);
                continue;
            }
        }
        examined += 1;
        row["status"] = json!("verified");
        match method_name.as_deref() {
            Some("None") => {
                row["content_verified"] = json!(true);
            }
            Some("Zlib") => {
                let effective: Vec<u64> = if decoded.block_sizes.is_empty() {
                    vec![decoded.compressed_size]
                } else {
                    decoded.block_sizes.clone()
                };
                let ok = verify_zlib_content(
                    &mut reader,
                    data_start,
                    &effective,
                    decoded.uncompressed_size,
                )?;
                row["content_verified"] = json!(ok);
            }
            Some(other) if !unverifiable_methods.contains(&other.to_string()) => {
                unverifiable_methods.push(other.to_string());
            }
            Some(_) => {}
            None => {}
        }
        rows.push(row);
    }
    // Deleted-entry markers are census rows in their
    // own right: fully accounted, with no payload facts
    // to verify.
    for deleted_path in &deleted_paths {
        examined += 1;
        rows.push(json!({
            "block_size": Value::Null,
            "block_sizes": Vec::<u32>::new(),
            "blocks": 0,
            "compressed_size": 0,
            "content_verified": Value::Null,
            "decrypted": false,
            "encrypted": false,
            "header_offset": Value::Null,
            "layout": Value::Null,
            "method": Value::Null,
            "method_index": Value::Null,
            "offset": Value::Null,
            "path": deleted_path,
            "sha1": Value::Null,
            "sha1_verified": Value::Null,
            "status": "deleted",
            "stored_sha1_verified": Value::Null,
            "uncompressed_size": 0,
        }));
    }
    let method_table: Vec<Value> = if index.legacy_layout && !footer.footer9 {
        // The 45-byte footer declares no method table;
        // the recorded table is the methods the archive
        // itself uses, in name order.
        method_counts.keys().map(|name| json!(name)).collect()
    } else {
        footer
            .method_slots
            .iter()
            .filter(|name| !name.is_empty())
            .map(|name| json!(name))
            .collect()
    };
    let record = json!({
        "content_failed_entries": content_failed_count,
        "declared_entries": index.file_count,
        "deleted_entries": deleted_paths.len(),
        "decrypted_entries": decrypted_count,
        "encoded_blob_bytes": index.encoded_entries.len(),
        "encoded_single_block_entries": layout_p_count,
        "encoded_standard_entries": layout_n_count,
        "encrypted_entries": encrypted_flagged_count,
        "encryption_key_supplied": key.is_some(),
        "fdi_directory_count": directory_count,
        "fdi_offset": match &fdi_facts {
            Some((offset, _, _)) => json!(offset),
            None => Value::Null,
        },
        "fdi_present": fdi_facts.is_some(),
        "fdi_sha1": match &fdi_facts {
            Some((_, _, sha1)) => json!(sha1),
            None => Value::Null,
        },
        "fdi_sha1_verified": match &fdi_facts {
            Some(_) => json!(true),
            None => Value::Null,
        },
        "fdi_size": match &fdi_facts {
            Some((_, size, _)) => json!(size),
            None => Value::Null,
        },
        "header_mismatch_entries": header_mismatch_count,
        "index_inconsistent_entries": inconsistent_count,
        "index_encrypted": index_encrypted,
        "index_layout": if index.v9_records {
            "legacy_v9"
        } else if index.legacy_layout {
            "legacy"
        } else {
            "encoded"
        },
        "index_offset": footer.index_offset,
        "index_sha1": hex_bytes(&footer.index_sha1),
        "index_sha1_verified": true,
        "index_size": footer.index_size,
        "legacy_file_count": index.legacy_file_count,
        "method_counts": method_counts,
        "method_table": method_table,
        "mount_point": index.mount_point,
        "path_hash_seed": index.path_hash_seed,
        "phi_offset": phi_facts.1,
        "phi_present": phi_facts.0,
        "phi_sha1": phi_facts.3,
        "phi_sha1_verified": phi_facts.4,
        "phi_size": phi_facts.2,
        "sha1_mismatch_entries": sha1_mismatch_count,
        "stored_bytes_total": stored_total,
        "uncompressed_bytes_total": uncompressed_total,
        "version": footer.version,
    });
    let doc_rows: Vec<Value> = rows
        .iter()
        .map(|row| {
            let mut doc_row = row.clone();
            doc_row["key"] = row["path"].clone();
            doc_row
        })
        .collect();
    let document = json!({
        "unreal_pak": record.clone(),
        "unreal_pak_entries": doc_rows,
        "unreal_pak_entries_total": total,
        "unreal_pak_entries_truncated": false,
    });
    let mut evidence = Evidence::new("inspect_unreal_pak", "unreal");
    evidence.subject = Some(subject);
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
    evidence.add_finding(Finding::new("unreal_pak", Confidence::Observed, facts));
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({"entries": rows, "returned": total, "total": total}),
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    if encrypted_count > 0 {
        evidence.add_unknown(
            "entry contents",
            if key.is_some() {
                format!(
                    "{encrypted_count} of {total} entries are encrypted and over \
                     the reader's in-memory decrypt bound; only their stored-byte \
                     integrity was checked"
                )
            } else {
                format!(
                    "{encrypted_count} of {total} entries are encrypted; only \
                     their stored-byte integrity was checked — no pak encryption \
                     key was supplied"
                )
            },
        );
    }
    if header_mismatch_count > 0 {
        evidence.add_unknown(
            "entry cross-check",
            format!(
                "{header_mismatch_count} entries' data-area headers disagree with the index decode; no content verification was performed for them"
            ),
        );
    }
    if inconsistent_count > 0 {
        evidence.add_unknown(
            "index consistency",
            format!(
                "{inconsistent_count} entries are index-inconsistent (block sizes not summing to the compressed size, an unnamed method slot, or a layout-P block size disagreeing with the uncompressed size)"
            ),
        );
    }
    if sha1_mismatch_count > 0 {
        evidence.add_unknown(
            "entry integrity",
            format!(
                "{sha1_mismatch_count} entries' stored bytes do not match the SHA-1 in their data-area headers"
            ),
        );
    }
    if content_failed_count > 0 {
        evidence.add_unknown(
            "entry contents",
            format!(
                "{content_failed_count} entries' stored bytes verify but their decrypted content does not (the Zlib streams do not inflate to the declared uncompressed size) under a proven key; the content itself is corrupt or misdeclared"
            ),
        );
    }
    if unproven_count > 0 {
        evidence.add_unknown(
            "entry contents",
            format!(
                "{unproven_count} of {total} entries are encrypted and the supplied encryption key could not be proven against this pak — neither the index nor any encrypted Zlib entry's content verifies under it; only their stored-byte integrity was checked"
            ),
        );
    }
    for method in &unverifiable_methods {
        evidence.add_unknown(
            "content verification",
            format!(
                "entries compressed with method '{method}' were stored-hash verified; decompression is not attempted for that method by this reader"
            ),
        );
    }
    evidence.coverage.examined = examined;
    evidence.coverage.total = total;
    evidence.coverage.exhaustive = examined == total && evidence.unknowns.is_empty();
    Ok(evidence.to_value())
}

/// Confine a pak entry path to a relative path under
/// the output directory. Pak paths are mount-relative
/// (`../../../Game/Content/...`): the leading parent
/// segments are the mount convention and are stripped;
/// any parent segment remaining after that refuses.
fn safe_entry_relpath(entry: &str) -> Option<std::path::PathBuf> {
    let mut rest = entry.replace('\\', "/");
    loop {
        if let Some(stripped) = rest.strip_prefix("../") {
            rest = stripped.to_string();
        } else if let Some(stripped) = rest.strip_prefix("./") {
            rest = stripped.to_string();
        } else if let Some(stripped) = rest.strip_prefix('/') {
            rest = stripped.to_string();
        } else {
            break;
        }
    }
    if rest.is_empty() {
        return None;
    }
    let mut out = std::path::PathBuf::new();
    for part in rest.split('/') {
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

/// Write `rel` under `root` atomically (temp + rename),
/// creating parent directories.
fn write_atomic(root: &Path, rel: &Path, bytes: &[u8]) -> Result<(), FathomError> {
    let destination = root.join(rel);
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent).map_err(|error| {
            FathomError::new(
                ErrorCode::ArtifactIntegrityMismatch,
                format!("cannot create output directory: {error}"),
            )
        })?;
    }
    let temp = destination.with_extension("partial");
    let mut file = File::create(&temp).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("cannot create output file: {error}"),
        )
    })?;
    file.write_all(bytes).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("cannot write output file: {error}"),
        )
    })?;
    std::fs::rename(&temp, &destination).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("cannot finalise output file: {error}"),
        )
    })?;
    Ok(())
}

/// Produce one entry's payload into `out_file`, returning
/// (payload bytes, payload SHA-256). Method None streams
/// the stored bytes; Zlib inflates block by block with
/// the census's own accounting; Oodle decodes block by
/// block through the operator-configured external `ooz`
/// decoder (the same pinned decoder the IoStore lane
/// uses), each block held to its declared uncompressed
/// size. Callers have already SHA-1-verified the stored
/// bytes against the data-area header, so what is written
/// is verified content. With `key`, the entry's stored
/// blocks are the decrypted spans (the caller has verified
/// the plaintext hash).
/// The Oodle decode setup for one extraction run: the
/// operator-configured decoder program (`None` when
/// unset) and the scratch directory its frames are
/// written to.
struct OodleSetup<'a> {
    program: Option<&'a Path>,
    scratch: &'a Path,
}

fn write_payload(
    reader: &mut RegionReader,
    decoded: &DecodedEntry,
    data_start: u64,
    method_name: &str,
    key: Option<&[u8; 32]>,
    oodle: &OodleSetup<'_>,
    out_file: &mut File,
) -> Result<(u64, String), FathomError> {
    use flate2::read::ZlibDecoder;
    use sha2::{Digest as _, Sha256};
    let mut hasher = Sha256::new();
    let mut produced: u64 = 0;
    let sink = |chunk: &[u8],
                hasher: &mut Sha256,
                produced: &mut u64,
                out_file: &mut File|
     -> Result<(), FathomError> {
        out_file.write_all(chunk).map_err(|error| {
            FathomError::new(
                ErrorCode::ArtifactIntegrityMismatch,
                format!("cannot write output file: {error}"),
            )
        })?;
        hasher.update(chunk);
        *produced += chunk.len() as u64;
        Ok(())
    };
    if method_name == "None" {
        let mut at = data_start;
        let mut left = decoded.compressed_size;
        while left > 0 {
            let take = left.min(65_536);
            let chunk = read_stored_block(reader, at, take, key)?;
            sink(&chunk, &mut hasher, &mut produced, out_file)?;
            at += if key.is_some() {
                encrypted_span(take)
            } else {
                take
            };
            left -= take;
        }
    } else if method_name == "Oodle" {
        // Oodle, through the operator-configured external
        // `ooz` decoder; the caller gates on a decoder
        // being configured, so absence here is an error,
        // never a silent pass-through of stored bytes.
        let Some(program) = oodle.program else {
            return Err(mismatch(
                "pak Oodle entry reached the writer with no Oodle decoder configured",
            ));
        };
        // A recorded block size of 0 is the single-block
        // encoding's way of saying "no block size": the
        // whole entry is one block.
        let block_span = decoded
            .block_size
            .filter(|size| *size > 0)
            .unwrap_or(decoded.uncompressed_size);
        let effective: Vec<u64> = if decoded.block_sizes.is_empty() {
            vec![decoded.compressed_size]
        } else {
            decoded.block_sizes.clone()
        };
        let mut at = data_start;
        for size in &effective {
            let stored = read_stored_block(reader, at, *size, key)?;
            at += if key.is_some() {
                encrypted_span(*size)
            } else {
                *size
            };
            let expected = block_span.min(decoded.uncompressed_size - produced) as usize;
            let block =
                crate::iostore::decode_oodle_block(program, &stored, expected, oodle.scratch)?;
            sink(&block, &mut hasher, &mut produced, out_file)?;
            if produced > decoded.uncompressed_size {
                break;
            }
        }
    } else {
        // Zlib.
        let effective: Vec<u64> = if decoded.block_sizes.is_empty() {
            vec![decoded.compressed_size]
        } else {
            decoded.block_sizes.clone()
        };
        let mut at = data_start;
        for size in &effective {
            let stored = read_stored_block(reader, at, *size, key)?;
            at += if key.is_some() {
                encrypted_span(*size)
            } else {
                *size
            };
            let decoder = ZlibDecoder::new(&stored[..]);
            let mut block = Vec::new();
            decoder
                .take(decoded.uncompressed_size - produced + 1)
                .read_to_end(&mut block)
                .map_err(|_| mismatch("pak zlib block does not decompress"))?;
            sink(&block, &mut hasher, &mut produced, out_file)?;
            if produced > decoded.uncompressed_size {
                break;
            }
        }
    }
    if produced != decoded.uncompressed_size {
        return Err(mismatch(
            "pak entry payload does not match its declared uncompressed size",
        ));
    }
    Ok((produced, hex_bytes(&hasher.finalize())))
}

/// Extract a pak's verified payloads into an output
/// directory with a manifest. The front half is the
/// census's own: the index is trusted only after its
/// SHA-1 verifies, paths are FDI-authoritative, every
/// entry is cross-checked against its data-area header
/// and SHA-1-verified before a byte is written.
/// With an `encryption_key`, encrypted entries are
/// held to the same stored-bytes SHA-1 gate as plain
/// entries and decrypted before writing — but only
/// when the key is proven against the pak (by the
/// index hash, or by an encrypted Zlib entry whose
/// decrypted blocks inflate to the declared size);
/// without a proven key they are recorded, never
/// written. Entries in
/// compression methods this lane does not decode are
/// recorded, never written — the stored bytes are not
/// the content. Oodle is decoded when the operator
/// configures the pinned external `ooz` decoder
/// (`ooz_decoder`, shared with the IoStore lane); with
/// no decoder configured, Oodle entries are recorded
/// as unsupported_compression like any other method
/// this lane does not decode.
pub fn extract_unreal_pak(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_dir =
        paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let key = match optional_str(args, "encryption_key") {
        Some(text) => Some(parse_pak_key(text)?),
        None => None,
    };
    let subject = subject_for_file_with_bound(&path, PAK_TARGET_BYTES_MAX)?;
    let subject_sha256 = subject.sha256.clone();
    let file = File::open(&path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot open target: {error}"),
        )
    })?;
    let mut reader = RegionReader {
        file,
        len: subject.size_bytes,
    };
    let footer = load_footer(&mut reader)?;
    let (index, index_encrypted) = load_index(&mut reader, &footer, key.as_ref())?;
    // The decoded entry list, as in the census: FDI +
    // encoded blob on the 204-byte path, the legacy
    // records themselves on the 45-byte path. A decode
    // failure stays a per-entry result here — extraction
    // records it as an index-inconsistent row.
    let mut deleted_paths: Vec<String> = Vec::new();
    let entries: Vec<(String, Result<DecodedEntry, FathomError>)> = if index.legacy_layout {
        index
            .legacy_entries
            .iter()
            .map(|entry| (entry.path.clone(), Ok(decode_legacy_entry(entry))))
            .collect()
    } else {
        let Some(fdi) = &index.fdi else {
            return Err(unsupported(
                "pak carries no full directory index; entry paths cannot be established",
            ));
        };
        let Some(fdi_bytes) = verified_aux_region(&mut reader, fdi, key.as_ref(), index_encrypted)?
        else {
            return Err(mismatch(
                "pak full directory index SHA-1 does not match the index; paths are FDI-authoritative, so nothing is claimed",
            ));
        };
        let (files, _directory_count, fdi_deleted) = parse_fdi(&fdi_bytes, &index)?;
        deleted_paths = fdi_deleted;
        let mut boundaries: Vec<u32> = files.iter().map(|(_, offset)| *offset).collect();
        boundaries.sort_unstable();
        boundaries.dedup();
        files
            .iter()
            .map(|(path_entry, blob_offset)| {
                let start = *blob_offset as usize;
                let next = boundaries
                    .iter()
                    .copied()
                    .find(|bound| *bound > *blob_offset)
                    .map(|bound| bound as usize)
                    .unwrap_or(index.encoded_entries.len());
                let segment = &index.encoded_entries[start..next];
                (path_entry.clone(), decode_entry(segment))
            })
            .collect()
    };
    std::fs::create_dir_all(&output_dir).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("cannot create output directory: {error}"),
        )
    })?;
    let ooz_decoder = config.ooz_decoder.as_deref();
    let oodle_scratch =
        std::env::temp_dir().join(format!("pak-oodle-scratch-{}", std::process::id()));
    // The key is a pak-level fact, as in the census:
    // proven by the encrypted index's own verification,
    // or — for a plain index — by an encrypted Zlib
    // entry whose content verifies under it. Encrypted
    // entries are written only under a proven key.
    let key_proven = match key.as_ref() {
        Some(candidate) => {
            index_encrypted
                || key_proven_by_entries(
                    &mut reader,
                    entries
                        .iter()
                        .filter_map(|(_, decoded)| decoded.as_ref().ok()),
                    &footer,
                    candidate,
                )
        }
        None => false,
    };
    let entries_total = entries.len() + deleted_paths.len();
    let mut rows: Vec<Value> = Vec::with_capacity(entries_total);
    let mut counts: std::collections::BTreeMap<&str, u64> = Default::default();
    let mut decrypted_entries: u64 = 0;
    let mut spent: u64 = 0;
    // Deleted-entry markers are manifest rows: the
    // patch deletes the file, so there is no payload
    // to write — recorded, never written.
    for deleted_path in &deleted_paths {
        *counts.entry("deleted").or_default() += 1;
        rows.push(json!({
            "bytes": 0,
            "decrypted": false,
            "method": Value::Null,
            "path": deleted_path,
            "sha256": Value::Null,
            "status": "deleted",
            "stored_bytes": 0,
            "uncompressed_size": 0,
        }));
    }
    for (path_entry, prepared) in entries {
        let mut row = json!({
            "bytes": 0,
            "decrypted": false,
            "method": Value::Null,
            "path": path_entry,
            "sha256": Value::Null,
            "status": "unread",
            "stored_bytes": 0,
            "uncompressed_size": 0,
        });
        let finish = |rows: &mut Vec<Value>,
                      counts: &mut std::collections::BTreeMap<&str, u64>,
                      row: Value,
                      status: &'static str| {
            *counts.entry(status).or_default() += 1;
            let mut row = row;
            row["status"] = json!(status);
            rows.push(row);
        };
        let decoded = match prepared {
            Ok(decoded) => decoded,
            Err(_) => {
                finish(&mut rows, &mut counts, row, "index_inconsistent");
                continue;
            }
        };
        row["stored_bytes"] = json!(decoded.compressed_size);
        row["uncompressed_size"] = json!(decoded.uncompressed_size);
        let method_name: Option<String> = footer.method_name(decoded.method_index);
        row["method"] = json!(method_name);
        if decoded.inconsistent || (decoded.method_index != 0 && method_name.is_none()) {
            finish(&mut rows, &mut counts, row, "index_inconsistent");
            continue;
        }
        let header = match parse_entry_header(&mut reader, &decoded) {
            Ok(header) => header,
            Err(_) => {
                finish(&mut rows, &mut counts, row, "header_mismatch");
                continue;
            }
        };
        if (header.offset != 0 && header.offset != decoded.offset)
            || header.compressed_size != decoded.compressed_size
            || header.uncompressed_size != decoded.uncompressed_size
            || header.method_index != decoded.method_index
        {
            finish(&mut rows, &mut counts, row, "header_mismatch");
            continue;
        }
        let data_start = decoded.offset + header.header_size;
        let mut entry_key: Option<&[u8; 32]> = None;
        if header.encrypted {
            // An encrypted entry is written only under a
            // pak-proven key, and only after its stored
            // bytes SHA-1-verify against the data-area
            // header (the header hash covers the stored
            // ciphertext span). An unproven key is treated
            // exactly like no key: recorded, never written.
            let Some(candidate) = key.as_ref().filter(|_| key_proven) else {
                finish(&mut rows, &mut counts, row, "encrypted");
                continue;
            };
            match reader.sha1_range(data_start, decoded.compressed_size) {
                Ok(digest) if digest == header.sha1 => {
                    entry_key = Some(candidate);
                    row["decrypted"] = json!(true);
                    decrypted_entries += 1;
                }
                Ok(_) => {
                    finish(&mut rows, &mut counts, row, "sha1_mismatch");
                    continue;
                }
                Err(_) => {
                    finish(&mut rows, &mut counts, row, "unreadable");
                    continue;
                }
            }
        }
        if entry_key.is_none() {
            match reader.sha1_range(data_start, decoded.compressed_size) {
                Ok(digest) if digest == header.sha1 => {}
                Ok(_) => {
                    finish(&mut rows, &mut counts, row, "sha1_mismatch");
                    continue;
                }
                Err(_) => {
                    finish(&mut rows, &mut counts, row, "unreadable");
                    continue;
                }
            }
        }
        let method = method_name.as_deref().unwrap_or("");
        if method != "None" && method != "Zlib" && method != "Oodle" {
            finish(&mut rows, &mut counts, row, "unsupported_compression");
            continue;
        }
        if method == "Oodle" && ooz_decoder.is_none() {
            finish(&mut rows, &mut counts, row, "unsupported_compression");
            continue;
        }
        let Some(rel) = safe_entry_relpath(&path_entry) else {
            finish(&mut rows, &mut counts, row, "refused_path");
            continue;
        };
        if spent.saturating_add(decoded.uncompressed_size) > GAME_EXTRACT_BYTES_MAX {
            finish(&mut rows, &mut counts, row, "skipped_budget");
            continue;
        }
        let destination = output_dir.join(&rel);
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent).map_err(|error| {
                FathomError::new(
                    ErrorCode::ArtifactIntegrityMismatch,
                    format!("cannot create output directory: {error}"),
                )
            })?;
        }
        let temp = destination.with_extension("partial");
        let mut out_file = File::create(&temp).map_err(|error| {
            FathomError::new(
                ErrorCode::ArtifactIntegrityMismatch,
                format!("cannot create output file: {error}"),
            )
        })?;
        match write_payload(
            &mut reader,
            &decoded,
            data_start,
            method,
            entry_key,
            &OodleSetup {
                program: ooz_decoder,
                scratch: &oodle_scratch,
            },
            &mut out_file,
        ) {
            Ok((produced, sha256)) => {
                drop(out_file);
                std::fs::rename(&temp, &destination).map_err(|error| {
                    FathomError::new(
                        ErrorCode::ArtifactIntegrityMismatch,
                        format!("cannot finalise output file: {error}"),
                    )
                })?;
                spent += produced;
                row["bytes"] = json!(produced);
                row["sha256"] = json!(sha256);
                finish(&mut rows, &mut counts, row, "extracted");
            }
            Err(_) => {
                drop(out_file);
                std::fs::remove_file(&temp).ok();
                finish(&mut rows, &mut counts, row, "content_mismatch");
            }
        }
    }
    let totals = json!({
        "content_mismatch": counts.get("content_mismatch").copied().unwrap_or(0),
        "deleted": counts.get("deleted").copied().unwrap_or(0),
        "encrypted": counts.get("encrypted").copied().unwrap_or(0),
        "extracted": counts.get("extracted").copied().unwrap_or(0),
        "header_mismatch": counts.get("header_mismatch").copied().unwrap_or(0),
        "index_inconsistent": counts.get("index_inconsistent").copied().unwrap_or(0),
        "refused_path": counts.get("refused_path").copied().unwrap_or(0),
        "sha1_mismatch": counts.get("sha1_mismatch").copied().unwrap_or(0),
        "skipped_budget": counts.get("skipped_budget").copied().unwrap_or(0),
        "unreadable": counts.get("unreadable").copied().unwrap_or(0),
        "unsupported_compression": counts.get("unsupported_compression").copied().unwrap_or(0),
    });
    let mut notes: Vec<Value> = vec![
        json!(
            "payloads are written only after the entry's stored bytes SHA-1-verify against its data-area header"
        ),
        json!(
            "encrypted entries are written only when an encryption_key was supplied, the key was proven against the pak, and the entries' stored bytes SHA-1-verified; otherwise they are recorded, never written"
        ),
        json!(
            "compression methods other than None, Zlib and Oodle are recorded as unsupported_compression, never written: stored bytes are not the content; Oodle entries decode through the operator-configured ooz_decoder when one is set and are recorded as unsupported_compression when none is"
        ),
        json!(
            "entry paths are mount-relative; leading parent segments are stripped and any remaining parent segment refuses the entry"
        ),
    ];
    if decrypted_entries > 0 {
        notes.push(json!(
            "this run decrypted entries with the caller-supplied encryption key"
        ));
    }
    let manifest = json!({
        "archive": path.display().to_string(),
        "entries": rows,
        "format": format!("Unreal pak version {}", footer.version),
        "notes": notes,
        "oodle_decoder": ooz_decoder.map(|program| program.display().to_string()),
        "totals": totals,
        "version": footer.version,
    });
    let manifest_json = serde_json::to_string_pretty(&manifest).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("manifest serialisation failed: {error}"),
        )
    })?;
    write_atomic(
        &output_dir,
        Path::new("manifest.json"),
        manifest_json.as_bytes(),
    )?;
    let (digest, retention_note) =
        match proof::retain_export(config, &subject_sha256, "pak_extract", &manifest) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    let mut evidence = Evidence::new("extract_unreal_pak", "unreal");
    evidence.subject = Some(subject);
    evidence.add_finding(Finding::new(
        "unreal_pak_extract",
        Confidence::Observed,
        json!({
            "bytes_written": spent,
            "decrypted_entries": decrypted_entries,
            "entries": entries_total,
            "export_digest": digest,
            "extracted": counts.get("extracted").copied().unwrap_or(0),
            "oodle_decoder": ooz_decoder.map(|program| program.display().to_string()),
            "output_dir": output_dir.display().to_string(),
            "version": footer.version,
        }),
    ));
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({"entries": rows, "returned": rows_len(&rows), "total": rows_len(&rows)}),
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "extraction retention failed ({note}); the manifest stands on disk, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

/// One entry the pak writer emits, in FDI order. The
/// stored bytes are the entry's on-disk (compressed-form)
/// payload; the writer never transforms them — compression
/// is the caller's act, and the SHA-1 chain the reader
/// enforces is over exactly these bytes.
struct PakWriteEntry {
    /// Data-area block table for a compressed entry
    /// (start, end) spans, copied in the source header's own
    /// convention on a repack; empty for a stored entry.
    block_spans: Vec<(u64, u64)>,
    /// The encoded segment's block count (0 for a stored
    /// entry).
    blocks: u64,
    /// The encoded segment's coded block size (the escape
    /// value when the code is 0x3F); `None` for a stored
    /// entry, whose segment carries no block size.
    encoded_block_size: Option<u64>,
    /// The data-area header's trailing block-size field;
    /// 0 for a stored entry.
    header_block_size: u32,
    /// The data-area header's offset field: `None` writes
    /// the entry's true offset; a repack preserves the
    /// source header's field verbatim (the shipping
    /// writer's zero included — the reader tolerates zero
    /// by ruling D-176 and cross-checks any nonzero value).
    header_offset_field: Option<u64>,
    method_index: u32,
    /// Full FDI path (directory + name, '/'-separated).
    path: String,
    /// The encoded segment's stored block-size list,
    /// present exactly when the block count is over one.
    segment_block_sizes: Vec<u64>,
    /// True when the segment takes the single-block
    /// escaped layout (Layout P).
    single_block_layout: bool,
    stored: Vec<u8>,
    uncompressed_size: u64,
}

/// Write one FString in the reader's own grammar: a
/// positive i32 length (bytes + NUL) for ASCII text, a
/// negative i32 (units + NUL) in UTF-16LE otherwise.
fn write_fstring(out: &mut Vec<u8>, text: &str) {
    if text.is_ascii() {
        let len = i32::try_from(text.len() + 1).unwrap_or(i32::MAX);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(text.as_bytes());
        out.push(0);
    } else {
        let units: Vec<u16> = text.encode_utf16().collect();
        let len = i32::try_from(units.len() + 1).unwrap_or(i32::MAX);
        out.extend_from_slice(&(-len).to_le_bytes());
        for unit in &units {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out.extend_from_slice(&0_u16.to_le_bytes());
    }
}

fn fstring_len(text: &str) -> usize {
    if text.is_ascii() {
        4 + text.len() + 1
    } else {
        4 + (text.encode_utf16().count() + 1) * 2
    }
}

/// Encode one entry's encoded-blob segment, the mirror of
/// [`decode_entry`]: bitfield, the 0x3F escape when the
/// block-size code demands it, offset, uncompressed size,
/// compressed size for a compressed method, then the
/// stored block-size list when the block count is over
/// one. A field takes its u32 form (flag bit set) when it
/// fits, the u64 form (flag clear) otherwise.
fn encode_entry_segment(entry: &PakWriteEntry, offset: u64) -> Result<Vec<u8>, FathomError> {
    let compressed_size = entry.stored.len() as u64;
    let fits32 = |value: u64| value <= u64::from(u32::MAX);
    let mut segment = Vec::new();
    if entry.method_index == 0 {
        let mut bitfield = 0_u32;
        if fits32(offset) {
            bitfield |= 1 << 31;
        }
        if fits32(entry.uncompressed_size) {
            bitfield |= 1 << 30;
        }
        segment.extend_from_slice(&bitfield.to_le_bytes());
        if fits32(offset) {
            segment.extend_from_slice(&(offset as u32).to_le_bytes());
        } else {
            segment.extend_from_slice(&offset.to_le_bytes());
        }
        if fits32(entry.uncompressed_size) {
            segment.extend_from_slice(&(entry.uncompressed_size as u32).to_le_bytes());
        } else {
            segment.extend_from_slice(&entry.uncompressed_size.to_le_bytes());
        }
        return Ok(segment);
    }
    let block_size = entry.encoded_block_size.ok_or_else(|| {
        mismatch(format!(
            "pak writer: entry {} uses method {} but carries no coded block size",
            entry.path, entry.method_index
        ))
    })?;
    if entry.single_block_layout {
        if entry.blocks != 1
            || !fits32(block_size)
            || !fits32(offset)
            || !fits32(entry.uncompressed_size)
            || !fits32(compressed_size)
        {
            return Err(mismatch(format!(
                "pak writer: entry {} does not fit the single-block escaped segment layout",
                entry.path
            )));
        }
        let bitfield = 0x3F_u32
            | (1 << 6)
            | (entry.method_index << 23)
            | (1 << 31)
            | (1 << 30)
            | (1 << 29);
        segment.extend_from_slice(&bitfield.to_le_bytes());
        segment.extend_from_slice(&(block_size as u32).to_le_bytes());
        segment.extend_from_slice(&(offset as u32).to_le_bytes());
        segment.extend_from_slice(&(entry.uncompressed_size as u32).to_le_bytes());
        segment.extend_from_slice(&(compressed_size as u32).to_le_bytes());
        return Ok(segment);
    }
    // Standard layout: the block-size code names the size
    // shifted down by 11 when that form round-trips,
    // otherwise the 0x3F escape carries the full u32.
    let (code, escape) = if block_size % 2048 == 0 && (block_size >> 11) < 0x3F {
        ((block_size >> 11) as u32, None)
    } else if fits32(block_size) {
        (0x3F_u32, Some(block_size as u32))
    } else {
        return Err(mismatch(format!(
            "pak writer: entry {} block size {block_size} fits neither segment block-size form",
            entry.path
        )));
    };
    if entry.blocks > 0xFFFF {
        return Err(mismatch(format!(
            "pak writer: entry {} declares {} blocks, over the segment's 16-bit count",
            entry.path, entry.blocks
        )));
    }
    let mut bitfield = code | ((entry.blocks as u32) << 6) | (entry.method_index << 23);
    if fits32(compressed_size) {
        bitfield |= 1 << 29;
    }
    if fits32(entry.uncompressed_size) {
        bitfield |= 1 << 30;
    }
    if fits32(offset) {
        bitfield |= 1 << 31;
    }
    segment.extend_from_slice(&bitfield.to_le_bytes());
    if let Some(escape) = escape {
        segment.extend_from_slice(&escape.to_le_bytes());
    }
    if fits32(offset) {
        segment.extend_from_slice(&(offset as u32).to_le_bytes());
    } else {
        segment.extend_from_slice(&offset.to_le_bytes());
    }
    if fits32(entry.uncompressed_size) {
        segment.extend_from_slice(&(entry.uncompressed_size as u32).to_le_bytes());
    } else {
        segment.extend_from_slice(&entry.uncompressed_size.to_le_bytes());
    }
    if fits32(compressed_size) {
        segment.extend_from_slice(&(compressed_size as u32).to_le_bytes());
    } else {
        segment.extend_from_slice(&compressed_size.to_le_bytes());
    }
    if entry.blocks > 1 {
        if entry.segment_block_sizes.len() as u64 != entry.blocks {
            return Err(mismatch(format!(
                "pak writer: entry {} declares {} blocks but carries {} stored block sizes",
                entry.path,
                entry.blocks,
                entry.segment_block_sizes.len()
            )));
        }
        for size in &entry.segment_block_sizes {
            if !fits32(*size) {
                return Err(mismatch(format!(
                    "pak writer: entry {} block size {size} does not fit the segment's u32 list",
                    entry.path
                )));
            }
            segment.extend_from_slice(&(*size as u32).to_le_bytes());
        }
    }
    Ok(segment)
}

/// Assemble a complete pak in the 204-byte-footer layout
/// at `version` (11 or 12 — the reader's supported pair,
/// whose layouts are identical): data area, primary index,
/// full directory index, the 17 zero bytes (encryption GUID
/// and encrypted-index flag) UE's writer leaves ahead of the
/// footer, and the footer. The path-hash index is NOT
/// emitted (present flag 0): the hash function UE's writer
/// seeds into it matched no standard candidate in the
/// G-27 census (CityHash64 and xxHash families, seeded and
/// plain, over twenty input forms, zero of five known
/// pairs), so the writer emits the FDI-only shape UE's
/// loader serves through the directory index, and names
/// the omission in every report rather than writing hashes
/// it cannot prove. Every hash the file does carry — the
/// per-entry header SHA-1s, the FDI SHA-1, the index
/// SHA-1 — is computed over the bytes actually written,
/// so the reader's verification chain holds end to end.
fn build_pak(
    entries: &[PakWriteEntry],
    version: u32,
    mount_point: &str,
    path_hash_seed: u64,
    method_slots: &[String],
) -> Result<Vec<u8>, FathomError> {
    if !PAK_VERSIONS_SUPPORTED.contains(&version) {
        return Err(unsupported(format!(
            "pak version {version} is not implemented (supported: 11, 12)"
        )));
    }
    if entries.len() > PAK_ENTRIES_MAX {
        return Err(FathomError::new(
            ErrorCode::ResourceConstraint,
            format!(
                "pak writer: {} entries, over PAK_ENTRIES_MAX ({PAK_ENTRIES_MAX})",
                entries.len()
            ),
        )
        .with_target("unreal pak archive"));
    }
    if method_slots.len() > 5 {
        return Err(mismatch(
            "pak writer: the footer carries five compression-method name slots",
        ));
    }
    for slot in method_slots {
        if slot.len() > 31 || !slot.is_ascii() {
            return Err(mismatch(format!(
                "pak writer: method name '{slot}' does not fit a 32-byte footer slot"
            )));
        }
    }
    if mount_point.is_empty() {
        return Err(mismatch("pak writer: the mount point is empty"));
    }
    let mut seen: std::collections::BTreeSet<&str> = Default::default();
    for entry in entries {
        let Some(split) = entry.path.rfind('/') else {
            return Err(mismatch(format!(
                "pak writer: entry path {} names no directory",
                entry.path
            )));
        };
        let (dir, name) = entry.path.split_at(split + 1);
        if name.is_empty()
            || entry.path.starts_with('/')
            || entry.path.contains('\\')
            || dir
                .split('/')
                .any(|part| part == ".." || part == ".")
        {
            return Err(mismatch(format!(
                "pak writer: entry path {} is not a plain pak path",
                entry.path
            )));
        }
        if !seen.insert(entry.path.as_str()) {
            return Err(mismatch(format!(
                "pak writer: duplicate entry path {}",
                entry.path
            )));
        }
        if entry.method_index > 5 {
            return Err(mismatch(format!(
                "pak writer: entry {} method index {} has no footer name slot",
                entry.path, entry.method_index
            )));
        }
    }
    // Data area: one header + stored span per entry, in
    // the caller's order (the FDI order).
    let mut data: Vec<u8> = Vec::new();
    let mut offsets: Vec<u64> = Vec::with_capacity(entries.len());
    for entry in entries {
        let offset = data.len() as u64;
        offsets.push(offset);
        let header_offset = entry.header_offset_field.unwrap_or(offset);
        data.extend_from_slice(&(header_offset as i64).to_le_bytes());
        data.extend_from_slice(&(entry.stored.len() as i64).to_le_bytes());
        data.extend_from_slice(&(entry.uncompressed_size as i64).to_le_bytes());
        data.extend_from_slice(&entry.method_index.to_le_bytes());
        data.extend_from_slice(&Sha1::digest(&entry.stored));
        if entry.method_index != 0 {
            if entry.block_spans.len() as u64 != entry.blocks {
                return Err(mismatch(format!(
                    "pak writer: entry {} declares {} blocks but carries {} header block spans",
                    entry.path,
                    entry.blocks,
                    entry.block_spans.len()
                )));
            }
            let count = i32::try_from(entry.block_spans.len()).map_err(|_| {
                mismatch("pak writer: header block count does not fit this platform")
            })?;
            data.extend_from_slice(&count.to_le_bytes());
            for (start, end) in &entry.block_spans {
                data.extend_from_slice(&(*start as i64).to_le_bytes());
                data.extend_from_slice(&(*end as i64).to_le_bytes());
            }
        }
        data.push(0);
        data.extend_from_slice(&entry.header_block_size.to_le_bytes());
        data.extend_from_slice(&entry.stored);
    }
    // Encoded-entries blob, same order.
    let mut blob: Vec<u8> = Vec::new();
    let mut blob_offsets: Vec<u32> = Vec::with_capacity(entries.len());
    for (entry, offset) in entries.iter().zip(&offsets) {
        let at = u32::try_from(blob.len()).map_err(|_| {
            mismatch("pak writer: encoded-entries blob overruns the FDI's i32 offsets")
        })?;
        blob_offsets.push(at);
        blob.extend_from_slice(&encode_entry_segment(entry, *offset)?);
    }
    // Full directory index: directories in first-appearance
    // order, files in entry order within each directory.
    let mut dirs: Vec<&str> = Vec::new();
    for entry in entries {
        let dir = &entry.path[..entry.path.rfind('/').unwrap() + 1];
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    let mut fdi: Vec<u8> = Vec::new();
    let dir_count = i32::try_from(dirs.len())
        .map_err(|_| mismatch("pak writer: directory count does not fit this platform"))?;
    fdi.extend_from_slice(&dir_count.to_le_bytes());
    for dir in &dirs {
        write_fstring(&mut fdi, dir);
        let members: Vec<usize> = entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| &entry.path[..entry.path.rfind('/').unwrap() + 1] == *dir)
            .map(|(index, _)| index)
            .collect();
        let count = i32::try_from(members.len())
            .map_err(|_| mismatch("pak writer: directory file count does not fit"))?;
        fdi.extend_from_slice(&count.to_le_bytes());
        for index in members {
            let entry = &entries[index];
            write_fstring(&mut fdi, &entry.path[entry.path.rfind('/').unwrap() + 1..]);
            fdi.extend_from_slice(&(blob_offsets[index] as i32).to_le_bytes());
        }
    }
    // Primary index. Its length is fixed once the blob is
    // known, so the FDI offset is computable before the
    // index itself is written.
    let index_len = fstring_len(mount_point)
        + 4
        + 8
        + 4
        + (4 + 8 + 8 + 20)
        + 4
        + blob.len()
        + 4;
    let index_offset = data.len() as u64;
    let fdi_offset = index_offset + index_len as u64;
    let mut index: Vec<u8> = Vec::with_capacity(index_len);
    write_fstring(&mut index, mount_point);
    let file_count = i32::try_from(entries.len())
        .map_err(|_| mismatch("pak writer: file count does not fit this platform"))?;
    index.extend_from_slice(&file_count.to_le_bytes());
    index.extend_from_slice(&path_hash_seed.to_le_bytes());
    index.extend_from_slice(&0_u32.to_le_bytes());
    index.extend_from_slice(&1_u32.to_le_bytes());
    index.extend_from_slice(&(fdi_offset as i64).to_le_bytes());
    index.extend_from_slice(&(fdi.len() as i64).to_le_bytes());
    index.extend_from_slice(&Sha1::digest(&fdi));
    let blob_len = i32::try_from(blob.len())
        .map_err(|_| mismatch("pak writer: encoded-entries length does not fit"))?;
    index.extend_from_slice(&blob_len.to_le_bytes());
    index.extend_from_slice(&blob);
    index.extend_from_slice(&0_i32.to_le_bytes());
    debug_assert_eq!(index.len(), index_len);
    let index_sha1 = Sha1::digest(&index);
    // Assemble: data, index, FDI, the 17 pre-footer bytes
    // (zero GUID, unencrypted flag), and the 204-byte
    // footer.
    let mut out = data;
    out.extend_from_slice(&index);
    out.extend_from_slice(&fdi);
    out.extend_from_slice(&[0_u8; 17]);
    out.extend_from_slice(&PAK_MAGIC);
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&(index_offset as i64).to_le_bytes());
    out.extend_from_slice(&(index_len as i64).to_le_bytes());
    out.extend_from_slice(&index_sha1);
    for slot in 0..5 {
        let mut raw = [0_u8; 32];
        if let Some(name) = method_slots.get(slot) {
            raw[..name.len()].copy_from_slice(name.as_bytes());
        }
        out.extend_from_slice(&raw);
    }
    Ok(out)
}

/// The writer's report document: the same evidence shape
/// the reader returns, carrying the output's own subject
/// facts and one row per written entry.
/// The layout facts of the pak being written, grouped so
/// the writer's report builder takes them as one value:
/// the footer version, the mount point, and the path-hash
/// seed (carried into the report verbatim; the writer
/// emits no path-hash index -- see `build_pak`).
struct PakLayout<'a> {
    version: u32,
    mount_point: &'a str,
    path_hash_seed: u64,
}

fn pak_write_report(
    tool: &str,
    config: &Config,
    source_path: &Path,
    output_path: &Path,
    layout: PakLayout<'_>,
    entries: &[PakWriteEntry],
    extra_facts: Value,
) -> Result<Value, FathomError> {
    let subject = subject_for_file_with_bound(source_path, PAK_TARGET_BYTES_MAX)?;
    let output = subject_for_file_with_bound(output_path, PAK_TARGET_BYTES_MAX)?;
    let rows: Vec<Value> = entries
        .iter()
        .map(|entry| {
            json!({
                "method_index": entry.method_index,
                "path": entry.path,
                "sha1": hex_bytes(&Sha1::digest(&entry.stored)),
                "stored_size": entry.stored.len(),
                "uncompressed_size": entry.uncompressed_size,
            })
        })
        .collect();
    let mut record = json!({
        "declared_entries": entries.len(),
        "mount_point": layout.mount_point,
        "output_path": output_path.display().to_string(),
        "output_sha256": output.sha256,
        "output_size": output.size_bytes,
        "path_hash_index_present": false,
        "path_hash_seed": layout.path_hash_seed,
        "version": layout.version,
    });
    if let (Some(target), Some(extra)) = (record.as_object_mut(), extra_facts.as_object()) {
        for (key, value) in extra {
            target.insert(key.clone(), value.clone());
        }
    }
    let document = json!({
        "unreal_pak_write": record.clone(),
        "unreal_pak_write_entries": rows,
    });
    let mut evidence = Evidence::new(tool, "unreal");
    evidence.subject = Some(subject);
    let (digest, retention_note) =
        match proof::retain_export(config, &output.sha256, "pak_write", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    record["export_digest"] = match &digest {
        Some(digest) => json!(digest),
        None => Value::Null,
    };
    evidence.add_finding(Finding::new("unreal_pak_write", Confidence::Observed, record));
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({"entries": rows, "returned": rows.len(), "total": rows.len()}),
    ));
    evidence.add_unknown(
        "path-hash index",
        "the written pak carries no path-hash index (present flag 0): the hash \
         function UE's writer seeds into it matched no standard candidate in the \
         G-27 census, so lookups fall back to the full directory index; runtime \
         mount acceptance is an Owner-session check and is not claimed here",
    );
    if let Some(ref note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "write retention failed ({note}); the pak stands on disk, but no proof can bind this run"
            ),
        );
    }
    evidence.coverage.examined = entries.len() as u64;
    evidence.coverage.total = entries.len() as u64;
    evidence.coverage.exhaustive = evidence.unknowns.is_empty() && retention_note.is_none();
    Ok(evidence.to_value())
}

/// Build a pak from a JSON build spec: the spec (the
/// tool's `target`) names the version, mount point,
/// path-hash seed, method slots, output filename, and the
/// files to store — each stored uncompressed (method
/// None), the ini/config-class surface the G-27 brief
/// commissions. A compressed patch entry is a repack act,
/// not a build-spec act.
pub fn write_unreal_pak(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let spec_path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_dir =
        paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let spec_bytes = std::fs::read(&spec_path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot read pak build spec: {error}"),
        )
    })?;
    let spec: Value = serde_json::from_slice(&spec_bytes).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("pak build spec is not valid JSON: {error}"),
        )
        .with_target("unreal pak build spec")
    })?;
    let version = spec["version"].as_u64().ok_or_else(|| {
        mismatch("pak build spec carries no integer 'version' (11 or 12)")
    })?;
    let version = u32::try_from(version)
        .map_err(|_| mismatch("pak build spec version does not fit a u32"))?;
    let output_filename = spec["output_filename"].as_str().ok_or_else(|| {
        mismatch("pak build spec carries no 'output_filename'")
    })?;
    if output_filename.is_empty()
        || output_filename.contains('/')
        || output_filename.contains('\\')
        || output_filename == ".."
    {
        return Err(mismatch(format!(
            "pak build spec output_filename '{output_filename}' is not a plain file name"
        )));
    }
    let mount_point = spec["mount_point"].as_str().unwrap_or("../../../");
    let path_hash_seed = spec["path_hash_seed"].as_u64().unwrap_or(0);
    let method_slots: Vec<String> = match spec["method_slots"].as_array() {
        Some(slots) => slots
            .iter()
            .map(|slot| {
                slot.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| mismatch("pak build spec method_slots carries a non-string"))
            })
            .collect::<Result<_, _>>()?,
        None => Vec::new(),
    };
    let files = spec["files"].as_array().ok_or_else(|| {
        mismatch("pak build spec carries no 'files' array")
    })?;
    if files.is_empty() {
        return Err(mismatch("pak build spec names no files to store"));
    }
    let mut entries: Vec<PakWriteEntry> = Vec::with_capacity(files.len());
    for file in files {
        let pak_path = file["path"].as_str().ok_or_else(|| {
            mismatch("pak build spec file entry carries no 'path'")
        })?;
        let source = file["source"].as_str().ok_or_else(|| {
            mismatch("pak build spec file entry carries no 'source'")
        })?;
        let source_path = paths::validate_target(config, Path::new(source))?;
        let stored = std::fs::read(&source_path).map_err(|error| {
            FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("cannot read pak source file {source}: {error}"),
            )
        })?;
        if stored.len() as u64 > GAME_EXTRACT_BYTES_MAX {
            return Err(FathomError::new(
                ErrorCode::ResourceConstraint,
                format!(
                    "pak source file {source} is {} bytes, over the writer's per-file bound ({GAME_EXTRACT_BYTES_MAX})",
                    stored.len()
                ),
            )
            .with_target("unreal pak archive"));
        }
        let size = stored.len() as u64;
        entries.push(PakWriteEntry {
            block_spans: Vec::new(),
            blocks: 0,
            encoded_block_size: None,
            header_block_size: 0,
            header_offset_field: None,
            method_index: 0,
            path: pak_path.to_string(),
            segment_block_sizes: Vec::new(),
            single_block_layout: false,
            stored,
            uncompressed_size: size,
        });
    }
    let bytes = build_pak(&entries, version, mount_point, path_hash_seed, &method_slots)?;
    std::fs::create_dir_all(&output_dir).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("cannot create output directory: {error}"),
        )
    })?;
    let output_path = output_dir.join(output_filename);
    if output_path.exists() {
        return Err(mismatch(format!(
            "pak writer: output {} already exists; refusing to overwrite",
            output_path.display()
        )));
    }
    std::fs::write(&output_path, &bytes).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("cannot write pak: {error}"),
        )
    })?;
    pak_write_report(
        "write_unreal_pak",
        config,
        &spec_path,
        &output_path,
        PakLayout {
            version,
            mount_point,
            path_hash_seed,
        },
        &entries,
        json!({"mode": "build_spec"}),
    )
}

/// Load a source pak's entries for a repack, held to the
/// census's full verification discipline: an entry joins
/// the repack only when its segment decodes consistently,
/// its data-area header agrees with the decode, and its
/// stored bytes SHA-1-verify. Anything less refuses the
/// repack by name rather than writing a pak that carries
/// an unverified entry forward.
fn load_repack_entries(
    reader: &mut RegionReader,
    index: &Index,
    key: Option<&[u8; 32]>,
    index_encrypted: bool,
) -> Result<Vec<PakWriteEntry>, FathomError> {
    let Some(fdi) = &index.fdi else {
        return Err(unsupported(
            "pak carries no full directory index; entry paths cannot be established",
        ));
    };
    let Some(fdi_bytes) = verified_aux_region(reader, fdi, key, index_encrypted)? else {
        return Err(mismatch(
            "pak full directory index SHA-1 does not match the index; nothing is repacked",
        ));
    };
    let (files, _directory_count, deleted_paths) = parse_fdi(&fdi_bytes, index)?;
    if !deleted_paths.is_empty() {
        return Err(unsupported(format!(
            "pak carries {} deleted-entry markers; a repack cannot carry a deletion forward",
            deleted_paths.len()
        )));
    }
    let mut boundaries: Vec<u32> = files.iter().map(|(_, offset)| *offset).collect();
    boundaries.sort_unstable();
    boundaries.dedup();
    let mut entries = Vec::with_capacity(files.len());
    for (path_entry, blob_offset) in &files {
        let start = *blob_offset as usize;
        let next = boundaries
            .iter()
            .copied()
            .find(|bound| *bound > *blob_offset)
            .map(|bound| bound as usize)
            .unwrap_or(index.encoded_entries.len());
        let segment = &index.encoded_entries[start..next];
        let decoded = decode_entry(segment)?;
        if decoded.inconsistent {
            return Err(mismatch(format!(
                "pak entry {path_entry} is index-inconsistent; refusing to repack it"
            )));
        }
        let header = parse_data_header(reader, decoded.offset)?;
        if header.encrypted || decoded.encrypted {
            return Err(unsupported(format!(
                "pak entry {path_entry} is encrypted; repack of encrypted entries is not implemented"
            )));
        }
        if (header.offset != 0 && header.offset != decoded.offset)
            || header.compressed_size != decoded.compressed_size
            || header.uncompressed_size != decoded.uncompressed_size
            || header.method_index != decoded.method_index
        {
            return Err(mismatch(format!(
                "pak entry {path_entry} data-area header disagrees with the index decode; refusing to repack it"
            )));
        }
        let data_start = decoded.offset + header.header_size;
        let digest = reader.sha1_range(data_start, decoded.compressed_size)?;
        if digest != header.sha1 {
            return Err(mismatch(format!(
                "pak entry {path_entry} stored bytes do not match the header SHA-1; refusing to repack it"
            )));
        }
        let stored = reader.read_range(data_start, decoded.compressed_size)?;
        // The header's block table and trailing block-size
        // field, copied verbatim: the reader does not
        // interpret the spans on the encoded path, and the
        // repack does not invent an interpretation.
        let (block_spans, header_block_size) = if decoded.method_index != 0 {
            let count_bytes = reader.read_range(decoded.offset + 48, 4)?;
            let block_count = i32::from_le_bytes(count_bytes.try_into().unwrap());
            if !(0..=HEADER_BLOCKS_MAX).contains(&block_count) {
                return Err(mismatch(format!(
                    "pak entry {path_entry} header declares an implausible block count {block_count}"
                )));
            }
            let mut spans = Vec::with_capacity(block_count as usize);
            let mut at = decoded.offset + 52;
            for _ in 0..block_count {
                let pair = reader.read_range(at, 16)?;
                spans.push((
                    i64::from_le_bytes(pair[0..8].try_into().unwrap()) as u64,
                    i64::from_le_bytes(pair[8..16].try_into().unwrap()) as u64,
                ));
                at += 16;
            }
            let tail = reader.read_range(at + 1, 4)?;
            (
                spans,
                u32::from_le_bytes(tail.try_into().unwrap()),
            )
        } else {
            // A stored entry's header still carries the
            // trailing block-size field (positionally the
            // header's 53rd byte); preserve it verbatim.
            let tail = reader.read_range(decoded.offset + 49, 4)?;
            (
                Vec::new(),
                u32::from_le_bytes(tail.try_into().unwrap()),
            )
        };
        entries.push(PakWriteEntry {
            block_spans,
            blocks: decoded.blocks,
            encoded_block_size: decoded.block_size,
            header_block_size,
            header_offset_field: Some(header.offset),
            method_index: decoded.method_index,
            path: path_entry.clone(),
            segment_block_sizes: if decoded.layout == "encoded_single_block" {
                Vec::new()
            } else {
                decoded.block_sizes.clone()
            },
            single_block_layout: decoded.layout == "encoded_single_block",
            stored,
            uncompressed_size: decoded.uncompressed_size,
        });
    }
    Ok(entries)
}

/// Repack a pak of record at a chosen version: every
/// entry's stored payload is carried verbatim (compressed
/// entries stay compressed under their recorded method —
/// the writer holds no codec and invents none), and the
/// container is rebuilt around them: fresh data-area
/// headers, encoded segments, directory index, and footer,
/// with every SHA-1 recomputed over the written bytes.
/// The one named divergence from the source container is
/// the path-hash index, which is not carried (see
/// [`build_pak`]). Legacy layouts (45-byte and version 9
/// footers) and encrypted paks refuse by name.
pub fn repack_unreal_pak(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let output_dir =
        paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    if optional_str(args, "encryption_key").is_some() {
        return Err(unsupported(
            "repack of an encrypted pak is not implemented; no key is accepted",
        ));
    }
    let subject = subject_for_file_with_bound(&path, PAK_TARGET_BYTES_MAX)?;
    let file = File::open(&path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot open target: {error}"),
        )
    })?;
    let mut reader = RegionReader {
        file,
        len: subject.size_bytes,
    };
    let footer = load_footer(&mut reader)?;
    if footer.footer45 || footer.footer9 {
        return Err(unsupported(
            "repack covers the 204-byte footer layouts (versions 11 and 12); legacy layouts refuse",
        ));
    }
    let (index, index_encrypted) = load_index(&mut reader, &footer, None)?;
    if index_encrypted {
        return Err(unsupported(
            "pak index is encrypted; repack of an encrypted pak is not implemented",
        ));
    }
    if index.legacy_layout {
        return Err(unsupported(
            "pak index is the legacy record layout; repack covers the encoded-entries layout",
        ));
    }
    let version = match args.get("version").and_then(Value::as_u64) {
        Some(version) => u32::try_from(version)
            .map_err(|_| mismatch("repack version does not fit a u32"))?,
        None => footer.version,
    };
    let entries = load_repack_entries(&mut reader, &index, None, false)?;
    let bytes = build_pak(
        &entries,
        version,
        &index.mount_point,
        index.path_hash_seed,
        &footer.method_slots,
    )?;
    let filename = match optional_str(args, "filename") {
        Some(name) => {
            if name.is_empty() || name.contains('/') || name.contains('\\') || name == ".." {
                return Err(mismatch(format!(
                    "repack filename '{name}' is not a plain file name"
                )));
            }
            name.to_string()
        }
        None => path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "repacked.pak".to_string()),
    };
    std::fs::create_dir_all(&output_dir).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("cannot create output directory: {error}"),
        )
    })?;
    let output_path = output_dir.join(&filename);
    if output_path.exists() {
        return Err(mismatch(format!(
            "pak writer: output {} already exists; refusing to overwrite",
            output_path.display()
        )));
    }
    std::fs::write(&output_path, &bytes).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("cannot write pak: {error}"),
        )
    })?;
    pak_write_report(
        "repack_unreal_pak",
        config,
        &path,
        &output_path,
        PakLayout {
            version,
            mount_point: index.mount_point.as_str(),
            path_hash_seed: index.path_hash_seed,
        },
        &entries,
        json!({
            "mode": "repack",
            "source_version": footer.version,
            "source_size": subject.size_bytes,
        }),
    )
}

fn rows_len(rows: &[Value]) -> usize {
    rows.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn fstring(text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&((text.len() + 1) as i32).to_le_bytes());
        out.extend_from_slice(text.as_bytes());
        out.push(0);
        out
    }

    /// A minimal modern index region: mount point, zero
    /// files, no aux indexes, an empty encoded-entries
    /// blob, and a zero legacy count — plus any trailing
    /// bytes the caller appends.
    fn minimal_index(trailing: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&fstring("../../../"));
        out.extend_from_slice(&0_i32.to_le_bytes());
        out.extend_from_slice(&0x8d05_6e12_u64.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        out.extend_from_slice(&0_i32.to_le_bytes());
        out.extend_from_slice(&0_i32.to_le_bytes());
        out.extend_from_slice(trailing);
        out
    }

    fn zlib_compress(data: &[u8]) -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::ZlibEncoder;
        use std::io::Write;
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    struct Spec {
        dir: &'static str,
        name: &'static str,
        content: Vec<u8>,
        method: u32,
        layout_p: bool,
        encrypted: bool,
        /// For method != 0 standard layout: block byte
        /// lengths of the stored data (default: one block).
        blocks: Option<Vec<usize>>,
    }

    fn spec(dir: &'static str, name: &'static str, content: &[u8], method: u32) -> Spec {
        Spec {
            dir,
            name,
            content: content.to_vec(),
            method,
            layout_p: false,
            encrypted: false,
            blocks: None,
        }
    }

    struct Built {
        bytes: Vec<u8>,
        /// File offset of the index region.
        index_at: usize,
        /// File offset of each entry's data header, in spec
        /// order.
        header_at: Vec<usize>,
    }

    struct Options {
        encrypt_index: bool,
        encryption_key: Option<[u8; 32]>,
        file_count_override: Option<i32>,
        fdi_present: bool,
        phi_present: bool,
        trailing_index_byte: bool,
        version: u32,
    }

    impl Default for Options {
        fn default() -> Self {
            Options {
                encrypt_index: false,
                encryption_key: None,
                file_count_override: None,
                fdi_present: true,
                phi_present: true,
                trailing_index_byte: false,
                version: 11,
            }
        }
    }

    fn build(specs: &[Spec], options: &Options) -> Built {
        // Data area first: headers + stored bytes.
        let mut out: Vec<u8> = Vec::new();
        let mut header_at = Vec::new();
        type BuiltEntry = (u64, u64, u64, u32, Vec<u8>, Vec<u8>);
        let mut entries: Vec<BuiltEntry> = Vec::new();
        for entry in specs {
            // An entry is really encrypted when it is flagged
            // and the build carries a key: its stored bytes
            // are then the genuine (possibly zlib) stored
            // bytes, ECB-encrypted per block span.
            let really_encrypted = entry.encrypted && options.encryption_key.is_some();
            let stored = if entry.method == 1 && (!entry.encrypted || really_encrypted) {
                match &entry.blocks {
                    Some(blocks) => {
                        let mut all = Vec::new();
                        let mut at = 0;
                        for size in blocks {
                            all.extend_from_slice(&zlib_compress(&entry.content[at..at + size]));
                            at += size;
                        }
                        all
                    }
                    None => zlib_compress(&entry.content),
                }
            } else {
                entry.content.clone()
            };
            // The stored length of each compression block —
            // the header table's (start, end) pairs and the
            // encryption spans both derive from these.
            let block_stored_sizes: Vec<u64> = if entry.method == 0 {
                vec![stored.len() as u64]
            } else {
                match &entry.blocks {
                    Some(blocks) => (0..blocks.len())
                        .map(|i| {
                            zlib_compress(
                                &entry.content[blocks[..i].iter().sum::<usize>()
                                    ..blocks[..=i].iter().sum::<usize>()],
                            )
                            .len() as u64
                        })
                        .collect(),
                    None => vec![stored.len() as u64],
                }
            };
            let file_bytes: Vec<u8> = if really_encrypted {
                let key = options.encryption_key.as_ref().unwrap();
                let mut cipher = Vec::new();
                let mut at = 0_usize;
                for size in &block_stored_sizes {
                    let size = *size as usize;
                    let mut block = stored[at..at + size].to_vec();
                    block.resize(encrypted_span(size as u64) as usize, 0);
                    cipher.extend_from_slice(&crate::aes::ecb_encrypt(key, &block).unwrap());
                    at += size;
                }
                cipher
            } else if entry.encrypted {
                // Flagged encrypted but built without a
                // key: the on-disk layout still follows
                // the format — each block occupies its
                // AES-padded span (zero-filled here; the
                // bytes are opaque to any reader without
                // the key, which is all this mock claims).
                let mut padded = Vec::new();
                let mut at = 0_usize;
                for size in &block_stored_sizes {
                    let size = *size as usize;
                    let mut block = stored[at..at + size].to_vec();
                    block.resize(encrypted_span(size as u64) as usize, 0);
                    padded.extend_from_slice(&block);
                    at += size;
                }
                padded
            } else {
                stored.clone()
            };
            let offset = out.len() as u64;
            header_at.push(out.len());
            out.extend_from_slice(&(offset as i64).to_le_bytes());
            // The header's compressed size counts the
            // on-disk stored span — except for method
            // None, whose recorded size is the unpadded
            // stored length: its padded tail is dead
            // space no record covers (the corpus paks'
            // headers agree with their indexes on this).
            let comp_len = if entry.method == 0 {
                stored.len()
            } else {
                file_bytes.len()
            };
            out.extend_from_slice(&(comp_len as i64).to_le_bytes());
            out.extend_from_slice(&(entry.content.len() as i64).to_le_bytes());
            out.extend_from_slice(&entry.method.to_le_bytes());
            // The header SHA-1 covers the stored bytes:
            // the full padded span for compressed
            // entries; for method None, the first
            // stored-length bytes (its hash scope is
            // unpadded, per the corpus paks).
            if entry.method == 0 {
                out.extend_from_slice(&Sha1::digest(&file_bytes[..stored.len()]));
            } else {
                out.extend_from_slice(&Sha1::digest(&file_bytes));
            }
            if entry.method != 0 {
                out.extend_from_slice(&(block_stored_sizes.len() as i32).to_le_bytes());
                let mut at = 0_u64;
                for size in &block_stored_sizes {
                    out.extend_from_slice(&at.to_le_bytes());
                    out.extend_from_slice(&(at + size).to_le_bytes());
                    at += size;
                }
            }
            out.push(u8::from(entry.encrypted));
            let header_block_size = if entry.layout_p {
                entry.content.len() as u32
            } else if entry.method == 0 {
                0
            } else {
                65_536
            };
            out.extend_from_slice(&header_block_size.to_le_bytes());
            out.extend_from_slice(&file_bytes);
            entries.push((
                offset,
                comp_len as u64,
                entry.content.len() as u64,
                entry.method,
                stored,
                entry.content.clone(),
            ));
        }
        // Encoded blob + FDI offsets.
        let mut blob: Vec<u8> = Vec::new();
        let mut blob_offsets = Vec::new();
        for (index, entry) in specs.iter().enumerate() {
            blob_offsets.push(blob.len() as i32);
            let (offset, comp, uncomp, method, stored_bytes, _) = &entries[index];
            if entry.layout_p {
                let mut bitfield =
                    (1_u32 << 23) | (1 << 6) | 63 | (1 << 31) | (1 << 30) | (1 << 29);
                if entry.encrypted {
                    bitfield |= 1 << 22;
                }
                blob.extend_from_slice(&bitfield.to_le_bytes());
                // Real field order: the escaped block size
                // (for this layout the content length),
                // the offset, the uncompressed size, the
                // compressed size.
                blob.extend_from_slice(&(*uncomp as u32).to_le_bytes());
                blob.extend_from_slice(&(*offset as u32).to_le_bytes());
                blob.extend_from_slice(&(*uncomp as u32).to_le_bytes());
                blob.extend_from_slice(&(*comp as u32).to_le_bytes());
            } else {
                let (blocks_field, code) = if *method == 0 {
                    (0_u32, 0_u32)
                } else {
                    match &entry.blocks {
                        Some(blocks) => (blocks.len() as u32, 32),
                        None => (1, 32),
                    }
                };
                let mut bitfield = (*method << 23) | (blocks_field << 6) | code;
                if entry.encrypted {
                    bitfield |= 1 << 22;
                }
                bitfield |= (1 << 31) | (1 << 30);
                if *method != 0 {
                    bitfield |= 1 << 29;
                }
                blob.extend_from_slice(&bitfield.to_le_bytes());
                blob.extend_from_slice(&(*offset as u32).to_le_bytes());
                blob.extend_from_slice(&(*uncomp as u32).to_le_bytes());
                if *method != 0 {
                    blob.extend_from_slice(&(*comp as u32).to_le_bytes());
                    if let Some(blocks) = &entry.blocks {
                        let mut at = 0_usize;
                        for size in blocks {
                            let block_stored = zlib_compress(&entry.content[at..at + size]).len();
                            blob.extend_from_slice(&(block_stored as u32).to_le_bytes());
                            at += size;
                        }
                    } else if entry.encrypted {
                        // An encrypted single-block entry
                        // stores its one block size: the
                        // unpadded stored length, never the
                        // padded on-disk compressed size.
                        blob.extend_from_slice(&(stored_bytes.len() as u32).to_le_bytes());
                    }
                }
            }
        }
        // PHI region (opaque bytes; hash-verified only).
        // With an encrypted index the aux regions are
        // stored encrypted too, as UE writes them; the
        // index still states the plaintext hash, and the
        // aux size is the stored (padded) length.
        let phi_bytes: Vec<u8> = b"path-hash-stand-in".to_vec();
        let phi_stored: Vec<u8> = if options.encrypt_index {
            let key = options
                .encryption_key
                .expect("encrypt_index requires an encryption_key");
            let mut padded = phi_bytes.clone();
            padded.resize(encrypted_span(padded.len() as u64) as usize, 0);
            crate::aes::ecb_encrypt(&key, &padded).unwrap()
        } else {
            phi_bytes.clone()
        };
        let phi_at = out.len() as u64;
        out.extend_from_slice(&phi_stored);
        // FDI region.
        let fdi_at = out.len() as u64;
        let mut fdi: Vec<u8> = Vec::new();
        let mut dirs: Vec<&str> = Vec::new();
        for entry in specs {
            if !dirs.contains(&entry.dir) {
                dirs.push(entry.dir);
            }
        }
        fdi.extend_from_slice(&(dirs.len() as i32).to_le_bytes());
        for dir in &dirs {
            fdi.extend_from_slice(&fstring(dir));
            let members: Vec<usize> = specs
                .iter()
                .enumerate()
                .filter(|(_, e)| e.dir == *dir)
                .map(|(i, _)| i)
                .collect();
            fdi.extend_from_slice(&(members.len() as i32).to_le_bytes());
            for i in members {
                fdi.extend_from_slice(&fstring(specs[i].name));
                fdi.extend_from_slice(&blob_offsets[i].to_le_bytes());
            }
        }
        let fdi_sha1 = Sha1::digest(&fdi);
        let fdi_stored: Vec<u8> = if options.encrypt_index {
            let key = options
                .encryption_key
                .expect("encrypt_index requires an encryption_key");
            let mut padded = fdi.clone();
            padded.resize(encrypted_span(padded.len() as u64) as usize, 0);
            crate::aes::ecb_encrypt(&key, &padded).unwrap()
        } else {
            fdi.clone()
        };
        out.extend_from_slice(&fdi_stored);
        // Index region.
        let index_at = out.len();
        let mut index: Vec<u8> = Vec::new();
        index.extend_from_slice(&fstring("../../../"));
        index.extend_from_slice(
            &options
                .file_count_override
                .unwrap_or(specs.len() as i32)
                .to_le_bytes(),
        );
        index.extend_from_slice(&0x8d05_6e12_u64.to_le_bytes());
        if options.phi_present {
            index.extend_from_slice(&1_u32.to_le_bytes());
            index.extend_from_slice(&(phi_at as i64).to_le_bytes());
            index.extend_from_slice(&(phi_stored.len() as i64).to_le_bytes());
            index.extend_from_slice(&Sha1::digest(&phi_bytes));
        } else {
            index.extend_from_slice(&0_u32.to_le_bytes());
        }
        if options.fdi_present {
            index.extend_from_slice(&1_u32.to_le_bytes());
            index.extend_from_slice(&(fdi_at as i64).to_le_bytes());
            index.extend_from_slice(&(fdi_stored.len() as i64).to_le_bytes());
            index.extend_from_slice(&fdi_sha1);
        } else {
            index.extend_from_slice(&0_u32.to_le_bytes());
        }
        index.extend_from_slice(&(blob.len() as i32).to_le_bytes());
        index.extend_from_slice(&blob);
        index.extend_from_slice(&0_i32.to_le_bytes());
        if options.trailing_index_byte {
            index.push(0);
        }
        let index_sha1 = Sha1::digest(&index);
        let index_stored_len = if options.encrypt_index {
            let key = options
                .encryption_key
                .expect("encrypt_index requires an encryption_key");
            let mut padded = index.clone();
            padded.resize(encrypted_span(padded.len() as u64) as usize, 0);
            out.extend_from_slice(&crate::aes::ecb_encrypt(&key, &padded).unwrap());
            padded.len()
        } else {
            out.extend_from_slice(&index);
            index.len()
        };
        // Footer.
        out.extend_from_slice(&PAK_MAGIC);
        out.extend_from_slice(&options.version.to_le_bytes());
        out.extend_from_slice(&(index_at as i64).to_le_bytes());
        out.extend_from_slice(&(index_stored_len as i64).to_le_bytes());
        out.extend_from_slice(&index_sha1);
        let mut slot = [0_u8; 32];
        slot[..4].copy_from_slice(b"Zlib");
        out.extend_from_slice(&slot);
        out.extend_from_slice(&[0_u8; 128]);
        Built {
            bytes: out,
            index_at,
            header_at,
        }
    }

    fn run_inspect(test_name: &str, bytes: &[u8]) -> (PathBuf, Value) {
        run_inspect_with(test_name, bytes, None)
    }

    fn run_inspect_with(test_name: &str, bytes: &[u8], key_hex: Option<&str>) -> (PathBuf, Value) {
        let root = std::env::temp_dir().join(format!(
            "fathom-native-test-{}-{test_name}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let target = root.join("game.pak");
        fs::write(&target, bytes).unwrap();
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let mut args = json!({"target": target.display().to_string()});
        if let Some(key_hex) = key_hex {
            args["encryption_key"] = json!(key_hex);
        }
        let value = inspect_unreal_pak(&Registry::new(), &config, &args).unwrap();
        (root, value)
    }

    fn run_err(test_name: &str, bytes: &[u8]) -> (PathBuf, FathomError) {
        run_err_with(test_name, bytes, None)
    }

    fn run_err_with(
        test_name: &str,
        bytes: &[u8],
        key_hex: Option<&str>,
    ) -> (PathBuf, FathomError) {
        let root = std::env::temp_dir().join(format!(
            "fathom-native-test-{}-{test_name}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let target = root.join("game.pak");
        fs::write(&target, bytes).unwrap();
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let mut args = json!({"target": target.display().to_string()});
        if let Some(key_hex) = key_hex {
            args["encryption_key"] = json!(key_hex);
        }
        let error = inspect_unreal_pak(&Registry::new(), &config, &args).unwrap_err();
        (root, error)
    }

    fn pak_facts(value: &Value) -> &Value {
        value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|finding| finding["kind"] == "unreal_pak")
            .map(|finding| &finding["facts"])
            .unwrap()
    }

    fn entry_rows(value: &Value) -> &Vec<Value> {
        value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|finding| finding["kind"] == "entries")
            .and_then(|finding| finding["facts"]["entries"].as_array())
            .unwrap()
    }

    #[test]
    fn validation_mixed_archive_verifies_everything() {
        let content_a: Vec<u8> = (0..5000_u32).map(|i| (i % 251) as u8).collect();
        let content_b: Vec<u8> = b"plain stored bytes for a method-none entry".to_vec();
        let specs = vec![
            spec("Game/Content/", "a.uasset", &content_a, 1),
            spec("Game/Content/", "b.txt", &content_b, 0),
        ];
        let built = build(&specs, &Options::default());
        let (root, value) = run_inspect("pak-mixed", &built.bytes);
        let facts = pak_facts(&value);
        assert_eq!(facts["declared_entries"], 2);
        assert_eq!(facts["version"], 11);
        assert_eq!(facts["index_sha1_verified"], true);
        assert_eq!(facts["fdi_sha1_verified"], true);
        assert_eq!(facts["phi_sha1_verified"], true);
        assert_eq!(facts["path_hash_seed"], 0x8d05_6e12_u64);
        assert_eq!(facts["mount_point"], "../../../");
        assert_eq!(facts["method_counts"]["Zlib"], 1);
        assert_eq!(facts["method_counts"]["None"], 1);
        let rows = entry_rows(&value);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["path"], "Game/Content/a.uasset");
        assert_eq!(rows[0]["status"], "verified");
        assert_eq!(rows[0]["content_verified"], true);
        assert_eq!(rows[0]["sha1_verified"], true);
        assert_eq!(rows[0]["block_size"], 65_536);
        assert_eq!(rows[1]["status"], "verified");
        assert_eq!(rows[1]["block_size"], Value::Null);
        assert_eq!(rows[1]["blocks"], 0);
        assert_eq!(value["coverage"]["examined"], 2);
        assert_eq!(value["coverage"]["exhaustive"], true);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_layout_p_single_block_entry() {
        let content: Vec<u8> = (0..3000_u32).map(|i| (i % 17) as u8).collect();
        let mut entry = spec("Game/", "p.bin", &content, 1);
        entry.layout_p = true;
        let built = build(&[entry], &Options::default());
        let (root, value) = run_inspect("pak-layout-p", &built.bytes);
        let rows = entry_rows(&value);
        assert_eq!(rows[0]["layout"], "encoded_single_block");
        assert_eq!(rows[0]["block_size"], 3000);
        assert_eq!(rows[0]["status"], "verified");
        assert_eq!(rows[0]["content_verified"], true);
        assert_eq!(pak_facts(&value)["encoded_single_block_entries"], 1);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_multiblock_zlib_entry() {
        let content: Vec<u8> = (0..9000_u32).map(|i| (i % 31) as u8).collect();
        let mut entry = spec("Game/", "multi.bin", &content, 1);
        entry.blocks = Some(vec![4000, 5000]);
        let built = build(&[entry], &Options::default());
        let (root, value) = run_inspect("pak-multiblock", &built.bytes);
        let rows = entry_rows(&value);
        assert_eq!(rows[0]["blocks"], 2);
        assert_eq!(rows[0]["block_sizes"].as_array().unwrap().len(), 2);
        assert_eq!(rows[0]["status"], "verified");
        assert_eq!(rows[0]["content_verified"], true);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_encrypted_entry_is_reported_not_decrypted() {
        let stored = b"ciphertext-bytes-not-content".to_vec();
        let mut entry = spec("Game/", "secret.bin", &stored, 1);
        entry.encrypted = true;
        let built = build(&[entry], &Options::default());
        let (root, value) = run_inspect("pak-encrypted", &built.bytes);
        let rows = entry_rows(&value);
        assert_eq!(rows[0]["status"], "encrypted");
        assert_eq!(rows[0]["encrypted"], true);
        assert_eq!(rows[0]["stored_sha1_verified"], true);
        assert_eq!(rows[0]["content_verified"], Value::Null);
        assert_eq!(pak_facts(&value)["encrypted_entries"], 1);
        fs::remove_dir_all(&root).ok();
    }

    // --------------------------------------------------------
    // Adversarial half: lying regions, disambiguation traps,
    // and refusal paths.
    // --------------------------------------------------------

    #[test]
    fn adversarial_version_10_is_refused_by_name() {
        let specs = vec![spec("Game/", "a.bin", b"x", 0)];
        let built = build(
            &specs,
            &Options {
                version: 10,
                ..Options::default()
            },
        );
        let (root, error) = run_err("pak-v10", &built.bytes);
        assert_eq!(error.code, ErrorCode::UnsupportedTarget);
        assert!(error.message.contains("version 10"), "{}", error.message);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_index_sha1_mismatch_refuses_everything() {
        let specs = vec![spec("Game/", "a.bin", b"hello", 0)];
        let mut built = build(&specs, &Options::default());
        built.bytes[built.index_at + 2] ^= 0xFF;
        let (root, error) = run_err("pak-bad-index-sha", &built.bytes);
        assert_eq!(error.code, ErrorCode::ArtifactIntegrityMismatch);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_trailing_index_byte_is_a_structural_lie() {
        let specs = vec![spec("Game/", "a.bin", b"hello", 0)];
        let built = build(
            &specs,
            &Options {
                trailing_index_byte: true,
                ..Options::default()
            },
        );
        let (root, error) = run_err("pak-trailing", &built.bytes);
        assert_eq!(error.code, ErrorCode::ArtifactIntegrityMismatch);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn verified_index_parse_tolerates_a_remainder_the_strict_parse_refuses() {
        // The #140 patch pak's shape: nine trailing bytes
        // past the last modelled field, an echo of the
        // region's own head (the mount-point length and
        // its first bytes).
        let bytes = minimal_index(&[10, 0, 0, 0, b'.', b'.', b'.', b'/', b'.']);
        let error = parse_index(&bytes).err().expect("strict parse refuses");
        assert_eq!(error.code, ErrorCode::ArtifactIntegrityMismatch);
        assert!(
            error.message.contains("structurally lying"),
            "{}",
            error.message
        );
        let index = parse_index_verified(&bytes).unwrap();
        assert_eq!(index.file_count, 0);
        assert_eq!(index.mount_point, "../../../");
    }

    #[test]
    fn verified_index_parse_truncation_and_overrun_still_refuse() {
        let full = minimal_index(&[]);
        // Truncated inside the final legacy count: the
        // tolerance covers a remainder, never a shortfall.
        let truncated = &full[..full.len() - 2];
        assert!(parse_index_verified(truncated).is_err());
        // The encoded-entries length declares bytes the
        // region does not carry: a field overrun, refused
        // on the verified path exactly as on the strict
        // one.
        let mut overrun = minimal_index(&[]);
        let blob_len_at = overrun.len() - 8;
        overrun[blob_len_at..blob_len_at + 4].copy_from_slice(&64_i32.to_le_bytes());
        assert!(parse_index_verified(&overrun).is_err());
    }

    #[test]
    fn decryption_index_with_trailing_bytes_verifies_with_key() {
        // FATHOM-PAK-TAIL-REFUSAL, end to end: an
        // encrypted index whose footer SHA-1 covers the
        // plaintext in full, trailing byte included
        // (Sitri / #140 shape). With the key, the
        // hash-verified region parses and the census
        // verifies.
        let specs = vec![spec("Game/", "a.bin", b"hello", 0)];
        let built = build(
            &specs,
            &Options {
                encrypt_index: true,
                encryption_key: Some(TEST_KEY),
                trailing_index_byte: true,
                ..Options::default()
            },
        );
        let (root, value) =
            run_inspect_with("pak-dec-trailing", &built.bytes, Some(&test_key_hex()));
        assert_eq!(value["status"], "complete");
        let facts = pak_facts(&value);
        assert_eq!(facts["declared_entries"], 1);
        assert_eq!(facts["index_encrypted"], true);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_encrypted_index_trailing_bytes_corrupt_ciphertext_refuses() {
        // The tolerance lives behind the SHA-1 gate: flip
        // a byte of the stored ciphertext and no
        // decryption verifies, trailing bytes or not.
        let specs = vec![spec("Game/", "a.bin", b"hello", 0)];
        let mut built = build(
            &specs,
            &Options {
                encrypt_index: true,
                encryption_key: Some(TEST_KEY),
                trailing_index_byte: true,
                ..Options::default()
            },
        );
        built.bytes[built.index_at + 2] ^= 0xFF;
        let (root, error) = run_err_with(
            "pak-dec-trailing-corrupt",
            &built.bytes,
            Some(&test_key_hex()),
        );
        assert_eq!(error.code, ErrorCode::ArtifactIntegrityMismatch);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_encrypted_fdi_corrupt_stored_bytes_refuse() {
        // The aux decryption path is hash-gated too: flip
        // the last stored FDI byte (the byte just before
        // the index region) and no decryption of the
        // region verifies against the stated hash.
        let specs = vec![spec("Game/", "a.bin", b"hello", 0)];
        let mut built = build(
            &specs,
            &Options {
                encrypt_index: true,
                encryption_key: Some(TEST_KEY),
                ..Options::default()
            },
        );
        built.bytes[built.index_at - 1] ^= 0xFF;
        let (root, error) =
            run_err_with("pak-dec-fdi-corrupt", &built.bytes, Some(&test_key_hex()));
        assert_eq!(error.code, ErrorCode::ArtifactIntegrityMismatch);
        assert!(
            error.message.contains("full directory index SHA-1"),
            "{}",
            error.message
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn fdi_deleted_entry_marker_is_carried_not_refused() {
        // UE patch paks mark a deleted file in the FDI
        // with offset i32::MIN (#140's patch pak carries
        // two, a .uasset/.uexp pair). The marker is a
        // census fact, not a blob offset.
        let mut fdi = Vec::new();
        fdi.extend_from_slice(&1_i32.to_le_bytes());
        fdi.extend_from_slice(&fstring("Game/"));
        fdi.extend_from_slice(&2_i32.to_le_bytes());
        fdi.extend_from_slice(&fstring("a.bin"));
        fdi.extend_from_slice(&0_i32.to_le_bytes());
        fdi.extend_from_slice(&fstring("gone.bin"));
        fdi.extend_from_slice(&i32::MIN.to_le_bytes());
        let index = Index {
            encoded_entries: vec![0_u8; 64],
            fdi: None,
            file_count: 2,
            legacy_entries: Vec::new(),
            legacy_file_count: 0,
            legacy_layout: false,
            mount_point: String::new(),
            path_hash_seed: 0,
            phi: None,
            v9_records: false,
        };
        let (files, directory_count, deleted) = parse_fdi(&fdi, &index).unwrap();
        assert_eq!(directory_count, 1);
        assert_eq!(files, vec![("Game/a.bin".to_string(), 0_u32)]);
        assert_eq!(deleted, vec!["Game/gone.bin".to_string()]);
        // A merely negative offset is not the marker:
        // it still refuses as an overrun.
        let mut bad = fdi.clone();
        let at = bad.len() - 4;
        bad[at..].copy_from_slice(&(-5_i32).to_le_bytes());
        assert!(parse_fdi(&bad, &index).is_err());
    }

    #[test]
    fn adversarial_fdi_total_disagreeing_with_index_refuses() {
        let specs = vec![spec("Game/", "a.bin", b"hello", 0)];
        let built = build(
            &specs,
            &Options {
                file_count_override: Some(7),
                ..Options::default()
            },
        );
        let (root, error) = run_err("pak-fdi-disagree", &built.bytes);
        assert_eq!(error.code, ErrorCode::ArtifactIntegrityMismatch);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_declared_count_over_the_cap_refuses() {
        let specs = vec![spec("Game/", "a.bin", b"hello", 0)];
        let built = build(
            &specs,
            &Options {
                file_count_override: Some(PAK_ENTRIES_MAX as i32 + 1),
                ..Options::default()
            },
        );
        let (root, error) = run_err("pak-over-cap", &built.bytes);
        assert_eq!(error.code, ErrorCode::ResourceConstraint);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_header_disagreement_skips_content_verification() {
        let specs = vec![spec("Game/", "a.bin", b"header-lies-about-size", 0)];
        let mut built = build(&specs, &Options::default());
        // Rewrite the header's uncompressed-size field.
        let at = built.header_at[0] + 16;
        built.bytes[at..at + 8].copy_from_slice(&999_i64.to_le_bytes());
        let (root, value) = run_inspect("pak-header-lie", &built.bytes);
        let rows = entry_rows(&value);
        assert_eq!(rows[0]["status"], "header_mismatch");
        assert_eq!(rows[0]["sha1_verified"], Value::Null);
        assert_eq!(pak_facts(&value)["header_mismatch_entries"], 1);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_zero_header_offset_is_writer_omitted() {
        // The shipping writer zeroes the data-area header's
        // Offset field; a zero header offset is writer-omitted,
        // not a disagreement (SPEC §4.4, as amended by D-176).
        let specs = vec![spec("Game/", "a.bin", b"writer-zeroes-the-offset", 0)];
        let mut built = build(&specs, &Options::default());
        let at = built.header_at[0];
        built.bytes[at..at + 8].copy_from_slice(&0_i64.to_le_bytes());
        let (root, value) = run_inspect("pak-header-offset-zero", &built.bytes);
        let rows = entry_rows(&value);
        assert_eq!(rows[0]["status"], "verified");
        assert_eq!(rows[0]["sha1_verified"], true);
        assert_eq!(rows[0]["header_offset"], 0);
        assert_eq!(pak_facts(&value)["header_mismatch_entries"], 0);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_nonzero_header_offset_disagreement_is_header_mismatch() {
        // A nonzero header offset is a real claim and must
        // agree with the index (SPEC §4.4, as amended by
        // D-176); only zero is writer-omitted.
        let specs = vec![spec("Game/", "a.bin", b"header-lies-about-offset", 0)];
        let mut built = build(&specs, &Options::default());
        let at = built.header_at[0];
        let written = i64::from_le_bytes(built.bytes[at..at + 8].try_into().unwrap());
        built.bytes[at..at + 8].copy_from_slice(&(written + 4096).to_le_bytes());
        let (root, value) = run_inspect("pak-header-offset-lie", &built.bytes);
        let rows = entry_rows(&value);
        assert_eq!(rows[0]["status"], "header_mismatch");
        assert_eq!(rows[0]["sha1_verified"], Value::Null);
        assert_eq!(rows[0]["header_offset"], written + 4096);
        assert_eq!(pak_facts(&value)["header_mismatch_entries"], 1);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_block_sizes_not_summing_is_index_inconsistent() {
        let content: Vec<u8> = (0..8000_u32).map(|i| (i % 13) as u8).collect();
        let mut entry = spec("Game/", "sum.bin", &content, 1);
        entry.blocks = Some(vec![4000, 4000]);
        let mut built = build(&[entry], &Options::default());
        // Corrupt the first encoded block size in the blob:
        // find the segment by rebuilding knowledge — the
        // blob's only entry starts its block sizes after
        // 4 + 4 + 4 + 4 = 16 bytes; locate via the FDI is
        // overkill, so patch by searching the index region
        // for the stored block length. Simpler: rebuild with
        // a wrong second block size by patching the segment:
        // segment starts where the FDI points; instead we
        // patch the header-independent path — rewrite the
        // blob block-size u32 stored at a computed place:
        // index starts with mount FString (13 bytes) + count
        // (4) + seed (8) + phi (4+8+8+20) + fdi (4+8+8+20)
        // + blob length (4); segment = index_at + that sum;
        // block sizes at segment + 16.
        let index_fixed = 13 + 4 + 8 + 40 + 40 + 4;
        let segment_at = built.index_at + index_fixed;
        built.bytes[segment_at + 16..segment_at + 20].copy_from_slice(&1_u32.to_le_bytes());
        // The index SHA-1 must be recomputed for the footer,
        // else the call refuses earlier: patch the footer's
        // stored hash.
        let index_len = {
            let footer_at = built.bytes.len() - 204;
            u64::from_le_bytes(
                built.bytes[footer_at + 16..footer_at + 24]
                    .try_into()
                    .unwrap(),
            ) as usize
        };
        let digest = Sha1::digest(&built.bytes[built.index_at..built.index_at + index_len]);
        let footer_at = built.bytes.len() - 204;
        built.bytes[footer_at + 24..footer_at + 44].copy_from_slice(&digest);
        let (root, value) = run_inspect("pak-bad-sum", &built.bytes);
        let rows = entry_rows(&value);
        assert_eq!(rows[0]["status"], "index_inconsistent");
        assert_eq!(pak_facts(&value)["index_inconsistent_entries"], 1);
        fs::remove_dir_all(&root).ok();
    }

    /// Build one encoded-entry segment by hand, in the
    /// real format's field order (UE
    /// `FPakFile::DecodePakEntry`): bitfield, the 0x3F
    /// escape u32 when the code is 63, offset,
    /// uncompressed size, compressed size when the
    /// method is not None, then the stored block-size
    /// list. All fields u32 (bits 29/30/31 set).
    fn encoded_segment(
        method: u32,
        blocks: u32,
        code: u32,
        encrypted: bool,
        fields: &[u32],
    ) -> Vec<u8> {
        let mut bitfield = (method << 23) | (blocks << 6) | code;
        if encrypted {
            bitfield |= 1 << 22;
        }
        bitfield |= (1 << 31) | (1 << 30) | (1 << 29);
        let mut segment = Vec::new();
        segment.extend_from_slice(&bitfield.to_le_bytes());
        for field in fields {
            segment.extend_from_slice(&field.to_le_bytes());
        }
        segment
    }

    #[test]
    fn validation_encrypted_multiblock_segment_decodes_stored_block_list() {
        // Derived fixture (GAP-3): an encrypted two-block
        // segment. Bit 22 is the encrypted flag, not part
        // of the 16-bit block count — the count is 2, and
        // the two stored block sizes follow the sizes.
        // The encoded compressed size counts the padded
        // stored spans: 64 + 48 = 112 for blocks of 60
        // and 40 unpadded bytes.
        let segment = encoded_segment(1, 2, 32, true, &[4096, 9000, 112, 60, 40]);
        let decoded = decode_entry(&segment).unwrap();
        assert_eq!(decoded.layout, "encoded_standard");
        assert_eq!(decoded.blocks, 2);
        assert!(decoded.encrypted);
        assert_eq!(decoded.offset, 4096);
        assert_eq!(decoded.uncompressed_size, 9000);
        assert_eq!(decoded.compressed_size, 112);
        assert_eq!(decoded.block_size, Some(65_536));
        assert_eq!(decoded.block_sizes, vec![60, 40]);
        assert!(!decoded.inconsistent);
    }

    #[test]
    fn validation_code63_multiblock_segment_reads_escape_first() {
        // Derived fixture (GAP-3): the 0x3F escape — the
        // u32 after the bitfield is the block size, before
        // the offset, for any block count.
        let segment = encoded_segment(1, 2, 63, false, &[12_345, 8192, 20_000, 90, 50, 40]);
        let decoded = decode_entry(&segment).unwrap();
        assert_eq!(decoded.layout, "encoded_standard");
        assert!(!decoded.encrypted);
        assert_eq!(decoded.block_size, Some(12_345));
        assert_eq!(decoded.offset, 8192);
        assert_eq!(decoded.uncompressed_size, 20_000);
        assert_eq!(decoded.compressed_size, 90);
        assert_eq!(decoded.block_sizes, vec![50, 40]);
        assert!(!decoded.inconsistent);
    }

    #[test]
    fn validation_encrypted_single_block_segment_reads_its_block_size() {
        // Derived fixture (GAP-3): an encrypted
        // single-block entry stores its one block size
        // after the compressed size. The compressed size
        // is the block's padded span: 80 for 77 bytes.
        let segment = encoded_segment(1, 1, 32, true, &[2048, 3000, 80, 77]);
        let decoded = decode_entry(&segment).unwrap();
        assert_eq!(decoded.blocks, 1);
        assert_eq!(decoded.compressed_size, 80);
        assert_eq!(decoded.block_sizes, vec![77]);
        assert!(!decoded.inconsistent);
    }

    #[test]
    fn adversarial_encrypted_block_list_not_summing_is_inconsistent() {
        // Planted control: an encrypted entry whose
        // stored block sizes do not sum to the compressed
        // size must decode as inconsistent, not verified.
        let segment = encoded_segment(1, 2, 32, true, &[4096, 9000, 100, 60, 30]);
        let decoded = decode_entry(&segment).unwrap();
        assert!(decoded.inconsistent);
    }

    #[test]
    fn adversarial_encrypted_block_list_summing_unpadded_is_inconsistent() {
        // Planted control for the stored-span rule: an
        // encrypted entry whose block sizes sum to the
        // compressed size only before AES padding (60 +
        // 40 = 100) is misindexed — the encoded
        // compressed size counts the padded spans
        // (64 + 48 = 112). The pre-cure reader accepted
        // this segment; the cured one must not.
        let segment = encoded_segment(1, 2, 32, true, &[4096, 9000, 100, 60, 40]);
        let decoded = decode_entry(&segment).unwrap();
        assert!(decoded.inconsistent);
    }

    #[test]
    fn adversarial_code63_segment_truncated_before_escape_refuses() {
        // A code-63 bitfield with no room for the escaped
        // u32 is a structural overrun, never a guess.
        let segment = encoded_segment(1, 1, 63, false, &[]);
        assert!(decode_entry(&segment).is_err());
    }

    #[test]
    fn adversarial_encrypted_flag_on_method_zero_entry_keeps_zero_blocks() {
        // The encrypted flag never inflates a method-0
        // entry: no compression, no blocks, no list.
        let segment = encoded_segment(0, 5, 0, true, &[1024, 55]);
        let decoded = decode_entry(&segment).unwrap();
        assert!(decoded.encrypted);
        assert_eq!(decoded.blocks, 0);
        assert_eq!(decoded.block_size, None);
        assert!(decoded.block_sizes.is_empty());
        assert_eq!(decoded.offset, 1024);
        assert_eq!(decoded.uncompressed_size, 55);
    }

    #[test]
    fn validation_built_encrypted_single_block_entry_records_its_block_size() {
        // End to end through the in-tree builder: a really
        // encrypted single-block entry's encoded segment
        // carries bit 22 and its one stored block size,
        // and the census row records that size.
        let content: Vec<u8> = (0..4000_u32).map(|i| (i % 241) as u8).collect();
        let specs = vec![encrypted_spec("Game/", "enc.bin", &content, 1)];
        let built = build(
            &specs,
            &Options {
                encryption_key: Some(TEST_KEY),
                ..Options::default()
            },
        );
        let (root, value) =
            run_inspect_with("pak-enc-single-block", &built.bytes, Some(&test_key_hex()));
        let rows = entry_rows(&value);
        assert_eq!(rows[0]["status"], "verified");
        assert_eq!(rows[0]["blocks"], 1);
        assert_eq!(rows[0]["block_sizes"].as_array().unwrap().len(), 1);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_twenty_byte_segment_code63_escape_is_not_the_offset() {
        // RE-VERDICTED 2026-12-06 (GAP-3 cure): this test
        // previously ran as
        // `adversarial_twenty_byte_segment_without_blocks_one_is_standard`
        // and asserted offset == 7 — the u32 right after
        // the bitfield. That encoded the pre-cure
        // misreading. Under the confirmed format the 0x3F
        // escape precedes every other field for any block
        // count, so 7 is the escaped block size and the
        // offset is the next u32, 29. The layout half of
        // the old verdict stands: a 20-byte segment whose
        // bitfield has blocks != 1 does NOT take the
        // layout-P branch — length alone does not trigger
        // the escaped layout.
        let bitfield = 63_u32 | (1 << 31) | (1 << 30);
        let mut segment = [0_u8; 20];
        segment[0..4].copy_from_slice(&bitfield.to_le_bytes());
        segment[4..8].copy_from_slice(&7_u32.to_le_bytes());
        segment[8..12].copy_from_slice(&29_u32.to_le_bytes());
        let decoded = decode_entry(&segment).unwrap();
        assert_eq!(decoded.layout, "encoded_standard");
        assert_eq!(decoded.offset, 29);
        assert_eq!(decoded.uncompressed_size, 0);
    }

    #[test]
    fn adversarial_unnamed_method_slot_is_index_inconsistent() {
        let specs = vec![spec("Game/", "odd.bin", b"some bytes", 3)];
        let built = build(&specs, &Options::default());
        let (root, value) = run_inspect("pak-unnamed-slot", &built.bytes);
        let rows = entry_rows(&value);
        assert_eq!(rows[0]["status"], "index_inconsistent");
        assert_eq!(rows[0]["method"], Value::Null);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_missing_fdi_refuses() {
        let specs = vec![spec("Game/", "a.bin", b"hello", 0)];
        let built = build(
            &specs,
            &Options {
                fdi_present: false,
                ..Options::default()
            },
        );
        let (root, error) = run_err("pak-no-fdi", &built.bytes);
        assert_eq!(error.code, ErrorCode::UnsupportedTarget);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_tiny_file_is_unsupported() {
        let (root, error) = run_err("pak-tiny", &[0_u8; 100]);
        assert_eq!(error.code, ErrorCode::UnsupportedTarget);
        fs::remove_dir_all(&root).ok();
    }

    struct LegacyOptions {
        index_encrypted: bool,
        trailing_index_byte: bool,
        version: u32,
    }

    impl Default for LegacyOptions {
        fn default() -> Self {
            LegacyOptions {
                index_encrypted: false,
                trailing_index_byte: false,
                version: 5,
            }
        }
    }

    /// The serialized legacy entry record — the index
    /// copy and the data-area header are the same bytes:
    /// offset, stored size, uncompressed size, method,
    /// stored-bytes SHA-1, the block table when the
    /// method is not None, the encrypted flag, and the
    /// block size. Block spans are relative to the entry
    /// offset, the first span at the header's own size.
    fn legacy_record(
        offset: u64,
        stored: &[u8],
        uncompressed_size: u64,
        method: u32,
        block_stored_sizes: &[u64],
        encrypted: bool,
        block_size: u32,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(offset as i64).to_le_bytes());
        out.extend_from_slice(&(stored.len() as i64).to_le_bytes());
        out.extend_from_slice(&(uncompressed_size as i64).to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&Sha1::digest(stored));
        if method != 0 {
            out.extend_from_slice(&(block_stored_sizes.len() as i32).to_le_bytes());
            let header_size = 48 + 4 + 16 * block_stored_sizes.len() + 1 + 4;
            let mut at = header_size as u64;
            for size in block_stored_sizes {
                out.extend_from_slice(&at.to_le_bytes());
                out.extend_from_slice(&(at + size).to_le_bytes());
                at += size;
            }
        }
        out.push(u8::from(encrypted));
        out.extend_from_slice(&block_size.to_le_bytes());
        out
    }

    /// Build a footer45 pak from specs, in the corpus's
    /// shape: data area first (header record + stored
    /// bytes per entry), then the index (mount point,
    /// count, path + record per entry), then the 45-byte
    /// footer. Header Offset fields are written zero —
    /// writer-omitted, as every header in the corpus pak
    /// carries but the genuine offset-0 first entry.
    fn build_legacy(specs: &[Spec], options: &LegacyOptions) -> Built {
        let mut out: Vec<u8> = Vec::new();
        let mut header_at = Vec::new();
        let mut records: Vec<(String, Vec<u8>)> = Vec::new();
        for entry in specs {
            let stored = if entry.method == 1 && !entry.encrypted {
                match &entry.blocks {
                    Some(blocks) => {
                        let mut all = Vec::new();
                        let mut at = 0;
                        for size in blocks {
                            all.extend_from_slice(&zlib_compress(&entry.content[at..at + size]));
                            at += size;
                        }
                        all
                    }
                    None => zlib_compress(&entry.content),
                }
            } else {
                entry.content.clone()
            };
            let block_stored_sizes: Vec<u64> = if entry.method == 0 {
                Vec::new()
            } else if !entry.encrypted {
                match &entry.blocks {
                    Some(blocks) => (0..blocks.len())
                        .map(|i| {
                            zlib_compress(
                                &entry.content[blocks[..i].iter().sum::<usize>()
                                    ..blocks[..=i].iter().sum::<usize>()],
                            )
                            .len() as u64
                        })
                        .collect(),
                    None => vec![stored.len() as u64],
                }
            } else {
                vec![stored.len() as u64]
            };
            let block_size = if entry.method == 0 { 0 } else { 65_536 };
            let offset = out.len() as u64;
            header_at.push(out.len());
            out.extend_from_slice(&legacy_record(
                0,
                &stored,
                entry.content.len() as u64,
                entry.method,
                &block_stored_sizes,
                entry.encrypted,
                block_size,
            ));
            out.extend_from_slice(&stored);
            records.push((
                format!("{}{}", entry.dir, entry.name),
                legacy_record(
                    offset,
                    &stored,
                    entry.content.len() as u64,
                    entry.method,
                    &block_stored_sizes,
                    entry.encrypted,
                    block_size,
                ),
            ));
        }
        let index_at = out.len();
        let mut index: Vec<u8> = Vec::new();
        index.extend_from_slice(&fstring("../../../"));
        index.extend_from_slice(&(specs.len() as i32).to_le_bytes());
        for (path, record) in &records {
            index.extend_from_slice(&fstring(path));
            index.extend_from_slice(record);
        }
        if options.trailing_index_byte {
            index.push(0);
        }
        let index_sha1 = Sha1::digest(&index);
        let index_len = index.len();
        out.extend_from_slice(&index);
        // The 45-byte footer: encryption flag, magic,
        // version, index offset/size, index SHA-1.
        out.push(u8::from(options.index_encrypted));
        out.extend_from_slice(&PAK_MAGIC);
        out.extend_from_slice(&options.version.to_le_bytes());
        out.extend_from_slice(&(index_at as i64).to_le_bytes());
        out.extend_from_slice(&(index_len as i64).to_le_bytes());
        out.extend_from_slice(&index_sha1);
        Built {
            bytes: out,
            index_at,
            header_at,
        }
    }

    #[test]
    fn validation_footer45_mixed_archive_verifies() {
        let content_a: Vec<u8> = (0..5000_u32).map(|i| (i % 251) as u8).collect();
        let content_b: Vec<u8> = b"plain stored bytes for a method-none entry".to_vec();
        let specs = vec![
            spec("Game/Content/", "a.uasset", &content_a, 1),
            spec("Game/Content/", "b.txt", &content_b, 0),
        ];
        let built = build_legacy(&specs, &LegacyOptions::default());
        let (root, value) = run_inspect("pak-footer45-mixed", &built.bytes);
        let facts = pak_facts(&value);
        assert_eq!(facts["version"], 5);
        assert_eq!(facts["index_layout"], "legacy");
        assert_eq!(facts["declared_entries"], 2);
        assert_eq!(facts["legacy_file_count"], 2);
        assert_eq!(
            facts["index_size"],
            (built.bytes.len() - built.index_at - 45) as u64
        );
        assert_eq!(facts["index_sha1_verified"], true);
        assert_eq!(facts["fdi_present"], false);
        assert_eq!(facts["mount_point"], "../../../");
        assert_eq!(facts["method_counts"]["Zlib"], 1);
        assert_eq!(facts["method_counts"]["None"], 1);
        let rows = entry_rows(&value);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["path"], "Game/Content/a.uasset");
        assert_eq!(rows[0]["layout"], "legacy_index");
        assert_eq!(rows[0]["status"], "verified");
        assert_eq!(rows[0]["content_verified"], true);
        assert_eq!(rows[0]["sha1_verified"], true);
        assert_eq!(rows[0]["block_size"], 65_536);
        // The corpus writer omits the header Offset; the
        // index offset is the entry's address.
        assert_eq!(rows[0]["header_offset"], 0);
        assert_eq!(rows[1]["status"], "verified");
        assert_eq!(rows[1]["block_size"], Value::Null);
        assert_eq!(rows[1]["blocks"], 0);
        assert_eq!(value["coverage"]["examined"], 2);
        assert_eq!(value["coverage"]["exhaustive"], true);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_footer45_multiblock_zlib_entry() {
        let content: Vec<u8> = (0..9000_u32).map(|i| (i % 31) as u8).collect();
        let mut entry = spec("Game/", "multi.bin", &content, 1);
        entry.blocks = Some(vec![4000, 5000]);
        let built = build_legacy(&[entry], &LegacyOptions::default());
        let (root, value) = run_inspect("pak-footer45-multiblock", &built.bytes);
        let rows = entry_rows(&value);
        assert_eq!(rows[0]["blocks"], 2);
        assert_eq!(rows[0]["block_sizes"].as_array().unwrap().len(), 2);
        assert_eq!(rows[0]["status"], "verified");
        assert_eq!(rows[0]["content_verified"], true);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_footer45_encrypted_entry_is_reported_not_decrypted() {
        let stored = b"ciphertext-bytes-not-content".to_vec();
        let mut entry = spec("Game/", "secret.bin", &stored, 1);
        entry.encrypted = true;
        let built = build_legacy(&[entry], &LegacyOptions::default());
        let (root, value) = run_inspect("pak-footer45-encrypted", &built.bytes);
        let rows = entry_rows(&value);
        assert_eq!(rows[0]["status"], "encrypted");
        assert_eq!(rows[0]["encrypted"], true);
        assert_eq!(rows[0]["stored_sha1_verified"], true);
        assert_eq!(rows[0]["content_verified"], Value::Null);
        assert_eq!(pak_facts(&value)["encrypted_entries"], 1);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_footer45_extract_writes_payloads() {
        let stored_content = b"plain stored payload".to_vec();
        let zlib_content = vec![b'z'; 5000];
        let built = build_legacy(
            &[
                spec("../../../Game/Content/", "plain.txt", &stored_content, 0),
                spec("../../../Game/Content/", "packed.txt", &zlib_content, 1),
            ],
            &LegacyOptions::default(),
        );
        let (root, out, result) = run_extract("extract-footer45", &built.bytes);
        let value = result.unwrap();
        let rows = extract_rows(&value).clone();
        assert!(rows.iter().all(|row| row["status"] == "extracted"));
        assert_eq!(
            fs::read(out.join("Game/Content/plain.txt")).unwrap(),
            stored_content
        );
        assert_eq!(
            fs::read(out.join("Game/Content/packed.txt")).unwrap(),
            zlib_content
        );
        assert!(out.join("manifest.json").exists());
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_footer45_version_6_is_refused_by_name() {
        let specs = vec![spec("Game/", "a.bin", b"x", 0)];
        let built = build_legacy(
            &specs,
            &LegacyOptions {
                version: 6,
                ..LegacyOptions::default()
            },
        );
        let (root, error) = run_err("pak-footer45-v6", &built.bytes);
        assert_eq!(error.code, ErrorCode::UnsupportedTarget);
        assert!(error.message.contains("version 6"), "{}", error.message);
        assert!(
            error.message.contains("45-byte footer"),
            "{}",
            error.message
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_footer45_missing_magic_refuses() {
        let specs = vec![spec("Game/", "a.bin", b"x", 0)];
        let mut built = build_legacy(&specs, &LegacyOptions::default());
        // The footer45 magic starts 44 bytes before EOF.
        let at = built.bytes.len() - 44;
        built.bytes[at] ^= 0xFF;
        let (root, error) = run_err("pak-footer45-bad-magic", &built.bytes);
        assert_eq!(error.code, ErrorCode::UnsupportedTarget);
        assert!(
            error.message.contains("missing pak footer magic"),
            "{}",
            error.message
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_footer45_index_sha1_mismatch_refuses_everything() {
        let specs = vec![spec("Game/", "a.bin", b"hello", 0)];
        let mut built = build_legacy(&specs, &LegacyOptions::default());
        built.bytes[built.index_at + 2] ^= 0xFF;
        let (root, error) = run_err("pak-footer45-bad-index-sha", &built.bytes);
        assert_eq!(error.code, ErrorCode::ArtifactIntegrityMismatch);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_footer45_trailing_index_byte_is_a_structural_lie() {
        let specs = vec![spec("Game/", "a.bin", b"hello", 0)];
        let built = build_legacy(
            &specs,
            &LegacyOptions {
                trailing_index_byte: true,
                ..LegacyOptions::default()
            },
        );
        let (root, error) = run_err("pak-footer45-trailing", &built.bytes);
        assert_eq!(error.code, ErrorCode::ArtifactIntegrityMismatch);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_footer45_encrypted_index_flag_refuses() {
        let specs = vec![spec("Game/", "a.bin", b"hello", 0)];
        let built = build_legacy(
            &specs,
            &LegacyOptions {
                index_encrypted: true,
                ..LegacyOptions::default()
            },
        );
        let (root, error) = run_err("pak-footer45-encrypted-index", &built.bytes);
        assert_eq!(error.code, ErrorCode::UnsupportedTarget);
        assert!(error.message.contains("encrypted"), "{}", error.message);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_footer45_header_disagreement_is_header_mismatch() {
        let specs = vec![spec("Game/", "a.bin", b"header-lies-about-size", 0)];
        let mut built = build_legacy(&specs, &LegacyOptions::default());
        // Rewrite the header's uncompressed-size field;
        // the index record still states the truth.
        let at = built.header_at[0] + 16;
        built.bytes[at..at + 8].copy_from_slice(&999_i64.to_le_bytes());
        let (root, value) = run_inspect("pak-footer45-header-lie", &built.bytes);
        let rows = entry_rows(&value);
        assert_eq!(rows[0]["status"], "header_mismatch");
        assert_eq!(rows[0]["sha1_verified"], Value::Null);
        assert_eq!(pak_facts(&value)["header_mismatch_entries"], 1);
        fs::remove_dir_all(&root).ok();
    }

    struct V9Options {
        index_encrypted: bool,
        trailing_index_byte: bool,
        version: u32,
    }

    impl Default for V9Options {
        fn default() -> Self {
            V9Options {
                index_encrypted: false,
                trailing_index_byte: false,
                version: 9,
            }
        }
    }

    /// The serialized version 9 entry record — the
    /// index copy and the data-area header are the same
    /// bytes: offset, stored size, uncompressed size,
    /// method, stored-bytes SHA-1, the block table when
    /// the method is not None, the block size stored
    /// shifted left by 8, and the encrypted flag (the
    /// version 9 order: size before flag). Block spans
    /// are relative to the entry offset, the first span
    /// at the header's own size.
    fn v9_record(
        offset: u64,
        stored: &[u8],
        uncompressed_size: u64,
        method: u32,
        block_stored_sizes: &[u64],
        encrypted: bool,
        block_size: u32,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(offset as i64).to_le_bytes());
        out.extend_from_slice(&(stored.len() as i64).to_le_bytes());
        out.extend_from_slice(&(uncompressed_size as i64).to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&Sha1::digest(stored));
        if method != 0 {
            out.extend_from_slice(&(block_stored_sizes.len() as i32).to_le_bytes());
            let header_size = 48 + 4 + 16 * block_stored_sizes.len() + 4 + 1;
            let mut at = header_size as u64;
            for size in block_stored_sizes {
                out.extend_from_slice(&at.to_le_bytes());
                out.extend_from_slice(&(at + size).to_le_bytes());
                at += size;
            }
        }
        out.extend_from_slice(&(block_size << 8).to_le_bytes());
        out.push(u8::from(encrypted));
        out
    }

    /// Build a version 9 pak from specs, in the corpus
    /// pak's shape: data area first (header record +
    /// stored bytes per entry), then the index (mount
    /// point, count, path + record per entry), then the
    /// 222-byte footer: 16-byte encryption GUID,
    /// encrypted-index flag, magic, version, index
    /// offset/size, index SHA-1, one extra byte, and
    /// five method name slots with Zlib in slot 1.
    /// Header Offset fields are written zero —
    /// writer-omitted, as in the corpus pak but for its
    /// genuine offset-0 first entry.
    fn build_v9(specs: &[Spec], options: &V9Options) -> Built {
        let mut out: Vec<u8> = Vec::new();
        let mut header_at = Vec::new();
        let mut records: Vec<(String, Vec<u8>)> = Vec::new();
        for entry in specs {
            let stored = if entry.method == 1 && !entry.encrypted {
                match &entry.blocks {
                    Some(blocks) => {
                        let mut all = Vec::new();
                        let mut at = 0;
                        for size in blocks {
                            all.extend_from_slice(&zlib_compress(&entry.content[at..at + size]));
                            at += size;
                        }
                        all
                    }
                    None => zlib_compress(&entry.content),
                }
            } else {
                entry.content.clone()
            };
            let block_stored_sizes: Vec<u64> = if entry.method == 0 {
                Vec::new()
            } else if !entry.encrypted {
                match &entry.blocks {
                    Some(blocks) => (0..blocks.len())
                        .map(|i| {
                            zlib_compress(
                                &entry.content[blocks[..i].iter().sum::<usize>()
                                    ..blocks[..=i].iter().sum::<usize>()],
                            )
                            .len() as u64
                        })
                        .collect(),
                    None => vec![stored.len() as u64],
                }
            } else {
                vec![stored.len() as u64]
            };
            let block_size = if entry.method == 0 { 0 } else { 65_536 };
            let offset = out.len() as u64;
            header_at.push(out.len());
            out.extend_from_slice(&v9_record(
                0,
                &stored,
                entry.content.len() as u64,
                entry.method,
                &block_stored_sizes,
                entry.encrypted,
                block_size,
            ));
            out.extend_from_slice(&stored);
            records.push((
                format!("{}{}", entry.dir, entry.name),
                v9_record(
                    offset,
                    &stored,
                    entry.content.len() as u64,
                    entry.method,
                    &block_stored_sizes,
                    entry.encrypted,
                    block_size,
                ),
            ));
        }
        let index_at = out.len();
        let mut index: Vec<u8> = Vec::new();
        index.extend_from_slice(&fstring("../../../"));
        index.extend_from_slice(&(specs.len() as i32).to_le_bytes());
        for (path, record) in &records {
            index.extend_from_slice(&fstring(path));
            index.extend_from_slice(record);
        }
        if options.trailing_index_byte {
            index.push(0);
        }
        let index_sha1 = Sha1::digest(&index);
        let index_len = index.len();
        out.extend_from_slice(&index);
        // The 222-byte footer.
        out.extend_from_slice(&[0_u8; 16]);
        out.push(u8::from(options.index_encrypted));
        out.extend_from_slice(&PAK_MAGIC);
        out.extend_from_slice(&options.version.to_le_bytes());
        out.extend_from_slice(&(index_at as i64).to_le_bytes());
        out.extend_from_slice(&(index_len as i64).to_le_bytes());
        out.extend_from_slice(&index_sha1);
        out.push(0);
        let mut slot = [0_u8; 32];
        slot[..4].copy_from_slice(b"Zlib");
        out.extend_from_slice(&slot);
        out.extend_from_slice(&[0_u8; 128]);
        Built {
            bytes: out,
            index_at,
            header_at,
        }
    }

    #[test]
    fn validation_v9_mixed_archive_verifies() {
        let content_a: Vec<u8> = (0..5000_u32).map(|i| (i % 251) as u8).collect();
        let content_b: Vec<u8> = b"plain stored bytes for a method-none entry".to_vec();
        let specs = vec![
            spec("Game/Content/", "a.uasset", &content_a, 1),
            spec("Game/Content/", "b.txt", &content_b, 0),
        ];
        let built = build_v9(&specs, &V9Options::default());
        let (root, value) = run_inspect("pak-v9-mixed", &built.bytes);
        let facts = pak_facts(&value);
        assert_eq!(facts["version"], 9);
        assert_eq!(facts["index_layout"], "legacy_v9");
        assert_eq!(facts["declared_entries"], 2);
        assert_eq!(facts["legacy_file_count"], 2);
        assert_eq!(
            facts["index_size"],
            (built.bytes.len() - built.index_at - 222) as u64
        );
        assert_eq!(facts["index_sha1_verified"], true);
        assert_eq!(facts["fdi_present"], false);
        assert_eq!(facts["mount_point"], "../../../");
        assert_eq!(facts["method_table"], json!(["Zlib"]));
        assert_eq!(facts["method_counts"]["Zlib"], 1);
        assert_eq!(facts["method_counts"]["None"], 1);
        let rows = entry_rows(&value);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["path"], "Game/Content/a.uasset");
        assert_eq!(rows[0]["layout"], "legacy_index");
        assert_eq!(rows[0]["status"], "verified");
        assert_eq!(rows[0]["content_verified"], true);
        assert_eq!(rows[0]["sha1_verified"], true);
        // The builder stored the block size shifted left
        // by 8 (65,536 << 8); the reader must report the
        // cured value, not the raw field.
        assert_eq!(rows[0]["block_size"], 65_536);
        assert_eq!(rows[0]["header_offset"], 0);
        assert_eq!(rows[1]["status"], "verified");
        assert_eq!(rows[1]["block_size"], Value::Null);
        assert_eq!(rows[1]["blocks"], 0);
        assert_eq!(value["coverage"]["examined"], 2);
        assert_eq!(value["coverage"]["exhaustive"], true);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_v9_multiblock_zlib_entry() {
        let content: Vec<u8> = (0..9000_u32).map(|i| (i % 31) as u8).collect();
        let mut entry = spec("Game/", "multi.bin", &content, 1);
        entry.blocks = Some(vec![4000, 5000]);
        let built = build_v9(&[entry], &V9Options::default());
        let (root, value) = run_inspect("pak-v9-multiblock", &built.bytes);
        let rows = entry_rows(&value);
        assert_eq!(rows[0]["blocks"], 2);
        assert_eq!(rows[0]["block_sizes"].as_array().unwrap().len(), 2);
        assert_eq!(rows[0]["status"], "verified");
        assert_eq!(rows[0]["content_verified"], true);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_v9_extract_writes_payloads() {
        let stored_content = b"plain stored payload".to_vec();
        let zlib_content = vec![b'z'; 5000];
        let built = build_v9(
            &[
                spec("../../../Game/Content/", "plain.txt", &stored_content, 0),
                spec("../../../Game/Content/", "packed.txt", &zlib_content, 1),
            ],
            &V9Options::default(),
        );
        let (root, out, result) = run_extract("extract-v9", &built.bytes);
        let value = result.unwrap();
        let rows = extract_rows(&value).clone();
        assert!(rows.iter().all(|row| row["status"] == "extracted"));
        assert_eq!(
            fs::read(out.join("Game/Content/plain.txt")).unwrap(),
            stored_content
        );
        assert_eq!(
            fs::read(out.join("Game/Content/packed.txt")).unwrap(),
            zlib_content
        );
        assert!(out.join("manifest.json").exists());
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_v9_version_8_is_refused_by_name() {
        let specs = vec![spec("Game/", "a.bin", b"x", 0)];
        let built = build_v9(
            &specs,
            &V9Options {
                version: 8,
                ..V9Options::default()
            },
        );
        let (root, error) = run_err("pak-v9-v8", &built.bytes);
        assert_eq!(error.code, ErrorCode::UnsupportedTarget);
        assert!(error.message.contains("version 8"), "{}", error.message);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_v9_missing_magic_refuses() {
        let specs = vec![spec("Game/", "a.bin", b"x", 0)];
        let mut built = build_v9(&specs, &V9Options::default());
        // The version 9 magic starts 205 bytes before EOF.
        let at = built.bytes.len() - 205;
        built.bytes[at] ^= 0xFF;
        let (root, error) = run_err("pak-v9-bad-magic", &built.bytes);
        assert_eq!(error.code, ErrorCode::UnsupportedTarget);
        assert!(
            error.message.contains("missing pak footer magic"),
            "{}",
            error.message
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_v9_index_sha1_mismatch_refuses_everything() {
        let specs = vec![spec("Game/", "a.bin", b"hello", 0)];
        let mut built = build_v9(&specs, &V9Options::default());
        built.bytes[built.index_at + 2] ^= 0xFF;
        let (root, error) = run_err("pak-v9-bad-index-sha", &built.bytes);
        assert_eq!(error.code, ErrorCode::ArtifactIntegrityMismatch);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_v9_trailing_index_byte_is_a_structural_lie() {
        let specs = vec![spec("Game/", "a.bin", b"hello", 0)];
        let built = build_v9(
            &specs,
            &V9Options {
                trailing_index_byte: true,
                ..V9Options::default()
            },
        );
        let (root, error) = run_err("pak-v9-trailing", &built.bytes);
        assert_eq!(error.code, ErrorCode::ArtifactIntegrityMismatch);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_v9_encrypted_index_flag_refuses() {
        let specs = vec![spec("Game/", "a.bin", b"hello", 0)];
        let built = build_v9(
            &specs,
            &V9Options {
                index_encrypted: true,
                ..V9Options::default()
            },
        );
        let (root, error) = run_err("pak-v9-encrypted-index", &built.bytes);
        assert_eq!(error.code, ErrorCode::UnsupportedTarget);
        assert!(error.message.contains("encrypted"), "{}", error.message);
        assert!(error.message.contains("version 9"), "{}", error.message);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_v9_header_disagreement_is_header_mismatch() {
        let specs = vec![spec("Game/", "a.bin", b"header-lies-about-size", 0)];
        let mut built = build_v9(&specs, &V9Options::default());
        // Rewrite the header's uncompressed-size field;
        // the index record still states the truth.
        let at = built.header_at[0] + 16;
        built.bytes[at..at + 8].copy_from_slice(&999_i64.to_le_bytes());
        let (root, value) = run_inspect("pak-v9-header-lie", &built.bytes);
        let rows = entry_rows(&value);
        assert_eq!(rows[0]["status"], "header_mismatch");
        assert_eq!(rows[0]["sha1_verified"], Value::Null);
        assert_eq!(pak_facts(&value)["header_mismatch_entries"], 1);
        fs::remove_dir_all(&root).ok();
    }

    /// Corpus gate (not run in the default suite): the
    /// Project_Ark pak through the landed reader must
    /// reproduce the pak9 seat record exactly — 65,895
    /// entries, packed 5,929,454,955 / unpacked
    /// 19,866,664,923 bytes, method 0 x901 / method 1
    /// (Zlib) x64,994, every entry verified.
    #[test]
    #[ignore = "corpus gate: set FATHOM_PAK9_CORPUS to the Project_Ark pak path"]
    fn corpus_v9_project_ark_census_matches_pak9_record() {
        let pak_path = PathBuf::from(
            std::env::var("FATHOM_PAK9_CORPUS")
                .expect("FATHOM_PAK9_CORPUS must name the Project_Ark pak"),
        );
        let root = std::env::temp_dir().join(format!(
            "fathom-native-test-{}-pak9-corpus",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            pak_path.parent().unwrap(),
        ))
        .unwrap();
        let args = json!({"target": pak_path.display().to_string()});
        let value = inspect_unreal_pak(&Registry::new(), &config, &args).unwrap();
        let facts = pak_facts(&value);
        assert_eq!(facts["version"], 9);
        assert_eq!(facts["index_layout"], "legacy_v9");
        assert_eq!(facts["declared_entries"], 65_895);
        assert_eq!(facts["stored_bytes_total"], 5_929_454_955_u64);
        assert_eq!(facts["uncompressed_bytes_total"], 19_866_664_923_u64);
        assert_eq!(facts["method_counts"]["None"], 901);
        assert_eq!(facts["method_counts"]["Zlib"], 64_994);
        assert_eq!(facts["sha1_mismatch_entries"], 0);
        assert_eq!(facts["header_mismatch_entries"], 0);
        assert_eq!(facts["index_inconsistent_entries"], 0);
        let rows = entry_rows(&value);
        assert_eq!(rows.len(), 65_895);
        assert!(rows.iter().all(|row| row["status"] == "verified"));
        assert_eq!(value["coverage"]["examined"], 65_895);
        // Coverage is not "exhaustive" for this corpus,
        // by an estate-wide property, not a reader
        // defect: the 65,895-row census document exceeds
        // ARCHIVE_EXPORT_BYTES_MAX canonical bytes, so
        // retention is refused and that refusal is the
        // run's only unknown. Every entry still verified.
        let unknowns = value["unknowns"].as_array().unwrap();
        assert_eq!(unknowns.len(), 1);
        assert_eq!(unknowns[0]["aspect"], "retention");
        assert_eq!(value["coverage"]["exhaustive"], false);
        fs::remove_dir_all(&root).ok();
    }

    fn run_extract(
        test_name: &str,
        bytes: &[u8],
    ) -> (PathBuf, PathBuf, Result<Value, FathomError>) {
        run_extract_with(test_name, bytes, None)
    }

    fn run_extract_with(
        test_name: &str,
        bytes: &[u8],
        key_hex: Option<&str>,
    ) -> (PathBuf, PathBuf, Result<Value, FathomError>) {
        run_extract_inner(test_name, bytes, key_hex, false)
    }

    /// Extraction with the Oodle decoder pinned off:
    /// the default-built config now resolves ooz_decoder
    /// to the /opt install of record, so a test of the
    /// no-decoder gate must say so explicitly.
    fn run_extract_no_decoder(
        test_name: &str,
        bytes: &[u8],
    ) -> (PathBuf, PathBuf, Result<Value, FathomError>) {
        run_extract_inner(test_name, bytes, None, true)
    }

    fn run_extract_inner(
        test_name: &str,
        bytes: &[u8],
        key_hex: Option<&str>,
        no_decoder: bool,
    ) -> (PathBuf, PathBuf, Result<Value, FathomError>) {
        let root = std::env::temp_dir().join(format!(
            "fathom-native-test-{}-{test_name}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let target = root.join("game.pak");
        fs::write(&target, bytes).unwrap();
        let out = root.join("out");
        let mut config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        if no_decoder {
            config.ooz_decoder = None;
        }
        let mut args = json!({
            "output_dir": out.display().to_string(),
            "target": target.display().to_string(),
        });
        if let Some(key_hex) = key_hex {
            args["encryption_key"] = json!(key_hex);
        }
        let result = extract_unreal_pak(&Registry::new(), &config, &args);
        (root, out, result)
    }

    fn extract_rows(value: &Value) -> &Vec<Value> {
        value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|finding| finding["kind"] == "entries")
            .and_then(|finding| finding["facts"]["entries"].as_array())
            .unwrap()
    }

    #[test]
    fn validation_extract_stored_and_zlib() {
        let stored_content = b"plain stored payload".to_vec();
        let zlib_content = vec![b'z'; 5000];
        let built = build(
            &[
                spec("../../../Game/Content/", "plain.txt", &stored_content, 0),
                spec("../../../Game/Content/", "packed.txt", &zlib_content, 1),
            ],
            &Options::default(),
        );
        let (root, out, result) = run_extract("extract-basic", &built.bytes);
        let value = result.unwrap();
        let rows = extract_rows(&value).clone();
        assert!(rows.iter().all(|row| row["status"] == "extracted"));
        assert_eq!(
            fs::read(out.join("Game/Content/plain.txt")).unwrap(),
            stored_content
        );
        assert_eq!(
            fs::read(out.join("Game/Content/packed.txt")).unwrap(),
            zlib_content
        );
        assert!(out.join("manifest.json").exists());
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_v12_census_accepted() {
        let built = build(
            &[spec("../../../Game/Content/", "a.txt", b"data", 0)],
            &Options {
                version: 12,
                ..Options::default()
            },
        );
        let (root, value) = run_inspect("v12", &built.bytes);
        let facts = value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|finding| finding["kind"] == "unreal_pak")
            .map(|finding| &finding["facts"])
            .unwrap();
        assert_eq!(facts["version"], 12);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_extract_encrypted_and_oodle_not_written() {
        let mut encrypted_spec = spec("../../../Game/Content/", "secret.txt", b"classified", 0);
        encrypted_spec.encrypted = true;
        let built = build(&[encrypted_spec], &Options::default());
        let (root, out, result) = run_extract("extract-encrypted", &built.bytes);
        let value = result.unwrap();
        assert_eq!(extract_rows(&value)[0]["status"], "encrypted");
        assert!(!out.join("Game/Content/secret.txt").exists());
        fs::remove_dir_all(&root).ok();

        // Oodle: patch the footer's Zlib slot name.
        let built = build(
            &[spec(
                "../../../Game/Content/",
                "oo.txt",
                b"oodle payload",
                1,
            )],
            &Options::default(),
        );
        let mut bytes = built.bytes.clone();
        let footer_at = bytes.len() - 204;
        bytes[footer_at + 44..footer_at + 49].copy_from_slice(b"Oodle");
        let (root, out, result) = run_extract_no_decoder("extract-oodle", &bytes);
        let value = result.unwrap();
        assert_eq!(extract_rows(&value)[0]["status"], "unsupported_compression");
        assert!(!out.join("Game/Content/oo.txt").exists());
        let manifest: Value =
            serde_json::from_str(&fs::read_to_string(out.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["oodle_decoder"], Value::Null);
        fs::remove_dir_all(&root).ok();
    }

    /// The pak lane's Oodle scratch directory is keyed
    /// by process id, so decoder-driving extracts in
    /// this test binary would race on its frame file if
    /// they ran in parallel; `run_oodle_extract` holds
    /// this lock for the extraction.
    static OOZ_EXTRACT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// One Oodle entry extracted through a decoder
    /// program holding `decoder_script`: returns (root,
    /// out, decoder path, content, evidence value).
    fn run_oodle_extract(
        test_name: &str,
        decoder_script: &str,
    ) -> (PathBuf, PathBuf, PathBuf, Vec<u8>, Value) {
        let _lock = OOZ_EXTRACT_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let content = b"oodle payload via configured decoder".to_vec();
        let built = build(
            &[spec("../../../Game/Content/", "oo.txt", &content, 1)],
            &Options::default(),
        );
        let mut bytes = built.bytes.clone();
        let footer_at = bytes.len() - 204;
        bytes[footer_at + 44..footer_at + 49].copy_from_slice(b"Oodle");
        let root = std::env::temp_dir().join(format!(
            "fathom-native-test-{}-{test_name}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let target = root.join("game.pak");
        fs::write(&target, &bytes).unwrap();
        let decoder = root.join("decoder-stub");
        fs::write(&decoder, decoder_script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&decoder, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let out = root.join("out");
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\nooz_decoder = {:?}\n",
            root.join("state"),
            root,
            decoder,
        ))
        .unwrap();
        let args = json!({
            "output_dir": out.display().to_string(),
            "target": target.display().to_string(),
        });
        let value = extract_unreal_pak(&Registry::new(), &config, &args).unwrap();
        (root, out, decoder, content, value)
    }

    #[test]
    fn validation_extract_oodle_with_configured_decoder() {
        // A stand-in decoder honouring the ooz framing
        // ([u32 LE uncompressed size][block bytes] in,
        // payload on stdout): this fixture's blocks are
        // zlib, so the stand-in inflates them. The wiring
        // under test is the pak lane's: the method gate,
        // the per-block framing and the declared-size
        // check. The real pinned `ooz` is the positive
        // control on a real pak (programme record).
        let (root, out, decoder, content, value) = run_oodle_extract(
            "extract-oodle-decoder",
            "#!/usr/bin/env python3\nimport sys, zlib\nframe = open(sys.argv[2], 'rb').read()\nsys.stdout.buffer.write(zlib.decompress(frame[4:]))\n",
        );
        assert_eq!(extract_rows(&value)[0]["status"], "extracted");
        assert_eq!(fs::read(out.join("Game/Content/oo.txt")).unwrap(), content);
        let manifest: Value =
            serde_json::from_str(&fs::read_to_string(out.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(
            manifest["oodle_decoder"],
            Value::String(decoder.display().to_string())
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_extract_oodle_decoder_nonzero_exit_not_written() {
        let (root, out, _decoder, _content, value) =
            run_oodle_extract("extract-oodle-nonzero", "#!/bin/sh\nexit 1\n");
        assert_eq!(extract_rows(&value)[0]["status"], "content_mismatch");
        assert!(!out.join("Game/Content/oo.txt").exists());
        assert!(!out.join("Game/Content/oo.partial").exists());
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_extract_oodle_decoder_wrong_length_not_written() {
        let (root, out, _decoder, _content, value) =
            run_oodle_extract("extract-oodle-wrong-length", "#!/bin/sh\nprintf 'x'\n");
        assert_eq!(extract_rows(&value)[0]["status"], "content_mismatch");
        assert!(!out.join("Game/Content/oo.txt").exists());
        assert!(!out.join("Game/Content/oo.partial").exists());
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_extract_inner_traversal_refused() {
        let built = build(
            &[spec("../../../Game/Content/", "../evil.txt", b"pwned", 0)],
            &Options::default(),
        );
        let (root, out, result) = run_extract("extract-traversal", &built.bytes);
        let value = result.unwrap();
        assert_eq!(extract_rows(&value)[0]["status"], "refused_path");
        assert!(!root.join("evil.txt").exists());
        assert!(!out.join("Game/evil.txt").exists());
        fs::remove_dir_all(&root).ok();
    }

    // D-704 item 2: pak decryption under a caller key. The
    // corpus holds no encrypted pak, so these synthetic
    // writer fixtures are the gate.

    const TEST_KEY: [u8; 32] = [0x2a; 32];

    fn test_key_hex() -> String {
        TEST_KEY.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn encrypted_spec(dir: &'static str, name: &'static str, content: &[u8], method: u32) -> Spec {
        let mut entry = spec(dir, name, content, method);
        entry.encrypted = true;
        entry
    }

    #[test]
    fn decryption_key_parsing_forms() {
        use base64::Engine;
        let hex = test_key_hex();
        assert_eq!(parse_pak_key(&hex).unwrap(), TEST_KEY);
        assert_eq!(parse_pak_key(&format!("0x{hex}")).unwrap(), TEST_KEY);
        let b64 = base64::engine::general_purpose::STANDARD.encode(TEST_KEY);
        assert_eq!(parse_pak_key(&b64).unwrap(), TEST_KEY);
        for bad in ["", "abcd", "not a key at all"] {
            let err = parse_pak_key(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidRequest, "{bad}");
        }
        let short = base64::engine::general_purpose::STANDARD.encode([1_u8; 16]);
        let err = parse_pak_key(&short).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest);
    }

    #[test]
    fn decryption_index_and_entries_verify_with_key() {
        let zlib_content: Vec<u8> = (0..5000_u32).map(|i| (i % 251) as u8).collect();
        let none_content = b"stored bytes under encryption".to_vec();
        let plain_content = vec![b'p'; 999];
        let specs = vec![
            encrypted_spec("Game/Content/", "a.uasset", &zlib_content, 1),
            encrypted_spec("Game/Content/", "b.txt", &none_content, 0),
            spec("Game/Content/", "c.txt", &plain_content, 1),
        ];
        let built = build(
            &specs,
            &Options {
                encrypt_index: true,
                encryption_key: Some(TEST_KEY),
                ..Options::default()
            },
        );
        // Without the key the index hash refuses everything.
        let (root, error) = run_err("pak-dec-nokey", &built.bytes);
        assert_eq!(error.code, ErrorCode::ArtifactIntegrityMismatch);
        fs::remove_dir_all(&root).ok();
        // With the key the census verifies end to end.
        let (root, value) = run_inspect_with("pak-dec-key", &built.bytes, Some(&test_key_hex()));
        assert_eq!(value["status"], "complete");
        let facts = pak_facts(&value);
        assert_eq!(facts["index_encrypted"], true);
        assert_eq!(facts["encryption_key_supplied"], true);
        assert_eq!(facts["encrypted_entries"], 2);
        assert_eq!(facts["decrypted_entries"], 2);
        let rows = entry_rows(&value);
        assert_eq!(rows[0]["status"], "verified");
        assert_eq!(rows[0]["decrypted"], true);
        assert_eq!(rows[0]["content_verified"], true);
        assert_eq!(rows[1]["status"], "verified");
        assert_eq!(rows[1]["decrypted"], true);
        assert_eq!(rows[2]["decrypted"], false);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn decryption_wrong_key_index_is_a_typed_error() {
        let specs = vec![spec("Game/", "a.bin", b"hello", 0)];
        let built = build(
            &specs,
            &Options {
                encrypt_index: true,
                encryption_key: Some(TEST_KEY),
                ..Options::default()
            },
        );
        let wrong_hex: String = [0x11_u8; 32]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let (root, error) = run_err_with("pak-dec-wrongkey", &built.bytes, Some(&wrong_hex));
        assert_eq!(error.code, ErrorCode::ArtifactIntegrityMismatch);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn decryption_wrong_key_entries_fail_the_content_gate() {
        // Re-verdicted under the stored-bytes hash model:
        // the header SHA-1 covers the stored ciphertext,
        // which a wrong key does not change, so the entry
        // still verifies at storage level. What the wrong
        // key loses is the content claim: it cannot be
        // proven against the pak, so the entry is
        // reported storage-only and the census stays
        // partial on the unproven key.
        let content: Vec<u8> = (0..2000_u32).map(|i| (i % 253) as u8).collect();
        let specs = vec![encrypted_spec("Game/", "a.uasset", &content, 1)];
        let built = build(
            &specs,
            &Options {
                encryption_key: Some(TEST_KEY),
                ..Options::default()
            },
        );
        let wrong_hex: String = [0x11_u8; 32]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let (root, value) = run_inspect_with("pak-dec-wrongentry", &built.bytes, Some(&wrong_hex));
        assert_eq!(value["status"], "partial");
        let rows = entry_rows(&value);
        assert_eq!(rows[0]["status"], "encrypted");
        assert_eq!(rows[0]["stored_sha1_verified"], true);
        assert_eq!(rows[0]["decrypted"], false);
        assert_eq!(rows[0]["content_verified"], Value::Null);
        let facts = pak_facts(&value);
        assert_eq!(facts["decrypted_entries"], 0);
        assert_eq!(facts["sha1_mismatch_entries"], 0);
        fs::remove_dir_all(&root).ok();
        // The same pak under the correct key verifies
        // end to end: the proof, not the storage hash,
        // is what the wrong key failed.
        let (root, value) =
            run_inspect_with("pak-dec-rightkey", &built.bytes, Some(&test_key_hex()));
        assert_eq!(value["status"], "complete");
        let rows = entry_rows(&value);
        assert_eq!(rows[0]["status"], "verified");
        assert_eq!(rows[0]["content_verified"], true);
        assert_eq!(pak_facts(&value)["decrypted_entries"], 1);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_encrypted_entry_with_corrupted_stored_byte_fails_sha1() {
        // Planted control for the stored-bytes gate: one
        // flipped ciphertext byte in an encrypted entry
        // must still fail the SHA-1 gate under the
        // correct key — the storage-level cure is not a
        // rubber stamp.
        let content: Vec<u8> = (0..2000_u32).map(|i| (i % 253) as u8).collect();
        let specs = vec![encrypted_spec("Game/", "a.uasset", &content, 1)];
        let mut built = build(
            &specs,
            &Options {
                encryption_key: Some(TEST_KEY),
                ..Options::default()
            },
        );
        // The data header is 48 fixed bytes + the block
        // count + one (start, end) pair + the encrypted
        // flag + the block-size field = 73 bytes; the
        // stored span follows it.
        let data_at = built.header_at[0] + 73;
        built.bytes[data_at] ^= 0xFF;
        let (root, value) =
            run_inspect_with("pak-dec-corrupt", &built.bytes, Some(&test_key_hex()));
        assert_eq!(value["status"], "partial");
        let rows = entry_rows(&value);
        assert_eq!(rows[0]["status"], "sha1_mismatch");
        assert_eq!(rows[0]["stored_sha1_verified"], false);
        assert_eq!(pak_facts(&value)["sha1_mismatch_entries"], 1);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn decryption_extract_writes_plaintext_only_with_key() {
        let zlib_content = vec![b'z'; 4000];
        let none_content = b"plain stored secret".to_vec();
        let specs = vec![
            encrypted_spec("../../../Game/Content/", "packed.txt", &zlib_content, 1),
            encrypted_spec("../../../Game/Content/", "plain.txt", &none_content, 0),
        ];
        let built = build(
            &specs,
            &Options {
                encrypt_index: true,
                encryption_key: Some(TEST_KEY),
                ..Options::default()
            },
        );
        // No key: the encrypted index refuses the whole run.
        let (root, _out, result) = run_extract("extract-dec-nokey", &built.bytes);
        assert!(result.is_err());
        fs::remove_dir_all(&root).ok();
        // With the key: plaintext lands, rows say decrypted.
        let (root, out, result) =
            run_extract_with("extract-dec-key", &built.bytes, Some(&test_key_hex()));
        let value = result.unwrap();
        let rows = extract_rows(&value).clone();
        assert!(rows.iter().all(|row| row["status"] == "extracted"));
        assert!(rows.iter().all(|row| row["decrypted"] == true));
        assert_eq!(
            fs::read(out.join("Game/Content/packed.txt")).unwrap(),
            zlib_content
        );
        assert_eq!(
            fs::read(out.join("Game/Content/plain.txt")).unwrap(),
            none_content
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn decryption_extract_entries_only_pack_without_key_stays_refused() {
        let specs = vec![encrypted_spec(
            "../../../Game/Content/",
            "secret.txt",
            b"classified",
            0,
        )];
        let built = build(
            &specs,
            &Options {
                encryption_key: Some(TEST_KEY),
                ..Options::default()
            },
        );
        let (root, out, result) = run_extract("extract-dec-entries-nokey", &built.bytes);
        let value = result.unwrap();
        assert_eq!(extract_rows(&value)[0]["status"], "encrypted");
        assert!(!out.join("Game/Content/secret.txt").exists());
        fs::remove_dir_all(&root).ok();
    }

    // --------------------------------------------------------
    // The write half (G-27): the writer is held to the
    // reader's own gates — a written pak must census
    // verified under inspect_unreal_pak, and a repack must
    // reproduce the source's entry rows.
    // --------------------------------------------------------

    fn stored_write_entry(path: &str, content: &[u8]) -> PakWriteEntry {
        PakWriteEntry {
            block_spans: Vec::new(),
            blocks: 0,
            encoded_block_size: None,
            header_block_size: 0,
            header_offset_field: None,
            method_index: 0,
            path: path.to_string(),
            segment_block_sizes: Vec::new(),
            single_block_layout: false,
            stored: content.to_vec(),
            uncompressed_size: content.len() as u64,
        }
    }

    #[test]
    fn validation_writer_stored_entries_census_verified() {
        let ini: &[u8] = b"[/Script/EngineSettings.GeneralProjectSettings]\nProjectName=Ikisaw\n";
        let note: &[u8] = b"plain stored bytes in a second directory";
        let entries = vec![
            stored_write_entry("StoryFramework/Config/DefaultGame.ini", ini),
            stored_write_entry("Engine/Config/Base.ini", note),
        ];
        let bytes = build_pak(&entries, 11, "../../../", 0xf3c3_5c18, &["Oodle".to_string()])
            .unwrap();
        let (root, value) = run_inspect("pak-writer-stored", &bytes);
        let facts = pak_facts(&value);
        assert_eq!(facts["version"], 11);
        assert_eq!(facts["declared_entries"], 2);
        assert_eq!(facts["index_sha1_verified"], true);
        assert_eq!(facts["fdi_sha1_verified"], true);
        // The named divergence: no path-hash index is
        // emitted, and the census records its absence.
        assert_eq!(facts["phi_present"], false);
        assert_eq!(facts["path_hash_seed"], 0xf3c3_5c18_u64);
        let rows = entry_rows(&value);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["path"], "StoryFramework/Config/DefaultGame.ini");
        assert_eq!(rows[0]["status"], "verified");
        assert_eq!(rows[0]["content_verified"], true);
        assert_eq!(rows[0]["sha1"], hex_bytes(&Sha1::digest(ini)));
        assert_eq!(rows[1]["status"], "verified");
        assert_eq!(rows[1]["sha1"], hex_bytes(&Sha1::digest(note)));
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_writer_version_12_census_verified() {
        let entries = vec![stored_write_entry("Game/Config/a.ini", b"x=1\n")];
        let bytes = build_pak(&entries, 12, "../../../", 0, &[]).unwrap();
        let (root, value) = run_inspect("pak-writer-v12", &bytes);
        assert_eq!(pak_facts(&value)["version"], 12);
        assert_eq!(entry_rows(&value)[0]["status"], "verified");
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn adversarial_writer_refuses_unsupported_version_by_name() {
        let entries = vec![stored_write_entry("Game/Config/a.ini", b"x=1\n")];
        let error = build_pak(&entries, 10, "../../../", 0, &[]).unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedTarget);
        assert!(error.message.contains("version 10"), "{}", error.message);
    }

    #[test]
    fn adversarial_writer_refuses_duplicate_and_dirless_paths() {
        let entries = vec![
            stored_write_entry("Game/a.bin", b"1"),
            stored_write_entry("Game/a.bin", b"2"),
        ];
        assert!(build_pak(&entries, 11, "../../../", 0, &[]).is_err());
        let entries = vec![stored_write_entry("a.bin", b"1")];
        assert!(build_pak(&entries, 11, "../../../", 0, &[]).is_err());
    }

    #[test]
    fn validation_repack_reproduces_entry_rows() {
        // A source pak in the reader's own fixture shapes:
        // a stored entry, a single-block Zlib entry, a
        // multi-block Zlib entry, and a Layout P entry.
        let content_a: Vec<u8> = (0..5000_u32).map(|i| (i % 251) as u8).collect();
        let content_b: &[u8] = b"stored entry payload, carried verbatim";
        let content_c: Vec<u8> = (0..9000_u32).map(|i| (i % 31) as u8).collect();
        let content_d: Vec<u8> = (0..3000_u32).map(|i| (i % 17) as u8).collect();
        let mut layout_p = spec("Game/", "p.bin", &content_d, 1);
        layout_p.layout_p = true;
        let mut multi = spec("Game/", "multi.bin", &content_c, 1);
        multi.blocks = Some(vec![4000, 5000]);
        let specs = vec![
            spec("Game/", "a.uasset", &content_a, 1),
            spec("Game/", "b.txt", content_b, 0),
            multi,
            layout_p,
        ];
        let built = build(&specs, &Options::default());
        let root =
            std::env::temp_dir().join(format!("fathom-native-test-{}-pak-repack", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let target = root.join("game.pak");
        fs::write(&target, &built.bytes).unwrap();
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let out_dir = root.join("out");
        let args = json!({
            "target": target.display().to_string(),
            "output_dir": out_dir.display().to_string(),
        });
        let report = repack_unreal_pak(&Registry::new(), &config, &args).unwrap();
        let report_facts = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|finding| finding["kind"] == "unreal_pak_write")
            .map(|finding| &finding["facts"])
            .unwrap()
            .clone();
        assert_eq!(report_facts["declared_entries"], 4);
        assert_eq!(report_facts["version"], 11);
        assert_eq!(report_facts["path_hash_index_present"], false);
        let repacked = fs::read(out_dir.join("game.pak")).unwrap();
        // The repack is a different container (its own
        // layout, no PHI region) carrying the same entries:
        // the census rows must agree field for field on
        // every entry fact the reader verifies.
        let (_root_src, source_value) = run_inspect("pak-repack-source", &built.bytes);
        let (_root_out, out_value) = run_inspect("pak-repack-output", &repacked);
        let source_rows = entry_rows(&source_value).clone();
        let out_rows = entry_rows(&out_value).clone();
        assert_eq!(source_rows.len(), out_rows.len());
        for (source_row, out_row) in source_rows.iter().zip(&out_rows) {
            for field in [
                "path",
                "status",
                "sha1",
                "sha1_verified",
                "content_verified",
                "method_index",
                "compressed_size",
                "uncompressed_size",
                "blocks",
                "block_size",
                "layout",
            ] {
                assert_eq!(source_row[field], out_row[field], "field {field} for {}", source_row["path"]);
            }
        }
        assert_eq!(pak_facts(&out_value)["phi_present"], false);
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn validation_write_tool_builds_patch_pak_from_spec() {
        let root = std::env::temp_dir().join(format!(
            "fathom-native-test-{}-pak-write-tool",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let ini = b"[/Script/EngineSettings.GeneralProjectSettings]\nProjectName=Ikisaw ~The Big-Breasted Twintail and the Endurance Room~\n";
        fs::write(root.join("DefaultGame.ini"), ini).unwrap();
        let spec = json!({
            "version": 11,
            "mount_point": "../../../",
            "path_hash_seed": 0xf3c3_5c18_u64,
            "method_slots": ["Oodle"],
            "output_filename": "IkisawPatch.pak",
            "files": [
                {"path": "StoryFramework/Config/DefaultGame.ini", "source": root.join("DefaultGame.ini").display().to_string()},
            ],
        });
        let spec_path = root.join("spec.json");
        fs::write(&spec_path, serde_json::to_vec(&spec).unwrap()).unwrap();
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let out_dir = root.join("out");
        let args = json!({
            "target": spec_path.display().to_string(),
            "output_dir": out_dir.display().to_string(),
        });
        write_unreal_pak(&Registry::new(), &config, &args).unwrap();
        let bytes = fs::read(out_dir.join("IkisawPatch.pak")).unwrap();
        let (_inspect_root, value) = run_inspect("pak-write-tool-output", &bytes);
        let rows = entry_rows(&value);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["path"], "StoryFramework/Config/DefaultGame.ini");
        assert_eq!(rows[0]["status"], "verified");
        assert_eq!(rows[0]["sha1"], hex_bytes(&Sha1::digest(ini)));
        assert_eq!(pak_facts(&value)["version"], 11);
        fs::remove_dir_all(&root).ok();
    }

}
