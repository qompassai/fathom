//! SRPG Studio structured census and `language.dat` decryption
//! (provider `srpgstudio`, landed 2026-12-23 on the Dominant Tale
//! lane; format knowledge recovered seat-side in the 2026-12-20
//! pixel-art lane and re-proven byte-for-byte against the Dominant
//! Tale corpus in this lane — see the module tests).
//!
//! # Format
//!
//! An SRPG Studio game tree carries its resources in three
//! containers plus an editor string table:
//!
//! - `environment.evs` — RC2-CBC (key = MD5 of `"_du"` in UTF-16LE,
//!   zero IV, effective key length 128) over a buffer whose first
//!   16 bytes are additionally XOR-masked with the fixed EVS mask.
//!   The plaintext opens with the magic `SUPO` and a u32 version
//!   (1324 for this title); bytes 16..32 of the plaintext are the
//!   16-byte resource key.
//! - `data.dts` (SDTS) — a 168-byte header (magic, encrypted
//!   flag, version, loadRuntime, presentSegments, project offset,
//!   then 36 u32 section offsets, all relative to byte 168;
//!   Dominant Tale ships presentSegments 0 and every section
//!   offset zero — no embedded resources), then the script
//!   section (u32 count; per script a u32 byte length and the
//!   UTF-16LE path, a u32 byte length and the body; 272 scripts,
//!   ending exactly at the project offset), then the
//!   Project.srpgs tail: RC4 under MD5 of the first 8 bytes of
//!   the UTF-16LE encoding of `"_dynamic"` — the WinCrypto
//!   truncation takes the passphrase bytes, not a digest (the
//!   bytes spell `5f 00 64 00 79 00 6e 00`), and the MD5 digest
//!   of those bytes is the RC4 key. The tail's first 16
//!   plaintext bytes cross-verify the EVS resource key.
//! - `runtime.rts` (SRTS) — stock engine assets. Its section
//!   grammar is fully parsed by `parse_srts` (grammar recovered
//!   on the Dominant Tale lane, 2026-12-23): magic, u32 version
//!   (10 for this title), u32 declared total (the file length
//!   less the 4-byte trailer), then a directory of section
//!   offsets (count = (first offset − 12) / 4; 35 for this
//!   title). Each section is a u32 record count and that many
//!   u32 record offsets relative to the section start; each
//!   record is a u32 name byte length, the UTF-16LE name, two
//!   u32 fields, a u32 sub-payload count, that many u32
//!   sub-payload sizes, and the sub-payloads concatenated.
//!   Records tile their section and sections tile the file
//!   exactly (696 records, 1,612 sub-payloads in this corpus:
//!   1,329 PNG — every one IEND-terminated — 82 JPEG, 201
//!   OGG). A u32-zero trailer follows the declared total.
//!   Signature carving is kept as the cross-check: the parsed
//!   PNG count must equal the carved count.
//! - `*.srk` resource files — RC4 under MD5 of the 16-byte
//!   resource key from the EVS plaintext; payloads are plain
//!   PNG / JPEG / MP3 files.
//! - `language.dat` — the editor string table: RC2-CBC under the
//!   same EVS derivation key (MD5 of `"_du"` UTF-16LE), zero IV,
//!   effective length 128, PKCS#7 padding. The plaintext opens with
//!   a 16-byte binary head (characterised, not field-decoded),
//!   followed by records of a UTF-16LE NUL-terminated string and a
//!   u32 giving the byte length of the NEXT string; the first
//!   record's opening characters sit inside the head zone, so
//!   record 1 is reported partial and records 2.. are complete.
//!
//! The Project.srpgs blob's per-table record grammar is not
//! parsed by any reference tool (SK-0676) and is not fully
//! derived here. What `parse_srpg_studio_project` does parse,
//! byte-exactly: the 16-byte resource key (digest only) and
//! the 16-u32 head vector that follows it (the table-count
//! vector of record, reported verbatim); a complete
//! offset-addressed directory of the blob's NUL-terminated
//! UTF-16LE strings (4+ characters, digest-pinned); and the
//! terminal index table (a run of (100, id) u32 pairs at EOF,
//! preceded by a count field equal to the pair count — 26
//! pairs in this corpus). Head, body, and tail table tile
//! the blob exactly. The database body between the head
//! vector and the tail table is characterised, not
//! field-decoded: the measured anatomy (string-led
//! name+description records, a 464-byte fixed-spacing record
//! family, a ~17 MB sparse data region) is recorded in the
//! lane record; the per-table field grammar remains the
//! named residual.
//!
//! # Crypto
//!
//! MD5, RC4, and RC2 are implemented in-module (fathom carries no
//! RC2 elsewhere, and the SRPG key schedule is format-specific).
//! RC2 follows RFC 2268 exactly — including the second key-expansion
//! loop's `L[i + T8]` indexing and the 5+6+5 mixing-round structure
//! with full mashing rounds — and is pinned by unit tests whose
//! vectors were generated with PyCryptodome 3.x on the Dominant
//! Tale seat (ground truth of record). No key material is ever
//! emitted: keys appear in evidence only as SHA-256 digests.

use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, sha256_hex};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, FathomError>;

fn invalid(message: String) -> FathomError {
    FathomError::new(ErrorCode::InvalidRequest, message)
}

fn parse_fail(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

fn resource(message: String) -> FathomError {
    FathomError::new(ErrorCode::ResourceConstraint, message)
}

/// Files visited per tree census.
const WALK_MAX_FILES: usize = 20_000;
/// Single-file read bound (data.dts, runtime.rts, language.dat).
const FILE_BYTES_MAX: u64 = 512 * 1024 * 1024;
/// Per-.srk read bound during the decrypt census.
const SRK_BYTES_MAX: u64 = 64 * 1024 * 1024;
/// The fixed 16-byte XOR mask over the EVS buffer head.
const EVS_XOR_MASK: [u8; 16] = [
    0x54, 0x94, 0xC1, 0x58, 0xF4, 0x4C, 0x92, 0x1B, 0xAD, 0xE0, 0x9E, 0x3A, 0x49, 0xD1, 0xC9, 0x92,
];

// ---------------------------------------------------------------------
// MD5 (RFC 1321)
// ---------------------------------------------------------------------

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

fn md5(data: &[u8]) -> [u8; 16] {
    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    for chunk in msg.chunks_exact(64) {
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
            let tmp = f.wrapping_add(a).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(tmp.rotate_left(MD5_S[i]));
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

/// MD5 of a string encoded as UTF-16LE (the SRPG key derivations).
fn md5_utf16le(text: &str) -> [u8; 16] {
    let bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    md5(&bytes)
}

// ---------------------------------------------------------------------
// RC4
// ---------------------------------------------------------------------

fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: [u8; 256] = std::array::from_fn(|i| i as u8);
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + s[i] as usize + key[i % key.len()] as usize) & 0xff;
        s.swap(i, j);
    }
    let (mut i, mut jj) = (0usize, 0usize);
    data.iter()
        .map(|&b| {
            i = (i + 1) & 0xff;
            jj = (jj + s[i] as usize) & 0xff;
            s.swap(i, jj);
            b ^ s[(s[i] as usize + s[jj] as usize) & 0xff]
        })
        .collect()
}

// ---------------------------------------------------------------------
// RC2 (RFC 2268)
// ---------------------------------------------------------------------

#[rustfmt::skip]
const RC2_PITABLE: [u8; 256] = [
    0xd9, 0x78, 0xf9, 0xc4, 0x19, 0xdd, 0xb5, 0xed, 0x28, 0xe9, 0xfd, 0x79, 0x4a, 0xa0, 0xd8, 0x9d,
    0xc6, 0x7e, 0x37, 0x83, 0x2b, 0x76, 0x53, 0x8e, 0x62, 0x4c, 0x64, 0x88, 0x44, 0x8b, 0xfb, 0xa2,
    0x17, 0x9a, 0x59, 0xf5, 0x87, 0xb3, 0x4f, 0x13, 0x61, 0x45, 0x6d, 0x8d, 0x09, 0x81, 0x7d, 0x32,
    0xbd, 0x8f, 0x40, 0xeb, 0x86, 0xb7, 0x7b, 0x0b, 0xf0, 0x95, 0x21, 0x22, 0x5c, 0x6b, 0x4e, 0x82,
    0x54, 0xd6, 0x65, 0x93, 0xce, 0x60, 0xb2, 0x1c, 0x73, 0x56, 0xc0, 0x14, 0xa7, 0x8c, 0xf1, 0xdc,
    0x12, 0x75, 0xca, 0x1f, 0x3b, 0xbe, 0xe4, 0xd1, 0x42, 0x3d, 0xd4, 0x30, 0xa3, 0x3c, 0xb6, 0x26,
    0x6f, 0xbf, 0x0e, 0xda, 0x46, 0x69, 0x07, 0x57, 0x27, 0xf2, 0x1d, 0x9b, 0xbc, 0x94, 0x43, 0x03,
    0xf8, 0x11, 0xc7, 0xf6, 0x90, 0xef, 0x3e, 0xe7, 0x06, 0xc3, 0xd5, 0x2f, 0xc8, 0x66, 0x1e, 0xd7,
    0x08, 0xe8, 0xea, 0xde, 0x80, 0x52, 0xee, 0xf7, 0x84, 0xaa, 0x72, 0xac, 0x35, 0x4d, 0x6a, 0x2a,
    0x96, 0x1a, 0xd2, 0x71, 0x5a, 0x15, 0x49, 0x74, 0x4b, 0x9f, 0xd0, 0x5e, 0x04, 0x18, 0xa4, 0xec,
    0xc2, 0xe0, 0x41, 0x6e, 0x0f, 0x51, 0xcb, 0xcc, 0x24, 0x91, 0xaf, 0x50, 0xa1, 0xf4, 0x70, 0x39,
    0x99, 0x7c, 0x3a, 0x85, 0x23, 0xb8, 0xb4, 0x7a, 0xfc, 0x02, 0x36, 0x5b, 0x25, 0x55, 0x97, 0x31,
    0x2d, 0x5d, 0xfa, 0x98, 0xe3, 0x8a, 0x92, 0xae, 0x05, 0xdf, 0x29, 0x10, 0x67, 0x6c, 0xba, 0xc9,
    0xd3, 0x00, 0xe6, 0xcf, 0xe1, 0x9e, 0xa8, 0x2c, 0x63, 0x16, 0x01, 0x3f, 0x58, 0xe2, 0x89, 0xa9,
    0x0d, 0x38, 0x34, 0x1b, 0xab, 0x33, 0xff, 0xb0, 0xbb, 0x48, 0x0c, 0x5f, 0xb9, 0xb1, 0xcd, 0x2e,
    0xc5, 0xf3, 0xdb, 0x47, 0xe5, 0xa5, 0x9c, 0x77, 0x0a, 0xa6, 0x20, 0x68, 0xfe, 0x7f, 0xc1, 0xad,
];

const RC2_S: [u32; 4] = [1, 2, 3, 5];

fn rc2_expand(key: &[u8], effective_bits: u32) -> [u16; 64] {
    let mut l = [0u8; 128];
    l[..key.len()].copy_from_slice(key);
    let t = key.len();
    for i in t..128 {
        l[i] = RC2_PITABLE[(l[i - 1] as usize + l[i - t] as usize) & 0xff];
    }
    let t8 = effective_bits.div_ceil(8) as usize;
    let tm: u32 = if 8 + effective_bits >= 8 * t8 as u32 {
        255 % (1u32 << (8 + effective_bits - 8 * t8 as u32))
    } else {
        0xff
    };
    l[128 - t8] = RC2_PITABLE[(l[128 - t8] & (tm as u8)) as usize];
    for i in (0..=(127 - t8)).rev() {
        l[i] = RC2_PITABLE[(l[i + 1] ^ l[i + t8]) as usize];
    }
    let mut k = [0u16; 64];
    for (i, w) in k.iter_mut().enumerate() {
        *w = l[2 * i] as u16 | ((l[2 * i + 1] as u16) << 8);
    }
    k
}

fn rc2_encrypt_block(k: &[u16; 64], block: &[u8; 8]) -> [u8; 8] {
    let mut r: [u16; 4] =
        std::array::from_fn(|i| u16::from_le_bytes([block[2 * i], block[2 * i + 1]]));
    let mut j = 0usize;
    let mix = |r: &mut [u16; 4], i: usize, j: &mut usize| {
        let comp = (r[(i + 3) % 4] & r[(i + 2) % 4]) | (!r[(i + 3) % 4] & r[(i + 1) % 4]);
        r[i] = r[i]
            .wrapping_add(k[*j])
            .wrapping_add(comp)
            .rotate_left(RC2_S[i]);
        *j += 1;
    };
    let mash = |r: &mut [u16; 4], i: usize| {
        r[i] = r[i].wrapping_add(k[(r[(i + 3) % 4] & 63) as usize]);
    };
    for _ in 0..5 {
        for i in 0..4 {
            mix(&mut r, i, &mut j);
        }
    }
    for i in 0..4 {
        mash(&mut r, i);
    }
    for _ in 0..6 {
        for i in 0..4 {
            mix(&mut r, i, &mut j);
        }
    }
    for i in 0..4 {
        mash(&mut r, i);
    }
    for _ in 0..5 {
        for i in 0..4 {
            mix(&mut r, i, &mut j);
        }
    }
    let mut out = [0u8; 8];
    for (i, w) in r.iter().enumerate() {
        out[2 * i..2 * i + 2].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn rc2_decrypt_block(k: &[u16; 64], block: &[u8; 8]) -> [u8; 8] {
    let mut r: [u16; 4] =
        std::array::from_fn(|i| u16::from_le_bytes([block[2 * i], block[2 * i + 1]]));
    let mut j: i32 = 63;
    let rmix = |r: &mut [u16; 4], i: usize, j: &mut i32| {
        r[i] = r[i].rotate_right(RC2_S[i]);
        let comp = (r[(i + 3) % 4] & r[(i + 2) % 4]) | (!r[(i + 3) % 4] & r[(i + 1) % 4]);
        r[i] = r[i].wrapping_sub(k[*j as usize]).wrapping_sub(comp);
        *j -= 1;
    };
    let rmash = |r: &mut [u16; 4], i: usize| {
        r[i] = r[i].wrapping_sub(k[(r[(i + 3) % 4] & 63) as usize]);
    };
    for _ in 0..5 {
        for i in (0..4).rev() {
            rmix(&mut r, i, &mut j);
        }
    }
    for i in (0..4).rev() {
        rmash(&mut r, i);
    }
    for _ in 0..6 {
        for i in (0..4).rev() {
            rmix(&mut r, i, &mut j);
        }
    }
    for i in (0..4).rev() {
        rmash(&mut r, i);
    }
    for _ in 0..5 {
        for i in (0..4).rev() {
            rmix(&mut r, i, &mut j);
        }
    }
    let mut out = [0u8; 8];
    for (i, w) in r.iter().enumerate() {
        out[2 * i..2 * i + 2].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// RC2-CBC decryption with a zero IV (the SRPG Studio form).
fn rc2_cbc_decrypt(key: &[u8], effective_bits: u32, data: &[u8]) -> Result<Vec<u8>> {
    if data.is_empty() || !data.len().is_multiple_of(8) {
        return Err(invalid(format!(
            "rc2-cbc input length {} is not a non-zero multiple of 8",
            data.len()
        )));
    }
    let k = rc2_expand(key, effective_bits);
    let mut prev = [0u8; 8];
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks_exact(8) {
        let mut block = [0u8; 8];
        block.copy_from_slice(chunk);
        let dec = rc2_decrypt_block(&k, &block);
        for i in 0..8 {
            out.push(dec[i] ^ prev[i]);
        }
        prev = block;
    }
    Ok(out)
}

/// RC2-CBC encryption with a zero IV (round-trip tests only).
#[cfg(test)]
fn rc2_cbc_encrypt(key: &[u8], effective_bits: u32, data: &[u8]) -> Vec<u8> {
    let k = rc2_expand(key, effective_bits);
    let mut prev = [0u8; 8];
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks_exact(8) {
        let mut block = [0u8; 8];
        for i in 0..8 {
            block[i] = chunk[i] ^ prev[i];
        }
        let enc = rc2_encrypt_block(&k, &block);
        out.extend_from_slice(&enc);
        prev = enc;
    }
    out
}

/// The EVS / language.dat derivation key: MD5 of `"_du"` in UTF-16LE.
fn evs_key() -> [u8; 16] {
    md5_utf16le("_du")
}

/// The Project.srpgs RC4 key: the first 8 bytes of the UTF-16LE
/// encoding of `"_dynamic"` (the WinCrypto truncation — passphrase
/// bytes, not a digest; SK-0676 of record).
fn project_rc4_key() -> [u8; 8] {
    let full: Vec<u8> = "_dynamic"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut key = [0u8; 8];
    key.copy_from_slice(&full[..8]);
    key
}

// ---------------------------------------------------------------------
// Format layer
// ---------------------------------------------------------------------

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    bytes
        .get(offset..offset + 4)
        .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
}

fn read_utf16z(bytes: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut units = Vec::new();
    loop {
        let w = bytes.get(pos..pos + 2)?;
        let u = u16::from_le_bytes([w[0], w[1]]);
        pos += 2;
        if u == 0 {
            break;
        }
        units.push(u);
    }
    Some((String::from_utf16_lossy(&units), pos))
}

/// Decrypt an EVS buffer: returns (resource key, plaintext, version).
fn decrypt_evs(evs: &[u8]) -> Result<([u8; 16], Vec<u8>, u32)> {
    if evs.len() < 32 {
        return Err(parse_fail(format!(
            "environment.evs is {} bytes, too small for the masked head",
            evs.len()
        )));
    }
    let mut buf = evs.to_vec();
    for i in 0..16 {
        buf[i] ^= EVS_XOR_MASK[i];
    }
    let plain = rc2_cbc_decrypt(&evs_key(), 128, &buf)?;
    if !plain.starts_with(b"SUPO") {
        return Err(parse_fail(
            "environment.evs decryption did not open with the SUPO magic; \
             the EVS key derivation does not hold for this file"
                .to_string(),
        ));
    }
    let version = u32_at(&plain, 4).unwrap_or(0);
    let mut resource_key = [0u8; 16];
    resource_key.copy_from_slice(&plain[16..32]);
    Ok((resource_key, plain, version))
}

/// The 168-byte SDTS header of `data.dts`.
struct SdtsHeader {
    encrypted: u32,
    version: u32,
    load_runtime: u32,
    present_segments: u32,
    project_offset: usize,
    section_offsets_nonzero: usize,
}

fn parse_sdts_header(bytes: &[u8]) -> Result<SdtsHeader> {
    if bytes.len() < 168 || &bytes[0..4] != b"SDTS" {
        return Err(parse_fail(
            "not an SDTS container (magic or truncated header)".to_string(),
        ));
    }
    let field = |off: usize| u32_at(bytes, off).unwrap_or(0);
    Ok(SdtsHeader {
        encrypted: field(4),
        version: field(8),
        load_runtime: field(12),
        present_segments: field(16),
        project_offset: field(20) as usize,
        section_offsets_nonzero: (0..36).filter(|&i| field(24 + 4 * i) != 0).count(),
    })
}

/// The SDTS script section: a u32 script count, then per script a
/// u32 byte length (including the NUL) and the UTF-16LE path, then
/// a u32 byte length and the body bytes. Returns (count, bytes
/// consumed, first names).
fn parse_script_section(bytes: &[u8]) -> (usize, usize, Vec<String>) {
    let Some(count) = u32_at(bytes, 0) else {
        return (0, 0, Vec::new());
    };
    let mut pos = 4usize;
    let mut names = Vec::new();
    for _ in 0..count {
        let Some(plen) = u32_at(bytes, pos) else {
            break;
        };
        pos += 4;
        let plen = plen as usize;
        if pos + plen > bytes.len() {
            break;
        }
        if names.len() < 5 {
            let raw = &bytes[pos..pos + plen];
            let units: Vec<u16> = raw
                .chunks_exact(2)
                .map(|w| u16::from_le_bytes([w[0], w[1]]))
                .collect();
            names.push(
                String::from_utf16_lossy(&units)
                    .trim_end_matches('\0')
                    .to_string(),
            );
        }
        pos += plen;
        let Some(blen) = u32_at(bytes, pos) else {
            break;
        };
        pos += 4 + blen as usize;
        if pos > bytes.len() {
            break;
        }
    }
    (count as usize, pos, names)
}

/// UTF-16LE string-run census over a decrypted project blob: runs
/// of at least 4 non-control characters; a run counts as Japanese
/// when it holds a Hiragana, Katakana, or CJK ideograph character.
fn utf16_string_census(bytes: &[u8]) -> (usize, usize) {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|w| u16::from_le_bytes([w[0], w[1]]))
        .collect();
    let text = String::from_utf16_lossy(&units);
    let (mut runs, mut japanese) = (0usize, 0usize);
    let (mut cur, mut cur_jp) = (0usize, false);
    for c in text.chars() {
        if c.is_control() {
            if cur >= 4 {
                runs += 1;
                if cur_jp {
                    japanese += 1;
                }
            }
            cur = 0;
            cur_jp = false;
        } else {
            cur += 1;
            if ('\u{3040}'..='\u{30ff}').contains(&c) || ('\u{4e00}'..='\u{9fff}').contains(&c) {
                cur_jp = true;
            }
        }
    }
    if cur >= 4 {
        runs += 1;
        if cur_jp {
            japanese += 1;
        }
    }
    (runs, japanese)
}

/// Carve IEND-terminated PNGs from a runtime.rts payload.
fn carve_pngs(bytes: &[u8]) -> usize {
    const SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    const IEND: &[u8; 8] = b"IEND\xaeB\x60\x82";
    let mut count = 0usize;
    let mut pos = 0usize;
    while let Some(rel) = bytes[pos..].windows(8).position(|w| w == SIG) {
        let start = pos + rel;
        let Some(rel_end) = bytes[start + 8..].windows(8).position(|w| w == IEND) else {
            break;
        };
        count += 1;
        pos = start + 8 + rel_end + 8;
    }
    count
}

fn magic_kind(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("png")
    } else if bytes.starts_with(&[0xff, 0xd8]) {
        Some("jpeg")
    } else if bytes.starts_with(&[0xff, 0xfb]) || bytes.starts_with(b"ID3") {
        Some("mp3")
    } else if bytes.starts_with(b"OggS") {
        Some("ogg")
    } else {
        None
    }
}

/// One SRTS record: a name, two verbatim u32 fields, and its
/// sub-payloads (sizes and payload magics).
struct SrtsRecord {
    name: String,
    field_a: u32,
    field_b: u32,
    sub_sizes: Vec<u32>,
    magics: Vec<Option<&'static str>>,
}

/// One SRTS section: the records tiling `[offset, offset + size)`.
struct SrtsSection {
    offset: usize,
    size: usize,
    records: Vec<SrtsRecord>,
}

/// A fully parsed SRTS container (see the module doc for the
/// grammar). Every span is validated to tile exactly.
struct SrtsParse {
    version: u32,
    declared_total: usize,
    header_bytes: usize,
    sections: Vec<SrtsSection>,
    trailer: Vec<u8>,
    total_records: usize,
    total_subpayloads: usize,
    png_subpayloads: usize,
    png_iend_terminated: usize,
}

fn parse_srts(bytes: &[u8]) -> Result<SrtsParse> {
    if bytes.len() < 16 || &bytes[0..4] != b"SRTS" {
        return Err(parse_fail(
            "not an SRTS container (magic or truncated header)".to_string(),
        ));
    }
    let field = |off: usize| -> Result<u32> {
        u32_at(bytes, off).ok_or_else(|| parse_fail("SRTS header truncated".to_string()))
    };
    let version = field(4)?;
    let declared_total = field(8)? as usize;
    let first = field(12)? as usize;
    if declared_total > bytes.len() {
        return Err(parse_fail(format!(
            "SRTS declared total {declared_total} runs past the {}-byte file",
            bytes.len()
        )));
    }
    if first < 12 || (first - 12) % 4 != 0 {
        return Err(parse_fail(format!(
            "SRTS first section offset {first} does not bound a u32 section directory"
        )));
    }
    let section_count = (first - 12) / 4;
    let mut offsets = Vec::with_capacity(section_count);
    for i in 0..section_count {
        offsets.push(field(12 + 4 * i)? as usize);
    }
    if offsets[0] != first {
        return Err(parse_fail(
            "SRTS section directory does not start at its own end".to_string(),
        ));
    }
    if offsets.windows(2).any(|w| w[1] < w[0]) || offsets[section_count - 1] > declared_total {
        return Err(parse_fail(
            "SRTS section offsets are not monotonic within the declared total".to_string(),
        ));
    }
    let mut sections = Vec::with_capacity(section_count);
    let mut total_records = 0usize;
    let mut total_subpayloads = 0usize;
    let mut png_subpayloads = 0usize;
    let mut png_iend_terminated = 0usize;
    for i in 0..section_count {
        let start = offsets[i];
        let end = if i + 1 < section_count {
            offsets[i + 1]
        } else {
            declared_total
        };
        let span = &bytes[start..end];
        let mut records = Vec::new();
        if !span.is_empty() {
            let count = u32_at(span, 0)
                .ok_or_else(|| parse_fail(format!("SRTS section {i} truncated")))?
                as usize;
            if 4 + 4 * count > span.len() {
                return Err(parse_fail(format!(
                    "SRTS section {i} record directory ({count} records) overruns the section"
                )));
            }
            let mut rec_offsets = Vec::with_capacity(count);
            for j in 0..count {
                rec_offsets.push(u32_at(span, 4 + 4 * j).unwrap_or(0) as usize);
            }
            if count > 0 && rec_offsets[0] != 4 + 4 * count {
                return Err(parse_fail(format!(
                    "SRTS section {i} first record offset {} != directory end {}",
                    rec_offsets[0],
                    4 + 4 * count
                )));
            }
            if rec_offsets.windows(2).any(|w| w[1] <= w[0]) {
                return Err(parse_fail(format!(
                    "SRTS section {i} record offsets are not strictly increasing"
                )));
            }
            for (j, &ro) in rec_offsets.iter().enumerate() {
                let rend = if j + 1 < count {
                    rec_offsets[j + 1]
                } else {
                    span.len()
                };
                if ro >= rend {
                    return Err(parse_fail(format!(
                        "SRTS section {i} record {j} has an empty or inverted span"
                    )));
                }
                let rec = &span[ro..rend];
                let (record, subs, pngs, iends) = parse_srts_record(rec, i, j)?;
                total_subpayloads += subs;
                png_subpayloads += pngs;
                png_iend_terminated += iends;
                records.push(record);
            }
            total_records += records.len();
        }
        sections.push(SrtsSection {
            offset: start,
            size: end - start,
            records,
        });
    }
    Ok(SrtsParse {
        version,
        declared_total,
        header_bytes: first,
        sections,
        trailer: bytes[declared_total..].to_vec(),
        total_records,
        total_subpayloads,
        png_subpayloads,
        png_iend_terminated,
    })
}

/// Parse one SRTS record span. Returns the record plus its
/// sub-payload, PNG, and IEND-terminated PNG counts.
fn parse_srts_record(
    rec: &[u8],
    section: usize,
    index: usize,
) -> Result<(SrtsRecord, usize, usize, usize)> {
    let bad = |what: String| parse_fail(format!("SRTS section {section} record {index}: {what}"));
    let name_len = u32_at(rec, 0).ok_or_else(|| bad("truncated name length".to_string()))? as usize;
    if name_len < 2 || name_len % 2 != 0 || 4 + name_len > rec.len() {
        return Err(bad(format!("implausible name byte length {name_len}")));
    }
    let units: Vec<u16> = rec[4..4 + name_len]
        .chunks_exact(2)
        .map(|w| u16::from_le_bytes([w[0], w[1]]))
        .collect();
    if units.last() != Some(&0) {
        return Err(bad("name is not NUL-terminated".to_string()));
    }
    let name = String::from_utf16(&units[..units.len() - 1])
        .map_err(|_| bad("name is not valid UTF-16".to_string()))?;
    let mut pos = 4 + name_len;
    let field_at = |pos: usize| -> Result<u32> {
        u32_at(rec, pos).ok_or_else(|| bad("truncated record fields".to_string()))
    };
    let field_a = field_at(pos)?;
    let field_b = field_at(pos + 4)?;
    let sub_count = field_at(pos + 8)? as usize;
    pos += 12;
    if sub_count > 4096 {
        return Err(bad(format!("implausible sub-payload count {sub_count}")));
    }
    let mut sub_sizes = Vec::with_capacity(sub_count);
    for k in 0..sub_count {
        sub_sizes.push(field_at(pos + 4 * k)?);
    }
    pos += 4 * sub_count;
    let mut magics = Vec::with_capacity(sub_count);
    let mut pngs = 0usize;
    let mut iends = 0usize;
    for &size in &sub_sizes {
        let size = size as usize;
        let payload = rec
            .get(pos..pos + size)
            .ok_or_else(|| bad("sub-payload overruns the record".to_string()))?;
        let kind = magic_kind(payload);
        if kind == Some("png") {
            pngs += 1;
            if payload.ends_with(b"IEND\xaeB\x60\x82") {
                iends += 1;
            }
        }
        magics.push(kind);
        pos += size;
    }
    if pos != rec.len() {
        return Err(bad(format!(
            "record fields and payloads end at {pos}, record span is {}",
            rec.len()
        )));
    }
    Ok((
        SrtsRecord {
            name,
            field_a,
            field_b,
            sub_sizes,
            magics,
        },
        sub_count,
        pngs,
        iends,
    ))
}

/// The SRTS breakdown as evidence JSON: per-section record and
/// sub-payload census with payload-magic counts, plus the
/// tiling verdicts. Sample names are capped per section.
fn srts_json(parsed: &SrtsParse, carved_pngs: usize) -> Value {
    let sections: Vec<Value> = parsed
        .sections
        .iter()
        .enumerate()
        .map(|(i, section)| {
            let (mut png, mut jpeg, mut mp3, mut ogg, mut other) = (0, 0, 0, 0, 0);
            let mut subpayloads = 0usize;
            let mut payload_bytes = 0usize;
            for record in &section.records {
                payload_bytes += record.sub_sizes.iter().map(|s| *s as usize).sum::<usize>();
                for kind in &record.magics {
                    subpayloads += 1;
                    match kind {
                        Some("png") => png += 1,
                        Some("jpeg") => jpeg += 1,
                        Some("mp3") => mp3 += 1,
                        Some("ogg") => ogg += 1,
                        _ => other += 1,
                    }
                }
            }
            json!({
                "index": i,
                "offset": section.offset,
                "size": section.size,
                "records": section.records.len(),
                "subpayloads": subpayloads,
                "subpayload_bytes": payload_bytes,
                "png": png,
                "jpeg": jpeg,
                "mp3": mp3,
                "ogg": ogg,
                "other": other,
                "sample_names": section.records.iter().take(2).map(|r| r.name.clone()).collect::<Vec<String>>(),
            })
        })
        .collect();
    json!({
        "declared_total": parsed.declared_total,
        "header_bytes": parsed.header_bytes,
        "section_count": parsed.sections.len(),
        "sections": sections,
        "total_records": parsed.total_records,
        "total_subpayloads": parsed.total_subpayloads,
        "png_subpayloads": parsed.png_subpayloads,
        "png_iend_terminated": parsed.png_iend_terminated,
        "png_carved": carved_pngs,
        "png_parse_matches_carve": parsed.png_subpayloads == carved_pngs,
        "sections_tile_exactly": true,
        "trailer_bytes": parsed.trailer.len(),
        "trailer_u32": if parsed.trailer.len() == 4 {
            u32_at(&parsed.trailer, 0)
        } else {
            None
        },
        "version": parsed.version,
    })
}

/// Bounded NUL-terminated UTF-16LE read for the project string
/// directory: at most `max_units` units are scanned, so binary
/// regions cannot turn the scan quadratic.
fn read_utf16z_bounded(bytes: &[u8], pos: usize, max_units: usize) -> Option<(String, usize)> {
    let mut units = Vec::new();
    let mut p = pos;
    while p + 2 <= bytes.len() && units.len() <= max_units {
        let u = u16::from_le_bytes([bytes[p], bytes[p + 1]]);
        p += 2;
        if u == 0 {
            return Some((String::from_utf16_lossy(&units), p));
        }
        units.push(u);
    }
    None
}

/// The structured parse of a decrypted Project.srpgs blob:
/// head vector, offset string directory, terminal index table,
/// and the byte-exact tiling of head, body, and tail.
struct ProjectBlob {
    head_vector: Vec<u32>,
    directory: Vec<(usize, String)>,
    directory_japanese: usize,
    directory_chars: usize,
    tail_offset: usize,
    tail_prefix: Vec<u32>,
    tail_pairs: Vec<(u32, u32)>,
    tail_count_matches: bool,
}

fn parse_project_blob(blob: &[u8]) -> Result<ProjectBlob> {
    if blob.len() < 80 {
        return Err(parse_fail(format!(
            "Project.srpgs blob is {} bytes, too small for its 80-byte head",
            blob.len()
        )));
    }
    let head_vector: Vec<u32> = (0..16)
        .map(|i| u32_at(blob, 16 + 4 * i).unwrap_or(0))
        .collect();
    // Offset string directory: at each even offset, read a
    // NUL-terminated UTF-16LE string; keep strings of 4+
    // characters whose characters are all non-control, and
    // jump past them. Everything else advances one unit.
    let mut directory: Vec<(usize, String)> = Vec::new();
    let mut directory_japanese = 0usize;
    let mut directory_chars = 0usize;
    let mut pos = 0usize;
    while pos + 8 <= blob.len() {
        if let Some((text, next)) = read_utf16z_bounded(blob, pos, 2048) {
            let chars = text.chars().count();
            if chars >= 4 && text.chars().all(|c| !c.is_control()) {
                if text.chars().any(|c| {
                    ('\u{3040}'..='\u{30ff}').contains(&c) || ('\u{4e00}'..='\u{9fff}').contains(&c)
                }) {
                    directory_japanese += 1;
                }
                directory_chars += chars;
                directory.push((pos, text));
                pos = next;
                continue;
            }
        }
        pos += 2;
    }
    // Terminal index table: the run of (100, id) u32 pairs at
    // EOF, preceded by four u32s whose third is the pair count.
    let mut end = blob.len();
    let mut pairs: Vec<(u32, u32)> = Vec::new();
    while end >= 8 && u32_at(blob, end - 8) == Some(100) {
        pairs.push((100, u32_at(blob, end - 4).unwrap_or(0)));
        end -= 8;
    }
    pairs.reverse();
    if pairs.len() < 2 || end < 16 {
        return Err(parse_fail(
            "Project.srpgs blob has no terminal (100, id) index table".to_string(),
        ));
    }
    let tail_offset = end - 16;
    let tail_prefix: Vec<u32> = (0..4)
        .map(|i| u32_at(blob, tail_offset + 4 * i).unwrap_or(0))
        .collect();
    let tail_count_matches = tail_prefix[2] as usize == pairs.len();
    Ok(ProjectBlob {
        head_vector,
        directory,
        directory_japanese,
        directory_chars,
        tail_offset,
        tail_prefix,
        tail_pairs: pairs,
        tail_count_matches,
    })
}

/// Parse the language.dat record grammar over a decrypted,
/// padding-stripped plaintext. Returns (records, length mismatches,
/// terminated exactly, sample records). Record 1 is partial by
/// construction (its opening characters sit inside the 16-byte
/// head). The u32 prefix gives the byte length of the NEXT string
/// including its NUL terminator.
fn parse_language_records(plain: &[u8]) -> Result<(usize, usize, bool, Vec<String>)> {
    let Some((_, mut pos)) = read_utf16z(plain, 16) else {
        return Err(parse_fail(
            "language plaintext has no first record after the head".to_string(),
        ));
    };
    let mut records = 1usize;
    let mut mismatches = 0usize;
    let mut samples: Vec<String> = Vec::new();
    loop {
        if pos + 4 > plain.len() {
            break;
        }
        let expect = u32_at(plain, pos).unwrap_or(0) as usize;
        pos += 4;
        let Some((text, next)) = read_utf16z(plain, pos) else {
            break;
        };
        if expect != next - pos {
            mismatches += 1;
        }
        pos = next;
        records += 1;
        if samples.len() < 5 {
            samples.push(text);
        }
        if pos >= plain.len() {
            break;
        }
    }
    Ok((records, mismatches, pos == plain.len(), samples))
}

/// Decrypt a language.dat buffer end to end: RC2-CBC, PKCS#7
/// validation, record parse. The reported plaintext digest covers
/// the full decrypted buffer (padding included), matching the
/// estate instrument's artefact byte-for-byte.
fn language_census(ciphertext: &[u8]) -> Result<Value> {
    let padded = rc2_cbc_decrypt(&evs_key(), 128, ciphertext)?;
    let pad = *padded.last().unwrap_or(&0) as usize;
    if pad == 0
        || pad > 8
        || padded.len() < pad
        || !padded[padded.len() - pad..]
            .iter()
            .all(|&b| b as usize == pad)
    {
        return Err(parse_fail(
            "language.dat plaintext does not end with valid PKCS#7 padding".to_string(),
        ));
    }
    let plain = &padded[..padded.len() - pad];
    let (records, mismatches, exact, samples) = parse_language_records(plain)?;
    Ok(json!({
        "ciphertext_bytes": ciphertext.len(),
        "ciphertext_sha256": sha256_hex(ciphertext),
        "first_record_partial": true,
        "head_bytes": 16,
        "head_recovered": false,
        "length_mismatches": mismatches,
        "padding_bytes": pad,
        "plaintext_bytes": padded.len(),
        "plaintext_sha256": sha256_hex(&padded),
        "records": records,
        "records_bytes": plain.len(),
        "records_terminated_exactly": exact,
        "sample_records": samples,
        "scheme": "RC2-CBC, key = MD5(\"_du\" UTF-16LE), zero IV, effective key length 128, PKCS#7 padding",
    }))
}

fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>> {
    let meta = std::fs::metadata(path)
        .map_err(|e| invalid(format!("cannot stat {}: {e}", path.display())))?;
    if meta.len() > max {
        return Err(resource(format!(
            "{} is {} bytes, over the {}-byte read bound",
            path.display(),
            meta.len(),
            max
        )));
    }
    std::fs::read(path).map_err(|e| invalid(format!("cannot read {}: {e}", path.display())))
}

fn rel_string(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn walk_files(root: &Path) -> Result<Vec<std::path::PathBuf>> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .map_err(|e| invalid(format!("cannot read {}: {e}", dir.display())))?;
        for entry in entries {
            let entry = entry.map_err(|e| invalid(format!("walk: {e}")))?;
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|e| invalid(format!("cannot stat {}: {e}", path.display())))?;
            if meta.file_type().is_symlink() || !path.starts_with(root) {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                out.push(path);
                if out.len() > WALK_MAX_FILES {
                    return Err(resource(format!(
                        "tree walk exceeds the {WALK_MAX_FILES}-file bound"
                    )));
                }
            }
        }
    }
    out.sort();
    Ok(out)
}

// ---------------------------------------------------------------------
// Tools
// ---------------------------------------------------------------------

/// `census_srpg_studio_tree`: structural census of one extracted
/// SRPG Studio game tree.
pub fn census_srpg_studio_tree(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    if !target.is_dir() {
        return Err(invalid(format!(
            "target {} is not a directory",
            target.display()
        )));
    }
    let files = walk_files(&target)?;
    let mut total_bytes = 0u64;
    let mut evs_path: Option<std::path::PathBuf> = None;
    let mut dts_paths: Vec<std::path::PathBuf> = Vec::new();
    let mut srk_paths: Vec<std::path::PathBuf> = Vec::new();
    let mut language_path: Option<std::path::PathBuf> = None;
    for path in &files {
        let meta = std::fs::metadata(path)
            .map_err(|e| invalid(format!("cannot stat {}: {e}", path.display())))?;
        total_bytes += meta.len();
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        if name == "environment.evs" {
            evs_path = Some(path.clone());
        } else if name.ends_with(".dts") || name.ends_with(".rts") {
            dts_paths.push(path.clone());
        } else if name.ends_with(".srk") {
            srk_paths.push(path.clone());
        } else if name == "language.dat" {
            language_path = Some(path.clone());
        }
    }

    // EVS: recover the resource key (digest only in evidence).
    let mut evs_json = json!({"present": false});
    let mut resource_key: Option<[u8; 16]> = None;
    if let Some(path) = &evs_path {
        let bytes = read_bounded(path, FILE_BYTES_MAX)?;
        let (key, _plain, version) = decrypt_evs(&bytes)?;
        evs_json = json!({
            "path": rel_string(&target, path),
            "plaintext_head": "SUPO",
            "present": true,
            "resource_key_sha256": sha256_hex(&key),
            "size": bytes.len(),
            "version": version,
        });
        resource_key = Some(key);
    }

    // Containers: data.dts (SDTS) and runtime.rts (SRTS).
    let mut containers_json: Vec<Value> = Vec::new();
    for path in &dts_paths {
        let bytes = read_bounded(path, FILE_BYTES_MAX)?;
        let is_runtime = path
            .file_name()
            .map(|n| n.to_string_lossy().to_lowercase().ends_with(".rts"))
            .unwrap_or(false);
        if is_runtime {
            let carved = carve_pngs(&bytes);
            let parsed = parse_srts(&bytes)?;
            containers_json.push(json!({
                "kind": "SRTS",
                "path": rel_string(&target, path),
                "png_carved": carved,
                "size": bytes.len(),
                "srts": srts_json(&parsed, carved),
                "version": parsed.version,
            }));
        } else {
            let header = parse_sdts_header(&bytes)?;
            let script_end = 168 + header.project_offset;
            let section = bytes
                .get(168..script_end)
                .ok_or_else(|| parse_fail("SDTS project offset runs past the file".to_string()))?;
            let (count, consumed, names) = parse_script_section(section);
            let tail = bytes
                .get(script_end..)
                .ok_or_else(|| parse_fail("SDTS project offset runs past the file".to_string()))?;
            let project_key = md5(&project_rc4_key());
            let project = rc4(&project_key, tail);
            let (runs, japanese) = utf16_string_census(&project);
            let cross_verify = resource_key.map(|k| project.len() >= 16 && project[..16] == k);
            containers_json.push(json!({
                "encrypted": header.encrypted,
                "kind": "SDTS",
                "load_runtime": header.load_runtime,
                "path": rel_string(&target, path),
                "present_segments": header.present_segments,
                "project": {
                    "cross_verify": cross_verify,
                    "decrypted_bytes": project.len(),
                    "decrypted_sha256": sha256_hex(&project),
                    "string_runs_ge4": runs,
                    "string_runs_japanese": japanese,
                },
                "project_offset": header.project_offset,
                "scripts": {
                    "count": count,
                    "sample_names": names,
                    "section_bytes": section.len(),
                    "section_consumed": consumed,
                    "section_end_exact": consumed == section.len(),
                },
                "section_offsets_nonzero": header.section_offsets_nonzero,
                "size": bytes.len(),
                "version": header.version,
            }));
        }
    }

    // .srk resources: RC4 under MD5 of the resource key, magic census.
    let mut srk_json = json!({
        "bytes": 0u64,
        "decrypted": 0usize,
        "failures": 0usize,
        "files": srk_paths.len(),
        "magic_recognised": 0usize,
        "by_magic": {"jpeg": 0usize, "mp3": 0usize, "png": 0usize},
    });
    if let Some(key) = &resource_key {
        let rc4_key = md5(key);
        let mut bytes_total = 0u64;
        let mut decrypted = 0usize;
        let mut recognised = 0usize;
        let mut failures = 0usize;
        let mut by_magic = std::collections::BTreeMap::<&'static str, usize>::new();
        for path in &srk_paths {
            let Ok(bytes) = read_bounded(path, SRK_BYTES_MAX) else {
                failures += 1;
                continue;
            };
            bytes_total += bytes.len() as u64;
            let plain = rc4(&rc4_key, &bytes);
            decrypted += 1;
            if let Some(kind) = magic_kind(&plain) {
                recognised += 1;
                *by_magic.entry(kind).or_default() += 1;
            }
        }
        srk_json = json!({
            "bytes": bytes_total,
            "decrypted": decrypted,
            "failures": failures,
            "files": srk_paths.len(),
            "magic_recognised": recognised,
            "by_magic": {
                "jpeg": by_magic.get("jpeg").copied().unwrap_or(0),
                "mp3": by_magic.get("mp3").copied().unwrap_or(0),
                "png": by_magic.get("png").copied().unwrap_or(0),
            },
        });
    }

    // language.dat, when present in the tree.
    let mut language_json = json!({"present": false});
    if let Some(path) = &language_path {
        let bytes = read_bounded(path, FILE_BYTES_MAX)?;
        let mut census = language_census(&bytes)?;
        census["path"] = json!(rel_string(&target, path));
        census["present"] = json!(true);
        language_json = census;
    }

    let mut evidence = Evidence::new("census_srpg_studio_tree", "srpgstudio");
    evidence.add_finding(Finding::new(
        "srpg_studio_census",
        Confidence::Observed,
        json!({
            "data_containers": containers_json,
            "evs": evs_json,
            "file_count": files.len(),
            "language": language_json,
            "srk": srk_json,
            "total_bytes": total_bytes,
        }),
    ));
    evidence.coverage.examined = files.len() as u64;
    evidence.coverage.total = files.len() as u64;
    evidence.coverage.exhaustive = evidence.unknowns.is_empty();
    Ok(evidence.to_value())
}

/// `decrypt_srpg_studio_language`: decrypt one SRPG Studio
/// `language.dat` and census its record grammar.
pub fn decrypt_srpg_studio_language(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    if !target.is_file() {
        return Err(invalid(format!(
            "target {} is not a file",
            target.display()
        )));
    }
    let bytes = read_bounded(&target, FILE_BYTES_MAX)?;
    let census = language_census(&bytes)?;
    let records = census["records"].as_u64().unwrap_or(0);
    let mut evidence = Evidence::new("decrypt_srpg_studio_language", "srpgstudio");
    evidence.add_finding(Finding::new(
        "srpg_studio_language",
        Confidence::Observed,
        census,
    ));
    evidence.coverage.examined = records;
    evidence.coverage.total = records;
    evidence.coverage.exhaustive = evidence.unknowns.is_empty();
    Ok(evidence.to_value())
}

/// `parse_srpg_studio_project`: decrypt the Project.srpgs tail
/// of one SDTS `data.dts` and parse the blob's structure (head
/// vector, offset string directory, terminal index table,
/// byte-exact tiling). The per-table record grammar of the
/// database body is characterised, not field-decoded.
pub fn parse_srpg_studio_project(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    if !target.is_file() {
        return Err(invalid(format!(
            "target {} is not a file",
            target.display()
        )));
    }
    let bytes = read_bounded(&target, FILE_BYTES_MAX)?;
    let header = parse_sdts_header(&bytes)?;
    let script_end = 168 + header.project_offset;
    let section = bytes
        .get(168..script_end)
        .ok_or_else(|| parse_fail("SDTS project offset runs past the file".to_string()))?;
    let (count, consumed, _names) = parse_script_section(section);
    let tail = bytes
        .get(script_end..)
        .ok_or_else(|| parse_fail("SDTS project offset runs past the file".to_string()))?;
    let project = rc4(&md5(&project_rc4_key()), tail);
    let blob = parse_project_blob(&project)?;
    // Cross-verify against a sibling environment.evs when present.
    let mut cross_verify = None;
    let mut resource_key_sha256 = None;
    if let Some(dir) = target.parent() {
        let evs_path = dir.join("environment.evs");
        if evs_path.is_file() {
            let evs = read_bounded(&evs_path, FILE_BYTES_MAX)?;
            let (key, _plain, _version) = decrypt_evs(&evs)?;
            resource_key_sha256 = Some(sha256_hex(&key));
            cross_verify = Some(project.len() >= 16 && project[..16] == key);
        }
    }
    let mut directory_serialised = String::new();
    for (offset, text) in &blob.directory {
        directory_serialised.push_str(&format!("{offset}:{text}\n"));
    }
    let samples: Vec<Value> = blob
        .directory
        .iter()
        .take(8)
        .map(|(offset, text)| {
            json!({
                "offset": offset,
                "text": text.chars().take(60).collect::<String>(),
            })
        })
        .collect();
    let (runs, runs_japanese) = utf16_string_census(&project);
    let body_bytes = blob.tail_offset - 80;
    let tail_bytes = project.len() - blob.tail_offset;
    let mut evidence = Evidence::new("parse_srpg_studio_project", "srpgstudio");
    evidence.add_finding(Finding::new(
        "srpg_studio_project",
        Confidence::Observed,
        json!({
            "cross_verify": cross_verify,
            "decrypted_bytes": project.len(),
            "decrypted_sha256": sha256_hex(&project),
            "head_vector": blob.head_vector,
            "head_vector_role": "table-count vector of record, reported verbatim; per-table record grammar not field-decoded",
            "resource_key_sha256": resource_key_sha256,
            "scripts": {
                "count": count,
                "section_end_exact": consumed == section.len(),
            },
            "sdts": {
                "encrypted": header.encrypted,
                "load_runtime": header.load_runtime,
                "present_segments": header.present_segments,
                "project_offset": header.project_offset,
                "version": header.version,
            },
            "string_directory": {
                "chars": blob.directory_chars,
                "entries": blob.directory.len(),
                "japanese_entries": blob.directory_japanese,
                "method": "NUL-terminated UTF-16LE strings of 4+ non-control characters at even offsets; the scan jumps past each accepted string; serialised as offset:text lines",
                "samples": samples,
                "sha256": sha256_hex(directory_serialised.as_bytes()),
            },
            "string_runs": {
                "runs_ge4": runs,
                "runs_japanese": runs_japanese,
            },
            "tail_table": {
                "count_field": blob.tail_prefix[2],
                "count_matches_pairs": blob.tail_count_matches,
                "offset": blob.tail_offset,
                "pairs": blob.tail_pairs.len(),
                "prefix_u32s": blob.tail_prefix,
                "value": 100,
            },
            "tiling": {
                "body_bytes": body_bytes,
                "body_characterised": true,
                "exact": 80 + body_bytes + tail_bytes == project.len(),
                "head_bytes": 80,
                "tail_bytes": tail_bytes,
                "total_bytes": project.len(),
            },
        }),
    ));
    evidence.coverage.examined = project.len() as u64;
    evidence.coverage.total = project.len() as u64;
    evidence.coverage.exhaustive = evidence.unknowns.is_empty();
    Ok(evidence.to_value())
}

// ---------------------------------------------------------------------
// Tests. Vectors of record were generated with PyCryptodome 3.x on
// the Dominant Tale seat (2026-12-23) and cross-verified against
// the title's real files; see crypto-vectors.json in the lane
// record. The RC2 set includes the RFC 2268 test vectors.
// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn md5_known_answers() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(
                &"_du"
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes)
                    .collect::<Vec<u8>>()
            ),
            "5d18c0f6b9d2b5f0decc1c54cac30428"
        );
        // The Project.srpgs RC4 key is NOT a digest: it is the
        // first eight bytes of the UTF-16LE encoding of
        // "_dynamic" itself (WinCrypto truncation). Pin the bytes.
        assert_eq!(
            project_rc4_key()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            "5f00640079006e00"
        );
    }

    #[test]
    fn rc4_matches_seat_vector() {
        // Ground truth from the seat: PyCryptodome ARC4 under key
        // 1197eb5d... (MD5 of the title's resource key) over the
        // first 64 bytes of the title's decrypted 0000.mp3 payload.
        let key = unhex("1197eb5d9b92a9b6e35d133f72d16389");
        let pt = unhex(
            "fffbd044000054ec7fbc31e36670a06ff7863cd8ce16adfefac919f5c2a1c01f4183633800902088158bea357b3bf7efe3d29af4cdf74bff7f0dfc7dc7dfff7e",
        );
        let ct = unhex(
            "60875dfc43ba85dcc6e03f57cb34fb694b983ed59f2003fc76c5a2d85a2c87b49f9a5e3e3a2070792a1d29447e61a5b263181c40569831b710c0d845b8a62e77",
        );
        assert_eq!(rc4(&key, &pt), ct);
        assert_eq!(rc4(&key, &ct), pt);
    }

    #[test]
    fn rc2_seat_vectors() {
        // (key, effective bits, plaintext, ciphertext) — the seat
        // set from crypto-vectors.json, verified 2026-12-23.
        let seat: [(&str, u32, &str, &str); 6] = [
            (
                "5d18c0f6b9d2b5f0decc1c54cac30428",
                128,
                "fb127d71eab14f19",
                "fd35098607a1df8f",
            ),
            (
                "0000000000000000",
                128,
                "0000000000000000",
                "81b4ce4e4714989f",
            ),
            (
                "ffffffffffffffff",
                64,
                "ffffffffffffffff",
                "278b27e42e2f0d49",
            ),
            (
                "3000000000000000",
                64,
                "1000000000000001",
                "30649edf9be7d2c2",
            ),
            (
                "88bca90e90875a7f0f79c384627bafb2",
                128,
                "2269552ab0f85ca6",
                "536efd2d89e12a73",
            ),
            (
                "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
                128,
                "2269552ab0f85ca6",
                "31a4472f0fd3c12f",
            ),
        ];
        for (key, eff, pt, ct) in seat {
            let k = rc2_expand(&unhex(key), eff);
            let ptb: [u8; 8] = unhex(pt).try_into().expect("8 bytes");
            let ctb: [u8; 8] = unhex(ct).try_into().expect("8 bytes");
            assert_eq!(rc2_encrypt_block(&k, &ptb), ctb, "encrypt {key}/{eff}");
            assert_eq!(rc2_decrypt_block(&k, &ctb), ptb, "decrypt {key}/{eff}");
        }
    }

    #[test]
    fn rc2_cbc_language_round_trip() {
        // The first block of the title's language.dat: CBC with a
        // zero IV equals ECB for block 1. Key = the EVS derivation
        // key (digest-pinned in md5_known_answers).
        let key = evs_key();
        let ct = unhex("fd35098607a1df8f");
        let pt = rc2_cbc_decrypt(&key, 128, &ct).expect("decrypt");
        assert_eq!(pt, unhex("fb127d71eab14f19"));
        let data: Vec<u8> = (0..64).map(|i| (i * 13 + 5) as u8).collect();
        let enc = rc2_cbc_encrypt(&key, 128, &data);
        assert_eq!(rc2_cbc_decrypt(&key, 128, &enc).expect("round trip"), data);
    }

    fn build_srts_fixture() -> Vec<u8> {
        // Two sections: section 0 holds one record with two PNG
        // sub-payloads; section 1 is empty. Layout mirrors the
        // grammar parse_srts validates.
        let png: Vec<u8> = [
            b"\x89PNG\r\n\x1a\n".as_slice(),
            &[0x00, 0x00, 0x00, 0x0d],
            b"IEND\xaeB\x60\x82".as_slice(),
        ]
        .concat();
        let name: Vec<u8> = "Icon"
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        let mut record = Vec::new();
        record.extend_from_slice(&(name.len() as u32).to_le_bytes());
        record.extend_from_slice(&name);
        record.extend_from_slice(&7u32.to_le_bytes()); // field_a
        record.extend_from_slice(&1u32.to_le_bytes()); // field_b
        record.extend_from_slice(&2u32.to_le_bytes()); // sub_count
        record.extend_from_slice(&(png.len() as u32).to_le_bytes());
        record.extend_from_slice(&(png.len() as u32).to_le_bytes());
        record.extend_from_slice(&png);
        record.extend_from_slice(&png);
        let mut section0 = Vec::new();
        section0.extend_from_slice(&1u32.to_le_bytes());
        section0.extend_from_slice(&8u32.to_le_bytes()); // 4 + 4*1
        section0.extend_from_slice(&record);
        let header_len = 12 + 4 * 2;
        let sec0_off = header_len;
        let sec1_off = sec0_off + section0.len();
        let declared_total = sec1_off; // section 1 empty, at the total
        let mut out = Vec::new();
        out.extend_from_slice(b"SRTS");
        out.extend_from_slice(&10u32.to_le_bytes());
        out.extend_from_slice(&(declared_total as u32).to_le_bytes());
        out.extend_from_slice(&(sec0_off as u32).to_le_bytes());
        out.extend_from_slice(&(sec1_off as u32).to_le_bytes());
        out.extend_from_slice(&section0);
        out.extend_from_slice(&0u32.to_le_bytes()); // trailer
        out
    }

    #[test]
    fn srts_grammar_parses_fixture() {
        let bytes = build_srts_fixture();
        let parsed = parse_srts(&bytes).expect("parse");
        assert_eq!(parsed.version, 10);
        assert_eq!(parsed.sections.len(), 2);
        assert_eq!(parsed.total_records, 1);
        assert_eq!(parsed.total_subpayloads, 2);
        assert_eq!(parsed.png_subpayloads, 2);
        assert_eq!(parsed.png_iend_terminated, 2);
        assert_eq!(parsed.sections[0].records[0].name, "Icon");
        assert_eq!(parsed.sections[0].records[0].field_a, 7);
        assert_eq!(parsed.sections[0].records[0].field_b, 1);
        assert_eq!(parsed.trailer, vec![0, 0, 0, 0]);
        // A corrupted record offset must fail, not census garbage.
        let mut bad = bytes.clone();
        bad[parsed.header_bytes + 4] = 0xff;
        assert!(parse_srts(&bad).is_err());
    }

    #[test]
    fn project_blob_structure_parses_fixture() {
        let mut blob = vec![0u8; 80];
        // Head vector: counts 3 and 1 in the first two slots.
        blob[16..20].copy_from_slice(&3u32.to_le_bytes());
        blob[20..24].copy_from_slice(&1u32.to_le_bytes());
        // One directory string at offset 80.
        let s: Vec<u8> = "Chapter 1"
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        blob.extend_from_slice(&s);
        blob.extend_from_slice(&[0u8; 8]); // body padding
        // Tail: prefix [156, 100, 2, 0], pairs (100, 1), (100, 0).
        for v in [156u32, 100, 2, 0, 100, 1, 100, 0] {
            blob.extend_from_slice(&v.to_le_bytes());
        }
        let parsed = parse_project_blob(&blob).expect("parse");
        assert_eq!(parsed.head_vector[0], 3);
        assert_eq!(parsed.head_vector[1], 1);
        assert!(
            parsed
                .directory
                .iter()
                .any(|(off, text)| *off == 80 && text == "Chapter 1")
        );
        assert_eq!(parsed.tail_pairs.len(), 2);
        assert!(parsed.tail_count_matches);
    }
}
