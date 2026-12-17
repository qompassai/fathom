//! miHoYo `mhy1` block container reader (.blk) — the bundle
//! container of Zenless Zone Zero (Unity 2019.4 LTS,
//! miHoYo-custom build, game version 3.4.0).
//!
//! Layout (all integers little-endian unless noted):
//!
//! ```text
//! [0..4]   magic "mhy0" | "mhy1"
//! [4..8]   u32 header length H (142..=3762 across the held
//!          11,124-file census)
//! [8..8+H] header, obfuscated by the transform below
//! [8+H..]  payload: the bundles the index names, stored raw
//! ```
//!
//! The header transform (UnityPlayer.dll FUN_1800274f0, the
//! "mhynewec" cipher) runs over the first `min(0x80, H)` header
//! bytes:
//!
//! 1. A 3-round permutation + substitution transform over the
//!    16-byte block at offset 4. The result must equal the
//!    marker `6d68796e65776563 01000000 ffffffff` ("mhynewec"
//!    + version + padding); that match selects the EC chunk
//!    path (chunk size 0x1C, variant A). Any other chunk
//!    variant is underived and refused.
//! 2. The same block transform over the block at offset 0x14.
//! 3. An AES-128 step over the block at 0x14..0x24, keyed by
//!    the block at 0..16: standard AES-128 (standard S-box,
//!    standard rounds) evaluated in a transposed state layout
//!    with the key schedule computed in the same layout
//!    (FUN_180027d70/FUN_180027da0).
//! 4. The first four header bytes are XORed with the first
//!    four bytes of the AES output.
//! 5. An RC4 variant (FUN_180026890) over bytes
//!    0x34..min(0x80, H): the state starts from a fixed
//!    256-byte seed table, the KSA is keyed by the AES output
//!    bytes at 0x14..0x1C, and each keystream byte is added,
//!    subtracted, or XORed in, chosen per byte by the AES
//!    output bytes at 0x1C..0x24.
//!
//! The transformed header then parses (FUN_180029430) as: a
//! plain u32 sentinel at 0 (a failed read is tolerated only
//! when the value is 0xDADADAD9), a relative seek of 0x2C, and
//! a permuted u32 at 48 (byte order given by PERM7 below, in
//! a 7-byte window) — the index table length S. The remaining
//! header bytes [55..H] are an Oodle Kraken stream (stream
//! header 8C 06) that decompresses to exactly S bytes: the
//! index table.
//!
//! The index table parses with a permuting cursor (the two
//! permutations below, in 6- and 7-byte windows): a permuted
//! u32 entry count; per entry, 0x105 name bytes (NUL-padded
//! ASCII), one flag byte, a permuted u32 payload offset and a
//! permuted u32 payload size; then a permuted u32 block count
//! and that many (permuted u32, permuted u32) block records.
//! The parse must consume the table exactly.
//!
//! Entry offsets and sizes live in the bundles' uncompressed
//! space (entries tile it cumulatively). The block records
//! are (stored size, uncompressed size) pairs over the
//! payload: their stored sizes sum to the payload length and
//! their uncompressed sizes sum to the entries' total size;
//! full blocks carry 131,072 uncompressed bytes. Decoding
//! the payload blocks themselves is a separate rung.
//!
//! Measured end-to-end (2026-12-15) against the held install:
//! 33 of 33 sampled containers (8 staged + a 25-file random
//! sample of the 11,124-file Blocks tree) transform, decode,
//! and parse with ASCII bundle names and exact consumption.
//! The cipher tables in `mhy1_tables` were extracted
//! byte-exact from UnityPlayer.dll. One caution the record
//! carries: the disguised S-box table stored in that binary's
//! .data (at 0x181FC6060) deviates from the standard AES
//! S-box in rows 3–4 of the file image; the cipher of record
//! — proven by the 33/33 oracle — uses the standard S-box,
//! so the file image table is not used here.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::PAK_TARGET_BYTES_MAX;
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};

use crate::iostore::decode_oodle_block;
use crate::kraken::kraken_decompress;
type Result<T> = std::result::Result<T, FathomError>;

use crate::mhy1_tables::{
    MHY1_BIGTAB, MHY1_GF_POW, MHY1_KEY1, MHY1_KEY8, MHY1_PERM_R1, MHY1_PERM_R2, MHY1_PERM_R3,
    MHY1_RC4_SEED, MHY1_SBOX_T,
};

/// The marker the head block must transform to (FUN_1800274f0's
/// EC-path check).
const MARKER: [u8; 16] = [
    0x6d, 0x68, 0x79, 0x6e, 0x65, 0x77, 0x65, 0x63, 0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
];

/// Byte-gather permutation of the AES step's transposed state
/// layout (the transpose (0,4,8,12, 1,5,9,13, ...)); it is its
/// own inverse, and the step applies it on load and on store.
const PERM_P: [usize; 16] = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];

/// Index-table permutations: which window byte supplies each
/// value byte, least significant first.
const PERM6: [usize; 4] = [2, 4, 0, 5];
const PERM7: [usize; 4] = [1, 6, 3, 2];

/// AES round constants.
const RCON: [u8; 10] = [1, 2, 4, 8, 16, 32, 64, 128, 27, 54];

/// The standard AES S-box. The cipher of record uses the
/// standard table (see the module note on the file image's
/// disguised table).
const AES_SBOX: [u8; 256] = [
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b,
    0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26,
    0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
    0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed,
    0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f,
    0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec,
    0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14,
    0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
    0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f,
    0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
    0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f,
    0xb0, 0x54, 0xbb, 0x16,
];

/// The transform never runs past this many header bytes.
const TRANSFORM_SPAN_MAX: usize = 0x80;
/// Offset where the index stream starts in the transformed
/// header.
const INDEX_SEGMENT_OFFSET: usize = 55;
/// Largest header this rung derives (the held census maximum
/// is 3,762 bytes; the cap leaves generous headroom).
const HEADER_BYTES_MAX: usize = 65_536;
/// Largest index table this rung derives.
const TABLE_BYTES_MAX: u32 = 1 << 26;
/// Largest entry count this rung derives.
const ENTRY_COUNT_MAX: u32 = 1_000_000;

/// A structural contradiction inside the container.
fn integrity(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

/// GF(2^8) multiplication, Russian-peasant form (the binary's
/// own construction).
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        a = if a & 0x80 != 0 { (a << 1) ^ 0x1b } else { a << 1 };
        b >>= 1;
    }
    r
}

/// The 3-round permutation + substitution transform over the
/// 16-byte block at `off` (FUN_1800274f0's head-block phases).
fn block_transform(d: &mut [u8], off: usize) {
    for perm in [MHY1_PERM_R1, MHY1_PERM_R2, MHY1_PERM_R3] {
        let mut tmp = [0u8; 16];
        for (j, slot) in tmp.iter_mut().enumerate() {
            *slot = d[off + perm[j] as usize];
        }
        d[off..off + 16].copy_from_slice(&tmp);
        for i in 0..16 {
            let b = d[off + i];
            let idx = if b != 0 {
                let summed = (u16::from(MHY1_SBOX_T[MHY1_KEY8[i & 7] as usize])
                    + u16::from(MHY1_SBOX_T[b as usize]))
                    % 0xff;
                ((i & 3) << 8) | usize::from(MHY1_GF_POW[summed as usize])
            } else {
                (i & 3) << 8
            };
            d[off + i] = MHY1_KEY1[i & 7] ^ MHY1_BIGTAB[idx];
        }
    }
}

/// The key schedule of the AES step, computed in the
/// transposed layout (FUN_180028320): the four state columns
/// are the key's strided quarters, and each round XOR-folds
/// the SubBytes of the neighbouring column's tail.
fn expand_mhy(key: &[u8; 16]) -> [u8; 176] {
    let (mut a, mut b, mut c, mut d) = (
        [key[0], key[4], key[8], key[12]],
        [key[1], key[5], key[9], key[13]],
        [key[2], key[6], key[10], key[14]],
        [key[3], key[7], key[11], key[15]],
    );
    let mut out = [0u8; 176];
    out[0..4].copy_from_slice(&a);
    out[4..8].copy_from_slice(&b);
    out[8..12].copy_from_slice(&c);
    out[12..16].copy_from_slice(&d);
    for (round, rcon) in RCON.iter().enumerate() {
        let a0 = a[0] ^ AES_SBOX[b[3] as usize] ^ rcon;
        let b0 = b[0] ^ AES_SBOX[c[3] as usize];
        let c0 = c[0] ^ AES_SBOX[d[3] as usize];
        let d0 = d[0] ^ AES_SBOX[a[3] as usize];
        let (a1, b1, c1, d1) = (a[1] ^ a0, b[1] ^ b0, c[1] ^ c0, d[1] ^ d0);
        let (a2, b2, c2, d2) = (a[2] ^ a1, b[2] ^ b1, c[2] ^ c1, d[2] ^ d1);
        let (a3, b3, c3, d3) = (a[3] ^ a2, b[3] ^ b2, c[3] ^ c2, d[3] ^ d2);
        a = [a0, a1, a2, a3];
        b = [b0, b1, b2, b3];
        c = [c0, c1, c2, c3];
        d = [d0, d1, d2, d3];
        let o = 16 * (round + 1);
        out[o..o + 4].copy_from_slice(&a);
        out[o + 4..o + 8].copy_from_slice(&b);
        out[o + 8..o + 12].copy_from_slice(&c);
        out[o + 12..o + 16].copy_from_slice(&d);
    }
    out
}

fn ark(s: &mut [u8; 16], rk: &[u8; 176], round: usize) {
    for i in 0..16 {
        s[i] ^= rk[16 * round + i];
    }
}

fn sub_bytes(s: &mut [u8; 16]) {
    for byte in s.iter_mut() {
        *byte = AES_SBOX[*byte as usize];
    }
}

fn shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    s[4] = t[5];
    s[5] = t[6];
    s[6] = t[7];
    s[7] = t[4];
    s[8] = t[10];
    s[9] = t[11];
    s[10] = t[8];
    s[11] = t[9];
    s[12] = t[15];
    s[13] = t[12];
    s[14] = t[13];
    s[15] = t[14];
}

fn mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let (a0, a1, a2, a3) = (s[c], s[c + 4], s[c + 8], s[c + 12]);
        s[c] = gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3;
        s[c + 4] = a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3;
        s[c + 8] = a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3);
        s[c + 12] = gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2);
    }
}

/// The AES step (FUN_180027da0): standard AES-128 in the
/// transposed layout — gather by PERM_P, eleven round-key
/// XORs with the standard round structure, scatter by PERM_P.
fn aes_step(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let rk = expand_mhy(key);
    let mut s = [0u8; 16];
    for (j, slot) in s.iter_mut().enumerate() {
        *slot = block[PERM_P[j]];
    }
    ark(&mut s, &rk, 0);
    for round in 1..10 {
        sub_bytes(&mut s);
        shift_rows(&mut s);
        mix_columns(&mut s);
        ark(&mut s, &rk, round);
    }
    sub_bytes(&mut s);
    shift_rows(&mut s);
    ark(&mut s, &rk, 10);
    let mut out = [0u8; 16];
    for (j, slot) in out.iter_mut().enumerate() {
        *slot = s[PERM_P[j]];
    }
    out
}

/// The RC4 variant (FUN_180026890) over `d[start..start+length]`,
/// keyed by the bytes at `key3_off` (KSA) and `key4_off`
/// (per-byte operation select).
fn rc4_variant(d: &mut [u8], start: usize, length: usize, key3_off: usize, key4_off: usize) {
    let mut s = MHY1_RC4_SEED;
    let mut j = 0usize;
    let mut b = 0x29u8;
    for i in 0..256 {
        j = (j + usize::from(b) + usize::from(d[key3_off + (i & 7)])) & 0xff;
        s[i] = s[j];
        s[j] = b;
        if i == 0xff {
            break;
        }
        b = s[i + 1];
    }
    let (mut i, mut jj) = (0usize, 0usize);
    for n in 0..length {
        i = (i + 1) & 0xff;
        let bb = s[i];
        jj = (jj + usize::from(bb)) & 0xff;
        s[i] = s[jj];
        s[jj] = bb;
        let k = s[(usize::from(s[i]) + usize::from(bb)) & 0xff];
        let op = d[key4_off + ((n + 1) & 7)] % 3;
        let p = start + n;
        match op {
            2 => d[p] = d[p].wrapping_add(k),
            1 => d[p] = d[p].wrapping_sub(k),
            _ => d[p] ^= k,
        }
    }
}

/// Read a permuted u32: value byte `i` (least significant
/// first) comes from window byte `idxs[i]`.
fn read_perm(window: &[u8], idxs: &[usize; 4]) -> u32 {
    let mut v = 0u32;
    for (i, ix) in idxs.iter().enumerate() {
        v |= u32::from(window[*ix]) << (8 * i);
    }
    v
}

/// The decoded header: where the index stream sits and how
/// long its decompressed table is.
pub(crate) struct IndexSegment {
    /// Header length H (the payload starts at file offset
    /// 8 + H).
    pub header_len: usize,
    /// Decompressed index table length S.
    pub table_len: u32,
    /// The Oodle Kraken stream (transformed header bytes
    /// [55..H]).
    pub segment: Vec<u8>,
}

/// Run the header transform over `head` (the file's first
/// 8 + H bytes) and split out the index segment.
pub(crate) fn decode_index_segment(head: &[u8]) -> Result<IndexSegment> {
    if head.len() < 8 {
        return Err(integrity("mhy1 target is shorter than its 8-byte prefix".to_string()));
    }
    if &head[0..4] != b"mhy0" && &head[0..4] != b"mhy1" {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            "mhy1 tools expect a .blk target (mhy0/mhy1 magic)",
        ));
    }
    let header_len = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize;
    if header_len < INDEX_SEGMENT_OFFSET || header_len > HEADER_BYTES_MAX {
        return Err(integrity(format!(
            "mhy1 header length {header_len} is outside the derived range"
        )));
    }
    if head.len() < 8 + header_len {
        return Err(integrity(
            "mhy1 target is shorter than its declared header".to_string(),
        ));
    }
    let mut d = head[8..8 + header_len].to_vec();
    block_transform(&mut d, 4);
    if d[4..20] != MARKER {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            "mhy1 header does not carry the EC chunk marker (\"mhynewec\"); \
             other chunk variants are not derived",
        ));
    }
    block_transform(&mut d, 0x14);
    let mut key = [0u8; 16];
    key.copy_from_slice(&d[0..16]);
    let mut block = [0u8; 16];
    block.copy_from_slice(&d[0x14..0x24]);
    let encrypted = aes_step(&key, &block);
    d[0x14..0x24].copy_from_slice(&encrypted);
    for k in 0..4 {
        d[k] ^= d[0x14 + k];
    }
    let span = TRANSFORM_SPAN_MAX.min(header_len);
    if span > 0x34 {
        rc4_variant(&mut d, 0x34, span - 0x34, 0x14, 0x1c);
    }
    // The sentinel u32 at 0 is read but not gated on (the
    // binary tolerates any value here); the table length is
    // the permuted u32 at offset 48, after the relative seek.
    let table_len = read_perm(&d[48..55], &PERM7);
    if table_len == 0 || table_len > TABLE_BYTES_MAX {
        return Err(integrity(format!(
            "mhy1 index table length {table_len} is outside the derived range"
        )));
    }
    Ok(IndexSegment {
        header_len,
        table_len,
        segment: d[INDEX_SEGMENT_OFFSET..header_len].to_vec(),
    })
}

/// One index entry: a bundle stored in the payload.
/// `offset` and `size` address the bundle's uncompressed
/// space.
pub(crate) struct IndexEntry {
    pub name: String,
    pub flag: u8,
    pub offset: u32,
    pub size: u32,
}

/// The parsed index table.
pub(crate) struct IndexTable {
    pub entries: Vec<IndexEntry>,
    /// The trailing block records: (stored size,
    /// uncompressed size) over the payload.
    pub blocks: Vec<(u32, u32)>,
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.pos + n > self.bytes.len() {
            return Err(integrity("mhy1 index table ends mid-record".to_string()));
        }
        let out = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    fn perm6(&mut self) -> Result<u32> {
        Ok(read_perm(self.take(6)?, &PERM6))
    }

    fn perm7(&mut self) -> Result<u32> {
        Ok(read_perm(self.take(7)?, &PERM7))
    }
}

/// Parse the decompressed index table. The parse must
/// consume the table exactly.
pub(crate) fn parse_index_table(table: &[u8]) -> Result<IndexTable> {
    let mut cur = Cursor { bytes: table, pos: 0 };
    let count = cur.perm6()?;
    if count > ENTRY_COUNT_MAX {
        return Err(integrity(format!(
            "mhy1 index entry count {count} is outside the derived range"
        )));
    }
    let mut entries = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let raw_name = cur.take(0x105)?;
        let flag = cur.take(1)?[0];
        let offset = cur.perm6()?;
        let size = cur.perm7()?;
        let end = raw_name.iter().position(|&b| b == 0).unwrap_or(raw_name.len());
        let name = String::from_utf8(raw_name[..end].to_vec()).map_err(|_| {
            integrity("mhy1 index entry name is not valid UTF-8".to_string())
        })?;
        entries.push(IndexEntry { name, flag, offset, size });
    }
    let block_count = cur.perm6()?;
    if block_count > ENTRY_COUNT_MAX {
        return Err(integrity(format!(
            "mhy1 index block count {block_count} is outside the derived range"
        )));
    }
    let mut blocks = Vec::with_capacity(block_count as usize);
    for _ in 0..block_count {
        let first = cur.perm6()?;
        let second = cur.perm7()?;
        blocks.push((first, second));
    }
    if cur.pos != table.len() {
        return Err(integrity(format!(
            "mhy1 index table does not close: {} of {} bytes consumed",
            cur.pos,
            table.len()
        )));
    }
    Ok(IndexTable { entries, blocks })
}

fn load_subject(
    config: &Config,
    args: &Value,
) -> Result<(PathBuf, fathom_core::evidence::Subject)> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    if path.extension().and_then(|ext| ext.to_str()) != Some("blk") {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            "mhy1 tools expect a .blk target",
        ));
    }
    let subject = subject_for_file_with_bound(&path, PAK_TARGET_BYTES_MAX)?;
    Ok((path, subject))
}

/// Read the file's first 8 + H bytes (the header region).
fn read_head(path: &Path) -> Result<Vec<u8>> {
    let mut file = std::fs::File::open(path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot open blk: {error}"),
        )
    })?;
    let mut prefix = [0u8; 8];
    file.read_exact(&mut prefix).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot read blk prefix: {error}"),
        )
    })?;
    if &prefix[0..4] != b"mhy0" && &prefix[0..4] != b"mhy1" {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            "mhy1 tools expect a .blk target (mhy0/mhy1 magic)",
        ));
    }
    let header_len = u32::from_le_bytes([prefix[4], prefix[5], prefix[6], prefix[7]]) as usize;
    if header_len < INDEX_SEGMENT_OFFSET || header_len > HEADER_BYTES_MAX {
        return Err(integrity(format!(
            "mhy1 header length {header_len} is outside the derived range"
        )));
    }
    let mut head = Vec::with_capacity(8 + header_len);
    head.extend_from_slice(&prefix);
    let mut rest = vec![0u8; header_len];
    file.read_exact(&mut rest).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot read blk header: {error}"),
        )
    })?;
    head.extend_from_slice(&rest);
    Ok(head)
}

/// One sub-container whose index was read during the
/// whole-file payload walk, with its placement in the file.
struct WalkedSubContainer {
    file_offset: u64,
    header_len: u64,
    /// NUL padding skipped immediately before this
    /// sub-container (zero for the first).
    separator_bytes: u64,
    index: IndexTable,
    /// Sum of the block stored sizes this sub-container's
    /// index declares.
    stored_total: u64,
    /// The payload span the file gives this sub-container:
    /// from its payload start to the next sub-container's
    /// first byte, or to the end of the accounted file
    /// (trailing separators excluded). Equals
    /// `stored_total` exactly when this sub-container's
    /// declared blocks tile its span.
    payload_span: u64,
    blocks_match_payload: bool,
}

/// The whole-file payload accounting for one .blk file:
/// every sub-container's declared blocks checked against
/// the payload bytes the file actually carries.
struct PayloadWalk {
    sub_containers: Vec<WalkedSubContainer>,
    /// `Some(true)`: the sub-container headers, the NUL
    /// separators, and the declared blocks tile the file
    /// exactly. `Some(false)`: the accounting closes and
    /// disagrees — unaccounted residue, or declared blocks
    /// overrunning the file. `None`: a later
    /// sub-container's index could not be read, so its
    /// declared blocks are unknown — a refusal, not a
    /// verdict.
    blocks_match_payload: Option<bool>,
    /// Why the verdict is false or refused; `None` when
    /// the verdict is true.
    accounting_note: Option<String>,
    /// File bytes that are not sub-container headers or
    /// NUL separators: declared payload plus any
    /// unaccounted residue.
    payload_bytes: u64,
    /// Sum of the block stored sizes every read index
    /// declares.
    stored_block_bytes: u64,
}

/// Walk a whole .blk file's sub-containers, reading each
/// one's index through `read_index` (the head slice and
/// the sub-container's ordinal go in; the parsed index
/// comes out). The first sub-container's read error
/// propagates — a file whose first index cannot be read
/// is refused whole, as before. A later sub-container's
/// read error stops the walk with a refusal verdict:
/// what was already accounted stands, and the note names
/// the sub-container whose declared blocks are unknown.
fn walk_payload<F>(bytes: &[u8], mut read_index: F) -> Result<PayloadWalk>
where
    F: FnMut(&[u8], usize) -> Result<IndexTable>,
{
    /// Per-sub-container facts gathered during the walk;
    /// spans and per-sub-container verdicts are derived
    /// afterwards, once each sub-container's successor (or
    /// the walk's stopping point) is known.
    struct RawSub {
        file_offset: usize,
        header_len: usize,
        separator_bytes: u64,
        index: IndexTable,
        stored_total: u64,
        payload_start: usize,
    }
    let len = bytes.len();
    let mut raw: Vec<RawSub> = Vec::new();
    let mut headers_total = 0u64;
    let mut separators_total = 0u64;
    let mut offset = 0usize;
    // The offset up to which payload space is attributed
    // to the last read sub-container.
    let mut accounted_end = len;
    let mut verdict: Option<bool> = Some(true);
    let mut note: Option<String> = None;

    loop {
        let sep_start = offset;
        while offset < len && bytes[offset] == 0 {
            offset += 1;
        }
        let separator = (offset - sep_start) as u64;
        if offset >= len {
            // Clean end: only separators remain.
            separators_total += separator;
            accounted_end = sep_start;
            break;
        }
        let sub_index = raw.len();
        let remaining = len - offset;
        let magic_ok = remaining >= 4
            && (&bytes[offset..offset + 4] == b"mhy0" || &bytes[offset..offset + 4] == b"mhy1");
        if !magic_ok {
            if raw.is_empty() {
                return Err(FathomError::new(
                    ErrorCode::UnsupportedTarget,
                    "mhy1 tools expect a .blk target (mhy0/mhy1 magic)",
                ));
            }
            // Bytes no index accounts for, where a
            // sub-container would have to start.
            separators_total += separator;
            verdict = Some(false);
            note = Some(format!(
                "{remaining} unaccounted byte(s) at file offset {offset}: \
                 no sub-container starts there"
            ));
            accounted_end = offset;
            break;
        }
        if remaining < 8 {
            // A sub-container prefix cut off inside its
            // first 8 bytes: its index is unknowable.
            separators_total += separator;
            verdict = None;
            note = Some(format!(
                "sub-container {sub_index} at file offset {offset} is truncated \
                 inside its 8-byte prefix; its declared blocks are unknown, \
                 so no whole-file payload verdict is given"
            ));
            accounted_end = offset;
            break;
        }
        let header_len = u32::from_le_bytes([
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ]) as usize;
        let head_present = header_len >= INDEX_SEGMENT_OFFSET
            && header_len <= HEADER_BYTES_MAX
            && offset + 8 + header_len <= len;
        let head_end = (offset + 8 + header_len).min(len);
        let index = match read_index(&bytes[offset..head_end], sub_index) {
            Ok(index) => index,
            Err(error) => {
                if sub_index == 0 {
                    return Err(error);
                }
                if head_present {
                    headers_total += (8 + header_len) as u64;
                }
                separators_total += separator;
                verdict = None;
                note = Some(format!(
                    "sub-container {sub_index} at file offset {offset}: its index \
                     could not be read ({}); its declared blocks are unknown, \
                     so no whole-file payload verdict is given",
                    error.message
                ));
                accounted_end = offset;
                break;
            }
        };
        separators_total += separator;
        headers_total += (8 + header_len) as u64;
        let stored_total: u64 = index.blocks.iter().map(|(a, _)| u64::from(*a)).sum();
        let payload_start = offset + 8 + header_len;
        raw.push(RawSub {
            file_offset: offset,
            header_len,
            separator_bytes: separator,
            index,
            stored_total,
            payload_start,
        });
        if payload_start + stored_total as usize > len {
            verdict = Some(false);
            note = Some(format!(
                "sub-container {sub_index} declares {stored_total} payload bytes \
                 at file offset {payload_start}, overrunning the {len}-byte file"
            ));
            accounted_end = len;
            break;
        }
        offset = payload_start + stored_total as usize;
    }

    let stored_block_bytes: u64 = raw.iter().map(|sub| sub.stored_total).sum();
    let payload_bytes = (len as u64).saturating_sub(headers_total + separators_total);
    if verdict == Some(true) && payload_bytes != stored_block_bytes {
        // The walk reached a clean end; the totals check
        // is the verdict.
        verdict = Some(false);
        note = Some(format!(
            "the sub-container indexes declare {stored_block_bytes} payload bytes \
             but the file carries {payload_bytes} payload bytes outside its \
             headers and separators"
        ));
    }
    let spans: Vec<u64> = raw
        .iter()
        .enumerate()
        .map(|(i, sub)| {
            let end = if i + 1 < raw.len() {
                raw[i + 1].file_offset - raw[i + 1].separator_bytes as usize
            } else {
                accounted_end
            };
            (end - sub.payload_start) as u64
        })
        .collect();
    let sub_containers: Vec<WalkedSubContainer> = raw
        .into_iter()
        .enumerate()
        .map(|(i, sub)| WalkedSubContainer {
            file_offset: sub.file_offset as u64,
            header_len: sub.header_len as u64,
            separator_bytes: sub.separator_bytes,
            stored_total: sub.stored_total,
            payload_span: spans[i],
            blocks_match_payload: spans[i] == sub.stored_total,
            index: sub.index,
        })
        .collect();
    Ok(PayloadWalk {
        sub_containers,
        blocks_match_payload: verdict,
        accounting_note: note,
        payload_bytes,
        stored_block_bytes,
    })
}

/// Census one miHoYo mhy1 block container (.blk): the
/// header facts, and — when an Oodle decoder is
/// configured — the full bundle index of every
/// sub-container in the file: every entry's name, flag,
/// payload offset and size, the trailing block records,
/// and the block/entry/payload arithmetic checks. A .blk
/// file is one or more sub-containers laid end to end
/// (optionally NUL-separated), each with its own header,
/// index, and payload; `blocks_match_payload` accounts
/// every sub-container's declared blocks against the
/// file's payload bytes, and refuses (null, with
/// `payload_accounting_note`) when a later
/// sub-container's index cannot be read.
pub fn inspect_mhy1_container(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let (path, subject) = load_subject(config, args)?;
    let sha256 = subject.sha256.clone();
    let head = read_head(&path)?;
    let segment = decode_index_segment(&head)?;

    let mut evidence = Evidence::new("inspect_mhy1_container", "unity_mhy1");
    evidence.subject = Some(subject);
    evidence.add_finding(Finding::new(
        "mhy1_container",
        Confidence::Observed,
        json!({
            "format": "mhy1",
            "header_bytes": segment.header_len,
            "index_segment_bytes": segment.segment.len(),
            "index_table_bytes": segment.table_len,
            "codec": "Oodle Kraken (stream header 8c 06, decoder type 6)",
        }),
    ));

    match config.ooz_decoder.as_deref() {
        Some(program) => {
            let bytes = std::fs::read(&path).map_err(|error| {
                FathomError::new(
                    ErrorCode::TargetUnavailable,
                    format!("cannot read blk: {error}"),
                )
            })?;
            let scratch_dir = config
                .state_dir
                .join(format!("mhy1-oodle-scratch-{}", std::process::id()));
            let walk = walk_payload(&bytes, |head, sub_index| {
                let segment = decode_index_segment(head)?;
                let table = decode_oodle_block(
                    program,
                    &segment.segment,
                    segment.table_len as usize,
                    &scratch_dir.join(format!("sub{sub_index}")),
                )?;
                parse_index_table(&table)
            })?;
            let mut all_blocks: Vec<Value> = Vec::new();
            let mut all_entries: Vec<Value> = Vec::new();
            let mut entries_tiled = true;
            let mut uncompressed_total = 0u64;
            let mut entries_total = 0u64;
            let mut block_count = 0usize;
            let mut entry_count = 0usize;
            let mut sub_json: Vec<Value> = Vec::new();
            for (i, sub) in walk.sub_containers.iter().enumerate() {
                let index = &sub.index;
                let sub_uncompressed: u64 = index.blocks.iter().map(|(_, b)| u64::from(*b)).sum();
                let sub_entries_total: u64 = index.entries.iter().map(|e| u64::from(e.size)).sum();
                let mut sorted: Vec<&IndexEntry> = index.entries.iter().collect();
                sorted.sort_by_key(|entry| entry.offset);
                let mut cursor = 0u64;
                let mut sub_tiled = true;
                for entry in &sorted {
                    if u64::from(entry.offset) != cursor {
                        sub_tiled = false;
                        break;
                    }
                    cursor += u64::from(entry.size);
                }
                entries_tiled &= sub_tiled;
                uncompressed_total += sub_uncompressed;
                entries_total += sub_entries_total;
                block_count += index.blocks.len();
                entry_count += index.entries.len();
                let entries_json: Vec<Value> = index
                    .entries
                    .iter()
                    .map(|entry| {
                        json!({
                            "flag": entry.flag,
                            "name": entry.name,
                            "offset": entry.offset,
                            "size": entry.size,
                            "sub_container": i,
                        })
                    })
                    .collect();
                all_blocks.extend(
                    index
                        .blocks
                        .iter()
                        .map(|(a, b)| json!([a, b]))
                        .collect::<Vec<_>>(),
                );
                all_entries.extend(entries_json.iter().cloned());
                sub_json.push(json!({
                    "block_count": index.blocks.len(),
                    "blocks": index.blocks.iter().map(|(a, b)| json!([a, b])).collect::<Vec<_>>(),
                    "blocks_match_entries": sub_uncompressed == sub_entries_total,
                    "blocks_match_payload": sub.blocks_match_payload,
                    "entries": entries_json,
                    "entries_tiled": sub_tiled,
                    "entry_count": index.entries.len(),
                    "file_offset": sub.file_offset,
                    "header_bytes": sub.header_len,
                    "payload_bytes": sub.payload_span,
                    "separator_bytes": sub.separator_bytes,
                    "stored_block_bytes": sub.stored_total,
                    "uncompressed_bytes": sub_uncompressed,
                }));
            }
            let blocks_match_entries = uncompressed_total == entries_total;
            let blocks_match_payload = walk.blocks_match_payload;
            let document = json!({
                "blocks": all_blocks,
                "blocks_match_entries": blocks_match_entries,
                "blocks_match_payload": blocks_match_payload,
                "entries": all_entries,
                "entries_tiled": entries_tiled,
                "payload_accounting_note": walk.accounting_note,
                "payload_bytes": walk.payload_bytes,
                "stored_block_bytes": walk.stored_block_bytes,
                "sub_container_count": walk.sub_containers.len(),
                "sub_containers": sub_json,
                "uncompressed_bytes": uncompressed_total,
            });
            let (digest, retention_note) =
                match proof::retain_export(config, &sha256, "mhy1_census", &document) {
                    Ok(digest) => (Some(digest), None),
                    Err(error) => (None, Some(error.message)),
                };
            evidence.add_finding(Finding::new(
                "mhy1_index",
                Confidence::Observed,
                json!({
                    "block_count": block_count,
                    "blocks_match_entries": blocks_match_entries,
                    "blocks_match_payload": blocks_match_payload,
                    "entries": document["entries"],
                    "entries_tiled": entries_tiled,
                    "entry_count": entry_count,
                    "export_digest": digest,
                    "payload_accounting_note": walk.accounting_note,
                    "retention_note": retention_note,
                    "sub_container_count": walk.sub_containers.len(),
                    "uncompressed_bytes": uncompressed_total,
                }),
            ));
        }
        None => {
            evidence.add_unknown(
                "mhy1_index",
                "no Oodle decoder is configured (set ooz_decoder to the pinned ooz binary); \
                 the header facts above are complete without it",
            );
        }
    }
    Ok(evidence.to_value())
}

/// Offset inside a descrambled payload block where its
/// compressed stream starts. Bytes [0..28) are the block's
/// descramble head (two chunk transforms, the AES step, and
/// the RC4 key/operation bytes at [20..36)); the stream
/// proper begins at 28 and the RC4 variant covers
/// [36..min(stored, 128)).
const BLOCK_STREAM_OFFSET: usize = 28;
/// The block descramble never runs past this many stored
/// bytes.
const BLOCK_DESCRAMBLE_SPAN_MAX: usize = 0x80;

/// Descramble one stored payload block in place (the entry
/// form of the header transform: chunk size 0x08, so the
/// RC4 variant starts at 20 + 16 = 36 rather than the
/// header's 52). The block must carry the EC chunk marker
/// after the first chunk transform, exactly as a header
/// does; any other variant is refused by name.
pub(crate) fn descramble_payload_block(block: &mut [u8]) -> Result<()> {
    if block.len() < 20 {
        return Err(integrity(format!(
            "mhy1 payload block of {} bytes is shorter than its descramble head",
            block.len()
        )));
    }
    block_transform(block, 4);
    if block[4..20] != MARKER {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            "mhy1 payload block does not carry the EC chunk marker (\"mhynewec\"); \
             other chunk variants are not derived",
        ));
    }
    let span = BLOCK_DESCRAMBLE_SPAN_MAX.min(block.len());
    if span <= 35 {
        return Ok(());
    }
    block_transform(block, 0x14);
    let mut key = [0u8; 16];
    key.copy_from_slice(&block[0..16]);
    let mut head = [0u8; 16];
    head.copy_from_slice(&block[0x14..0x24]);
    let encrypted = aes_step(&key, &head);
    block[0x14..0x24].copy_from_slice(&encrypted);
    for k in 0..4 {
        block[k] ^= block[0x14 + k];
    }
    rc4_variant(block, 36, span - 36, 0x14, 0x1c);
    Ok(())
}

/// Name an Oodle decoder type byte (the second byte of an
/// 0x8C stream header).
fn oodle_decoder_name(type_byte: u8) -> String {
    match type_byte {
        6 => "Kraken".to_string(),
        10 => "Mermaid/Selkie".to_string(),
        12 => "Leviathan".to_string(),
        5 => "LZNA".to_string(),
        11 => "BitKnit".to_string(),
        other => format!("Oodle decoder type {other}"),
    }
}

/// One block that could not be decoded, with its reason.
pub(crate) struct UndecodedBlock {
    sub_container: usize,
    block_index: usize,
    stored_bytes: usize,
    uncompressed_bytes: u32,
    reason: String,
}

/// Decode one mhy1 file (one or more concatenated
/// sub-containers) end to end: per sub-container, parse the
/// index, descramble and decompress every payload block,
/// reassemble the uncompressed space, and verify every
/// entry against its index size with a SHA-256 of the
/// reassembled bytes. Blocks whose stream is not an Oodle
/// stream are reported by name in `undecoded` — never
/// silently skipped.
fn decode_container_bytes(
    bytes: &[u8],
    program: &Path,
    scratch_dir: &Path,
) -> Result<(Value, Vec<UndecodedBlock>)> {
    let mut sub_containers = Vec::new();
    let mut undecoded: Vec<UndecodedBlock> = Vec::new();
    let mut total_entries = 0usize;
    let mut total_blocks = 0usize;
    let mut all_entries_verified = true;
    let mut offset = 0usize;
    let mut sub_index = 0usize;
    while offset < bytes.len() {
        // Sub-containers may be separated by NUL padding.
        while offset < bytes.len() && bytes[offset] == 0 {
            offset += 1;
        }
        if offset >= bytes.len() {
            break;
        }
        if bytes.len() - offset < 8
            || (&bytes[offset..offset + 4] != b"mhy0" && &bytes[offset..offset + 4] != b"mhy1")
        {
            return Err(integrity(format!(
                "mhy1 sub-container {sub_index} at file offset {offset} does not start \
                 with the mhy0/mhy1 magic"
            )));
        }
        let head_len = 8 + u32::from_le_bytes([
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ]) as usize;
        if offset + head_len > bytes.len() {
            return Err(integrity(format!(
                "mhy1 sub-container {sub_index} at file offset {offset} is shorter \
                 than its declared header"
            )));
        }
        let segment = decode_index_segment(&bytes[offset..offset + head_len])?;
        let table = decode_oodle_block(
            program,
            &segment.segment,
            segment.table_len as usize,
            &scratch_dir.join(format!("sub{sub_index}")),
        )?;
        let index = parse_index_table(&table)?;
        let payload_start = offset + head_len;
        let stored_total: u64 = index.blocks.iter().map(|(a, _)| u64::from(*a)).sum();
        if payload_start + stored_total as usize > bytes.len() {
            return Err(integrity(format!(
                "mhy1 sub-container {sub_index} blocks overrun the file: {} stored \
                 bytes from payload offset {payload_start} in a {}-byte file",
                stored_total,
                bytes.len()
            )));
        }
        let mut uncompressed: Vec<u8> = Vec::new();
        let mut codec_names: Vec<String> = Vec::new();
        let mut cursor = payload_start;
        for (block_index, (stored, unc)) in index.blocks.iter().enumerate() {
            let stored = *stored as usize;
            let raw = &bytes[cursor..cursor + stored];
            cursor += stored;
            total_blocks += 1;
            let mut block = raw.to_vec();
            match descramble_payload_block(&mut block) {
                Ok(()) => {}
                Err(error) => {
                    undecoded.push(UndecodedBlock {
                        sub_container: sub_index,
                        block_index,
                        stored_bytes: stored,
                        uncompressed_bytes: *unc,
                        reason: error.message.clone(),
                    });
                    continue;
                }
            }
            if stored <= BLOCK_STREAM_OFFSET {
                undecoded.push(UndecodedBlock {
                    sub_container: sub_index,
                    block_index,
                    stored_bytes: stored,
                    uncompressed_bytes: *unc,
                    reason: format!(
                        "stored block of {stored} bytes has no room for a stream \
                         past its 28-byte descramble head"
                    ),
                });
                continue;
            }
            // Oodle streams lead with 0x8c (compressed) or
            // 0xcc (stored: the payload follows the 2-byte
            // header literally; the ooz decoder handles both
            // forms — stored-form blocks in the held
            // population carry stored == uncompressed + 30).
            let stream = &block[BLOCK_STREAM_OFFSET..];
            if stream[0] != 0x8c && stream[0] != 0xcc {
                undecoded.push(UndecodedBlock {
                    sub_container: sub_index,
                    block_index,
                    stored_bytes: stored,
                    uncompressed_bytes: *unc,
                    reason: format!(
                        "stream header {:#04x} {:#04x} is not an Oodle stream \
                         (0x8c compressed / 0xcc stored lead byte); the sibling \
                         are not decoded by this rung",
                        stream[0], stream[1]
                    ),
                });
                continue;
            }
            let codec = if stream[0] == 0xcc {
                format!("{} (stored)", oodle_decoder_name(stream[1]))
            } else {
                oodle_decoder_name(stream[1])
            };
            if !codec_names.contains(&codec) {
                codec_names.push(codec);
            }
            match decode_oodle_block(
                program,
                stream,
                *unc as usize,
                &scratch_dir.join(format!("sub{sub_index}-block{block_index}")),
            ) {
                Ok(decoded) => uncompressed.extend_from_slice(&decoded),
                Err(error) => {
                    undecoded.push(UndecodedBlock {
                        sub_container: sub_index,
                        block_index,
                        stored_bytes: stored,
                        uncompressed_bytes: *unc,
                        reason: error.message.clone(),
                    });
                }
            }
        }
        let entries_total: u64 = index.entries.iter().map(|e| u64::from(e.size)).sum();
        let space_matches = uncompressed.len() as u64 == entries_total;
        let mut entries_json = Vec::new();
        for entry in &index.entries {
            total_entries += 1;
            let start = entry.offset as usize;
            let size = entry.size as usize;
            let verified = space_matches
                && start + size <= uncompressed.len()
                && uncompressed.len() as u64 == entries_total;
            if !verified {
                all_entries_verified = false;
            }
            let digest = if verified {
                Some(fathom_core::evidence::sha256_hex(
                    &uncompressed[start..start + size],
                ))
            } else {
                None
            };
            entries_json.push(json!({
                "flag": entry.flag,
                "name": entry.name,
                "offset": entry.offset,
                "sha256": digest,
                "size": entry.size,
                "verified": verified,
            }));
        }
        sub_containers.push(json!({
            "block_count": index.blocks.len(),
            "codecs": codec_names,
            "entries": entries_json,
            "entry_count": index.entries.len(),
            "file_offset": offset,
            "header_bytes": segment.header_len,
            "stored_block_bytes": stored_total,
            "uncompressed_bytes": uncompressed.len(),
            "uncompressed_expected": entries_total,
            "uncompressed_space_matches_entries": space_matches,
        }));
        offset = payload_start + stored_total as usize;
        sub_index += 1;
    }
    if sub_containers.is_empty() {
        return Err(integrity(
            "mhy1 file carries no sub-container".to_string(),
        ));
    }
    let document = json!({
        "all_entries_verified": all_entries_verified && undecoded.is_empty(),
        "entry_count": total_entries,
        "block_count": total_blocks,
        "sub_container_count": sub_containers.len(),
        "sub_containers": sub_containers,
        "undecoded_block_count": undecoded.len(),
        "undecoded_blocks": undecoded
            .iter()
            .map(|b| {
                json!({
                    "block_index": b.block_index,
                    "reason": b.reason,
                    "stored_bytes": b.stored_bytes,
                    "sub_container": b.sub_container,
                    "uncompressed_bytes": b.uncompressed_bytes,
                })
            })
            .collect::<Vec<_>>(),
    });
    Ok((document, undecoded))
}

/// Decode one miHoYo mhy1 block container (.blk) end to
/// end: every sub-container's payload blocks are
/// descrambled and decompressed (Oodle family, through the
/// configured ooz decoder), the entries are reassembled
/// from the uncompressed space, and each entry is verified
/// against its index size and hashed. Blocks that cannot
/// decode are reported by name with their reason; the
/// decode never reports success on a partial result.
pub fn decode_mhy1_container(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let (path, subject) = load_subject(config, args)?;
    let sha256 = subject.sha256.clone();
    let bytes = std::fs::read(&path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot read blk: {error}"),
        )
    })?;
    let mut evidence = Evidence::new("decode_mhy1_container", "unity_mhy1");
    evidence.subject = Some(subject);
    match config.ooz_decoder.as_deref() {
        Some(program) => {
            let scratch_dir = config
                .state_dir
                .join(format!("mhy1-decode-scratch-{}", std::process::id()));
            let (document, _undecoded) =
                decode_container_bytes(&bytes, program, &scratch_dir)?;
            let (digest, retention_note) =
                match proof::retain_export(config, &sha256, "mhy1_decode", &document) {
                    Ok(digest) => (Some(digest), None),
                    Err(error) => (None, Some(error.message)),
                };
            let mut finding = document.clone();
            finding["export_digest"] = json!(digest);
            finding["retention_note"] = json!(retention_note);
            evidence.add_finding(Finding::new(
                "mhy1_payload_decode",
                Confidence::Observed,
                finding,
            ));
        }
        None => {
            evidence.add_unknown(
                "mhy1_payload_decode",
                "no Oodle decoder is configured (set ooz_decoder to the pinned ooz binary); \
                 payload blocks cannot be decoded without it",
            );
        }
    }
    Ok(evidence.to_value())
}

/// Per-block uncompressed-size cap for the estate payload
/// decoder (the bounded-work rule): the population's full
/// blocks carry 131,072 uncompressed bytes; the cap sits
/// two orders of magnitude above that, far below the point
/// where a lying index could exhaust memory. The decoder's
/// running time is linear in the capped sizes, so the caps
/// are also the time bound; no separate ratio cap is needed
/// because the absolute caps govern every allocation.
const BLOCK_UNCOMPRESSED_MAX: usize = 16 * 1024 * 1024;

/// Per-sub-container cap on accumulated decoded bytes for
/// the estate payload decoder; see BLOCK_UNCOMPRESSED_MAX.
const SUB_CONTAINER_UNCOMPRESSED_MAX: usize = 512 * 1024 * 1024;

/// The codec label for one descrambled block stream, or
/// None when the stream does not lead with an Oodle header
/// pattern. The stored form (lead-byte bit 6) is named
/// after the decoder type it declares, as in the oracle
/// rung's document.
fn estate_codec_label(stream: &[u8]) -> Option<String> {
    if stream.len() < 2 || (stream[0] & 0xF) != 0xC || ((stream[0] >> 4) & 3) != 0 {
        return None;
    }
    let name = oodle_decoder_name(stream[1] & 0x7F);
    if (stream[0] >> 6) & 1 == 1 {
        Some(format!("{name} (stored)"))
    } else {
        Some(name)
    }
}

/// Decode one descrambled payload block stream with the
/// estate Oodle decoder (crate::kraken) — no external
/// process, no oracle. Every failure is a named reason;
/// the block's declared uncompressed size is capped before
/// any decoding work happens.
fn decode_block_estate(stream: &[u8], unc: usize) -> std::result::Result<Vec<u8>, String> {
    if unc > BLOCK_UNCOMPRESSED_MAX {
        return Err(format!(
            "declared uncompressed size {unc} exceeds the estate payload cap of \
             {BLOCK_UNCOMPRESSED_MAX} bytes"
        ));
    }
    if stream.len() < 2 {
        return Err(format!(
            "stream of {} bytes is shorter than its 2-byte Oodle header",
            stream.len()
        ));
    }
    if (stream[0] & 0xF) != 0xC || ((stream[0] >> 4) & 3) != 0 {
        return Err(format!(
            "stream header {:#04x} {:#04x} is not an Oodle stream \
             (0x8c compressed / 0xcc stored lead byte)",
            stream[0], stream[1]
        ));
    }
    kraken_decompress(stream, unc).map_err(|error| error.0)
}

/// One payload block's record in the estate decode
/// document: identity (index, payload offset, stored and
/// uncompressed sizes, stream lead, codec) is preserved
/// whether the block decoded or failed with its reason —
/// every block is accounted, never silently skipped.
fn block_record(
    block_index: usize,
    payload_offset: usize,
    stored_bytes: usize,
    uncompressed_bytes: u32,
    stream_lead: Option<String>,
    codec: Option<String>,
    status: &str,
    sha256: Option<String>,
    reason: Option<String>,
) -> Value {
    json!({
        "block_index": block_index,
        "codec": codec,
        "payload_offset": payload_offset,
        "reason": reason,
        "sha256": sha256,
        "status": status,
        "stored_bytes": stored_bytes,
        "stream_lead": stream_lead,
        "uncompressed_bytes": uncompressed_bytes,
    })
}

/// The estate counterpart of decode_container_bytes: the
/// same container walk, the same index parsing and entry
/// verification, but the index segment and every payload
/// block are decompressed by the estate Oodle decoder
/// (crate::kraken) instead of the configured ooz oracle,
/// and every block carries a full record in the document.
fn decode_container_bytes_estate(bytes: &[u8]) -> Result<(Value, Vec<UndecodedBlock>)> {
    let (document, undecoded, _entries) = decode_container_entries_estate(bytes)?;
    Ok((document, undecoded))
}

/// The estate container walk with the verified entry
/// bytes retained alongside the document: the seam the
/// clip census probe drives (each entry becomes an
/// in-memory serialized-file source). Only verified
/// entries are retained; an entry whose bytes did not
/// verify is absent, never partial.
pub(crate) fn decode_container_entries_estate(
    bytes: &[u8],
) -> Result<(Value, Vec<UndecodedBlock>, Vec<(String, Rc<Vec<u8>>)>)> {
    let mut sub_containers = Vec::new();
    let mut all_entry_bytes: Vec<(String, Rc<Vec<u8>>)> = Vec::new();
    let mut undecoded: Vec<UndecodedBlock> = Vec::new();
    let mut total_entries = 0usize;
    let mut total_blocks = 0usize;
    let mut total_decoded = 0usize;
    let mut all_entries_verified = true;
    let mut offset = 0usize;
    let mut sub_index = 0usize;
    while offset < bytes.len() {
        // Sub-containers may be separated by NUL padding.
        while offset < bytes.len() && bytes[offset] == 0 {
            offset += 1;
        }
        if offset >= bytes.len() {
            break;
        }
        if bytes.len() - offset < 8
            || (&bytes[offset..offset + 4] != b"mhy0" && &bytes[offset..offset + 4] != b"mhy1")
        {
            return Err(integrity(format!(
                "mhy1 sub-container {sub_index} at file offset {offset} does not start \
                 with the mhy0/mhy1 magic"
            )));
        }
        let head_len = 8 + u32::from_le_bytes([
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ]) as usize;
        if offset + head_len > bytes.len() {
            return Err(integrity(format!(
                "mhy1 sub-container {sub_index} at file offset {offset} is shorter \
                 than its declared header"
            )));
        }
        let segment = decode_index_segment(&bytes[offset..offset + head_len])?;
        let table = kraken_decompress(&segment.segment, segment.table_len as usize).map_err(
            |error| {
                integrity(format!(
                    "estate Oodle decoder rejected the index segment of sub-container \
                     {sub_index}: {}",
                    error.0
                ))
            },
        )?;
        let index = parse_index_table(&table)?;
        let payload_start = offset + head_len;
        let stored_total: u64 = index.blocks.iter().map(|(a, _)| u64::from(*a)).sum();
        if payload_start + stored_total as usize > bytes.len() {
            return Err(integrity(format!(
                "mhy1 sub-container {sub_index} blocks overrun the file: {} stored \
                 bytes from payload offset {payload_start} in a {}-byte file",
                stored_total,
                bytes.len()
            )));
        }
        let mut uncompressed: Vec<u8> = Vec::new();
        let mut codec_names: Vec<String> = Vec::new();
        let mut blocks_json: Vec<Value> = Vec::new();
        let mut blocks_decoded = 0usize;
        let mut cap_tripped = false;
        let mut cursor = payload_start;
        for (block_index, (stored, unc)) in index.blocks.iter().enumerate() {
            let stored = *stored as usize;
            let payload_offset = cursor;
            let raw = &bytes[cursor..cursor + stored];
            cursor += stored;
            total_blocks += 1;
            let fail = |undecoded: &mut Vec<UndecodedBlock>,
                        blocks_json: &mut Vec<Value>,
                        stream_lead: Option<String>,
                        codec: Option<String>,
                        reason: String| {
                undecoded.push(UndecodedBlock {
                    sub_container: sub_index,
                    block_index,
                    stored_bytes: stored,
                    uncompressed_bytes: *unc,
                    reason: reason.clone(),
                });
                blocks_json.push(block_record(
                    block_index,
                    payload_offset,
                    stored,
                    *unc,
                    stream_lead,
                    codec,
                    "failed",
                    None,
                    Some(reason),
                ));
            };
            let mut block = raw.to_vec();
            if let Err(error) = descramble_payload_block(&mut block) {
                fail(
                    &mut undecoded,
                    &mut blocks_json,
                    None,
                    None,
                    error.message.clone(),
                );
                continue;
            }
            if stored <= BLOCK_STREAM_OFFSET {
                fail(
                    &mut undecoded,
                    &mut blocks_json,
                    None,
                    None,
                    format!(
                        "stored block of {stored} bytes has no room for a stream \
                         past its 28-byte descramble head"
                    ),
                );
                continue;
            }
            let stream = &block[BLOCK_STREAM_OFFSET..];
            let stream_lead = if stream.len() >= 2 {
                Some(format!("{:#04x} {:#04x}", stream[0], stream[1]))
            } else {
                None
            };
            let codec = estate_codec_label(stream);
            if let Some(name) = &codec
                && !codec_names.contains(name)
            {
                codec_names.push(name.clone());
            }
            if cap_tripped {
                fail(
                    &mut undecoded,
                    &mut blocks_json,
                    stream_lead,
                    codec,
                    format!(
                        "sub-container decoded bytes exceed the estate payload cap of \
                         {SUB_CONTAINER_UNCOMPRESSED_MAX} bytes"
                    ),
                );
                continue;
            }
            if uncompressed.len() + *unc as usize > SUB_CONTAINER_UNCOMPRESSED_MAX {
                cap_tripped = true;
                fail(
                    &mut undecoded,
                    &mut blocks_json,
                    stream_lead,
                    codec,
                    format!(
                        "sub-container decoded bytes exceed the estate payload cap of \
                         {SUB_CONTAINER_UNCOMPRESSED_MAX} bytes"
                    ),
                );
                continue;
            }
            match decode_block_estate(stream, *unc as usize) {
                Ok(decoded) => {
                    let digest = fathom_core::evidence::sha256_hex(&decoded);
                    uncompressed.extend_from_slice(&decoded);
                    blocks_decoded += 1;
                    total_decoded += 1;
                    blocks_json.push(block_record(
                        block_index,
                        payload_offset,
                        stored,
                        *unc,
                        stream_lead,
                        codec,
                        "decoded",
                        Some(digest),
                        None,
                    ));
                }
                Err(reason) => {
                    fail(&mut undecoded, &mut blocks_json, stream_lead, codec, reason);
                }
            }
        }
        let entries_total: u64 = index.entries.iter().map(|e| u64::from(e.size)).sum();
        let space_matches = uncompressed.len() as u64 == entries_total;
        let mut entries_json = Vec::new();
        for entry in &index.entries {
            total_entries += 1;
            let start = entry.offset as usize;
            let size = entry.size as usize;
            let verified = space_matches
                && start + size <= uncompressed.len()
                && uncompressed.len() as u64 == entries_total;
            if !verified {
                all_entries_verified = false;
            }
            let digest = if verified {
                Some(fathom_core::evidence::sha256_hex(
                    &uncompressed[start..start + size],
                ))
            } else {
                None
            };
            if verified {
                all_entry_bytes.push((
                    entry.name.clone(),
                    Rc::new(uncompressed[start..start + size].to_vec()),
                ));
            }
            entries_json.push(json!({
                "flag": entry.flag,
                "name": entry.name,
                "offset": entry.offset,
                "sha256": digest,
                "size": entry.size,
                "verified": verified,
            }));
        }
        sub_containers.push(json!({
            "block_count": index.blocks.len(),
            "blocks": blocks_json,
            "blocks_decoded": blocks_decoded,
            "codecs": codec_names,
            "entries": entries_json,
            "entry_count": index.entries.len(),
            "file_offset": offset,
            "header_bytes": segment.header_len,
            "stored_block_bytes": stored_total,
            "uncompressed_bytes": uncompressed.len(),
            "uncompressed_expected": entries_total,
            "uncompressed_space_matches_entries": space_matches,
        }));
        offset = payload_start + stored_total as usize;
        sub_index += 1;
    }
    if sub_containers.is_empty() {
        return Err(integrity(
            "mhy1 file carries no sub-container".to_string(),
        ));
    }
    let document = json!({
        "all_entries_verified": all_entries_verified && undecoded.is_empty(),
        "entry_count": total_entries,
        "block_count": total_blocks,
        "blocks_decoded": total_decoded,
        "sub_container_count": sub_containers.len(),
        "sub_containers": sub_containers,
        "undecoded_block_count": undecoded.len(),
        "undecoded_blocks": undecoded
            .iter()
            .map(|b| {
                json!({
                    "block_index": b.block_index,
                    "reason": b.reason,
                    "stored_bytes": b.stored_bytes,
                    "sub_container": b.sub_container,
                    "uncompressed_bytes": b.uncompressed_bytes,
                })
            })
            .collect::<Vec<_>>(),
    });
    Ok((document, undecoded, all_entry_bytes))
}

/// Decode one miHoYo mhy1 block container (.blk) end to
/// end with the estate Oodle decoder: every sub-container's
/// payload blocks are descrambled and decompressed
/// in-process (no external decoder is configured or
/// consulted), the entries are reassembled from the
/// uncompressed space, and each entry is verified against
/// its index size and hashed. Every block is accounted in
/// the document — decoded with its SHA-256, or failed with
/// its named reason; the decode never reports success on a
/// partial result.
pub fn decode_mhy1_payload(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let (path, subject) = load_subject(config, args)?;
    let sha256 = subject.sha256.clone();
    let bytes = std::fs::read(&path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot read blk: {error}"),
        )
    })?;
    let mut evidence = Evidence::new("decode_mhy1_payload", "unity_mhy1");
    evidence.subject = Some(subject);
    let (document, _undecoded) = decode_container_bytes_estate(&bytes)?;
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "mhy1_payload", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    let mut finding = document.clone();
    finding["export_digest"] = json!(digest);
    finding["retention_note"] = json!(retention_note);
    evidence.add_finding(Finding::new(
        "mhy1_payload_decode",
        Confidence::Observed,
        finding,
    ));
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first 155 bytes (prefix + full header) of the held
    /// container 3660096591.blk.
    const SAMPLE_HEAD_HEX: &str = "6d68793193000000e6dbca6491634ebdfd4fd0af66951f8ae0f298928d47fce25ff3b8f01b905dfb276e299483e45f116c50b14abd26042b2c2c00003213549a6d3b7416ade56b26c2c0231465d280082b91286bfeadb347f9d4e2683ef380b68882591c44049a14342ae27f1be03c10fd460c9954f3b80a74d53e043b66b0f2e57372425b84a62a00242326020060600000646512211000096a28";

    /// Its decompressed 300-byte index table.
    const SAMPLE_TABLE_HEX: &str = "0002010400004341422d6530613061353464396561343839353936623064346334633165326365363064000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010001000300006060000064651200020104000000242326020060600000646512";

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn header_transform_recovers_the_index_segment() {
        let head = unhex(SAMPLE_HEAD_HEX);
        let segment = decode_index_segment(&head).unwrap();
        assert_eq!(segment.header_len, 147);
        assert_eq!(segment.table_len, 300);
        assert_eq!(segment.segment.len(), 92);
        // Oodle stream header: 0x8c, decoder type 6 (Kraken).
        assert_eq!(segment.segment[0], 0x8c);
        assert_eq!(segment.segment[1], 0x06);
    }

    #[test]
    fn index_table_parses_and_closes() {
        let table = unhex(SAMPLE_TABLE_HEX);
        let index = parse_index_table(&table).unwrap();
        assert_eq!(index.entries.len(), 1);
        let entry = &index.entries[0];
        assert_eq!(entry.name, "CAB-e0a0a54d9ea489596b0d4c4c1e2ce60d");
        assert_eq!(entry.flag, 1);
        assert_eq!(entry.offset, 0);
        assert_eq!(entry.size, 4704);
        assert_eq!(index.blocks.len(), 1);
        // (stored size, uncompressed size): the container's
        // whole 547-byte payload is this one block, and it
        // decompresses to the entry's 4,704 bytes.
        assert_eq!(index.blocks[0], (547, 4704));
    }

    #[test]
    fn non_ec_header_is_refused() {
        let mut head = unhex(SAMPLE_HEAD_HEX);
        head[8 + 10] ^= 0xff;
        assert!(decode_index_segment(&head).is_err());
    }

    #[test]
    fn foreign_magic_is_refused() {
        let mut head = unhex(SAMPLE_HEAD_HEX);
        head[0] = b'x';
        assert!(decode_index_segment(&head).is_err());
    }

    #[test]
    fn truncated_table_does_not_close() {
        let table = unhex(SAMPLE_TABLE_HEX);
        assert!(parse_index_table(&table[..table.len() - 1]).is_err());
    }

    #[test]
    fn payload_block_without_marker_is_refused() {
        let mut block = vec![0u8; 64];
        assert!(descramble_payload_block(&mut block).is_err());
    }

    #[test]
    fn payload_block_shorter_than_head_is_refused() {
        let mut block = vec![0u8; 12];
        let error = descramble_payload_block(&mut block).unwrap_err();
        assert!(error.message.contains("descramble head"));
    }

    #[test]
    fn oodle_decoder_names_cover_the_observed_types() {
        assert_eq!(oodle_decoder_name(6), "Kraken");
        assert_eq!(oodle_decoder_name(10), "Mermaid/Selkie");
        assert_eq!(oodle_decoder_name(12), "Leviathan");
        assert_eq!(oodle_decoder_name(99), "Oodle decoder type 99");
    }
    /// Fabricate a .blk-shaped byte string for the
    /// payload walk: per sub-container, a 55-byte header
    /// whose first two header bytes carry the block sizes
    /// for the fake index reader, then `stored` payload
    /// bytes (0xaa, so the separator skip cannot eat
    /// them), then the trailing NUL separator.
    fn fake_blk(subs: &[(u32, u32, usize)]) -> Vec<u8> {
        let mut out = Vec::new();
        for &(stored, unc, separator) in subs {
            out.extend_from_slice(b"mhy1");
            out.extend_from_slice(&55u32.to_le_bytes());
            let mut head = vec![0u8; 55];
            head[0] = stored as u8;
            head[1] = unc as u8;
            out.extend_from_slice(&head);
            out.extend(std::iter::repeat(0xaau8).take(stored as usize));
            out.extend(std::iter::repeat(0u8).take(separator));
        }
        out
    }

    /// Fake index reader: the head slice starts at the
    /// sub-container's 8-byte prefix, so head[8] and
    /// head[9] are the first two header bytes, carrying
    /// the stored and uncompressed block sizes.
    fn fake_read_index(head: &[u8], _sub: usize) -> Result<IndexTable> {
        Ok(IndexTable {
            entries: Vec::new(),
            blocks: vec![(u32::from(head[8]), u32::from(head[9]))],
        })
    }

    #[test]
    fn payload_walk_single_sub_container_closes() {
        let bytes = fake_blk(&[(10, 10, 0)]);
        let walk = walk_payload(&bytes, fake_read_index).unwrap();
        assert_eq!(walk.blocks_match_payload, Some(true));
        assert_eq!(walk.sub_containers.len(), 1);
        assert!(walk.sub_containers[0].blocks_match_payload);
        assert_eq!(walk.payload_bytes, 10);
        assert_eq!(walk.stored_block_bytes, 10);
    }

    #[test]
    fn payload_walk_multi_sub_container_closes() {
        // The defect's home ground: two sub-containers
        // with a NUL separator. The old construction read
        // the first index only and compared its blocks
        // against the whole file's payload bytes, which
        // is false by construction here.
        let bytes = fake_blk(&[(10, 10, 3), (7, 7, 0)]);
        let walk = walk_payload(&bytes, fake_read_index).unwrap();
        assert_eq!(walk.blocks_match_payload, Some(true));
        assert_eq!(walk.sub_containers.len(), 2);
        assert_eq!(walk.sub_containers[1].separator_bytes, 3);
        assert!(walk.sub_containers.iter().all(|s| s.blocks_match_payload));
        assert_eq!(walk.payload_bytes, 17);
        assert_eq!(walk.stored_block_bytes, 17);
    }

    #[test]
    fn payload_walk_trailing_separators_close() {
        let bytes = fake_blk(&[(10, 10, 5)]);
        let walk = walk_payload(&bytes, fake_read_index).unwrap();
        assert_eq!(walk.blocks_match_payload, Some(true));
        assert_eq!(walk.payload_bytes, 10);
    }

    #[test]
    fn payload_walk_unaccounted_residue_fails() {
        let mut bytes = fake_blk(&[(10, 10, 0)]);
        bytes.extend_from_slice(b"garbage!");
        let walk = walk_payload(&bytes, fake_read_index).unwrap();
        assert_eq!(walk.blocks_match_payload, Some(false));
        assert!(walk.accounting_note.unwrap().contains("unaccounted"));
    }

    #[test]
    fn payload_walk_overrunning_blocks_fail() {
        // The header declares 10 stored bytes; the file
        // carries only 6 of them.
        let mut bytes = fake_blk(&[(10, 10, 0)]);
        bytes.truncate(bytes.len() - 4);
        let walk = walk_payload(&bytes, fake_read_index).unwrap();
        assert_eq!(walk.blocks_match_payload, Some(false));
        assert!(!walk.sub_containers[0].blocks_match_payload);
        assert!(walk.accounting_note.unwrap().contains("overrunning"));
    }

    #[test]
    fn payload_walk_unreadable_later_index_refuses() {
        let bytes = fake_blk(&[(10, 10, 0), (7, 7, 0)]);
        let walk = walk_payload(&bytes, |head, sub| {
            if sub == 1 {
                Err(integrity("planted index failure".to_string()))
            } else {
                fake_read_index(head, sub)
            }
        })
        .unwrap();
        assert_eq!(walk.blocks_match_payload, None);
        assert_eq!(walk.sub_containers.len(), 1);
        assert!(walk.sub_containers[0].blocks_match_payload);
        assert!(walk.accounting_note.unwrap().contains("could not be read"));
    }

    /// The sample container's single payload block (547
    /// stored bytes), captured with SAMPLE_HEAD_HEX from
    /// 3660096591.blk in the held population.
    const SAMPLE_BLOCK_HEX: &str = "ba29034591634ebdfd4fd0af66951f8ae0f2989262851d41cf8eb9c18511a9f09ba7569b16cc99a83b337a6ab7f5c91fa59ff0107b2512d35972f96c43aaa1d80b695aefd0eb3c851e957fa55c58be861537431034e19cefabd90884d875c0df84b013d6c1f91b6034f56e90611f35817d46b8385496737fd80f55ba2207a62b3c655569bfcc09e1ff75d48fddf4100186e34eb8ee7642b089fb98c9d81dd9b08e97da5f4688e45a57c8b42d4f4249729705005188bc54b0a7369a780000004400016d54e37b169b3cb9c000000084000289d3d750c1ccb7d94843030085459a7b5f652bf70078019001d0040014546573744c797261536563746f724c6f616465722b556e6974792e52656e506970656c696e65732e76657273616c2e52756e74696d652e646c6c0000803f803f3a4173736574732f4e61705265736f75726365732f47492f53746167655f537562757262735f315f36010102001c5f011b31333536313037313238383639373939333439372e62756e646c650004011404010f00000000000000000047000206cb47d30bd3530b43864345c7c582470548150205d9f405bc054bf8fc85c7c7e7f002f8eaf4dcf40c05cbf393053d05e8e58805f400c9d88d05fff0dc05fd8805fc54fdec8080200d0f18120c0e1647150e0f47210c10081a47240b48481c202a1e2a281c2c221600001a0d02110e200e0e0b0b0606ff110b060711110e000e1a0b060811e02818a4ece0407000c010ce092fa86855";

    fn sample_container_bytes() -> Vec<u8> {
        let mut bytes = unhex(SAMPLE_HEAD_HEX);
        bytes.extend_from_slice(&unhex(SAMPLE_BLOCK_HEX));
        bytes
    }

    #[test]
    fn estate_decode_of_sample_container_verifies_its_entry() {
        let (document, undecoded) =
            decode_container_bytes_estate(&sample_container_bytes()).unwrap();
        assert!(undecoded.is_empty());
        assert_eq!(document["all_entries_verified"], json!(true));
        assert_eq!(document["block_count"], json!(1));
        assert_eq!(document["blocks_decoded"], json!(1));
        let sub = &document["sub_containers"][0];
        let entry = &sub["entries"][0];
        assert_eq!(entry["verified"], json!(true));
        // The oracle rung's verified SHA-256 for this entry
        // (decode_mhy1_container over the same container).
        assert_eq!(
            entry["sha256"],
            json!("84afc6451b3abbccb0a02cec05dcc9d8b5b7447d642cbfccaaf3c8bb1eb23cc2")
        );
        let block = &sub["blocks"][0];
        assert_eq!(block["status"], json!("decoded"));
        assert_eq!(block["codec"], json!("Kraken"));
        assert_eq!(block["stored_bytes"], json!(547));
        assert_eq!(block["uncompressed_bytes"], json!(4704));
        assert_eq!(block["payload_offset"], json!(155));
        // One block carrying the whole entry: same bytes,
        // same hash.
        assert_eq!(block["sha256"], entry["sha256"]);
    }

    #[test]
    fn estate_decode_truncated_block_fails() {
        let bytes = sample_container_bytes();
        let error = decode_container_bytes_estate(&bytes[..155 + 300])
            .err()
            .expect("truncated container must fail");
        assert!(
            error.message.contains("overrun the file"),
            "{}",
            error.message
        );
    }

    #[test]
    fn estate_decode_lying_header_size_fails() {
        let mut bytes = sample_container_bytes();
        bytes[4..8].copy_from_slice(&0x00ff_ffffu32.to_le_bytes());
        let error = decode_container_bytes_estate(&bytes)
            .err()
            .expect("lying header must fail");
        assert!(
            error.message.contains("shorter than its declared header"),
            "{}",
            error.message
        );
    }

    #[test]
    fn estate_block_unknown_codec_id_is_named() {
        // Type byte 99 is not an Oodle decoder type.
        let error = decode_block_estate(&[0x8c, 0x63, 0, 0, 0], 4).unwrap_err();
        assert!(error.contains("invalid Oodle stream header"), "{error}");
    }

    #[test]
    fn estate_block_unimplemented_codec_is_named() {
        // LZNA (type 5) is a known Oodle decoder the estate
        // decoder does not implement; the failure names it
        // rather than misdecoding.
        let error = decode_block_estate(&[0x8c, 0x05, 0, 0, 0], 4).unwrap_err();
        assert!(error.contains("not implemented"), "{error}");
    }

    #[test]
    fn estate_block_lying_quantum_size_fails() {
        // The quantum header claims 100 compressed bytes
        // for a 10-byte output; the stream ends long
        // before that.
        let error = decode_block_estate(&[0x8c, 0x06, 0x00, 0x00, 0x63, 0xaa], 10).unwrap_err();
        assert!(error.contains("quantum"), "{error}");
    }

    #[test]
    fn estate_block_over_cap_is_refused_before_decoding() {
        let error = decode_block_estate(&[0xcc, 0x06], BLOCK_UNCOMPRESSED_MAX + 1).unwrap_err();
        assert!(error.contains("cap"), "{error}");
    }

    #[test]
    fn estate_block_non_oodle_lead_is_named() {
        let error = decode_block_estate(&[0x10, 0x06, 0, 0], 4).unwrap_err();
        assert!(error.contains("not an Oodle stream"), "{error}");
    }

    #[test]
    fn estate_block_stored_form_decodes() {
        let mut stream = vec![0xcc, 0x06];
        stream.extend_from_slice(b"HELLO");
        assert_eq!(decode_block_estate(&stream, 5).unwrap(), b"HELLO");
    }

}
