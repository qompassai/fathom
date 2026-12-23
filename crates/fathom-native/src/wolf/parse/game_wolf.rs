//! Game.wolf: the WOLF RPG Editor Pro archive-key file (`Data/Game.wolf`).
//!
//! Not an archive: the file the runtime/editor feed to the Pro key
//! derivation (`WolfPro::GetDxArcKey`) to obtain the DXA archive key.
//! Three routes are selected by the first byte: 0xA0 -> v1, 0xF1 -> the
//! CompileCore 2.x route, anything else -> v2 (crypt_version 1010). This
//! corpus's file takes the v2 route; the v1/CC2 routes are named errors,
//! never mis-parses.
//!
//! v2 layout (all lengths in bytes, total = file length):
//! - `[0..30)` header. Only six bytes are read by the derivation:
//!   `[3]`, `[5]`, `[6]` feed the seed bytes, `[4]` seeds the sampling
//!   stride, `[7]` sets the sample base offset, `[19]` is the sampled
//!   key length. The rest is uninterpreted filler (kept verbatim as
//!   `header_hex`).
//! - `[30..30+size)` an AES-CTR (Wolf key schedule) encrypted pool, where
//!   `size = file_len - 31`. The AES key/IV come from `aes_key_gen` over
//!   seed bytes mixed from the header bytes and four size-only values.
//!   In this corpus the decrypted pool is uniform random over `1..=255`
//!   (no zero byte) — filler whose only role is to be sampled.
//! - `[len-1]` one trailing byte, outside the AES region, not read by
//!   the derivation.
//!
//! The archive key is `key_len` bytes sampled from the decrypted file
//! image at `30 + b[7] + (i * k mod size)`, where `k` is the smallest
//! integer >= its header-derived start value coprime with `size`,
//! followed by a 0x00 byte and four bytes that are a pure function of
//! the file size. For this corpus the derived 55-byte key is
//! byte-identical to the key Phase 1 recorded (and which unpacked all
//! 26 DXA archives); the corpus gate pins it.

use serde::Serialize;

use crate::wolf::parse::reader::{ParseError, RegionStats, Result, hex, region_stats};
use crate::wolf::parse::wolfcrypto::{Aes128, AesCtr, RngData, aes_key_gen};

/// v2 crypt_version tag, as reported by the derivation.
pub const CRYPT_VERSION_V2: u32 = 1010;
const HEADER_LEN: usize = 30;
const SIZE_BIAS: usize = 31;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GameWolf {
    /// Derivation route: "v2" for this corpus.
    pub route: &'static str,
    pub crypt_version: u32,
    pub file_len: usize,
    /// The 30 header bytes, verbatim hex.
    pub header_hex: String,
    /// Header byte 19: number of pool bytes sampled into the key.
    pub key_len: u32,
    /// Header byte 4: stride start seed.
    pub stride_seed: u8,
    /// `30 + header byte 7`: absolute offset of sample index 0.
    pub sample_base: usize,
    /// `file_len - 31`: pool length and the derivation's size input.
    pub size: u32,
    pub size_v1: u32,
    pub size_v2: u32,
    pub size_v3: u32,
    pub size_v4: u32,
    /// Four key bytes that depend only on `size` (hex).
    pub size_key_bytes_hex: String,
    /// The four `aes_key_gen` seed bytes (hex).
    pub seed_bytes_hex: String,
    pub aes_key_hex: String,
    pub aes_iv_hex: String,
    /// Sampling stride: coprime with `size`.
    pub stride: u32,
    /// The derived DXA archive key (hex): sampled bytes + 0x00 + the
    /// four size-only bytes.
    pub derived_key_hex: String,
    pub derived_key_len: usize,
    /// Characterisation of the *decrypted* pool.
    pub pool: RegionStats,
    /// Final byte of the file, outside the AES region.
    pub trailing_byte: u8,
}

fn gcd(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

pub fn parse_game_wolf(bytes: &[u8]) -> Result<GameWolf> {
    if bytes.len() < SIZE_BIAS + 1 {
        return Err(ParseError::Eof {
            at: 0,
            need: SIZE_BIAS + 1,
            have: bytes.len(),
        });
    }
    match bytes[0] {
        0xA0 => {
            return Err(ParseError::BadValue {
                at: 0,
                what: "Game.wolf v1 route (first byte 0xA0) not handled by this parser",
                found: 0xA0,
            });
        }
        0xF1 => {
            return Err(ParseError::BadValue {
                at: 0,
                what: "Game.wolf CC2 route (first byte 0xF1) not handled by this parser",
                found: 0xF1,
            });
        }
        _ => {}
    }

    let size = (bytes.len() - SIZE_BIAS) as u32;
    let div = size / 3;
    let v1 = div.wrapping_add(71).wrapping_add(div >> 31);
    let v2 = size ^ 0x70;
    let v3 = size % 1200 + 152;
    let v4 = size.wrapping_add(size.wrapping_mul(2)).wrapping_add(85);
    let size_key_bytes = [
        (v4 ^ v1) as u8,
        v3.wrapping_add(v2) as u8,
        v2.wrapping_sub(v4) as u8,
        v2.wrapping_mul(v4) as u8,
    ];
    let seed_bytes = [
        v1.wrapping_add(u32::from(bytes[3])) as u8,
        v3.wrapping_add(u32::from(bytes[7])) as u8,
        v2.wrapping_add(u32::from(bytes[5])) as u8,
        v4.wrapping_add(u32::from(bytes[6])) as u8,
    ];

    let mut rd = RngData::default();
    let (aes_key, aes_iv) = aes_key_gen(seed_bytes, &mut rd);

    // Decrypt the pool region [30, 30+size) of a scratch copy.
    let mut image = bytes.to_vec();
    let ctr = AesCtr::new(Aes128::new_wolf(&aes_key), aes_iv);
    let pool_end = HEADER_LEN + size as usize;
    ctr.xor_region(&mut image[HEADER_LEN..pool_end]);
    let pool = region_stats(&image[HEADER_LEN..pool_end]);

    // Sampling stride: smallest k >= start value coprime with size.
    let mut stride =
        u32::from(bytes[4]) + u32::from((u16::from(bytes[3]) * u16::from(bytes[6])) & 0x3FF);
    loop {
        if gcd(size, stride) <= 1 {
            break;
        }
        stride += 1;
    }

    let key_len = u32::from(bytes[19]);
    let sample_base = HEADER_LEN + usize::from(bytes[7]);
    let mut derived = Vec::with_capacity(key_len as usize + 5);
    for i in 0..key_len {
        let idx = sample_base + (i.wrapping_mul(stride) % size) as usize;
        // The reference implementation indexes unchecked; a hostile
        // header can push idx past the end. Fail cleanly instead.
        let Some(&b) = image.get(idx) else {
            return Err(ParseError::BadValue {
                at: idx,
                what: "Game.wolf sample index out of range",
                found: idx as i64,
            });
        };
        derived.push(b);
    }
    derived.push(0);
    derived.extend_from_slice(&size_key_bytes);

    Ok(GameWolf {
        route: "v2",
        crypt_version: CRYPT_VERSION_V2,
        file_len: bytes.len(),
        header_hex: hex(&bytes[..HEADER_LEN]),
        key_len,
        stride_seed: bytes[4],
        sample_base,
        size,
        size_v1: v1,
        size_v2: v2,
        size_v3: v3,
        size_v4: v4,
        size_key_bytes_hex: hex(&size_key_bytes),
        seed_bytes_hex: hex(&seed_bytes),
        aes_key_hex: hex(&aes_key),
        aes_iv_hex: hex(&aes_iv),
        stride,
        derived_key_hex: hex(&derived),
        derived_key_len: derived.len(),
        pool,
        trailing_byte: bytes[bytes.len() - 1],
    })
}
