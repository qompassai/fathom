//! Rijndael (Daemen & Rijmen, the AES proposal cipher) at
//! every block and key size the proposal defines — 128, 192
//! and 256 bits each — following the house pattern of
//! `aes.rs`: a format primitive with public test vectors,
//! not a general-purpose cryptographic library.
//!
//! BLOCH: origin_lane=ntranch (proving-ground harvest),
//! content_label=sfw for the mechanism — the published
//! cipher over caller-supplied keys and data; no key
//! material, title data, or payload semantics.
//!
//! `aes.rs` covers the FIPS-197 subset (128-bit block,
//! 256-bit key) that the Unreal and Godot formats need. The
//! Unity IL2CPP titles this module serves configure
//! `RijndaelManaged` with a 256-bit BLOCK, which is outside
//! FIPS-197 and outside modern .NET (`RijndaelManaged` there
//! throws `PlatformNotSupportedException: BlockSize must be
//! 128`). The differences from the AES subset are exactly
//! three, all from the proposal (Daemen & Rijmen, "AES
//! Proposal: Rijndael", §4–§5):
//!
//! - the state has Nb = block_bits / 32 columns (4, 6 or 8)
//!   and the round count is Nr = max(Nb, Nk) + 6;
//! - ShiftRows row offsets depend on Nb: (0, 1, 2, 3) for
//!   Nb in {4, 6}, (0, 1, 3, 4) for Nb = 8;
//! - the key schedule runs to (Nr + 1) * Nb words, with the
//!   extra SubWord step at word 4 mod Nk only when Nk > 6.
//!
//! SubBytes, MixColumns (the same per-column transform at
//! every Nb) and the S-boxes are AES's; the S-boxes are
//! reused from `aes.rs`, where they are derived from GF(256)
//! first principles and proven against the FIPS-197 tables.
//!
//! Validation posture (the estate's cipher discipline: a
//! self-roundtrip is not evidence): the block transform is
//! pinned to INDEPENDENT vectors — the FIPS-197 Appendix C
//! vectors at Nb = 4 (which also cross-check `aes.rs`), and
//! the published 256-bit-block known-answer vector at
//! Nb = 8, Nk = 8 documented with py3rijndael 0.3.3 and
//! cross-checked there against Bouncy Castle's
//! `RijndaelEngine(256)`. CBC and PKCS7 below are the mode
//! and padding layers over that pinned transform.

use fathom_core::error::{ErrorCode, FathomError};

use crate::aes::{INV_SBOX, SBOX};

/// Multiply in GF(256) modulo the AES polynomial
/// x^8 + x^4 + x^3 + x + 1 (0x11b) — the same multiply
/// `aes.rs` derives its S-boxes with.
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0_u8;
    while b != 0 {
        if b & 1 == 1 {
            product ^= a;
        }
        let carry = a & 0x80 != 0;
        a <<= 1;
        if carry {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    product
}

/// Round constants as successive powers of x in GF(256):
/// 0x01, 0x02, 0x04, ..., generated, never transcribed past
/// the generator itself.
fn rcon(round: usize) -> u8 {
    let mut value = 1_u8;
    for _ in 1..round {
        value = gf_mul(value, 2);
    }
    value
}

fn invalid(message: &str) -> FathomError {
    FathomError::new(ErrorCode::InvalidRequest, message.to_string())
}

/// A Rijndael cipher with its key schedule expanded once.
/// `nb` is the block width in 32-bit words (4, 6 or 8);
/// the key is 4, 6 or 8 words (128, 192 or 256 bits).
pub struct Rijndael {
    nb: usize,
    nr: usize,
    round_keys: Vec<u8>,
}

impl Rijndael {
    /// Expand `key` (16, 24 or 32 bytes) for a block of
    /// `block_bits` (128, 192 or 256). Any other size is a
    /// typed refusal, never a truncation.
    pub fn new(key: &[u8], block_bits: usize) -> Result<Self, FathomError> {
        let nb = match block_bits {
            128 => 4,
            192 => 6,
            256 => 8,
            _ => {
                return Err(invalid("Rijndael block size must be 128, 192 or 256 bits"));
            }
        };
        let nk = match key.len() {
            16 => 4,
            24 => 6,
            32 => 8,
            _ => {
                return Err(invalid(
                    "Rijndael key must be 16, 24 or 32 bytes (128, 192 or 256 bits)",
                ));
            }
        };
        let nr = nb.max(nk) + 6;
        let words = nb * (nr + 1);
        let mut schedule = vec![0_u8; words * 4];
        schedule[..key.len()].copy_from_slice(key);
        for i in nk..words {
            let prev = schedule[(i - 1) * 4..(i - 1) * 4 + 4].to_vec();
            let mut temp = [prev[0], prev[1], prev[2], prev[3]];
            if i % nk == 0 {
                // SubWord(RotWord(temp)) with the round
                // constant on the first byte.
                temp = [
                    SBOX[prev[1] as usize] ^ rcon(i / nk),
                    SBOX[prev[2] as usize],
                    SBOX[prev[3] as usize],
                    SBOX[prev[0] as usize],
                ];
            } else if nk > 6 && i % nk == 4 {
                // The extra SubWord for 256-bit keys.
                temp = [
                    SBOX[prev[0] as usize],
                    SBOX[prev[1] as usize],
                    SBOX[prev[2] as usize],
                    SBOX[prev[3] as usize],
                ];
            }
            for j in 0..4 {
                schedule[i * 4 + j] = schedule[(i - nk) * 4 + j] ^ temp[j];
            }
        }
        Ok(Rijndael {
            nb,
            nr,
            round_keys: schedule,
        })
    }

    /// The block length in bytes (16, 24 or 32).
    pub fn block_len(&self) -> usize {
        self.nb * 4
    }

    /// ShiftRows offsets by row, per Nb (proposal §4.2):
    /// Nb in {4, 6} shift (0, 1, 2, 3); Nb = 8 shifts
    /// (0, 1, 3, 4). This table is the whole reason a
    /// 256-bit block is not "AES with wider blocks".
    fn shift_offsets(&self) -> [usize; 4] {
        if self.nb == 8 {
            [0, 1, 3, 4]
        } else {
            [0, 1, 2, 3]
        }
    }

    fn add_round_key(&self, state: &mut [u8], round: usize) {
        let key = &self.round_keys[round * self.nb * 4..(round + 1) * self.nb * 4];
        for (byte, k) in state.iter_mut().zip(key.iter()) {
            *byte ^= k;
        }
    }

    fn shift_rows(&self, state: &mut [u8], inverse: bool) {
        let offsets = self.shift_offsets();
        let before = state.to_vec();
        for row in 0..4 {
            for column in 0..self.nb {
                let shift = offsets[row];
                let source = if inverse {
                    (column + self.nb - shift) % self.nb
                } else {
                    (column + shift) % self.nb
                };
                state[4 * column + row] = before[4 * source + row];
            }
        }
    }

    fn mix_columns(&self, state: &mut [u8], inverse: bool) {
        for column in 0..self.nb {
            let at = 4 * column;
            let (a, b, c, d) = (state[at], state[at + 1], state[at + 2], state[at + 3]);
            if inverse {
                state[at] = gf_mul(a, 14) ^ gf_mul(b, 11) ^ gf_mul(c, 13) ^ gf_mul(d, 9);
                state[at + 1] = gf_mul(a, 9) ^ gf_mul(b, 14) ^ gf_mul(c, 11) ^ gf_mul(d, 13);
                state[at + 2] = gf_mul(a, 13) ^ gf_mul(b, 9) ^ gf_mul(c, 14) ^ gf_mul(d, 11);
                state[at + 3] = gf_mul(a, 11) ^ gf_mul(b, 13) ^ gf_mul(c, 9) ^ gf_mul(d, 14);
            } else {
                state[at] = gf_mul(a, 2) ^ gf_mul(b, 3) ^ c ^ d;
                state[at + 1] = a ^ gf_mul(b, 2) ^ gf_mul(c, 3) ^ d;
                state[at + 2] = a ^ b ^ gf_mul(c, 2) ^ gf_mul(d, 3);
                state[at + 3] = gf_mul(a, 3) ^ b ^ c ^ gf_mul(d, 2);
            }
        }
    }

    /// Encrypt one block in place; `block` must be exactly
    /// [`Self::block_len`] bytes (the caller's contract —
    /// the slice length is the block length by construction
    /// at every call site in this crate).
    pub fn encrypt_block(&self, block: &mut [u8]) {
        debug_assert_eq!(block.len(), self.block_len());
        self.add_round_key(block, 0);
        for round in 1..self.nr {
            for byte in block.iter_mut() {
                *byte = SBOX[*byte as usize];
            }
            self.shift_rows(block, false);
            self.mix_columns(block, false);
            self.add_round_key(block, round);
        }
        for byte in block.iter_mut() {
            *byte = SBOX[*byte as usize];
        }
        self.shift_rows(block, false);
        self.add_round_key(block, self.nr);
    }

    /// Decrypt one block in place, the exact inverse of
    /// [`Self::encrypt_block`].
    pub fn decrypt_block(&self, block: &mut [u8]) {
        debug_assert_eq!(block.len(), self.block_len());
        self.add_round_key(block, self.nr);
        for round in (1..self.nr).rev() {
            self.shift_rows(block, true);
            for byte in block.iter_mut() {
                *byte = INV_SBOX[*byte as usize];
            }
            self.add_round_key(block, round);
            self.mix_columns(block, true);
        }
        self.shift_rows(block, true);
        for byte in block.iter_mut() {
            *byte = INV_SBOX[*byte as usize];
        }
        self.add_round_key(block, 0);
    }
}

/// CBC-decrypt `data` (a whole number of blocks) under
/// `key` / `iv` at `block_bits`, then remove and VERIFY
/// PKCS7 padding: the pad length must be in 1..=block_len
/// and every pad byte must equal it. Any violation is a
/// typed refusal — a wrong key or a non-PKCS7 construction
/// fails here by name, never as garbage plaintext.
pub fn cbc_decrypt_pkcs7(
    key: &[u8],
    block_bits: usize,
    iv: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, FathomError> {
    let cipher = Rijndael::new(key, block_bits)?;
    let block_len = cipher.block_len();
    if iv.len() != block_len {
        return Err(invalid("CBC IV length must equal the block length"));
    }
    if data.is_empty() || !data.len().is_multiple_of(block_len) {
        return Err(invalid(
            "ciphertext length is not a positive multiple of the block length",
        ));
    }
    let mut out = Vec::with_capacity(data.len());
    let mut chain = iv.to_vec();
    for chunk in data.chunks_exact(block_len) {
        let mut block = chunk.to_vec();
        cipher.decrypt_block(&mut block);
        for (byte, c) in block.iter_mut().zip(chain.iter()) {
            *byte ^= c;
        }
        chain = chunk.to_vec();
        out.extend_from_slice(&block);
    }
    let pad = *out.last().unwrap() as usize;
    if pad == 0 || pad > block_len || pad > out.len() {
        return Err(invalid("PKCS7 padding length is out of range"));
    }
    if out[out.len() - pad..].iter().any(|&b| b as usize != pad) {
        return Err(invalid("PKCS7 padding bytes do not verify"));
    }
    out.truncate(out.len() - pad);
    Ok(out)
}

/// CBC-encrypt with PKCS7 padding — the mirror of
/// [`cbc_decrypt_pkcs7`], present so fixtures and controls
/// can build ciphertexts with the same code path shape the
/// decrypt side verifies (the block transform underneath
/// is the part pinned to independent vectors).
pub fn cbc_encrypt_pkcs7(
    key: &[u8],
    block_bits: usize,
    iv: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, FathomError> {
    let cipher = Rijndael::new(key, block_bits)?;
    let block_len = cipher.block_len();
    if iv.len() != block_len {
        return Err(invalid("CBC IV length must equal the block length"));
    }
    let pad = block_len - (data.len() % block_len);
    let mut padded = data.to_vec();
    padded.extend(std::iter::repeat_n(pad as u8, pad));
    let mut out = Vec::with_capacity(padded.len());
    let mut chain = iv.to_vec();
    for chunk in padded.chunks_exact(block_len) {
        let mut block = chunk.to_vec();
        for (byte, c) in block.iter_mut().zip(chain.iter()) {
            *byte ^= c;
        }
        cipher.encrypt_block(&mut block);
        chain = block.clone();
        out.extend_from_slice(&block);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn validation_fips197_aes128_at_128_block() {
        // FIPS-197 Appendix C.1 (Nk = 4, Nb = 4).
        let key = unhex("000102030405060708090a0b0c0d0e0f");
        let cipher = Rijndael::new(&key, 128).unwrap();
        let mut block = unhex("00112233445566778899aabbccddeeff");
        cipher.encrypt_block(&mut block);
        assert_eq!(block, unhex("69c4e0d86a7b0430d8cdb78070b4c55a"));
        cipher.decrypt_block(&mut block);
        assert_eq!(block, unhex("00112233445566778899aabbccddeeff"));
    }

    #[test]
    fn validation_fips197_aes192_at_128_block() {
        // FIPS-197 Appendix C.2 (Nk = 6, Nb = 4).
        let key = unhex("000102030405060708090a0b0c0d0e0f1011121314151617");
        let cipher = Rijndael::new(&key, 128).unwrap();
        let mut block = unhex("00112233445566778899aabbccddeeff");
        cipher.encrypt_block(&mut block);
        assert_eq!(block, unhex("dda97ca4864cdfe06eaf70a0ec0d7191"));
        cipher.decrypt_block(&mut block);
        assert_eq!(block, unhex("00112233445566778899aabbccddeeff"));
    }

    #[test]
    fn validation_fips197_aes256_at_128_block() {
        // FIPS-197 Appendix C.3 (Nk = 8, Nb = 4) — the same
        // vector aes.rs pins; agreement here cross-checks
        // the generalized schedule against the house AES.
        let key = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let cipher = Rijndael::new(&key, 128).unwrap();
        let mut block = unhex("00112233445566778899aabbccddeeff");
        cipher.encrypt_block(&mut block);
        assert_eq!(block, unhex("8ea2b7ca516745bfeafc49904b496089"));
        cipher.decrypt_block(&mut block);
        assert_eq!(block, unhex("00112233445566778899aabbccddeeff"));
    }

    #[test]
    fn validation_published_256_block_vector() {
        // The 256-bit-BLOCK known answer (Nb = 8, Nk = 8):
        // key and plaintext are both the byte sequence
        // 0x00..=0x1f. Published with py3rijndael 0.3.3's
        // documentation as a known-answer test and
        // cross-checked there against Bouncy Castle's
        // RijndaelEngine(256) — an independent implementation
        // lineage from this one (which descends from the
        // house aes.rs). This is the vector class the
        // abandoned hand-written Python Rijndael of the W12
        // lane never faced: self-roundtrip is not used as
        // evidence anywhere in this module.
        let key: Vec<u8> = (0..32_u8).collect();
        let cipher = Rijndael::new(&key, 256).unwrap();
        let mut block: Vec<u8> = (0..32_u8).collect();
        cipher.encrypt_block(&mut block);
        assert_eq!(
            block,
            unhex("623d2bd4ca3796dc3d02ecf2f37fb637fd3da58509cebb67ab9265b04db51e7d")
        );
        cipher.decrypt_block(&mut block);
        assert_eq!(block, (0..32_u8).collect::<Vec<u8>>());
    }

    #[test]
    fn validation_cbc_pkcs7_roundtrip_256_block() {
        // Mode/padding layer only (the block transform is
        // pinned by the independent vectors above): a
        // 256-bit-block CBC roundtrip over a non-aligned
        // payload, plus the empty-payload edge (one full
        // padding block).
        let key: Vec<u8> = (0..32_u8).map(|i| i ^ 0x5a).collect();
        let iv: Vec<u8> = (0..32_u8).map(|i| 0xa5 ^ i).collect();
        for payload in [b"".as_slice(), b"x".as_slice(), &[7_u8; 100]] {
            let encrypted = cbc_encrypt_pkcs7(&key, 256, &iv, payload).unwrap();
            assert_eq!(encrypted.len() % 32, 0);
            assert!(!encrypted.is_empty());
            let decrypted = cbc_decrypt_pkcs7(&key, 256, &iv, &encrypted).unwrap();
            assert_eq!(decrypted, payload);
        }
    }

    #[test]
    fn adversarial_wrong_key_fails_padding_verification() {
        // The wrong-key control at the primitive layer: one
        // key byte altered, the PKCS7 check must refuse
        // rather than return garbage. (Deterministic for
        // this fixed vector.)
        let key: Vec<u8> = (0..32_u8).collect();
        let iv = [0_u8; 32];
        let encrypted =
            cbc_encrypt_pkcs7(&key, 256, &iv, b"a payload long enough to matter").unwrap();
        let mut wrong = key.clone();
        wrong[0] ^= 1;
        assert!(cbc_decrypt_pkcs7(&wrong, 256, &iv, &encrypted).is_err());
    }

    #[test]
    fn adversarial_bad_sizes_are_typed_errors() {
        assert!(Rijndael::new(&[0_u8; 15], 128).is_err());
        assert!(Rijndael::new(&[0_u8; 16], 64).is_err());
        assert!(Rijndael::new(&[0_u8; 16], 129).is_err());
        let key = [0_u8; 32];
        assert!(cbc_decrypt_pkcs7(&key, 256, &[0_u8; 16], &[0_u8; 32]).is_err());
        assert!(cbc_decrypt_pkcs7(&key, 256, &[0_u8; 32], &[0_u8; 33]).is_err());
        assert!(cbc_decrypt_pkcs7(&key, 256, &[0_u8; 32], &[]).is_err());
    }
}
