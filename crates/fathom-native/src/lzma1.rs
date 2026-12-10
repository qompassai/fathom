//! Raw LZMA1 decoder for UnityFS data blocks and
//! blocks-info regions (readers SPEC §7; the tranche that
//! adopts the decoder §7.10 declined).
//!
//! Unity writes each LZMA block in the LZMA-Alone shape
//! minus the size field: a properties byte, a 4-byte
//! little-endian dictionary size, then the range-coded
//! stream. The block's uncompressed size is known from the
//! bundle's block table, so decoding stops at exactly that
//! many output bytes or at the stream's end marker,
//! whichever comes first; an end marker arriving early, an
//! exhausted input, a distance reaching before the start
//! of the output, or a malformed properties byte is a
//! named error — never a partial decode.

/// Probability state: the LZMA fixed-point model
/// (probabilities are kept in 11 bits, updated by 1/32
/// steps toward the observed bit).
type Prob = u16;
const PROB_INIT: Prob = 1024;
const PROB_TOTAL_BITS: u32 = 11;

/// The range decoder over the compressed bytes.
struct RangeDecoder<'a> {
    bytes: &'a [u8],
    position: usize,
    range: u32,
    code: u32,
}

impl<'a> RangeDecoder<'a> {
    fn new(bytes: &'a [u8]) -> Result<Self, String> {
        let mut decoder = RangeDecoder {
            bytes,
            position: 0,
            range: 0xFFFF_FFFF,
            code: 0,
        };
        for _ in 0..5 {
            let byte = decoder.next_byte()?;
            decoder.code = (decoder.code << 8) | u32::from(byte);
        }
        Ok(decoder)
    }

    fn next_byte(&mut self) -> Result<u8, String> {
        let byte = self
            .bytes
            .get(self.position)
            .copied()
            .ok_or_else(|| "lzma stream ends inside the range-coded data".to_string())?;
        self.position += 1;
        Ok(byte)
    }

    fn normalize(&mut self) -> Result<(), String> {
        if self.range < 0x0100_0000 {
            let byte = self.next_byte()?;
            self.range <<= 8;
            self.code = (self.code << 8) | u32::from(byte);
        }
        Ok(())
    }

    fn bit(&mut self, prob: &mut Prob) -> Result<u32, String> {
        let bound = (self.range >> PROB_TOTAL_BITS) * u32::from(*prob);
        let bit = if self.code < bound {
            self.range = bound;
            *prob += (2048 - *prob) >> 5;
            0
        } else {
            self.code -= bound;
            self.range -= bound;
            *prob -= *prob >> 5;
            1
        };
        self.normalize()?;
        Ok(bit)
    }

    /// Decode `count` bits directly (no probability model).
    fn direct_bits(&mut self, count: u32) -> Result<u32, String> {
        let mut value = 0_u32;
        for _ in 0..count {
            self.range >>= 1;
            let bit = if self.code >= self.range {
                self.code -= self.range;
                1
            } else {
                0
            };
            value = (value << 1) | bit;
            self.normalize()?;
        }
        Ok(value)
    }

    /// Forward bit-tree decode over `probs` (tree indices
    /// are 1-based; `probs[m - 1]` is node `m`).
    fn bit_tree(&mut self, probs: &mut [Prob], bits: u32) -> Result<u32, String> {
        let mut m = 1_usize;
        for _ in 0..bits {
            let bit = self.bit(&mut probs[m - 1])?;
            m = (m << 1) | bit as usize;
        }
        Ok((m - (1_usize << bits)) as u32)
    }

    /// Reverse bit-tree decode (the decoded value's bits
    /// arrive least-significant first).
    fn bit_tree_reversed(&mut self, probs: &mut [Prob], bits: u32) -> Result<u32, String> {
        let mut m = 1_usize;
        let mut value = 0_u32;
        for i in 0..bits {
            let bit = self.bit(&mut probs[m - 1])?;
            m = (m << 1) | bit as usize;
            value |= bit << i;
        }
        Ok(value)
    }
}

/// One LZMA length coder (the match-length and
/// rep-match-length models share this shape).
struct LengthCoder {
    choice: Prob,
    choice2: Prob,
    low: [[Prob; 8]; 8],
    mid: [[Prob; 8]; 8],
    high: [Prob; 256],
}

impl LengthCoder {
    fn new() -> Self {
        LengthCoder {
            choice: PROB_INIT,
            choice2: PROB_INIT,
            low: [[PROB_INIT; 8]; 8],
            mid: [[PROB_INIT; 8]; 8],
            high: [PROB_INIT; 256],
        }
    }

    /// Decode a length value in 0..=271 (the caller adds
    /// the LZMA minimum match length of 2).
    fn decode(&mut self, rc: &mut RangeDecoder<'_>, pos_state: usize) -> Result<u32, String> {
        if rc.bit(&mut self.choice)? == 0 {
            rc.bit_tree(&mut self.low[pos_state], 3)
        } else if rc.bit(&mut self.choice2)? == 0 {
            Ok(8 + rc.bit_tree(&mut self.mid[pos_state], 3)?)
        } else {
            Ok(16 + rc.bit_tree(&mut self.high, 8)?)
        }
    }
}

/// Offsets of each position slot's special-probability
/// tree inside the shared 114-probability array (slots
/// 4..=13; each tree holds 2^n - 1 probabilities).
const SPEC_POS_OFFSETS: [usize; 10] = [0, 1, 2, 5, 8, 15, 22, 37, 52, 83];

/// Decode one Unity-form LZMA block: `stored` is the
/// block's stored bytes (properties header + range-coded
/// stream); the output must come to exactly
/// `uncompressed_size` bytes.
pub fn decode_unity_block(stored: &[u8], uncompressed_size: usize) -> Result<Vec<u8>, String> {
    if stored.len() < 5 {
        return Err("lzma block is shorter than its 5-byte properties header".to_string());
    }
    let props = u32::from(stored[0]);
    if props > 224 {
        return Err(format!("lzma properties byte {props} is out of range"));
    }
    let lc = props % 9;
    let rest = props / 9;
    let lp = rest % 5;
    let pb = rest / 5;
    if lc + lp > 4 {
        return Err(format!(
            "lzma properties lc {lc} + lp {lp} exceed the format bound of 4"
        ));
    }
    let _dict_size = u32::from_le_bytes(stored[1..5].try_into().unwrap());
    let mut rc = RangeDecoder::new(&stored[5..])?;

    let pos_states = 1_usize << pb;
    let mut is_match = vec![PROB_INIT; 12 * pos_states];
    let mut is_rep = [PROB_INIT; 12];
    let mut is_rep_g0 = [PROB_INIT; 12];
    let mut is_rep_g1 = [PROB_INIT; 12];
    let mut is_rep_g2 = [PROB_INIT; 12];
    let mut is_rep_long = vec![PROB_INIT; 12 * pos_states];
    let mut pos_slot = [[PROB_INIT; 64]; 4];
    let mut spec_pos = [PROB_INIT; 114];
    let mut align_probs = [PROB_INIT; 16];
    let mut len_coder = LengthCoder::new();
    let mut rep_len_coder = LengthCoder::new();
    let literal_states = 1_usize << (lc + lp);
    let mut literal_probs = vec![PROB_INIT; 0x300 * literal_states];

    let mut out: Vec<u8> = Vec::with_capacity(uncompressed_size);
    let mut state = 0_usize;
    let (mut rep0, mut rep1, mut rep2, mut rep3) = (0_u32, 0_u32, 0_u32, 0_u32);
    let lp_mask = (1_usize << lp) - 1;
    let pb_mask = pos_states - 1;

    while out.len() < uncompressed_size {
        let pos_state = out.len() & pb_mask;
        let match_index = state * pos_states + pos_state;
        if rc.bit(&mut is_match[match_index])? == 0 {
            // Literal.
            let prev = if out.is_empty() {
                0
            } else {
                *out.last().unwrap()
            };
            let lit_ctx = ((out.len() & lp_mask) << lc)
                | if lc == 0 {
                    0
                } else {
                    usize::from(prev >> (8 - lc))
                };
            let base = 0x300 * lit_ctx;
            let byte = if state >= 7 {
                // Matched-byte literal: the byte at the
                // current rep0 distance steers the model.
                let match_byte_index = out
                    .len()
                    .checked_sub(rep0 as usize + 1)
                    .ok_or_else(|| "lzma literal reaches before the output start".to_string())?;
                let mut match_byte = out[match_byte_index];
                let mut symbol = 1_usize;
                loop {
                    let match_bit = u32::from(match_byte >> 7);
                    match_byte <<= 1;
                    let prob_index = base + ((1 + match_bit as usize) << 8) + symbol;
                    let bit = rc.bit(&mut literal_probs[prob_index])?;
                    symbol = (symbol << 1) | bit as usize;
                    if match_bit != bit {
                        while symbol < 0x100 {
                            let next = rc.bit(&mut literal_probs[base + symbol])?;
                            symbol = (symbol << 1) | next as usize;
                        }
                        break;
                    }
                    if symbol >= 0x100 {
                        break;
                    }
                }
                (symbol & 0xFF) as u8
            } else {
                let mut symbol = 1_usize;
                while symbol < 0x100 {
                    let bit = rc.bit(&mut literal_probs[base + symbol])?;
                    symbol = (symbol << 1) | bit as usize;
                }
                (symbol & 0xFF) as u8
            };
            out.push(byte);
            state = if state < 4 {
                0
            } else if state < 10 {
                state - 3
            } else {
                state - 6
            };
            continue;
        }
        // Match family.
        if rc.bit(&mut is_rep[state])? == 1 {
            if rc.bit(&mut is_rep_g0[state])? == 0 {
                let long_index = state * pos_states + pos_state;
                if rc.bit(&mut is_rep_long[long_index])? == 0 {
                    // Short rep: one byte from rep0.
                    let index = out.len().checked_sub(rep0 as usize + 1).ok_or_else(|| {
                        "lzma short rep reaches before the output start".to_string()
                    })?;
                    out.push(out[index]);
                    state = if state < 7 { 9 } else { 11 };
                    continue;
                }
            } else if rc.bit(&mut is_rep_g1[state])? == 1 {
                let distance = if rc.bit(&mut is_rep_g2[state])? == 1 {
                    let taken = rep3;
                    rep3 = rep2;
                    taken
                } else {
                    rep2
                };
                rep2 = rep1;
                rep1 = rep0;
                rep0 = distance;
            } else {
                std::mem::swap(&mut rep0, &mut rep1);
            }
            let length = rep_len_coder.decode(&mut rc, pos_state)? as usize + 2;
            copy_match(&mut out, rep0, length, uncompressed_size)?;
            state = if state < 7 { 8 } else { 11 };
            continue;
        }
        // New match.
        rep3 = rep2;
        rep2 = rep1;
        rep1 = rep0;
        let length = len_coder.decode(&mut rc, pos_state)? as usize;
        let slot_ctx = length.min(3);
        let slot = rc.bit_tree(&mut pos_slot[slot_ctx], 6)? as usize;
        let distance = decode_distance(&mut rc, slot, &mut spec_pos, &mut align_probs)?;
        if distance == u32::MAX {
            return Err(
                "lzma stream reaches its end marker before the declared uncompressed size"
                    .to_string(),
            );
        }
        rep0 = distance;
        copy_match(&mut out, rep0, length + 2, uncompressed_size)?;
        state = if state < 7 { 7 } else { 10 };
    }
    Ok(out)
}

/// Copy `length` bytes from `distance` back (the stored
/// rep is distance - 1) into the output, refusing any
/// reach before the output start or past the declared
/// uncompressed size.
fn copy_match(
    out: &mut Vec<u8>,
    rep: u32,
    length: usize,
    uncompressed_size: usize,
) -> Result<(), String> {
    let distance = rep as usize + 1;
    if distance > out.len() {
        return Err(format!(
            "lzma match distance {distance} reaches before the output start ({})",
            out.len()
        ));
    }
    if out.len() + length > uncompressed_size {
        return Err("lzma match overruns the declared uncompressed size".to_string());
    }
    let start = out.len() - distance;
    for i in 0..length {
        let byte = out[start + i];
        out.push(byte);
    }
    Ok(())
}

/// Decode a match distance from its position slot.
/// Returns u32::MAX for the end-of-stream marker.
fn decode_distance(
    rc: &mut RangeDecoder<'_>,
    slot: usize,
    spec_pos: &mut [Prob; 114],
    align_probs: &mut [Prob; 16],
) -> Result<u32, String> {
    if slot < 4 {
        return Ok(slot as u32);
    }
    let direct_bits = (slot as u32 >> 1) - 1;
    let mut distance = (2 + (slot as u32 & 1)) << direct_bits;
    if slot < 14 {
        let offset = SPEC_POS_OFFSETS[slot - 4];
        let low = rc.bit_tree_reversed(&mut spec_pos[offset..], direct_bits)?;
        distance += low;
    } else {
        let high = rc.direct_bits(direct_bits - 4)?;
        distance += high << 4;
        let low = rc.bit_tree_reversed(align_probs, 4)?;
        distance += low;
        if distance == 0xFFFF_FFFF {
            return Ok(u32::MAX);
        }
    }
    // The slot decoding yields the stored rep (distance - 1)
    // directly, as does the slot < 4 arm above.
    Ok(distance)
}

/// Test-only LZMA1 encoder writing literals only (plus
/// the end marker), used by the bundle fixture builders
/// to fabricate genuinely LZMA-compressed regions. The
/// streams are valid LZMA1 (props 0x5D, dict 1<<23) and
/// decode with any conforming decoder.
#[cfg(test)]
pub(crate) fn encode_literals_unity_block(data: &[u8]) -> Vec<u8> {
    struct RcEnc {
        low: u64,
        range: u32,
        cache: u8,
        cache_size: u64,
        out: Vec<u8>,
    }
    impl RcEnc {
        fn shift_low(&mut self) {
            if self.low < 0xFF00_0000 || self.low >= (1 << 32) {
                let mut temp = self.cache;
                loop {
                    let byte = temp.wrapping_add((self.low >> 32) as u8);
                    self.out.push(byte);
                    temp = 0xFF;
                    self.cache_size -= 1;
                    if self.cache_size == 0 {
                        break;
                    }
                }
                self.cache = (self.low >> 24) as u8;
            }
            self.cache_size += 1;
            self.low = (self.low & 0x00FF_FFFF) << 8;
        }
        fn normalize(&mut self) {
            if self.range < 0x0100_0000 {
                self.range <<= 8;
                self.shift_low();
            }
        }
        fn bit(&mut self, prob: &mut Prob, bit: u32) {
            let bound = (self.range >> PROB_TOTAL_BITS) * u32::from(*prob);
            if bit == 0 {
                self.range = bound;
                *prob += (2048 - *prob) >> 5;
            } else {
                self.low += u64::from(bound);
                self.range -= bound;
                *prob -= *prob >> 5;
            }
            self.normalize();
        }
        fn direct(&mut self, value: u32, count: u32) {
            for i in (0..count).rev() {
                self.range >>= 1;
                if (value >> i) & 1 == 1 {
                    self.low += u64::from(self.range);
                }
                self.normalize();
            }
        }
        fn bit_tree(&mut self, probs: &mut [Prob], bits: u32, value: u32) {
            let mut m = 1_usize;
            for i in (0..bits).rev() {
                let bit = (value >> i) & 1;
                self.bit(&mut probs[m - 1], bit);
                m = (m << 1) | bit as usize;
            }
        }
        fn bit_tree_reversed(&mut self, probs: &mut [Prob], bits: u32, value: u32) {
            let mut m = 1_usize;
            for i in 0..bits {
                let bit = (value >> i) & 1;
                self.bit(&mut probs[m - 1], bit);
                m = (m << 1) | bit as usize;
            }
        }
    }

    let mut enc = RcEnc {
        low: 0,
        range: 0xFFFF_FFFF,
        cache: 0,
        cache_size: 1,
        out: Vec::new(),
    };
    // State stays 0 throughout: literals-only from state 0
    // returns to state 0 after every literal.
    let mut is_match = [PROB_INIT; 12 * 4];
    let mut is_rep = [PROB_INIT; 12];
    let mut len_coder = LengthCoder::new();
    let mut pos_slot = [[PROB_INIT; 64]; 4];
    let mut align_probs = [PROB_INIT; 16];
    let mut literal_probs = vec![PROB_INIT; 0x300 * 8];
    let mut prev = 0_u8;
    for (position, &byte) in data.iter().enumerate() {
        let pos_state = position & 3;
        enc.bit(&mut is_match[pos_state], 0);
        let base = 0x300 * usize::from(prev >> 5);
        let mut m = 1_usize;
        for i in (0..8).rev() {
            let bit = u32::from(byte >> i) & 1;
            enc.bit(&mut literal_probs[base + m], bit);
            m = (m << 1) | bit as usize;
        }
        prev = byte;
    }
    // End marker: match, not rep, length 0, slot 63,
    // distance u32::MAX.
    let pos_state = data.len() & 3;
    enc.bit(&mut is_match[pos_state], 1);
    enc.bit(&mut is_rep[0], 0);
    enc.bit(&mut len_coder.choice, 0);
    enc.bit_tree(&mut len_coder.low[pos_state], 3, 0);
    enc.bit_tree(&mut pos_slot[0], 6, 63);
    enc.direct(0x03FF_FFFF, 26);
    enc.bit_tree_reversed(&mut align_probs, 4, 0xF);
    for _ in 0..5 {
        enc.shift_low();
    }
    let mut out = vec![0x5D];
    out.extend_from_slice(&(1_u32 << 23).to_le_bytes());
    out.extend_from_slice(&enc.out);
    out
}

#[cfg(test)]
mod tests {
    use super::decode_unity_block;

    fn hex_bytes(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Python-lzma (liblzma) raw LZMA1, preset 6, wrapped
    /// in the Unity block header (props 0x5D, dict 1<<23).
    const HELLO_BLOCK: &str =
        "5d0000800000341949ee8de9560ae7799a19124542e3bba2402b221195c320a79f2afffffdfd5000";
    const RUN_BLOCK: &str = "5d0000800000006ffdffffa3b7ff473e481572396151b89228e6a38607f9eecdd4ab94d2467cf39c3214717afbe2bffffd504000";

    #[test]
    fn decodes_liblzma_vectors_exactly() {
        let hello = decode_unity_block(&hex_bytes(HELLO_BLOCK), 296).unwrap();
        assert_eq!(hello, b"hello hello hello hello, lzma world! ".repeat(8));
        let run = decode_unity_block(&hex_bytes(RUN_BLOCK), 8000).unwrap();
        let mut expected = vec![0_u8; 5000];
        expected.extend_from_slice(&[0xFF_u8; 3000]);
        assert_eq!(run, expected);
    }

    #[test]
    fn test_encoder_round_trips_through_the_decoder() {
        for data in [
            &b""[..],
            b"a",
            b"hello hello hello",
            &[7_u8; 1000],
            &(0..=255).collect::<Vec<u8>>(),
        ] {
            let block = super::encode_literals_unity_block(data);
            let out = decode_unity_block(&block, data.len()).unwrap();
            assert_eq!(out, data);
        }
    }

    #[test]
    fn refuses_truncated_stream() {
        let block = hex_bytes(HELLO_BLOCK);
        let error = decode_unity_block(&block[..20], 296).unwrap_err();
        assert!(error.contains("ends inside"), "{error}");
    }

    #[test]
    fn refuses_out_of_range_properties() {
        let mut block = hex_bytes(HELLO_BLOCK);
        block[0] = 0xFF;
        assert!(decode_unity_block(&block, 296).is_err());
    }

    #[test]
    fn refuses_size_beyond_end_marker() {
        let block = hex_bytes(HELLO_BLOCK);
        let error = decode_unity_block(&block, 100_000).unwrap_err();
        assert!(error.contains("end marker"), "{error}");
    }

    #[test]
    fn corruption_never_yields_the_genuine_plaintext() {
        let mut block = hex_bytes(HELLO_BLOCK);
        block[12] ^= 0xFF;
        let genuine = b"hello hello hello hello, lzma world! ".repeat(8);
        if let Ok(bytes) = decode_unity_block(&block, 296) {
            assert_ne!(bytes, genuine);
        }
    }
}
