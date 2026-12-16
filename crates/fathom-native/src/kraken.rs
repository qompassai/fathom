//! Estate implementation of the Oodle **Kraken** decompression
//! format (decoder type 6) and its Mermaid/Selkie (type 10)
//! and Leviathan (type 12) siblings, written for fathom's mhy1 payload
//! stage. The wire format — the two-byte stream header, the
//! 256 KiB quantum structure, the entropy chunk types (raw,
//! tANS, Huffman types 1/2, RLE, recursive/MultiArray) and the
//! two-phase LZ77 stage with its packed offset/length reservoir
//! — is the format the estate's captured mhy1 streams carry, as
//! documented in the public Oodle format literature and proven
//! against the estate's captured evidence (the D1/D3 rungs).
//! The powzix/ooz reader is the differential **oracle** for this
//! implementation's acceptance gate; it is never a dependency
//! (no ooz code or tables are linked, loaded, or shelled to at
//! runtime — the Golomb-Rice byte tables below are format
//! constants of the wire format itself).
//!
//! Unlike the oracle, this decoder is written to be safe on
//! adversarial input: every read is bounds-checked against the
//! stream buffer (out-of-range bit-reservoir loads read as
//! zero, exactly as the oracle's own bit readers pad), every
//! write lands in a caller-sized output buffer of exactly the
//! declared length, recursion in the chunk-type-5 path is
//! depth-capped, and every failure is a named
//! [`KrakenError`] — never a panic, never a silent partial
//! output. Where the oracle's behaviour on a degenerate stream
//! is observable (for example its rejection of single-symbol
//! Huffman chunks, whose decode returns a non-positive consumed
//! count), this implementation reproduces the same verdict.

/// A named Kraken decode failure. The message names the stage
/// and the violated invariant; the mhy1 payload tool surfaces
/// it verbatim as the block's failure reason.
#[derive(Debug)]
pub(crate) struct KrakenError(pub String);

impl std::fmt::Display for KrakenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

type KResult<T> = Result<T, KrakenError>;

fn kerr<T>(msg: impl Into<String>) -> KResult<T> {
    Err(KrakenError(msg.into()))
}

/// Index of the highest set bit (the oracle's `BSR`). Callers
/// guarantee `x != 0`.
fn bsr(x: u32) -> u32 {
    31 - x.leading_zeros()
}

/// Index of the lowest set bit (the oracle's `BSF`). Callers
/// guarantee `x != 0`.
fn bsf(x: u32) -> u32 {
    x.trailing_zeros()
}

/// MSB-first forward bit reader over a region of the stream
/// buffer (the oracle's `BitReader`). Positions are absolute
/// indices into the whole stream; loads at or past `limit`
/// yield zero while the position still advances, exactly as
/// the oracle pads past its region end. `bitpos` counts the
/// free low bits of the accumulator; the unconsumed bits sit
/// at its top.
#[derive(Clone)]
struct BitsF<'a> {
    data: &'a [u8],
    pos: i64,
    limit: i64,
    bits: u32,
    bitpos: i32,
}

impl<'a> BitsF<'a> {
    fn new(data: &'a [u8], start: i64, limit: i64) -> Self {
        let mut r = BitsF { data, pos: start, limit, bits: 0, bitpos: 24 };
        r.refill();
        r
    }

    fn byte_at(&self, idx: i64) -> u8 {
        if idx >= 0 && idx < self.limit && (idx as usize) < self.data.len() {
            self.data[idx as usize]
        } else {
            0
        }
    }

    fn refill(&mut self) {
        while self.bitpos > 0 {
            let b = self.byte_at(self.pos);
            self.bits |= (u32::from(b)) << (self.bitpos as u32);
            self.bitpos -= 8;
            self.pos += 1;
        }
    }

    /// Byte position of the next unconsumed bit.
    fn position(&self) -> i64 {
        self.pos - i64::from((24 - self.bitpos) / 8)
    }

    fn read_bit(&mut self) -> u32 {
        self.refill();
        let r = self.bits >> 31;
        self.bits <<= 1;
        self.bitpos += 1;
        r
    }

    fn read_bit_no_refill(&mut self) -> u32 {
        let r = self.bits >> 31;
        self.bits <<= 1;
        self.bitpos += 1;
        r
    }

    /// Read `n` bits (1..=24) without refilling.
    fn read_bits_no_refill(&mut self, n: i32) -> u32 {
        debug_assert!((1..=24).contains(&n));
        let r = self.bits >> (32 - n);
        self.bits <<= n;
        self.bitpos += n;
        r
    }

    /// Read `n` bits (0..=24) without refilling; `n` may be 0.
    fn read_bits_no_refill_zero(&mut self, n: i32) -> u32 {
        debug_assert!((0..=24).contains(&n));
        let r = (self.bits >> 1) >> (31 - n);
        self.bits <<= n;
        self.bitpos += n;
        r
    }

    /// The oracle's `BitReader_ReadMoreThan24Bits`.
    fn read_more_than_24_bits(&mut self, n: i32) -> u32 {
        let rv;
        if n <= 24 {
            rv = self.read_bits_no_refill_zero(n);
        } else {
            let hi = self.read_bits_no_refill(24);
            self.refill();
            rv = (hi << (n - 24)) + self.read_bits_no_refill(n - 24);
        }
        self.refill();
        rv
    }

    /// The oracle's `BitReader_ReadDistance`.
    fn read_distance(&mut self, v: u32) -> u32 {
        let mut rv;
        if v < 0xF0 {
            let n = (v >> 4) + 4;
            let w = (self.bits | 1).rotate_left(n);
            self.bitpos += n as i32;
            let m = (2u32 << n) - 1;
            self.bits = w & !m;
            rv = ((w & m) << 4) + (v & 0xF) - 248;
        } else {
            let n = v - 0xF0 + 4;
            let w = (self.bits | 1).rotate_left(n);
            self.bitpos += n as i32;
            let m = (2u32 << n) - 1;
            self.bits = w & !m;
            rv = 8_322_816 + ((w & m) << 12);
            self.refill();
            rv += self.bits >> 20;
            self.bitpos += 12;
            self.bits <<= 12;
        }
        self.refill();
        rv
    }

    /// The oracle's `BitReader_ReadLength`; `None` on an
    /// over-long code (or an all-zero accumulator, where the
    /// oracle's scan is undefined and the length is invalid
    /// either way).
    fn read_length(&mut self) -> Option<u32> {
        if self.bits == 0 {
            return None;
        }
        let mut n = 31 - bsr(self.bits) as i32;
        if n > 12 {
            return None;
        }
        self.bitpos += n;
        self.bits <<= n;
        self.refill();
        n += 7;
        self.bitpos += n;
        let rv = (self.bits >> (32 - n)).wrapping_sub(64);
        self.bits <<= n;
        self.refill();
        Some(rv)
    }
}

/// MSB-first **backward** bit reader (the oracle's backward
/// `BitReader`): bytes are consumed from `pos` downwards,
/// never below `floor`; loads below the floor yield zero.
#[derive(Clone)]
struct BitsB<'a> {
    data: &'a [u8],
    pos: i64,
    floor: i64,
    bits: u32,
    bitpos: i32,
}

impl<'a> BitsB<'a> {
    fn new(data: &'a [u8], end: i64, floor: i64) -> Self {
        let mut r = BitsB { data, pos: end, floor, bits: 0, bitpos: 24 };
        r.refill();
        r
    }

    fn refill(&mut self) {
        while self.bitpos > 0 {
            self.pos -= 1;
            let b = if self.pos >= self.floor && self.pos >= 0 && (self.pos as usize) < self.data.len() {
                self.data[self.pos as usize]
            } else {
                0
            };
            self.bits |= (u32::from(b)) << (self.bitpos as u32);
            self.bitpos -= 8;
        }
    }

    /// Byte position one past the last unconsumed byte.
    fn position(&self) -> i64 {
        self.pos + i64::from((24 - self.bitpos) >> 3)
    }

    fn read_bits_no_refill_zero(&mut self, n: i32) -> u32 {
        debug_assert!((0..=24).contains(&n));
        let r = (self.bits >> 1) >> (31 - n);
        self.bits <<= n;
        self.bitpos += n;
        r
    }

    fn read_bits_no_refill(&mut self, n: i32) -> u32 {
        debug_assert!((1..=24).contains(&n));
        let r = self.bits >> (32 - n);
        self.bits <<= n;
        self.bitpos += n;
        r
    }

    /// The oracle's `BitReader_ReadMoreThan24BitsB`.
    fn read_more_than_24_bits(&mut self, n: i32) -> u32 {
        let rv;
        if n <= 24 {
            rv = self.read_bits_no_refill_zero(n);
        } else {
            let hi = self.read_bits_no_refill(24);
            self.refill();
            rv = (hi << (n - 24)) + self.read_bits_no_refill(n - 24);
        }
        self.refill();
        rv
    }

    /// The oracle's `BitReader_ReadDistanceB`.
    fn read_distance(&mut self, v: u32) -> u32 {
        let mut rv;
        if v < 0xF0 {
            let n = (v >> 4) + 4;
            let w = (self.bits | 1).rotate_left(n);
            self.bitpos += n as i32;
            let m = (2u32 << n) - 1;
            self.bits = w & !m;
            rv = ((w & m) << 4) + (v & 0xF) - 248;
        } else {
            let n = v - 0xF0 + 4;
            let w = (self.bits | 1).rotate_left(n);
            self.bitpos += n as i32;
            let m = (2u32 << n) - 1;
            self.bits = w & !m;
            rv = 8_322_816 + ((w & m) << 12);
            self.refill();
            rv += self.bits >> 20;
            self.bitpos += 12;
            self.bits <<= 12;
        }
        self.refill();
        rv
    }

    /// The oracle's `BitReader_ReadLengthB`.
    fn read_length(&mut self) -> Option<u32> {
        if self.bits == 0 {
            return None;
        }
        let mut n = 31 - bsr(self.bits) as i32;
        if n > 12 {
            return None;
        }
        self.bitpos += n;
        self.bits <<= n;
        self.refill();
        n += 7;
        self.bitpos += n;
        let rv = (self.bits >> (32 - n)).wrapping_sub(64);
        self.bits <<= n;
        self.refill();
        Some(rv)
    }
}

/// The oracle's `BitReader2`: an MSB-first **byte** reader
/// used for the Golomb-Rice coded length arrays. `bitpos`
/// counts bits already consumed within the current byte.
struct Bits2<'a> {
    data: &'a [u8],
    pos: i64,
    limit: i64,
    bitpos: u32,
}

impl<'a> Bits2<'a> {
    fn byte_at(&self, idx: i64) -> u8 {
        if idx >= 0 && idx < self.limit && (idx as usize) < self.data.len() {
            self.data[idx as usize]
        } else {
            0
        }
    }

    /// Derive the byte-reader state from a [`BitsF`] state,
    /// exactly as the oracle converts between its two readers.
    fn from_bits(bits: &BitsF<'a>) -> Self {
        Bits2 {
            data: bits.data,
            pos: bits.pos - i64::from((24 - bits.bitpos + 7) >> 3),
            limit: bits.limit,
            bitpos: (bits.bitpos - 24) as u32 & 7,
        }
    }

    /// Write the byte-reader state back into a fresh
    /// [`BitsF`], exactly as the oracle resets its reader
    /// after a Golomb-Rice section.
    fn into_bits(self) -> BitsF<'a> {
        let mut r = BitsF { data: self.data, pos: self.pos, limit: self.limit, bits: 0, bitpos: 24 };
        r.refill();
        r.bits <<= self.bitpos;
        r.bitpos += self.bitpos as i32;
        r
    }
}

/// Golomb-Rice byte-code value table of the wire format:
/// each input byte expands to up to eight small values
/// packed as nibbles, with the high nibble holding the
/// leading-zero count carried into the next byte.
const RICE_BITS2_VALUE: [u32; 256] = [
    0x80000000, 0x00000007, 0x10000006, 0x00000006, 0x20000005, 0x00000105, 0x10000005, 0x00000005,
    0x30000004, 0x00000204, 0x10000104, 0x00000104, 0x20000004, 0x00010004, 0x10000004, 0x00000004,
    0x40000003, 0x00000303, 0x10000203, 0x00000203, 0x20000103, 0x00010103, 0x10000103, 0x00000103,
    0x30000003, 0x00020003, 0x10010003, 0x00010003, 0x20000003, 0x01000003, 0x10000003, 0x00000003,
    0x50000002, 0x00000402, 0x10000302, 0x00000302, 0x20000202, 0x00010202, 0x10000202, 0x00000202,
    0x30000102, 0x00020102, 0x10010102, 0x00010102, 0x20000102, 0x01000102, 0x10000102, 0x00000102,
    0x40000002, 0x00030002, 0x10020002, 0x00020002, 0x20010002, 0x01010002, 0x10010002, 0x00010002,
    0x30000002, 0x02000002, 0x11000002, 0x01000002, 0x20000002, 0x00000012, 0x10000002, 0x00000002,
    0x60000001, 0x00000501, 0x10000401, 0x00000401, 0x20000301, 0x00010301, 0x10000301, 0x00000301,
    0x30000201, 0x00020201, 0x10010201, 0x00010201, 0x20000201, 0x01000201, 0x10000201, 0x00000201,
    0x40000101, 0x00030101, 0x10020101, 0x00020101, 0x20010101, 0x01010101, 0x10010101, 0x00010101,
    0x30000101, 0x02000101, 0x11000101, 0x01000101, 0x20000101, 0x00000111, 0x10000101, 0x00000101,
    0x50000001, 0x00040001, 0x10030001, 0x00030001, 0x20020001, 0x01020001, 0x10020001, 0x00020001,
    0x30010001, 0x02010001, 0x11010001, 0x01010001, 0x20010001, 0x00010011, 0x10010001, 0x00010001,
    0x40000001, 0x03000001, 0x12000001, 0x02000001, 0x21000001, 0x01000011, 0x11000001, 0x01000001,
    0x30000001, 0x00000021, 0x10000011, 0x00000011, 0x20000001, 0x00001001, 0x10000001, 0x00000001,
    0x70000000, 0x00000600, 0x10000500, 0x00000500, 0x20000400, 0x00010400, 0x10000400, 0x00000400,
    0x30000300, 0x00020300, 0x10010300, 0x00010300, 0x20000300, 0x01000300, 0x10000300, 0x00000300,
    0x40000200, 0x00030200, 0x10020200, 0x00020200, 0x20010200, 0x01010200, 0x10010200, 0x00010200,
    0x30000200, 0x02000200, 0x11000200, 0x01000200, 0x20000200, 0x00000210, 0x10000200, 0x00000200,
    0x50000100, 0x00040100, 0x10030100, 0x00030100, 0x20020100, 0x01020100, 0x10020100, 0x00020100,
    0x30010100, 0x02010100, 0x11010100, 0x01010100, 0x20010100, 0x00010110, 0x10010100, 0x00010100,
    0x40000100, 0x03000100, 0x12000100, 0x02000100, 0x21000100, 0x01000110, 0x11000100, 0x01000100,
    0x30000100, 0x00000120, 0x10000110, 0x00000110, 0x20000100, 0x00001100, 0x10000100, 0x00000100,
    0x60000000, 0x00050000, 0x10040000, 0x00040000, 0x20030000, 0x01030000, 0x10030000, 0x00030000,
    0x30020000, 0x02020000, 0x11020000, 0x01020000, 0x20020000, 0x00020010, 0x10020000, 0x00020000,
    0x40010000, 0x03010000, 0x12010000, 0x02010000, 0x21010000, 0x01010010, 0x11010000, 0x01010000,
    0x30010000, 0x00010020, 0x10010010, 0x00010010, 0x20010000, 0x00011000, 0x10010000, 0x00010000,
    0x50000000, 0x04000000, 0x13000000, 0x03000000, 0x22000000, 0x02000010, 0x12000000, 0x02000000,
    0x31000000, 0x01000020, 0x11000010, 0x01000010, 0x21000000, 0x01001000, 0x11000000, 0x01000000,
    0x40000000, 0x00000030, 0x10000020, 0x00000020, 0x20000010, 0x00001010, 0x10000010, 0x00000010,
    0x30000000, 0x00002000, 0x10001000, 0x00001000, 0x20000000, 0x00100000, 0x10000000, 0x00000000,
];

/// Number of values each byte of the Golomb-Rice code
/// expands to.
const RICE_BITS2_LEN: [u8; 256] = [
    0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4, 1, 2, 2, 3, 2, 3, 3, 4, 2, 3, 3, 4, 3, 4, 4, 5,
    1, 2, 2, 3, 2, 3, 3, 4, 2, 3, 3, 4, 3, 4, 4, 5, 2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6,
    1, 2, 2, 3, 2, 3, 3, 4, 2, 3, 3, 4, 3, 4, 4, 5, 2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6,
    2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6, 3, 4, 4, 5, 4, 5, 5, 6, 4, 5, 5, 6, 5, 6, 6, 7,
    1, 2, 2, 3, 2, 3, 3, 4, 2, 3, 3, 4, 3, 4, 4, 5, 2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6,
    2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6, 3, 4, 4, 5, 4, 5, 5, 6, 4, 5, 5, 6, 5, 6, 6, 7,
    2, 3, 3, 4, 3, 4, 4, 5, 3, 4, 4, 5, 4, 5, 5, 6, 3, 4, 4, 5, 4, 5, 5, 6, 4, 5, 5, 6, 5, 6, 6, 7,
    3, 4, 4, 5, 4, 5, 5, 6, 4, 5, 5, 6, 5, 6, 6, 7, 4, 5, 5, 6, 5, 6, 6, 7, 5, 6, 6, 7, 6, 7, 7, 8,
];

/// Decode `size` Golomb-Rice length values into `dst`
/// (which must carry at least 8 bytes of slack past `size`,
/// mirroring the oracle's word-at-a-time writes). Returns
/// false when the byte stream ends early.
fn decode_golomb_rice_lengths(dst: &mut [u8], size: usize, br: &mut Bits2) -> bool {
    if br.pos >= br.limit {
        return false;
    }
    let mut p = br.pos;
    let mut count: i32 = -(br.bitpos as i32);
    let mut v: u32 = u32::from(br.byte_at(p) & (255u8 >> br.bitpos));
    p += 1;
    let mut di = 0usize;
    loop {
        if v == 0 {
            count += 8;
        } else {
            let x = RICE_BITS2_VALUE[v as usize];
            let w0 = (count as u32).wrapping_add(x & 0x0f0f_0f0f);
            let w1 = (x >> 4) & 0x0f0f_0f0f;
            dst[di..di + 4].copy_from_slice(&w0.to_le_bytes());
            dst[di + 4..di + 8].copy_from_slice(&w1.to_le_bytes());
            di += RICE_BITS2_LEN[v as usize] as usize;
            if di >= size {
                break;
            }
            count = (x >> 28) as i32;
        }
        if p >= br.limit {
            return false;
        }
        v = u32::from(br.byte_at(p));
        p += 1;
    }
    // Went too far: clear the lowest set bits of the final
    // byte for the values that overshot.
    if di > size {
        let mut n = di - size;
        loop {
            v &= v - 1;
            n -= 1;
            if n == 0 {
                break;
            }
        }
    }
    let mut bitpos = 0u32;
    if v & 1 == 0 {
        p -= 1;
        // v == 0 only when the overshoot clearing consumed
        // every set bit; the oracle's scan is undefined
        // there, so land on a deterministic 0.
        bitpos = if v == 0 { 0 } else { 8 - bsf(v) };
    }
    br.pos = p;
    br.bitpos = bitpos;
    true
}

/// Append `bitcount` more bits to each of the first `size`
/// values in `dst`, read MSB-first from the byte stream.
fn decode_golomb_rice_bits(dst: &mut [u8], size: usize, bitcount: u32, br: &mut Bits2) -> bool {
    if bitcount == 0 {
        return true;
    }
    let bits_required = br.bitpos + bitcount * size as u32;
    let bytes_required = (bits_required + 7) >> 3;
    if bytes_required as i64 > br.limit - br.pos {
        return false;
    }
    // Read the bits MSB-first, one value at a time (the
    // oracle's vectorised form computes exactly this).
    let mut bit_idx: u32 = br.bitpos;
    for i in 0..size {
        let mut val: u32 = 0;
        for _ in 0..bitcount {
            let byte = br.byte_at(br.pos + i64::from(bit_idx >> 3));
            let bit = (byte >> (7 - (bit_idx & 7))) & 1;
            val = (val << 1) | u32::from(bit);
            bit_idx += 1;
        }
        dst[i] = dst[i].wrapping_mul(1u8 << bitcount).wrapping_add(val as u8);
    }
    br.pos += i64::from(bits_required >> 3);
    br.bitpos = bits_required & 7;
    true
}

/// The oracle's `BitReader_ReadFluff`: read the count of
/// range-tail entries implied by `num_symbols`.
fn read_fluff(bits: &mut BitsF, num_symbols: i32) -> i32 {
    if num_symbols == 256 {
        return 0;
    }
    let mut x = 257 - num_symbols;
    if x > num_symbols {
        x = num_symbols;
    }
    x *= 2;
    let y = bsr((x - 1) as u32) as i32 + 1;
    let v = bits.bits >> (32 - y);
    let z = (1u32 << y) - x as u32;
    if (v >> 1) >= z {
        bits.bits <<= y;
        bits.bitpos += y;
        (v - z) as i32
    } else {
        bits.bits <<= y - 1;
        bits.bitpos += y - 1;
        (v >> 1) as i32
    }
}

/// One (start symbol, count) range of a symbol table.
#[derive(Clone, Copy)]
struct HuffRange {
    symbol: u16,
    num: u16,
}

/// The oracle's `Huff_ConvertToRanges`: turn the coded
/// range-tail lengths in `symlen` into concrete symbol
/// ranges, reading the range starts from the bit stream.
/// Returns the range count, or `None` on an invalid tail.
fn convert_to_ranges(
    num_symbols: i32,
    p: i32,
    symlen: &[u8],
    bits: &mut BitsF,
) -> Option<Vec<HuffRange>> {
    let num_ranges = p >> 1;
    let mut ranges: Vec<HuffRange> = Vec::with_capacity((num_ranges + 1) as usize);
    let mut sym_idx: i32 = 0;
    let mut sl = 0usize;
    if p & 1 != 0 {
        bits.refill();
        let v = symlen[sl];
        sl += 1;
        if v >= 8 {
            return None;
        }
        sym_idx = bits.read_bits_no_refill((v + 1) as i32) as i32 + (1 << (v + 1)) - 1;
    }
    let mut syms_used: i32 = 0;
    for _ in 0..num_ranges {
        bits.refill();
        let v = symlen[sl];
        if v >= 9 {
            return None;
        }
        let num = bits.read_bits_no_refill_zero(v as i32) as i32 + (1 << v);
        let v2 = symlen[sl + 1];
        if v2 >= 8 {
            return None;
        }
        let space = bits.read_bits_no_refill((v2 + 1) as i32) as i32 + (1 << (v2 + 1)) - 1;
        ranges.push(HuffRange { symbol: sym_idx as u16, num: num as u16 });
        syms_used += num;
        sym_idx += num + space;
        sl += 2;
    }
    if sym_idx >= 256 || syms_used >= num_symbols || sym_idx + num_symbols - syms_used > 256 {
        return None;
    }
    ranges.push(HuffRange { symbol: sym_idx as u16, num: (num_symbols - syms_used) as u16 });
    Some(ranges)
}

/// Canonical code-length bucket starts for lengths 0..12
/// (the oracle's `code_prefix_org`): bucket `i` starts at
/// the total capacity of all shorter lengths.
const CODE_PREFIX_ORG: [u32; 12] = [0x0, 0x0, 0x2, 0x6, 0xE, 0x1E, 0x3E, 0x7E, 0xFE, 0x1FE, 0x2FE, 0x3FE];

/// The oracle's `Huff_ReadCodeLengthsOld`. Fills `syms`
/// grouped by code length via `code_prefix`; returns the
/// symbol count or -1.
fn huff_read_code_lengths_old(bits: &mut BitsF, syms: &mut [u8; 1280], code_prefix: &mut [u32; 12]) -> i32 {
    if bits.read_bit_no_refill() != 0 {
        // Gamma-run form.
        let mut sym: i32 = 0;
        let mut num_symbols: i32 = 0;
        let mut avg_bits_x4: i32 = 32;
        let forced_bits = bits.read_bits_no_refill(2) as i32;
        let thres: u32 = 1u32 << (31 - (20u32 >> forced_bits));
        let mut skip_initial_zeros = bits.read_bit() != 0;
        loop {
            if !skip_initial_zeros {
                // Run of zeros.
                if bits.bits & 0xff00_0000 == 0 {
                    return -1;
                }
                let lz = bits.bits.leading_zeros() as i32;
                sym += bits.read_bits_no_refill(2 * (lz + 1)) as i32 - 2 + 1;
                if sym >= 256 {
                    break;
                }
            }
            skip_initial_zeros = false;
            bits.refill();
            if bits.bits & 0xff00_0000 == 0 {
                return -1;
            }
            let lz = bits.bits.leading_zeros() as i32;
            let n = bits.read_bits_no_refill(2 * (lz + 1)) as i32 - 2 + 1;
            if sym + n > 256 {
                return -1;
            }
            bits.refill();
            num_symbols += n;
            let mut left = n;
            loop {
                if bits.bits < thres {
                    return -1;
                }
                let lz = bits.bits.leading_zeros() as i32;
                let v = bits.read_bits_no_refill(lz + forced_bits + 1) as i32 + ((lz - 1) << forced_bits);
                let codelen = (-(v & 1) ^ (v >> 1)) + ((avg_bits_x4 + 2) >> 2);
                if !(1..=11).contains(&codelen) {
                    return -1;
                }
                avg_bits_x4 = codelen + ((3 * avg_bits_x4 + 2) >> 2);
                bits.refill();
                syms[code_prefix[codelen as usize] as usize] = sym as u8;
                code_prefix[codelen as usize] += 1;
                sym += 1;
                left -= 1;
                if left == 0 {
                    break;
                }
            }
            if sym == 256 {
                break;
            }
        }
        if sym == 256 && num_symbols >= 2 {
            num_symbols
        } else {
            -1
        }
    } else {
        // Sparse symbol encoding.
        let num_symbols = bits.read_bits_no_refill(8) as i32;
        if num_symbols == 0 {
            return -1;
        }
        if num_symbols == 1 {
            syms[0] = bits.read_bits_no_refill(8) as u8;
        } else {
            let codelen_bits = bits.read_bits_no_refill(3) as i32;
            if codelen_bits > 4 {
                return -1;
            }
            for _ in 0..num_symbols {
                bits.refill();
                let sym = bits.read_bits_no_refill(8);
                let codelen = bits.read_bits_no_refill_zero(codelen_bits) as i32 + 1;
                if codelen > 11 {
                    return -1;
                }
                syms[code_prefix[codelen as usize] as usize] = sym as u8;
                code_prefix[codelen as usize] += 1;
            }
        }
        num_symbols
    }
}

/// The oracle's `Huff_ReadCodeLengthsNew`. Same contract as
/// the old form.
fn huff_read_code_lengths_new(bits: &mut BitsF, syms: &mut [u8; 1280], code_prefix: &mut [u32; 12]) -> i32 {
    let forced_bits = bits.read_bits_no_refill(2);
    let num_symbols = bits.read_bits_no_refill(8) as i32 + 1;
    let fluff = read_fluff(bits, num_symbols);

    let mut code_len = [0u8; 512 + 16];
    let mut br2 = Bits2::from_bits(bits);
    if !decode_golomb_rice_lengths(&mut code_len, (num_symbols + fluff) as usize, &mut br2) {
        return -1;
    }
    for b in &mut code_len[(num_symbols + fluff) as usize..(num_symbols + fluff) as usize + 16] {
        *b = 0;
    }
    if !decode_golomb_rice_bits(&mut code_len, num_symbols as usize, forced_bits, &mut br2) {
        return -1;
    }
    *bits = br2.into_bits();

    let mut running_sum: u32 = 0x1e;
    for i in 0..num_symbols as usize {
        let raw = i32::from(code_len[i]);
        let v = (-(raw & 1)) ^ (raw >> 1);
        let codelen = v + (running_sum >> 2) as i32 + 1;
        if !(1..=11).contains(&codelen) {
            return -1;
        }
        code_len[i] = codelen as u8;
        running_sum = running_sum.wrapping_add(v as u32);
    }

    let ranges = match convert_to_ranges(num_symbols, fluff, &code_len[num_symbols as usize..], bits) {
        Some(r) => r,
        None => return -1,
    };
    let mut cp = 0usize;
    for range in &ranges {
        let mut sym = i32::from(range.symbol);
        let mut n = i32::from(range.num);
        loop {
            let len = code_len[cp];
            cp += 1;
            syms[code_prefix[len as usize] as usize] = sym as u8;
            code_prefix[len as usize] += 1;
            sym += 1;
            n -= 1;
            if n == 0 {
                break;
            }
        }
    }
    num_symbols
}

/// Build the 2048-entry Huffman lookup table and return it
/// bit-reversed for the LSB-first stream readers (the
/// oracle's `Huff_MakeLut` + `ReverseBitsArray2048`, whose
/// net effect is exactly an 11-bit index reversal).
fn huff_make_rev_lut(
    prefix_cur: &[u32; 12],
    syms: &[u8; 1280],
) -> Option<([u8; 2048], [u8; 2048])> {
    let mut bits2len = [0u8; 2048];
    let mut bits2sym = [0u8; 2048];
    let mut currslot: u32 = 0;
    for i in 1..11u32 {
        let start = CODE_PREFIX_ORG[i as usize];
        let count = prefix_cur[i as usize] - start;
        if count != 0 {
            let stepsize = 1u32 << (11 - i);
            let num_to_set = count << (11 - i);
            if currslot + num_to_set > 2048 {
                return None;
            }
            for k in 0..num_to_set {
                bits2len[(currslot + k) as usize] = i as u8;
            }
            let mut p = currslot;
            for j in 0..count {
                let s = syms[(start + j) as usize];
                for k in 0..stepsize {
                    bits2sym[(p + k) as usize] = s;
                }
                p += stepsize;
            }
            currslot += num_to_set;
        }
    }
    if prefix_cur[11] - CODE_PREFIX_ORG[11] != 0 {
        let num_to_set = prefix_cur[11] - CODE_PREFIX_ORG[11];
        if currslot + num_to_set > 2048 {
            return None;
        }
        for k in 0..num_to_set {
            bits2len[(currslot + k) as usize] = 11;
            bits2sym[(currslot + k) as usize] = syms[(CODE_PREFIX_ORG[11] + k) as usize];
        }
        currslot += num_to_set;
    }
    if currslot != 2048 {
        return None;
    }
    let mut rev_len = [0u8; 2048];
    let mut rev_sym = [0u8; 2048];
    for i in 0..2048u32 {
        let r = i.reverse_bits() >> 21;
        rev_len[i as usize] = bits2len[r as usize];
        rev_sym[i as usize] = bits2sym[r as usize];
    }
    Some((rev_len, rev_sym))
}

/// State of one LSB-first Huffman sub-stream (the oracle's
/// per-stream accumulator in `HuffReader`): `ptr` is an
/// absolute stream index, `bits` the pending low bits,
/// `bitpos` the number of valid low bits at symbol start.
#[derive(Clone, Copy)]
struct HuffStream {
    ptr: i64,
    bits: u32,
    bitpos: i32,
}

/// The oracle's `Kraken_DecodeBytesCore`, scalar path only
/// (its vectorised fast path computes the same symbols; the
/// scalar loop is the semantic definition). Three interleaved
/// streams — forward from `src`, backward from `src_end`,
/// forward from `src_mid` — emit symbols round-robin into
/// `out`. All positions are absolute indices into `data`;
/// loads are taken from the whole stream buffer, as in the
/// oracle, with zero padding past its end.
#[allow(clippy::too_many_arguments)]
fn decode_bytes_core(
    data: &[u8],
    mut a: HuffStream,
    mut b: HuffStream,
    mut e: HuffStream,
    src_mid_org: i64,
    out: &mut [u8],
    rev_len: &[u8; 2048],
    rev_sym: &[u8; 2048],
) -> bool {
    let load16le = |idx: i64| -> u32 {
        let b0 = if idx >= 0 && (idx as usize) < data.len() { data[idx as usize] } else { 0 };
        let b1 = if idx + 1 >= 0 && ((idx + 1) as usize) < data.len() { data[(idx + 1) as usize] } else { 0 };
        u32::from(b0) | (u32::from(b1) << 8)
    };
    let load8 = |idx: i64| -> u32 {
        if idx >= 0 && (idx as usize) < data.len() { u32::from(data[idx as usize]) } else { 0 }
    };
    if a.ptr > b.ptr {
        return false;
    }
    let out_len = out.len() as i64;
    let mut dst: i64 = 0;
    loop {
        if dst >= out_len {
            break;
        }
        // Forward stream A.
        if b.ptr - a.ptr <= 1 {
            if b.ptr - a.ptr == 1 {
                a.bits |= load8(a.ptr) << a.bitpos;
            }
        } else {
            a.bits |= load16le(a.ptr) << a.bitpos;
        }
        let k = (a.bits & 0x7FF) as usize;
        let n = i32::from(rev_len[k]);
        a.bitpos -= n;
        a.bits >>= n;
        out[dst as usize] = rev_sym[k];
        dst += 1;
        a.ptr += i64::from((7 - a.bitpos) >> 3);
        a.bitpos &= 7;

        if dst < out_len {
            // Backward stream (from src_end down).
            if e.ptr - b.ptr <= 1 {
                if e.ptr - b.ptr == 1 {
                    e.bits |= load8(b.ptr) << e.bitpos;
                    b.bits |= load8(b.ptr) << b.bitpos;
                }
            } else {
                let v = load16le(e.ptr - 2);
                e.bits |= (((v >> 8) | (v << 8)) & 0xffff) << e.bitpos;
                b.bits |= load16le(b.ptr) << b.bitpos;
            }
            let k = (e.bits & 0x7FF) as usize;
            let n = i32::from(rev_len[k]);
            out[dst as usize] = rev_sym[k];
            dst += 1;
            e.bitpos -= n;
            e.bits >>= n;
            e.ptr -= i64::from((7 - e.bitpos) >> 3);
            e.bitpos &= 7;
            if dst < out_len {
                // Forward stream B (from src_mid).
                let k = (b.bits & 0x7FF) as usize;
                let n = i32::from(rev_len[k]);
                out[dst as usize] = rev_sym[k];
                dst += 1;
                b.bitpos -= n;
                b.bits >>= n;
                b.ptr += i64::from((7 - b.bitpos) >> 3);
                b.bitpos &= 7;
            }
        }
        if a.ptr > b.ptr || b.ptr > e.ptr {
            return false;
        }
    }
    a.ptr == src_mid_org && e.ptr == b.ptr
}

/// The oracle's `Kraken_DecodeBytes_Type12` for Huffman
/// chunk types 2 (`type12 == 1`) and 4 (`type12 == 2`).
/// Returns the oracle's return value: `src_size` on success,
/// a non-positive value for the single-symbol form (which
/// the caller then rejects, exactly as the oracle's caller
/// does), or -1 on failure.
fn decode_bytes_type12(
    data: &[u8],
    src_start: i64,
    src_size: i64,
    out: &mut [u8],
    type12: i32,
) -> i64 {
    let src_end = src_start + src_size;
    let mut bits = BitsF::new(data, src_start, src_end);
    let mut code_prefix = CODE_PREFIX_ORG;
    let mut syms = [0u8; 1280];
    let num_syms = if bits.read_bit_no_refill() == 0 {
        huff_read_code_lengths_old(&mut bits, &mut syms, &mut code_prefix)
    } else if bits.read_bit_no_refill() == 0 {
        huff_read_code_lengths_new(&mut bits, &mut syms, &mut code_prefix)
    } else {
        return -1;
    };
    if num_syms < 1 {
        return -1;
    }
    let src = bits.position();
    if num_syms == 1 {
        // The oracle memsets the output and returns
        // src - src_end (non-positive), which its caller
        // rejects; reproduce the value, not a success.
        out.fill(syms[0]);
        return src - src_end;
    }
    let (rev_len, rev_sym) = match huff_make_rev_lut(&code_prefix, &syms) {
        Some(l) => l,
        None => return -1,
    };
    let output_size = out.len() as i64;
    if type12 == 1 {
        if src + 3 > src_end {
            return -1;
        }
        let split_mid = i64::from(u16::from_le_bytes([data[src as usize], data[src as usize + 1]]));
        let s = src + 2;
        let ok = decode_bytes_core(
            data,
            HuffStream { ptr: s, bits: 0, bitpos: 0 },
            HuffStream { ptr: s + split_mid, bits: 0, bitpos: 0 },
            HuffStream { ptr: src_end, bits: 0, bitpos: 0 },
            s + split_mid,
            out,
            &rev_len,
            &rev_sym,
        );
        if !ok {
            return -1;
        }
    } else {
        if src + 6 > src_end {
            return -1;
        }
        let half = (output_size + 1) >> 1;
        let split_mid = i64::from(
            (u32::from(data[src as usize])
                | (u32::from(data[src as usize + 1]) << 8)
                | (u32::from(data[src as usize + 2]) << 16))
                & 0xFF_FFFF,
        );
        let s = src + 3;
        if split_mid > src_end - s {
            return -1;
        }
        let src_mid = s + split_mid;
        let split_left = i64::from(u16::from_le_bytes([data[s as usize], data[s as usize + 1]]));
        let s2 = s + 2;
        if src_mid - s2 < split_left + 2 || src_end - src_mid < 3 {
            return -1;
        }
        let split_right = i64::from(u16::from_le_bytes([data[src_mid as usize], data[src_mid as usize + 1]]));
        if src_end - (src_mid + 2) < split_right + 2 {
            return -1;
        }
        let (out_l, out_r) = out.split_at_mut(half as usize);
        let ok = decode_bytes_core(
            data,
            HuffStream { ptr: s2, bits: 0, bitpos: 0 },
            HuffStream { ptr: s2 + split_left, bits: 0, bitpos: 0 },
            HuffStream { ptr: src_mid, bits: 0, bitpos: 0 },
            s2 + split_left,
            out_l,
            &rev_len,
            &rev_sym,
        );
        if !ok {
            return -1;
        }
        let ok = decode_bytes_core(
            data,
            HuffStream { ptr: src_mid + 2, bits: 0, bitpos: 0 },
            HuffStream { ptr: src_mid + 2 + split_right, bits: 0, bitpos: 0 },
            HuffStream { ptr: src_end, bits: 0, bitpos: 0 },
            src_mid + 2 + split_right,
            out_r,
            &rev_len,
            &rev_sym,
        );
        if !ok {
            return -1;
        }
    }
    src_size
}

/// Symbol/weight tables of a tANS chunk (the oracle's
/// `TansData`): weight-1 symbols in `a`, `(symbol << 16) |
/// weight` entries in `b`.
struct TansData {
    a: Vec<u8>,
    b: Vec<u32>,
}

/// The oracle's `Tans_DecodeTable`.
fn tans_decode_table(bits: &mut BitsF, l_bits: i32) -> Option<TansData> {
    bits.refill();
    if bits.read_bit_no_refill() != 0 {
        // Golomb-Rice coded form.
        let q = bits.read_bits_no_refill(3) as i32;
        let num_symbols = bits.read_bits_no_refill(8) as i32 + 1;
        if num_symbols < 2 {
            return None;
        }
        let fluff = read_fluff(bits, num_symbols);
        let total = (fluff + num_symbols) as usize;
        let mut rice = [0u8; 512 + 16];
        let mut br2 = Bits2::from_bits(bits);
        if !decode_golomb_rice_lengths(&mut rice, total, &mut br2) {
            return None;
        }
        *bits = br2.into_bits();
        let ranges = convert_to_ranges(num_symbols, fluff, &rice[num_symbols as usize..], bits)?;
        bits.refill();
        let l = 1i32 << l_bits;
        let mut cur = 0usize;
        let mut average: i32 = 6;
        let mut somesum: i32 = 0;
        let mut data = TansData { a: Vec::new(), b: Vec::new() };
        for range in &ranges {
            let mut symbol = i32::from(range.symbol);
            let mut num = i32::from(range.num);
            loop {
                bits.refill();
                let nextra = q + i32::from(rice[cur]);
                cur += 1;
                if nextra > 15 {
                    return None;
                }
                let v0 = bits.read_bits_no_refill_zero(nextra) as i32 + (1 << nextra) - (1 << q);
                let average_div4 = average >> 2;
                let mut limit = 2 * average_div4;
                let mut v = v0;
                if v <= limit {
                    v = average_div4 + (-(v & 1) ^ (v >> 1));
                }
                if limit > v {
                    limit = v;
                }
                v += 1;
                average += limit - average_div4;
                if v == 1 {
                    data.a.push(symbol as u8);
                } else {
                    data.b.push(((symbol as u32) << 16) + v as u32);
                }
                somesum += v;
                symbol += 1;
                num -= 1;
                if num == 0 {
                    break;
                }
            }
        }
        if somesum != l {
            return None;
        }
        Some(data)
    } else {
        // Explicit delta-coded form.
        let l = 1i32 << l_bits;
        let mut seen = [false; 256];
        let count = bits.read_bits_no_refill(3) as i32 + 1;
        let bits_per_sym = bsr(l_bits as u32) as i32 + 1;
        let max_delta_bits = bits.read_bits_no_refill(bits_per_sym) as i32;
        if max_delta_bits == 0 || max_delta_bits > l_bits {
            return None;
        }
        let mut data = TansData { a: Vec::new(), b: Vec::new() };
        let mut weight: i32 = 0;
        let mut total_weights: i32 = 0;
        for _ in 0..count {
            bits.refill();
            let sym = bits.read_bits_no_refill(8) as usize;
            if seen[sym] {
                return None;
            }
            let delta = bits.read_bits_no_refill(max_delta_bits) as i32;
            weight += delta;
            if weight == 0 {
                return None;
            }
            seen[sym] = true;
            if weight == 1 {
                data.a.push(sym as u8);
            } else {
                data.b.push(((sym as u32) << 16) + weight as u32);
            }
            total_weights += weight;
        }
        bits.refill();
        let sym = bits.read_bits_no_refill(8) as usize;
        if seen[sym] {
            return None;
        }
        if l - total_weights < weight || l - total_weights <= 1 {
            return None;
        }
        data.b.push(((sym as u32) << 16) + (l - total_weights) as u32);
        // SimpleSort (insertion sort) on both tables.
        for i in 1..data.a.len() {
            let t = data.a[i];
            let mut j = i;
            while j > 0 && t < data.a[j - 1] {
                data.a[j] = data.a[j - 1];
                j -= 1;
            }
            data.a[j] = t;
        }
        for i in 1..data.b.len() {
            let t = data.b[i];
            let mut j = i;
            while j > 0 && t < data.b[j - 1] {
                data.b[j] = data.b[j - 1];
                j -= 1;
            }
            data.b[j] = t;
        }
        Some(data)
    }
}

/// One tANS lookup entry (the oracle's `TansLutEnt`).
#[derive(Clone, Copy)]
struct TansLutEnt {
    x: u32,
    bits_x: u8,
    symbol: u8,
    w: u16,
}

/// The oracle's `Tans_InitLut`: distribute the weight-1
/// symbols over the tail slots and the heavier symbols over
/// the four interleaved allocation streams.
fn tans_init_lut(tans_data: &TansData, l_bits: i32) -> Vec<TansLutEnt> {
    let l = (1usize << l_bits) as i32;
    let a_used = tans_data.a.len() as i32;
    let slots_left = l - a_used;
    let sa = slots_left >> 2;
    let mut pointers = [0i32; 4];
    pointers[0] = 0;
    let mut sb = sa + i32::from((slots_left & 3) > 0);
    pointers[1] = sb;
    sb += sa + i32::from((slots_left & 3) > 1);
    pointers[2] = sb;
    sb += sa + i32::from((slots_left & 3) > 2);
    pointers[3] = sb;

    let blank = TansLutEnt { x: 0, bits_x: 0, symbol: 0, w: 0 };
    let mut lut = vec![blank; l as usize];
    {
        let le = TansLutEnt { x: (1 << l_bits) - 1, bits_x: l_bits as u8, symbol: 0, w: 0 };
        for i in 0..a_used {
            let mut e = le;
            e.symbol = tans_data.a[i as usize];
            lut[(slots_left + i) as usize] = e;
        }
    }
    let mut weights_sum: i32 = 0;
    for &entry in &tans_data.b {
        let weight = (entry & 0xffff) as i32;
        let symbol = (entry >> 16) as u8;
        if weight > 4 {
            let sym_bits = bsr(weight as u32) as i32;
            let mut z = l_bits - sym_bits;
            let mut le = TansLutEnt {
                symbol,
                bits_x: z as u8,
                x: (1 << z) - 1,
                w: ((l - 1) & (weight << z)) as u16,
            };
            let mut what_to_add = 1 << z;
            let mut x_left = (1 << (sym_bits + 1)) - weight;
            for j in 0..4 {
                let mut dst = pointers[j];
                let y = (weight + ((weights_sum - j as i32 - 1) & 3)) >> 2;
                if x_left >= y {
                    for _ in 0..y {
                        lut[dst as usize] = le;
                        dst += 1;
                        le.w = le.w.wrapping_add(what_to_add as u16);
                    }
                    x_left -= y;
                } else {
                    for _ in 0..x_left {
                        lut[dst as usize] = le;
                        dst += 1;
                        le.w = le.w.wrapping_add(what_to_add as u16);
                    }
                    z -= 1;
                    what_to_add >>= 1;
                    le.bits_x = z as u8;
                    le.w = 0;
                    le.x >>= 1;
                    for _ in 0..(y - x_left) {
                        lut[dst as usize] = le;
                        dst += 1;
                        le.w = le.w.wrapping_add(what_to_add as u16);
                    }
                    x_left = weight;
                }
                pointers[j] = dst;
            }
        } else {
            debug_assert!(weight > 0);
            let mut bits = (((1u32 << weight) - 1) << (weights_sum & 3)) as u32;
            bits |= bits >> 4;
            let mut n = weight;
            let mut ww = weight;
            loop {
                let idx = bsf(bits);
                bits &= bits - 1;
                let dst = pointers[idx as usize];
                pointers[idx as usize] += 1;
                let weight_bits = bsr(ww as u32) as i32;
                lut[dst as usize] = TansLutEnt {
                    symbol,
                    bits_x: (l_bits - weight_bits) as u8,
                    x: (1 << (l_bits - weight_bits)) - 1,
                    w: ((l - 1) & (ww << (l_bits - weight_bits))) as u16,
                };
                ww += 1;
                n -= 1;
                if n == 0 {
                    break;
                }
            }
        }
        weights_sum += weight;
    }
    lut
}

/// Load a little-endian u32 from the stream buffer with
/// zero padding past its end (the oracle reads through raw
/// pointers inside one allocation; padding matches its
/// bit-reader behaviour at the buffer edge).
fn load32le(data: &[u8], idx: i64) -> u32 {
    let mut v = 0u32;
    for i in 0..4 {
        let p = idx + i;
        if p >= 0 && (p as usize) < data.len() {
            v |= u32::from(data[p as usize]) << (8 * i);
        }
    }
    v
}

/// Load a byte-swapped (big-endian) u32 ending at `idx`
/// (exclusive), zero padded below index 0.
fn load32be_below(data: &[u8], idx: i64) -> u32 {
    load32le(data, idx - 4).swap_bytes()
}

/// The oracle's `Krak_DecodeTans` (entropy chunk type 1).
fn decode_tans(data: &[u8], src_start: i64, src_size: i64, out: &mut [u8]) -> i64 {
    let dst_size = out.len() as i64;
    if src_size < 8 || dst_size < 5 {
        return -1;
    }
    let src_end = src_start + src_size;
    let mut br = BitsF::new(data, src_start, src_end);
    if br.read_bit_no_refill() != 0 {
        return -1; // reserved bit
    }
    let l_bits = br.read_bits_no_refill(2) as i32 + 8;
    let tans_data = match tans_decode_table(&mut br, l_bits) {
        Some(t) => t,
        None => return -1,
    };
    let src = br.position();
    if src >= src_end {
        return -1;
    }
    let lut = tans_init_lut(&tans_data, l_bits);

    // Read out the initial states (the oracle's
    // Krak_DecodeTans prologue).
    let l_mask = (1u32 << l_bits) - 1;
    let mut bits_f = load32le(data, src);
    let mut fwd = src + 4;
    let mut bits_b = load32be_below(data, src_end);
    let bwd = src_end - 4;
    let mut bitpos_f: i32 = 32;
    let mut bitpos_b: i32 = 32;
    let mut state = [0u32; 5];
    state[0] = bits_f & l_mask;
    state[1] = bits_b & l_mask;
    bits_f >>= l_bits;
    bitpos_f -= l_bits;
    bits_b >>= l_bits;
    bitpos_b -= l_bits;
    state[2] = bits_f & l_mask;
    state[3] = bits_b & l_mask;
    bits_f >>= l_bits;
    bitpos_f -= l_bits;
    bits_b >>= l_bits;
    bitpos_b -= l_bits;
    bits_f |= load32le(data, fwd) << bitpos_f;
    fwd += i64::from((31 - bitpos_f) >> 3);
    bitpos_f |= 24;
    state[4] = bits_f & l_mask;
    bits_f >>= l_bits;
    bitpos_f -= l_bits;

    let mut ptr_f = fwd - i64::from(bitpos_f >> 3);
    let bitpos_f = bitpos_f & 7;
    let mut ptr_b = bwd + i64::from(bitpos_b >> 3);
    let bitpos_b = bitpos_b & 7;

    // The oracle's Tans_Decode main loop: forward rounds for
    // all five states, then backward rounds, until the
    // output region (all but the last five bytes) is full.
    if ptr_f > ptr_b {
        return -1;
    }
    let dst_end = dst_size - 5;
    let mut dst: i64 = 0;
    let mut bits_f = bits_f;
    let mut bits_b = bits_b;
    let mut bitpos_f = bitpos_f;
    let mut bitpos_b = bitpos_b;
    if dst < dst_end {
        'outer: loop {
            // Forward refill + rounds 0,1.
            bits_f |= load32le(data, ptr_f) << bitpos_f;
            ptr_f += i64::from((31 - bitpos_f) >> 3);
            bitpos_f |= 24;
            for s in 0..2 {
                if state[s] as usize >= lut.len() {
                    return -1;
                }
                let e = lut[state[s] as usize];
                out[dst as usize] = e.symbol;
                dst += 1;
                bitpos_f -= i32::from(e.bits_x);
                state[s] = (bits_f & e.x) + u32::from(e.w);
                bits_f >>= e.bits_x;
                if dst >= dst_end {
                    break 'outer;
                }
            }
            // Forward refill + rounds 2,3.
            bits_f |= load32le(data, ptr_f) << bitpos_f;
            ptr_f += i64::from((31 - bitpos_f) >> 3);
            bitpos_f |= 24;
            for s in 2..4 {
                if state[s] as usize >= lut.len() {
                    return -1;
                }
                let e = lut[state[s] as usize];
                out[dst as usize] = e.symbol;
                dst += 1;
                bitpos_f -= i32::from(e.bits_x);
                state[s] = (bits_f & e.x) + u32::from(e.w);
                bits_f >>= e.bits_x;
                if dst >= dst_end {
                    break 'outer;
                }
            }
            // Forward refill + round 4.
            bits_f |= load32le(data, ptr_f) << bitpos_f;
            ptr_f += i64::from((31 - bitpos_f) >> 3);
            bitpos_f |= 24;
            {
                if state[4] as usize >= lut.len() {
                    return -1;
                }
                let e = lut[state[4] as usize];
                out[dst as usize] = e.symbol;
                dst += 1;
                bitpos_f -= i32::from(e.bits_x);
                state[4] = (bits_f & e.x) + u32::from(e.w);
                bits_f >>= e.bits_x;
                if dst >= dst_end {
                    break 'outer;
                }
            }
            // Backward refill + rounds 0,1.
            bits_b |= load32be_below(data, ptr_b) << bitpos_b;
            ptr_b -= i64::from((31 - bitpos_b) >> 3);
            bitpos_b |= 24;
            for s in 0..2 {
                if state[s] as usize >= lut.len() {
                    return -1;
                }
                let e = lut[state[s] as usize];
                out[dst as usize] = e.symbol;
                dst += 1;
                bitpos_b -= i32::from(e.bits_x);
                state[s] = (bits_b & e.x) + u32::from(e.w);
                bits_b >>= e.bits_x;
                if dst >= dst_end {
                    break 'outer;
                }
            }
            // Backward refill + rounds 2,3.
            bits_b |= load32be_below(data, ptr_b) << bitpos_b;
            ptr_b -= i64::from((31 - bitpos_b) >> 3);
            bitpos_b |= 24;
            for s in 2..4 {
                if state[s] as usize >= lut.len() {
                    return -1;
                }
                let e = lut[state[s] as usize];
                out[dst as usize] = e.symbol;
                dst += 1;
                bitpos_b -= i32::from(e.bits_x);
                state[s] = (bits_b & e.x) + u32::from(e.w);
                bits_b >>= e.bits_x;
                if dst >= dst_end {
                    break 'outer;
                }
            }
            // Backward refill + round 4.
            bits_b |= load32be_below(data, ptr_b) << bitpos_b;
            ptr_b -= i64::from((31 - bitpos_b) >> 3);
            bitpos_b |= 24;
            {
                if state[4] as usize >= lut.len() {
                    return -1;
                }
                let e = lut[state[4] as usize];
                out[dst as usize] = e.symbol;
                dst += 1;
                bitpos_b -= i32::from(e.bits_x);
                state[4] = (bits_b & e.x) + u32::from(e.w);
                bits_b >>= e.bits_x;
                if dst >= dst_end {
                    break 'outer;
                }
            }
        }
    }
    if ptr_b - ptr_f + i64::from(bitpos_f >> 3) + i64::from(bitpos_b >> 3) != 0 {
        return -1;
    }
    if state.iter().any(|&s| s & !0xFF != 0) {
        return -1;
    }
    for (i, &s) in state.iter().enumerate() {
        out[(dst_end + i as i64) as usize] = s as u8;
    }
    src_size
}

/// The oracle's `Krak_DecodeRLE` (entropy chunk type 3).
/// `budget` bounds the scratch the nested prefix decode may
/// claim, as in the oracle.
fn decode_rle(data: &[u8], src_start: i64, src_size: i64, out: &mut [u8], budget: usize, depth: u32) -> i64 {
    if src_size == 1 {
        let v = data[src_start as usize];
        out.fill(v);
        return 1;
    }
    if src_size <= 0 {
        return -1;
    }
    // The command region: literal bytes are read from its
    // front, commands from its back. When the first byte is
    // nonzero, the region's head is itself an entropy chunk
    // whose decoding replaces it.
    let mut cmd_buf: Vec<u8>;
    let mut cmd_ptr = 1usize; // plain form: literal data starts past the flag byte
    let cmd: &[u8] = if data[src_start as usize] != 0 {
        let (used, decoded) = match decode_bytes(data, src_start, src_start + src_size, budget, true, budget, depth + 1) {
            Some(r) => r,
            None => return -1,
        };
        if used <= 0 {
            return -1;
        }
        let cmd_len = (src_size - used) as usize + decoded.len();
        if cmd_len > budget {
            return -1;
        }
        cmd_buf = Vec::with_capacity(cmd_len);
        cmd_buf.extend_from_slice(&decoded);
        cmd_buf.extend_from_slice(&data[(src_start + used) as usize..(src_start + src_size) as usize]);
        cmd_ptr = 0; // nested form: commands start at the region head
        &cmd_buf
    } else {
        &data[src_start as usize..(src_start + src_size) as usize]
    };
    let dst_size = out.len();
    let mut cmd_end = cmd.len();
    let mut dst = 0usize;
    let mut rle_byte = 0u8;
    while cmd_ptr < cmd_end {
        let cmd_byte = cmd[cmd_end - 1];
        if cmd_byte.wrapping_sub(1) >= 0x2f {
            cmd_end -= 1;
            let bytes_to_copy = ((-1i32 - i32::from(cmd_byte)) & 0xF) as usize;
            let bytes_to_rle = (cmd_byte >> 4) as usize;
            if dst_size - dst < bytes_to_copy + bytes_to_rle || cmd_end - cmd_ptr < bytes_to_copy {
                return -1;
            }
            out[dst..dst + bytes_to_copy].copy_from_slice(&cmd[cmd_ptr..cmd_ptr + bytes_to_copy]);
            cmd_ptr += bytes_to_copy;
            dst += bytes_to_copy;
            out[dst..dst + bytes_to_rle].fill(rle_byte);
            dst += bytes_to_rle;
        } else if cmd_byte >= 0x10 {
            if cmd_end < 2 {
                return -1;
            }
            let data16 = u16::from_le_bytes([cmd[cmd_end - 2], cmd[cmd_end - 1]]).wrapping_sub(4096);
            cmd_end -= 2;
            let bytes_to_copy = (data16 & 0x3F) as usize;
            let bytes_to_rle = (data16 >> 6) as usize;
            if dst_size - dst < bytes_to_copy + bytes_to_rle || cmd_end - cmd_ptr < bytes_to_copy {
                return -1;
            }
            out[dst..dst + bytes_to_copy].copy_from_slice(&cmd[cmd_ptr..cmd_ptr + bytes_to_copy]);
            cmd_ptr += bytes_to_copy;
            dst += bytes_to_copy;
            out[dst..dst + bytes_to_rle].fill(rle_byte);
            dst += bytes_to_rle;
        } else if cmd_byte == 1 {
            if cmd_ptr >= cmd.len() {
                return -1;
            }
            rle_byte = cmd[cmd_ptr];
            cmd_ptr += 1;
            cmd_end -= 1;
        } else if cmd_byte >= 9 {
            if cmd_end < 2 {
                return -1;
            }
            let bytes_to_rle = (u16::from_le_bytes([cmd[cmd_end - 2], cmd[cmd_end - 1]]).wrapping_sub(0x8ff)) as usize * 128;
            cmd_end -= 2;
            if dst_size - dst < bytes_to_rle {
                return -1;
            }
            out[dst..dst + bytes_to_rle].fill(rle_byte);
            dst += bytes_to_rle;
        } else {
            if cmd_end < 2 {
                return -1;
            }
            let bytes_to_copy = (u16::from_le_bytes([cmd[cmd_end - 2], cmd[cmd_end - 1]]).wrapping_sub(511)) as usize * 64;
            cmd_end -= 2;
            if cmd_end - cmd_ptr < bytes_to_copy || dst_size - dst < bytes_to_copy {
                return -1;
            }
            out[dst..dst + bytes_to_copy].copy_from_slice(&cmd[cmd_ptr..cmd_ptr + bytes_to_copy]);
            dst += bytes_to_copy;
            cmd_ptr += bytes_to_copy;
        }
    }
    if cmd_end != cmd_ptr {
        return -1;
    }
    if dst != dst_size {
        return -1;
    }
    src_size
}

/// The oracle's `Kraken_GetBlockSize`: read a chunk header
/// and report (consumed, decoded size).
fn get_block_size(data: &[u8], src_start: i64, src_end: i64, dest_capacity: i64) -> Option<(i64, i64)> {
    if src_end - src_start < 2 {
        return None;
    }
    let b0 = data[src_start as usize];
    let chunk_type = (b0 >> 4) & 0x7;
    if chunk_type == 0 {
        let (size, hdr) = if b0 >= 0x80 {
            if src_end - src_start < 2 {
                return None;
            }
            (i64::from(((u32::from(b0) << 8) | u32::from(data[src_start as usize + 1])) & 0xFFF), 2)
        } else {
            if src_end - src_start < 3 {
                return None;
            }
            let v = (u32::from(b0) << 16)
                | (u32::from(data[src_start as usize + 1]) << 8)
                | u32::from(data[src_start as usize + 2]);
            if v & !0x3_FFFF != 0 {
                return None;
            }
            (i64::from(v), 3)
        };
        if size > dest_capacity || src_end - src_start - hdr < size {
            return None;
        }
        return Some((hdr + size, size));
    }
    if chunk_type >= 6 {
        return None;
    }
    let (src_size, dst_size, hdr) = parse_entropy_header(data, src_start, src_end)?;
    if src_end - src_start - hdr < src_size || dst_size > dest_capacity {
        return None;
    }
    Some((src_size, dst_size))
}

/// Parse the size header shared by entropy chunk types
/// 1..=5: returns (src_size, dst_size, header_len).
fn parse_entropy_header(data: &[u8], src_start: i64, src_end: i64) -> Option<(i64, i64, i64)> {
    let b0 = data[src_start as usize];
    if b0 >= 0x80 {
        if src_end - src_start < 3 {
            return None;
        }
        let bits = (u32::from(b0) << 16)
            | (u32::from(data[src_start as usize + 1]) << 8)
            | u32::from(data[src_start as usize + 2]);
        let src_size = i64::from(bits & 0x3FF);
        let dst_size = src_size + i64::from((bits >> 10) & 0x3FF) + 1;
        Some((src_size, dst_size, 3))
    } else {
        if src_end - src_start < 5 {
            return None;
        }
        let bits = (u32::from(data[src_start as usize + 1]) << 24)
            | (u32::from(data[src_start as usize + 2]) << 16)
            | (u32::from(data[src_start as usize + 3]) << 8)
            | u32::from(data[src_start as usize + 4]);
        let src_size = i64::from(bits & 0x3_FFFF);
        let dst_size = i64::from(((bits >> 18) | (u32::from(b0) << 14)) & 0x3_FFFF) + 1;
        if src_size >= dst_size {
            return None;
        }
        Some((src_size, dst_size, 5))
    }
}

/// The oracle's `Kraken_DecodeBytes`: decode one entropy
/// chunk at `src_start` (region ends at `src_end`) into a
/// fresh buffer. `capacity` bounds the decoded size (the
/// caller's remaining output/scratch room, as in the
/// oracle). Returns (total consumed incl. header, decoded
/// bytes). The oracle's no-copy aliasing form is always
/// materialised as a copy here; the bytes are identical.
fn decode_bytes(
    data: &[u8],
    src_start: i64,
    src_end: i64,
    capacity: usize,
    force_memmove: bool,
    budget: usize,
    depth: u32,
) -> Option<(i64, Vec<u8>)> {
    let _ = force_memmove; // materialisation makes this moot
    if depth > MAX_CHUNK_DEPTH {
        return None;
    }
    if src_end - src_start < 2 {
        return None;
    }
    let b0 = data[src_start as usize];
    let chunk_type = (b0 >> 4) & 0x7;
    if chunk_type == 0 {
        let (size, hdr) = if b0 >= 0x80 {
            (i64::from(((u32::from(b0) << 8) | u32::from(data[src_start as usize + 1])) & 0xFFF), 2)
        } else {
            if src_end - src_start < 3 {
                return None;
            }
            let v = (u32::from(b0) << 16)
                | (u32::from(data[src_start as usize + 1]) << 8)
                | u32::from(data[src_start as usize + 2]);
            if v & !0x3_FFFF != 0 {
                return None;
            }
            (i64::from(v), 3)
        };
        if size as usize > capacity || src_end - src_start - hdr < size {
            return None;
        }
        let start = (src_start + hdr) as usize;
        return Some((hdr + size, data[start..start + size as usize].to_vec()));
    }
    if chunk_type >= 6 {
        return None;
    }
    let (src_size, dst_size, hdr) = parse_entropy_header(data, src_start, src_end)?;
    if src_end - src_start - hdr < src_size || dst_size as usize > capacity {
        return None;
    }
    let body = src_start + hdr;
    let mut out = vec![0u8; dst_size as usize];
    let used = match chunk_type {
        2 | 4 => decode_bytes_type12(data, body, src_size, &mut out, i32::from(chunk_type) >> 1),
        5 => decode_recursive(data, body, src_size, &mut out, budget, depth + 1),
        3 => decode_rle(data, body, src_size, &mut out, budget, depth + 1),
        1 => decode_tans(data, body, src_size, &mut out),
        _ => unreachable!(),
    };
    if used != src_size {
        return None;
    }
    Some((hdr + src_size, out))
}

/// Deepest nesting of chunk-type-5 (recursive) chunks this
/// decoder follows. The oracle recurses until its scratch
/// is exhausted; real streams nest at most a couple of
/// levels. The cap keeps adversarial nesting from
/// exhausting the stack (estate bounded-work rule).
const MAX_CHUNK_DEPTH: u32 = 32;

/// Total scratch the oracle's decoder owns; nested decodes
/// draw their capacity from it.
const SCRATCH_TOTAL: usize = 0x6C000;

/// Bit masks of `n + 1` low bits for `n` in 0..=31 (the
/// oracle's `bitmasks` table).
fn bitmask(n: i32) -> u32 {
    if n >= 31 {
        u32::MAX
    } else {
        (1u32 << (n + 1)) - 1
    }
}

/// The oracle's `Krak_DecodeRecursive` (entropy chunk
/// type 5): either `n` sequential entropy chunks filling
/// the output, or one MultiArray assembly.
fn decode_recursive(data: &[u8], src_start: i64, src_size: i64, out: &mut [u8], budget: usize, depth: u32) -> i64 {
    if src_size < 6 {
        return -1;
    }
    let src_end = src_start + src_size;
    let n = i32::from(data[src_start as usize] & 0x7f);
    if n < 2 {
        return -1;
    }
    if data[src_start as usize] & 0x80 == 0 {
        let mut pos = src_start + 1;
        let mut out_pos = 0usize;
        for _ in 0..n {
            let (used, bytes) = match decode_bytes(data, pos, src_end, out.len() - out_pos, true, budget, depth) {
                Some(r) => r,
                None => return -1,
            };
            out[out_pos..out_pos + bytes.len()].copy_from_slice(&bytes);
            out_pos += bytes.len();
            pos += used;
        }
        if out_pos != out.len() {
            return -1;
        }
        pos - src_start
    } else {
        let (consumed, total) = match decode_multi_array(data, src_start, src_end, out, budget, depth) {
            Some(r) => r,
            None => return -1,
        };
        if total as usize != out.len() {
            return -1;
        }
        consumed
    }
}

/// The oracle's `Kraken_DecodeMultiArray` with a single
/// output array (the only arity the recursive chunk form
/// requests). Returns (consumed, total entropy size).
fn decode_multi_array(
    data: &[u8],
    src_start: i64,
    src_end: i64,
    out: &mut [u8],
    budget: usize,
    depth: u32,
) -> Option<(i64, i64)> {
    if src_end - src_start < 4 {
        return None;
    }
    let first = data[src_start as usize];
    if first & 0x80 == 0 {
        return None;
    }
    let num_arrays = i32::from(first & 0x3f);
    let mut pos = src_start + 1;
    const ARRAY_COUNT: i64 = 1;
    if num_arrays == 0 {
        // Sequential form: decode ARRAY_COUNT chunks in a
        // row into the output.
        let mut total = 0i64;
        let mut out_pos = 0usize;
        for _ in 0..ARRAY_COUNT {
            let (used, bytes) = decode_bytes(data, pos, src_end, out.len() - out_pos, true, budget, depth)?;
            out[out_pos..out_pos + bytes.len()].copy_from_slice(&bytes);
            out_pos += bytes.len();
            total += bytes.len() as i64;
            pos += used;
        }
        return Some((pos - src_start, total));
    }
    if num_arrays > 32 {
        // The oracle's fixed tables hold 32 arrays.
        return None;
    }
    // Decode the entropy arrays.
    let mut entropy: Vec<Vec<u8>> = Vec::with_capacity(num_arrays as usize);
    let mut total_size = 0i64;
    for _ in 0..num_arrays {
        let (used, bytes) = decode_bytes(data, pos, src_end, budget, false, budget, depth)?;
        total_size += bytes.len() as i64;
        entropy.push(bytes);
        pos += used;
    }
    if src_end - pos < 3 {
        return None;
    }
    let q = u16::from_le_bytes([data[pos as usize], data[pos as usize + 1]]) as i32;
    pos += 2;
    let (_, num_indexes) = get_block_size(data, pos, src_end, total_size)?;
    let mut num_lens = num_indexes - ARRAY_COUNT;
    if num_lens < 1 {
        return None;
    }
    let interval_indexes: Vec<u8>;
    let interval_lenlog2: Vec<u8>;
    if q & 0x8000 != 0 {
        let (used, bytes) = decode_bytes(data, pos, src_end, num_indexes as usize, false, budget, depth)?;
        if bytes.len() as i64 != num_indexes {
            return None;
        }
        pos += used;
        interval_lenlog2 = bytes.iter().map(|t| t >> 4).collect();
        interval_indexes = bytes.iter().map(|t| t & 0xF).collect();
        num_lens = num_indexes;
    } else {
        let (used, bytes) = decode_bytes(data, pos, src_end, num_indexes as usize, false, budget, depth)?;
        if bytes.len() as i64 != num_indexes {
            return None;
        }
        pos += used;
        interval_indexes = bytes;
        let lenlog2_size = num_indexes - ARRAY_COUNT;
        let (used, bytes) = decode_bytes(data, pos, src_end, lenlog2_size as usize, false, budget, depth)?;
        if bytes.len() as i64 != lenlog2_size {
            return None;
        }
        pos += used;
        if bytes.iter().any(|&v| v > 16) {
            return None;
        }
        interval_lenlog2 = bytes;
    }
    // The variable-bit interval values, read alternately
    // from the front (big-endian) and back (little-endian)
    // of the varbits region.
    let varbits_len = i64::from(q & 0x3FFF);
    if src_end - pos < varbits_len {
        return None;
    }
    let region = pos;
    let mut f = region;
    let mut b = region + varbits_len;
    let mut bits_f: u32 = 0;
    let mut bits_b: u32 = 0;
    let mut bitpos_f: i32 = 24;
    let mut bitpos_b: i32 = 24;
    let mut decoded_intervals = vec![0u32; num_lens as usize];
    let mut i = 0i64;
    while i + 2 <= num_lens {
        bits_f |= load32le(data, f).swap_bytes() >> (24 - bitpos_f);
        f += i64::from((bitpos_f + 7) >> 3);
        bits_b |= load32le(data, b - 4) >> (24 - bitpos_b);
        b -= i64::from((bitpos_b + 7) >> 3);
        let nbits_f = i32::from(interval_lenlog2[i as usize]);
        let nbits_b = i32::from(interval_lenlog2[(i + 1) as usize]);
        bits_f = (bits_f | 1).rotate_left(nbits_f as u32);
        bitpos_f += nbits_f - 8 * ((bitpos_f + 7) >> 3);
        bits_b = (bits_b | 1).rotate_left(nbits_b as u32);
        bitpos_b += nbits_b - 8 * ((bitpos_b + 7) >> 3);
        decoded_intervals[i as usize] = bits_f & bitmask(nbits_f);
        bits_f &= !bitmask(nbits_f);
        decoded_intervals[(i + 1) as usize] = bits_b & bitmask(nbits_b);
        bits_b &= !bitmask(nbits_b);
        i += 2;
    }
    if i < num_lens {
        bits_f |= load32le(data, f).swap_bytes() >> (24 - bitpos_f);
        let nbits_f = i32::from(interval_lenlog2[i as usize]);
        bits_f = (bits_f | 1).rotate_left(nbits_f as u32);
        decoded_intervals[i as usize] = bits_f & bitmask(nbits_f);
    }
    if interval_indexes[(num_indexes - 1) as usize] != 0 {
        return None;
    }
    // Assemble the output array from the entropy arrays.
    let increment_leni: i64 = if q & 0x8000 != 0 { 1 } else { 0 };
    let mut indi = 0i64;
    let mut leni = 0i64;
    let mut entropy_pos = vec![0usize; num_arrays as usize];
    let mut out_pos = 0usize;
    for _ in 0..ARRAY_COUNT {
        if indi >= num_indexes {
            return None;
        }
        loop {
            let source = i64::from(interval_indexes[indi as usize]);
            indi += 1;
            if source == 0 {
                break;
            }
            if source > i64::from(num_arrays) {
                return None;
            }
            if leni >= num_lens {
                return None;
            }
            let cur_len = decoded_intervals[leni as usize] as usize;
            leni += 1;
            let s = (source - 1) as usize;
            if cur_len > entropy[s].len() - entropy_pos[s] || cur_len > out.len() - out_pos {
                return None;
            }
            out[out_pos..out_pos + cur_len]
                .copy_from_slice(&entropy[s][entropy_pos[s]..entropy_pos[s] + cur_len]);
            entropy_pos[s] += cur_len;
            out_pos += cur_len;
        }
        leni += increment_leni;
    }
    if indi != num_indexes || leni != num_lens {
        return None;
    }
    for s in 0..num_arrays as usize {
        if entropy_pos[s] != entropy[s].len() {
            return None;
        }
    }
    Some((region + varbits_len - src_start, total_size))
}

/// The decoded LZ stage tables of one sub-chunk.
struct LzTable {
    cmd: Vec<u8>,
    offs: Vec<i32>,
    lit: Vec<u8>,
    len: Vec<i32>,
}

/// The oracle's `Kraken_UnpackOffsets`: expand the packed
/// offset and length streams out of the bit reservoir that
/// follows the entropy streams in the chunk.
fn unpack_offsets(
    data: &[u8],
    src_start: i64,
    src_end: i64,
    packed_offs: &[u8],
    packed_extra: Option<&[u8]>,
    multi_dist_scale: i32,
    packed_len: &[u8],
) -> Option<(Vec<i32>, Vec<i32>)> {
    let mut bits_a = BitsF::new(data, src_start, src_end);
    let mut bits_b = BitsB::new(data, src_end, src_start);
    // The u32 length count is coded at the reservoir's tail.
    if bits_b.bits < 0x2000 {
        return None;
    }
    let mut n = 31 - bsr(bits_b.bits) as i32;
    bits_b.bitpos += n;
    bits_b.bits <<= n;
    bits_b.refill();
    n += 1;
    let u32_len_stream_size = (bits_b.bits >> (32 - n)).wrapping_sub(1);
    bits_b.bitpos += n;
    bits_b.bits <<= n;
    bits_b.refill();

    let mut offs: Vec<i32> = Vec::with_capacity(packed_offs.len());
    if multi_dist_scale == 0 {
        for (i, &pb) in packed_offs.iter().enumerate() {
            let d = if i % 2 == 0 {
                bits_a.read_distance(u32::from(pb))
            } else {
                bits_b.read_distance(u32::from(pb))
            };
            offs.push((d as i32).wrapping_neg());
        }
    } else {
        for (i, &pb) in packed_offs.iter().enumerate() {
            let cmd = u32::from(pb);
            if (cmd >> 3) > 26 {
                return None;
            }
            let extra = if i % 2 == 0 {
                bits_a.read_more_than_24_bits((cmd >> 3) as i32)
            } else {
                bits_b.read_more_than_24_bits((cmd >> 3) as i32)
            };
            let offs_val = ((8 + (cmd & 7)) << (cmd >> 3)) | extra;
            offs.push(8i32.wrapping_sub(offs_val as i32));
        }
        if multi_dist_scale != 1 {
            let extra = packed_extra?;
            if extra.len() < offs.len() {
                return None;
            }
            for (i, o) in offs.iter_mut().enumerate() {
                *o = multi_dist_scale
                    .wrapping_mul(*o)
                    .wrapping_sub(i32::from(extra[i]));
            }
        }
    }

    if u32_len_stream_size > 512 {
        return None;
    }
    let mut u32_lens: Vec<u32> = Vec::with_capacity(u32_len_stream_size as usize);
    for i in 0..u32_len_stream_size {
        let v = if i % 2 == 0 { bits_a.read_length()? } else { bits_b.read_length()? };
        u32_lens.push(v);
    }
    if bits_a.position() != bits_b.position() {
        return None;
    }
    let mut len: Vec<i32> = Vec::with_capacity(packed_len.len());
    let mut used = 0usize;
    for &pb in packed_len {
        let mut v = u32::from(pb);
        if v == 255 {
            if used >= u32_lens.len() {
                return None;
            }
            v = u32_lens[used] + 255;
            used += 1;
        }
        len.push(v as i32 + 3);
    }
    if used != u32_lens.len() {
        return None;
    }
    Some((offs, len))
}

/// Size of the oracle's `KrakenLzTable` struct, charged
/// against the quantum scratch budget before the streams.
const LZ_TABLE_STRUCT_BYTES: usize = 72;

/// The oracle's `Kraken_ReadLzTable`: decode the four
/// entropy streams of one LZ sub-chunk and unpack the
/// offset/length reservoir. When `chunk_start == 0` (the
/// stream's first sub-chunk), the first eight chunk bytes
/// are raw literals, written into `out` here.
fn read_lz_table(
    mode: i32,
    data: &[u8],
    src_start: i64,
    src_end: i64,
    out: &mut [u8],
    chunk_start: usize,
    dst_count: usize,
) -> Option<LzTable> {
    if mode > 1 {
        return None;
    }
    if src_end - src_start < 13 {
        return None;
    }
    let mut pos = src_start;
    if chunk_start == 0 {
        if dst_count < 8 {
            // The oracle copies eight bytes unconditionally;
            // a first sub-chunk shorter than that has no
            // valid form.
            return None;
        }
        out[0..8].copy_from_slice(&data[pos as usize..pos as usize + 8]);
        pos += 8;
    }
    if data[pos as usize] & 0x80 != 0 {
        // Excess-bytes form: not supported by the oracle.
        return None;
    }
    // Scratch accounting, mirroring the oracle's budget:
    // usage = min(3 * dst_count + 32 + 0xD000, 0x6C000).
    let scratch_usage = (3 * dst_count + 32 + 0xD000).min(SCRATCH_TOTAL);
    if scratch_usage < LZ_TABLE_STRUCT_BYTES {
        return None;
    }
    let mut avail = scratch_usage - LZ_TABLE_STRUCT_BYTES;

    let (used, lit) = decode_bytes(data, pos, src_end, avail.min(dst_count), true, avail, 0)?;
    pos += used;
    avail -= lit.len();

    let (used, cmd) = decode_bytes(data, pos, src_end, avail.min(dst_count), true, avail, 0)?;
    pos += used;
    avail -= cmd.len();

    if src_end - pos < 3 {
        return None;
    }
    let mut offs_scaling = 0i32;
    let mut packed_extra: Option<Vec<u8>> = None;
    let (_used, packed_offs) = if data[pos as usize] & 0x80 != 0 {
        offs_scaling = i32::from(data[pos as usize]) - 127;
        pos += 1;
        let r = decode_bytes(data, pos, src_end, avail.min(cmd.len()), false, avail, 0)?;
        pos += r.0;
        avail -= r.1.len();
        if offs_scaling != 1 {
            let (u2, extra) = decode_bytes(data, pos, src_end, avail.min(r.1.len()), false, avail, 0)?;
            if extra.len() != r.1.len() {
                return None;
            }
            pos += u2;
            avail -= extra.len();
            packed_extra = Some(extra);
        }
        r
    } else {
        let r = decode_bytes(data, pos, src_end, avail.min(cmd.len()), false, avail, 0)?;
        pos += r.0;
        avail -= r.1.len();
        r
    };

    let (used, packed_len) = decode_bytes(data, pos, src_end, avail.min(dst_count >> 2), false, avail, 0)?;
    pos += used;
    avail -= packed_len.len();

    // Reserve the unpacked arrays against the budget, as
    // the oracle does before unpacking.
    let mut used_total = scratch_usage - avail;
    used_total = (used_total + 15) & !15;
    used_total += packed_offs.len() * 4;
    used_total = (used_total + 15) & !15;
    used_total += packed_len.len() * 4;
    if used_total + 64 > scratch_usage {
        return None;
    }

    let (offs, len) = unpack_offsets(
        data,
        pos,
        src_end,
        &packed_offs,
        packed_extra.as_deref(),
        offs_scaling,
        &packed_len,
    )?;
    Some(LzTable { cmd, offs, lit, len })
}

/// The oracle's `Kraken_ProcessLzRuns` (modes 0 and 1):
/// run the (literal, match) command stream into `out` at
/// `chunk_start`, producing exactly `chunk_len` bytes.
/// Copies are byte-wise; the oracle's 8-byte chunk copies
/// are equivalent because every reachable offset is ≤ −8
/// or 0 (see the module record). All bounds are checked —
/// where the oracle would write into slack on a corrupt
/// stream, this returns false.
fn process_lz_runs(mode: i32, lzt: &LzTable, out: &mut [u8], chunk_start: usize, chunk_len: usize) -> bool {
    let dst_end = chunk_start + chunk_len;
    let mut dst = if chunk_start == 0 { chunk_start + 8 } else { chunk_start };
    let mut recent = [-8i32; 7];
    let mut last_offset: i32 = -8;
    let mut lit_pos = 0usize;
    let mut len_pos = 0usize;
    let mut offs_pos = 0usize;

    for &f in &lzt.cmd {
        let f = u32::from(f);
        let mut litlen = (f & 3) as usize;
        let offs_index = (f >> 6) as usize;
        let match_field = (f >> 2) & 0xF;
        if litlen == 3 {
            if len_pos >= lzt.len.len() {
                return false;
            }
            litlen = lzt.len[len_pos] as usize;
            len_pos += 1;
        }
        let staged_poison = offs_pos >= lzt.offs.len();
        if !staged_poison {
            recent[6] = lzt.offs[offs_pos];
        }
        // Literal run.
        if litlen > dst_end - dst || litlen > lzt.lit.len() - lit_pos {
            return false;
        }
        if mode == 0 {
            for i in 0..litlen {
                let read_idx = (dst + i) as i64 + i64::from(last_offset);
                if read_idx < 0 || read_idx as usize >= out.len() {
                    return false;
                }
                out[dst + i] = lzt.lit[lit_pos + i].wrapping_add(out[read_idx as usize]);
            }
        } else {
            out[dst..dst + litlen].copy_from_slice(&lzt.lit[lit_pos..lit_pos + litlen]);
        }
        dst += litlen;
        lit_pos += litlen;

        // Offset selection and the recent-offset rotation.
        if staged_poison && offs_index == 3 {
            return false;
        }
        let offset = recent[offs_index + 3];
        recent[offs_index + 3] = recent[offs_index + 2];
        recent[offs_index + 2] = recent[offs_index + 1];
        recent[offs_index + 1] = recent[offs_index];
        recent[3] = offset;
        if mode == 0 {
            last_offset = offset;
        }
        if offs_index == 3 {
            offs_pos += 1;
        }
        if (dst as i64) + i64::from(offset) < 0 {
            return false;
        }
        // Match copy.
        let mlen = if match_field != 15 {
            (match_field + 2) as usize
        } else {
            if len_pos >= lzt.len.len() {
                return false;
            }
            let m = 14 + lzt.len[len_pos] as usize;
            len_pos += 1;
            if m > dst_end - dst {
                return false;
            }
            m
        };
        if mlen > dst_end - dst {
            return false;
        }
        for i in 0..mlen {
            let read_idx = (dst + i) as i64 + i64::from(offset);
            out[dst + i] = out[read_idx as usize];
        }
        dst += mlen;
    }

    if offs_pos != lzt.offs.len() || len_pos != lzt.len.len() {
        return false;
    }
    let final_len = dst_end - dst;
    if final_len != lzt.lit.len() - lit_pos {
        return false;
    }
    if mode == 0 {
        for i in 0..final_len {
            let read_idx = (dst + i) as i64 + i64::from(last_offset);
            if read_idx < 0 || read_idx as usize >= out.len() {
                return false;
            }
            out[dst + i] = lzt.lit[lit_pos + i].wrapping_add(out[read_idx as usize]);
        }
    } else {
        out[dst..dst + final_len].copy_from_slice(&lzt.lit[lit_pos..lit_pos + final_len]);
    }
    true
}

/// The oracle's `Kraken_DecodeQuantum`: decode one quantum
/// (up to 256 KiB of output in 128 KiB sub-chunks) from
/// `data[src_start..src_end]` into `out` at `out_start`.
/// Returns bytes consumed, or -1.
fn decode_quantum(
    data: &[u8],
    src_start: i64,
    src_end: i64,
    out: &mut [u8],
    out_start: usize,
    quantum_len: usize,
) -> i64 {
    let mut pos = src_start;
    let mut written = 0usize;
    while written < quantum_len {
        let dst_count = (quantum_len - written).min(0x2_0000);
        if src_end - pos < 4 {
            return -1;
        }
        let chunkhdr = (u32::from(data[pos as usize]) << 16)
            | (u32::from(data[pos as usize + 1]) << 8)
            | u32::from(data[pos as usize + 2]);
        if chunkhdr & 0x80_0000 == 0 {
            // Entropy-only sub-chunk.
            let (used, bytes) = match decode_bytes(data, pos, src_end, dst_count, false, SCRATCH_TOTAL, 0) {
                Some(r) => r,
                None => return -1,
            };
            if bytes.len() != dst_count {
                return -1;
            }
            out[out_start + written..out_start + written + dst_count].copy_from_slice(&bytes);
            pos += used;
        } else {
            pos += 3;
            let src_used = i64::from(chunkhdr & 0x7_FFFF);
            let mode = ((chunkhdr >> 19) & 0xF) as i32;
            if src_end - pos < src_used {
                return -1;
            }
            if (src_used as usize) < dst_count {
                let chunk_start = out_start + written;
                let lzt = match read_lz_table(mode, data, pos, pos + src_used, out, chunk_start, dst_count) {
                    Some(t) => t,
                    None => return -1,
                };
                if !process_lz_runs(mode, &lzt, out, chunk_start, dst_count) {
                    return -1;
                }
            } else if (src_used as usize) > dst_count || mode != 0 {
                return -1;
            } else {
                out[out_start + written..out_start + written + dst_count]
                    .copy_from_slice(&data[pos as usize..pos as usize + dst_count]);
            }
            pos += src_used;
        }
        written += dst_count;
    }
    pos - src_start
}

/// The two-byte stream header (the oracle's
/// `Kraken_ParseHeader`).
struct StreamHeader {
    uncompressed: bool,
    use_checksums: bool,
    decoder_type: u8,
}

fn parse_stream_header(data: &[u8], pos: usize) -> Option<StreamHeader> {
    if pos + 2 > data.len() {
        return None;
    }
    let b = data[pos];
    if b & 0xF != 0xC || ((b >> 4) & 3) != 0 {
        return None;
    }
    let b2 = data[pos + 1];
    let decoder_type = b2 & 0x7F;
    if !matches!(decoder_type, 5 | 6 | 10 | 11 | 12) {
        return None;
    }
    Some(StreamHeader {
        uncompressed: (b >> 6) & 1 != 0,
        use_checksums: b2 >> 7 != 0,
        decoder_type,
    })
}

/// Name an Oodle decoder type byte for error messages.
pub(crate) fn oodle_type_name(decoder_type: u8) -> &'static str {
    match decoder_type {
        5 => "LZNA",
        6 => "Kraken",
        10 => "Mermaid/Selkie",
        11 => "BitKnit",
        12 => "Leviathan",
        _ => "unknown",
    }
}

/// Decompress a complete Oodle stream (Kraken decoder
/// type 6, Mermaid/Selkie type 10, Leviathan type 12, or a
/// stored-form stream of any valid type) into exactly
/// `expected` bytes. This is the estate counterpart of the
/// oracle's `Kraken_Decompress` driver family: the stream
/// must be consumed exactly and the output must be filled
/// exactly, or the decode fails with a named error.
pub(crate) fn kraken_decompress(stream: &[u8], expected: usize) -> KResult<Vec<u8>> {
    let mut out = vec![0u8; expected];
    let mut src_pos = 0usize;
    let mut offset = 0usize;
    let mut header: Option<StreamHeader> = None;
    while offset < expected {
        if offset & 0x3_FFFF == 0 {
            header = match parse_stream_header(stream, src_pos) {
                Some(h) => {
                    src_pos += 2;
                    Some(h)
                }
                None => {
                    return kerr(format!(
                        "invalid Oodle stream header at stream offset {src_pos}"
                    ))
                }
            };
        }
        let hdr = header.as_ref().expect("header parsed at a quantum boundary");
        let dst_bytes_left = (expected - offset).min(0x4_0000);
        if hdr.uncompressed {
            if stream.len() - src_pos < dst_bytes_left {
                return kerr("stored-form stream ends before its declared output");
            }
            out[offset..offset + dst_bytes_left]
                .copy_from_slice(&stream[src_pos..src_pos + dst_bytes_left]);
            src_pos += dst_bytes_left;
            offset += dst_bytes_left;
            continue;
        }
        if !matches!(hdr.decoder_type, 6 | 10 | 12) {
            return kerr(format!(
                "Oodle decoder type {} ({}) is not implemented by the estate Oodle decoder",
                hdr.decoder_type,
                oodle_type_name(hdr.decoder_type)
            ));
        }
        // Quantum header.
        if src_pos + 3 > stream.len() {
            return kerr("stream ends inside a quantum header");
        }
        let v = (u32::from(stream[src_pos]) << 16)
            | (u32::from(stream[src_pos + 1]) << 8)
            | u32::from(stream[src_pos + 2]);
        let size = v & 0x3_FFFF;
        let (compressed_size, fill) = if size != 0x3_FFFF {
            if hdr.use_checksums {
                if src_pos + 6 > stream.len() {
                    return kerr("stream ends inside a checksummed quantum header");
                }
                let checksum = (u32::from(stream[src_pos + 3]) << 16)
                    | (u32::from(stream[src_pos + 4]) << 8)
                    | u32::from(stream[src_pos + 5]);
                if checksum != 0 {
                    // The oracle's checksum is a stub that
                    // always computes 0, so any nonzero
                    // stored checksum fails there too.
                    return kerr("quantum checksum mismatch (estate checksum is the oracle's zero stub)");
                }
                src_pos += 6;
                (size as usize + 1, None)
            } else {
                src_pos += 3;
                (size as usize + 1, None)
            }
        } else if (v >> 18) == 1 {
            // Memset quantum: the next byte is the fill.
            if src_pos + 4 > stream.len() {
                return kerr("stream ends inside a memset quantum header");
            }
            let fill = stream[src_pos + 3];
            src_pos += 4;
            (0usize, Some(fill))
        } else {
            return kerr("invalid quantum header (reserved size form)");
        };
        if stream.len() - src_pos < compressed_size {
            return kerr("stream ends before the quantum's declared compressed size");
        }
        if compressed_size > dst_bytes_left {
            return kerr("quantum compressed size exceeds the output left in this quantum");
        }
        if compressed_size == 0 {
            let fill = fill.expect("compressed_size 0 only from the memset form");
            out[offset..offset + dst_bytes_left].fill(fill);
            offset += dst_bytes_left;
            continue;
        }
        if compressed_size == dst_bytes_left {
            out[offset..offset + dst_bytes_left]
                .copy_from_slice(&stream[src_pos..src_pos + dst_bytes_left]);
            src_pos += dst_bytes_left;
            offset += dst_bytes_left;
            continue;
        }
        let n = if hdr.decoder_type == 6 {
            decode_quantum(
                stream,
                src_pos as i64,
                (src_pos + compressed_size) as i64,
                &mut out,
                offset,
                dst_bytes_left,
            )
        } else {
            decode_quantum_typed(
                hdr.decoder_type,
                stream,
                src_pos as i64,
                (src_pos + compressed_size) as i64,
                &mut out,
                offset,
                dst_bytes_left,
            )
        };
        if n != compressed_size as i64 {
            return kerr("quantum decode did not consume its declared compressed size");
        }
        src_pos += compressed_size;
        offset += dst_bytes_left;
    }
    if src_pos != stream.len() {
        return kerr("trailing bytes after the final quantum");
    }
    Ok(out)
}


// ---------------------------------------------------------------------------
// Mermaid/Selkie (decoder type 10) and Leviathan (decoder
// type 12): the two remaining LZ codecs of the Oodle family
// the mhy1 payload stage carries. Both share Kraken's stream
// and quantum framing (see kraken_decompress); they differ
// in their per-sub-chunk LZ tables and command languages,
// implemented below in the same shape as the Kraken stage:
// materialised tables, absolute positions in the output
// buffer, and the oracle's verdicts reproduced on degenerate
// input wherever they are observable.
//
// One semantic difference from Kraken matters: these two
// formats admit matches with distance < 8, so their copies
// are the oracle's 8-byte chunked copies, whose loads
// observe bytes stored by earlier copies in the same
// quantum. The copy helpers below therefore operate on the
// whole output buffer with absolute positions: a load before
// the buffer start fails the decode (the estate stance:
// where the oracle would read outside the stream's window,
// the decode is refused), a load past the buffer end reads
// zero (the poison model), and a store past the buffer end
// is discarded (those bytes are outside the declared
// output).
// ---------------------------------------------------------------------------

/// Load eight bytes at absolute position `pos` in the
/// output buffer, zero-filled past the end. A negative
/// position fails: the oracle would read before the output
/// window.
fn load8(buf: &[u8], pos: i64) -> Option<[u8; 8]> {
    if pos < 0 {
        return None;
    }
    let mut v = [0u8; 8];
    let start = pos as usize;
    if start < buf.len() {
        let n = (buf.len() - start).min(8);
        v[..n].copy_from_slice(&buf[start..start + n]);
    }
    Some(v)
}

/// Store eight bytes at absolute position `pos`, discarding
/// any part past the buffer end. A negative position fails.
fn store8(buf: &mut [u8], pos: i64, v: [u8; 8]) -> Option<()> {
    if pos < 0 {
        return None;
    }
    let start = pos as usize;
    if start < buf.len() {
        let n = (buf.len() - start).min(8);
        buf[start..start + n].copy_from_slice(&v[..n]);
    }
    Some(())
}

/// The oracle's `COPY_64`: copy eight bytes inside the
/// output buffer from `from` to `to`. The load observes any
/// bytes stored by earlier copies, as the oracle's does.
fn copy64(buf: &mut [u8], to: i64, from: i64) -> Option<()> {
    let v = load8(buf, from)?;
    store8(buf, to, v)
}

/// The oracle's `COPY_64_ADD`: store the byte-wise wrapping
/// sum of the eight bytes at `from` and at `add_from`.
fn copy64_add(buf: &mut [u8], to: i64, from: i64, add_from: i64) -> Option<()> {
    let a = load8(buf, from)?;
    let b = load8(buf, add_from)?;
    let mut v = [0u8; 8];
    for i in 0..8 {
        v[i] = a[i].wrapping_add(b[i]);
    }
    store8(buf, to, v)
}

/// Eight bytes of a literal stream at `lit_pos`, zero-filled
/// past its end (the oracle reads its scratch streams
/// unchecked; past-the-end literal bytes are poison).
fn lit8(lit: &[u8], lit_pos: i64) -> [u8; 8] {
    let mut v = [0u8; 8];
    if lit_pos >= 0 {
        let start = lit_pos as usize;
        if start < lit.len() {
            let n = (lit.len() - start).min(8);
            v[..n].copy_from_slice(&lit[start..start + n]);
        }
    }
    v
}

/// The oracle's `COPY_64` with the source in a literal
/// stream rather than the output buffer.
fn copy64_raw(buf: &mut [u8], to: i64, lit: &[u8], lit_pos: i64) -> Option<()> {
    store8(buf, to, lit8(lit, lit_pos))
}

/// The oracle's `COPY_64_ADD` with the first source in a
/// literal stream: store the literal bytes plus the output
/// bytes at `add_from`.
fn copy64_add_lit(buf: &mut [u8], to: i64, lit: &[u8], lit_pos: i64, add_from: i64) -> Option<()> {
    let a = lit8(lit, lit_pos);
    let b = load8(buf, add_from)?;
    let mut v = [0u8; 8];
    for i in 0..8 {
        v[i] = a[i].wrapping_add(b[i]);
    }
    store8(buf, to, v)
}

/// One output byte at absolute position `pos`: fails before
/// the buffer start, zero (poison) past the end.
fn read_out_byte(buf: &[u8], pos: i64) -> Option<u8> {
    if pos < 0 {
        return None;
    }
    Some(buf.get(pos as usize).copied().unwrap_or(0))
}

/// Store one output byte at absolute position `pos`:
/// fails before the buffer start, discarded past the end.
fn store_out_byte(buf: &mut [u8], pos: i64, b: u8) -> Option<()> {
    if pos < 0 {
        return None;
    }
    if (pos as usize) < buf.len() {
        buf[pos as usize] = b;
    }
    Some(())
}

/// One literal-stream byte at `pos`, zero (poison) past
/// the end.
fn lit_byte(lit: &[u8], pos: i64) -> u8 {
    if pos < 0 {
        return 0;
    }
    lit.get(pos as usize).copied().unwrap_or(0)
}

/// The oracle's `Kraken_DecodeMultiArray` generalised to
/// `array_count` output arrays ([`decode_multi_array`] is
/// the single-array specialisation the recursive chunk path
/// uses; the Mermaid and Leviathan LZ tables need 2, 4, 8
/// or 16 arrays). Returns the bytes consumed and the arrays
/// in order. `out_capacity` bounds the total assembled
/// output the way the oracle's output region bounds it; the
/// sequential form (lead byte 0x80) decodes the arrays one
/// after another, each with its own decoded size.
fn decode_multi_array_multi(
    data: &[u8],
    src_start: i64,
    src_end: i64,
    array_count: usize,
    out_capacity: usize,
    budget: usize,
    depth: u32,
) -> Option<(i64, Vec<Vec<u8>>)> {
    if src_end - src_start < 4 {
        return None;
    }
    let first = data[src_start as usize];
    if first & 0x80 == 0 {
        return None;
    }
    let num_arrays = i64::from(first & 0x3f);
    let mut pos = src_start + 1;
    if num_arrays == 0 {
        // Sequential form: decode array_count chunks in a
        // row, each with its own decoded size.
        let mut arrays: Vec<Vec<u8>> = Vec::with_capacity(array_count);
        let mut produced = 0usize;
        for _ in 0..array_count {
            let (used, bytes) = decode_bytes(
                data,
                pos,
                src_end,
                out_capacity - produced,
                true,
                budget,
                depth,
            )?;
            produced += bytes.len();
            arrays.push(bytes);
            pos += used;
        }
        return Some((pos - src_start, arrays));
    }
    if num_arrays > 32 {
        // The oracle's fixed tables hold 32 arrays.
        return None;
    }
    // Decode the entropy arrays.
    let mut entropy: Vec<Vec<u8>> = Vec::with_capacity(num_arrays as usize);
    let mut total_size = 0i64;
    for _ in 0..num_arrays {
        let (used, bytes) = decode_bytes(data, pos, src_end, budget, false, budget, depth)?;
        total_size += bytes.len() as i64;
        entropy.push(bytes);
        pos += used;
    }
    if src_end - pos < 3 {
        return None;
    }
    let q = u16::from_le_bytes([data[pos as usize], data[pos as usize + 1]]) as i32;
    pos += 2;
    let (_, num_indexes) = get_block_size(data, pos, src_end, total_size)?;
    let mut num_lens = num_indexes - array_count as i64;
    if num_lens < 1 {
        return None;
    }
    let interval_indexes: Vec<u8>;
    let interval_lenlog2: Vec<u8>;
    if q & 0x8000 != 0 {
        let (used, bytes) = decode_bytes(data, pos, src_end, num_indexes as usize, false, budget, depth)?;
        if bytes.len() as i64 != num_indexes {
            return None;
        }
        pos += used;
        interval_lenlog2 = bytes.iter().map(|t| t >> 4).collect();
        interval_indexes = bytes.iter().map(|t| t & 0xF).collect();
        num_lens = num_indexes;
    } else {
        let (used, bytes) = decode_bytes(data, pos, src_end, num_indexes as usize, false, budget, depth)?;
        if bytes.len() as i64 != num_indexes {
            return None;
        }
        pos += used;
        interval_indexes = bytes;
        let lenlog2_size = num_indexes - array_count as i64;
        let (used, bytes) = decode_bytes(data, pos, src_end, lenlog2_size as usize, false, budget, depth)?;
        if bytes.len() as i64 != lenlog2_size {
            return None;
        }
        pos += used;
        if bytes.iter().any(|&v| v > 16) {
            return None;
        }
        interval_lenlog2 = bytes;
    }
    // The variable-bit interval values, read alternately
    // from the front (big-endian) and back (little-endian)
    // of the varbits region.
    let varbits_len = i64::from(q & 0x3FFF);
    if src_end - pos < varbits_len {
        return None;
    }
    let region = pos;
    let mut f = region;
    let mut b = region + varbits_len;
    let mut bits_f: u32 = 0;
    let mut bits_b: u32 = 0;
    let mut bitpos_f: i32 = 24;
    let mut bitpos_b: i32 = 24;
    let mut decoded_intervals = vec![0u32; num_lens as usize];
    let mut i = 0i64;
    while i + 2 <= num_lens {
        bits_f |= load32le(data, f).swap_bytes() >> (24 - bitpos_f);
        f += i64::from((bitpos_f + 7) >> 3);
        bits_b |= load32le(data, b - 4) >> (24 - bitpos_b);
        b -= i64::from((bitpos_b + 7) >> 3);
        let nbits_f = i32::from(interval_lenlog2[i as usize]);
        let nbits_b = i32::from(interval_lenlog2[(i + 1) as usize]);
        bits_f = (bits_f | 1).rotate_left(nbits_f as u32);
        bitpos_f += nbits_f - 8 * ((bitpos_f + 7) >> 3);
        bits_b = (bits_b | 1).rotate_left(nbits_b as u32);
        bitpos_b += nbits_b - 8 * ((bitpos_b + 7) >> 3);
        decoded_intervals[i as usize] = bits_f & bitmask(nbits_f);
        bits_f &= !bitmask(nbits_f);
        decoded_intervals[(i + 1) as usize] = bits_b & bitmask(nbits_b);
        bits_b &= !bitmask(nbits_b);
        i += 2;
    }
    if i < num_lens {
        bits_f |= load32le(data, f).swap_bytes() >> (24 - bitpos_f);
        let nbits_f = i32::from(interval_lenlog2[i as usize]);
        bits_f = (bits_f | 1).rotate_left(nbits_f as u32);
        decoded_intervals[i as usize] = bits_f & bitmask(nbits_f);
    }
    if interval_indexes[(num_indexes - 1) as usize] != 0 {
        return None;
    }
    // Assemble the output arrays from the entropy arrays.
    let increment_leni: i64 = if q & 0x8000 != 0 { 1 } else { 0 };
    let mut indi = 0i64;
    let mut leni = 0i64;
    let mut entropy_pos = vec![0usize; num_arrays as usize];
    let mut arrays: Vec<Vec<u8>> = Vec::with_capacity(array_count);
    let mut produced = 0usize;
    for _ in 0..array_count {
        if indi >= num_indexes {
            return None;
        }
        let mut arr: Vec<u8> = Vec::new();
        loop {
            let source = i64::from(interval_indexes[indi as usize]);
            indi += 1;
            if source == 0 {
                break;
            }
            if source > num_arrays {
                return None;
            }
            if leni >= num_lens {
                return None;
            }
            let cur_len = decoded_intervals[leni as usize] as usize;
            leni += 1;
            let s = (source - 1) as usize;
            if cur_len > entropy[s].len() - entropy_pos[s] || cur_len > out_capacity - produced {
                return None;
            }
            arr.extend_from_slice(&entropy[s][entropy_pos[s]..entropy_pos[s] + cur_len]);
            entropy_pos[s] += cur_len;
            produced += cur_len;
        }
        leni += increment_leni;
        arrays.push(arr);
    }
    if indi != num_indexes || leni != num_lens {
        return None;
    }
    for s in 0..num_arrays as usize {
        if entropy_pos[s] != entropy[s].len() {
            return None;
        }
    }
    Some((region + varbits_len - src_start, arrays))
}

/// Bytes the oracle's `LeviathanLzTable` struct occupies
/// at the head of the scratch region (the offset/length
/// int-array pointers, sixteen literal pointers with their
/// sizes, and the command pointers: 376 bytes under the C
/// layout rules).
const LEVIATHAN_LZ_TABLE_STRUCT_BYTES: usize = 376;

/// Bytes the oracle's `MermaidLzTable` struct occupies
/// (thirteen pointers and four u32 fields: 104 bytes).
const MERMAID_LZ_TABLE_STRUCT_BYTES: usize = 104;

/// The oracle's scratch output capacity for a multi-array
/// decode whose destination is the scratch region itself:
/// the oracle holds back the rear half of the region (less
/// a 0xC000 guard) for the entropy arrays and interval
/// data, so the assembled output must fit in
/// `(avail - 0xC000) / 2`.
fn multi_array_out_capacity(avail: usize) -> usize {
    if avail > 0xC000 {
        (avail - 0xC000) / 2
    } else {
        0
    }
}

/// The decoded LZ stage tables of one Leviathan sub-chunk.
struct LeviathanLzTable {
    offs: Vec<i32>,
    len: Vec<i32>,
    lit: Vec<Vec<u8>>,
    cmd: Option<Vec<u8>>,
    multi_cmd: Option<Vec<Vec<u8>>>,
    cmd_total: usize,
}

/// The oracle's `Leviathan_ReadLzTable`: decode the
/// offset, length, literal and command streams of one
/// sub-chunk and unpack the offset/length reservoir. When
/// `chunk_start == 0` (the stream's first sub-chunk), the
/// first eight chunk bytes are raw literals, written into
/// `out` here.
fn leviathan_read_lz_table(
    chunk_type: i32,
    data: &[u8],
    src_start: i64,
    src_end: i64,
    out: &mut [u8],
    chunk_start: usize,
    dst_count: usize,
) -> Option<LeviathanLzTable> {
    if chunk_type > 5 {
        return None;
    }
    if src_end - src_start < 13 {
        return None;
    }
    let mut pos = src_start;
    if chunk_start == 0 {
        if dst_count < 8 {
            // The oracle copies eight bytes unconditionally;
            // a first sub-chunk shorter than that has no
            // valid form.
            return None;
        }
        out[chunk_start..chunk_start + 8]
            .copy_from_slice(&data[pos as usize..pos as usize + 8]);
        pos += 8;
    }
    // Scratch accounting, mirroring the oracle's budget:
    // usage = min(3 * dst_count + 32 + 0xD000, 0x6C000).
    let scratch_usage = (3 * dst_count + 32 + 0xD000).min(SCRATCH_TOTAL);
    if scratch_usage < LEVIATHAN_LZ_TABLE_STRUCT_BYTES {
        return None;
    }
    let mut avail = scratch_usage - LEVIATHAN_LZ_TABLE_STRUCT_BYTES;

    // Packed offset stream (bounded by dst_count / 3), in
    // plain form or in the scaled form (a lead byte with
    // the high bit set carries the scaling factor, and a
    // second stream carries the low bits when the scaling
    // is not 1).
    let offs_limit = dst_count / 3;
    let mut offs_scaling = 0i32;
    let mut packed_extra: Option<Vec<u8>> = None;
    let packed_offs = if data[pos as usize] & 0x80 != 0 {
        offs_scaling = i32::from(data[pos as usize]) - 127;
        pos += 1;
        let (used, packed) = decode_bytes(data, pos, src_end, avail.min(offs_limit), false, avail, 0)?;
        pos += used;
        avail -= packed.len();
        if offs_scaling != 1 {
            let (used2, extra) =
                decode_bytes(data, pos, src_end, avail.min(packed.len()), false, avail, 0)?;
            if extra.len() != packed.len() {
                return None;
            }
            pos += used2;
            avail -= extra.len();
            packed_extra = Some(extra);
        }
        packed
    } else {
        let (used, packed) = decode_bytes(data, pos, src_end, avail.min(offs_limit), false, avail, 0)?;
        pos += used;
        avail -= packed.len();
        packed
    };

    // Packed length stream (bounded by dst_count / 5).
    let (used, packed_len) =
        decode_bytes(data, pos, src_end, avail.min(dst_count / 5), false, avail, 0)?;
    pos += used;
    avail -= packed_len.len();

    // Reserve the unpacked int arrays against the budget,
    // as the oracle does before unpacking.
    let mut used_total = scratch_usage - avail;
    used_total = (used_total + 15) & !15;
    used_total += packed_offs.len() * 4;
    used_total = (used_total + 15) & !15;
    used_total += packed_len.len() * 4;
    if used_total > scratch_usage {
        return None;
    }
    avail = scratch_usage - used_total;

    // Literal streams: one array for chunk types 0/1,
    // several (selected by output position) for types 2..5.
    let lit: Vec<Vec<u8>>;
    if chunk_type <= 1 {
        let (used, bytes) = decode_bytes(data, pos, src_end, avail.min(dst_count), true, avail, 0)?;
        pos += used;
        avail -= bytes.len();
        lit = vec![bytes];
    } else {
        let array_count = match chunk_type {
            2 => 2,
            3 => 4,
            _ => 16,
        };
        let (used, arrays) = decode_multi_array_multi(
            data,
            pos,
            src_end,
            array_count,
            multi_array_out_capacity(avail),
            avail,
            0,
        )?;
        pos += used;
        let lit_total: usize = arrays.iter().map(Vec::len).sum();
        avail -= lit_total;
        lit = arrays;
    }

    if pos >= src_end {
        return None;
    }

    // Command stream: a single stream, or eight interleaved
    // streams behind the 0x83 marker byte.
    let mut cmd: Option<Vec<u8>> = None;
    let mut multi_cmd: Option<Vec<Vec<u8>>> = None;
    let cmd_total: usize;
    if data[pos as usize] & 0x80 == 0 {
        let (used, bytes) = decode_bytes(data, pos, src_end, avail.min(dst_count), true, avail, 0)?;
        pos += used;
        avail -= bytes.len();
        cmd_total = bytes.len();
        cmd = Some(bytes);
    } else {
        if data[pos as usize] != 0x83 {
            return None;
        }
        pos += 1;
        let (used, arrays) = decode_multi_array_multi(
            data,
            pos,
            src_end,
            8,
            multi_array_out_capacity(avail),
            avail,
            0,
        )?;
        pos += used;
        cmd_total = arrays.iter().map(Vec::len).sum();
        avail -= cmd_total;
        multi_cmd = Some(arrays);
    }

    if dst_count > avail {
        return None;
    }

    let (offs, len) = unpack_offsets(
        data,
        pos,
        src_end,
        &packed_offs,
        packed_extra.as_deref(),
        offs_scaling,
        &packed_len,
    )?;
    Some(LeviathanLzTable {
        offs,
        len,
        lit,
        cmd,
        multi_cmd,
        cmd_total,
    })
}

/// Literal-emitter state for one Leviathan sub-chunk: the
/// per-array read positions, plus the order-1 mode's staged
/// next-byte table.
struct LeviathanLitState {
    pos: Vec<usize>,
    next_lit: [u8; 16],
}

impl LeviathanLitState {
    fn new(lzt: &LeviathanLzTable, chunk_type: i32) -> LeviathanLitState {
        let mut state = LeviathanLitState {
            pos: vec![0usize; lzt.lit.len()],
            next_lit: [0u8; 16],
        };
        if chunk_type == 4 {
            // Order-1 mode: stage each array's first byte;
            // reads then start at index 1 (a read past an
            // array's end is poison, as elsewhere).
            for i in 0..16 {
                state.next_lit[i] =
                    lzt.lit.get(i).and_then(|a| a.first()).copied().unwrap_or(0);
                state.pos[i] = 1;
            }
        }
        state
    }
}

/// The 8-byte literal block chain shared by the Raw, Sub
/// and LamSub modes: blocks at dst, dst+8, dst+16 and then
/// in the >24 loop, covering exactly `litlen` bytes of
/// output (with the oracle's overshoot writes). When `add`
/// is set, each block is summed with the output bytes at
/// the same position plus `last_offset`. Returns the
/// advanced (dst, lit_pos).
#[allow(clippy::too_many_arguments)]
fn leviathan_lit_chain(
    out: &mut [u8],
    mut dst: i64,
    lit: &[u8],
    mut lit_pos: i64,
    mut litlen: i64,
    add: bool,
    last_offset: i64,
    match_zone_end: i64,
) -> Option<(i64, i64)> {
    let block = |out: &mut [u8], at: i64, lp: i64| -> Option<()> {
        if add {
            copy64_add_lit(out, at, lit, lp, at + last_offset)
        } else {
            copy64_raw(out, at, lit, lp)
        }
    };
    block(out, dst, lit_pos)?;
    if litlen > 8 {
        block(out, dst + 8, lit_pos + 8)?;
        if litlen > 16 {
            block(out, dst + 16, lit_pos + 16)?;
            if litlen > 24 {
                if litlen > match_zone_end - dst {
                    return None;
                }
                loop {
                    block(out, dst + 24, lit_pos + 24)?;
                    litlen -= 8;
                    dst += 8;
                    lit_pos += 8;
                    if litlen <= 24 {
                        break;
                    }
                }
            }
        }
    }
    dst += litlen;
    lit_pos += litlen;
    Some((dst, lit_pos))
}

/// One Leviathan mode's literal run for one command (the
/// oracle's `CopyLiterals`). `len_pos`/`len_end` are the
/// length stream's front/back read positions; the
/// long-length form (field 3) pops the front. `last_offset`
/// is the offset in force before this command's own offset
/// update. Returns the advanced dst.
#[allow(clippy::too_many_arguments)]
fn leviathan_copy_literals(
    chunk_type: i32,
    lzt: &LeviathanLzTable,
    state: &mut LeviathanLitState,
    cmd: u32,
    out: &mut [u8],
    mut dst: i64,
    chunk_start: i64,
    len_pos: &mut usize,
    len_end: usize,
    match_zone_end: i64,
    last_offset: i64,
) -> Option<i64> {
    let field = (cmd >> 3) & 3;
    match chunk_type {
        0 | 1 => {
            // Sub (0) adds the bytes at last_offset; Raw (1)
            // copies plainly.
            let mut litlen = i64::from(field);
            if field == 3 {
                if *len_pos >= len_end {
                    return None;
                }
                litlen = i64::from(lzt.len[*len_pos] & 0x00FF_FFFF);
                *len_pos += 1;
            }
            let (nd, nlp) = leviathan_lit_chain(
                out,
                dst,
                &lzt.lit[0],
                state.pos[0] as i64,
                litlen,
                chunk_type == 0,
                last_offset,
                match_zone_end,
            )?;
            state.pos[0] = nlp as usize;
            dst = nd;
        }
        2 => {
            // LamSub: the first literal comes from the
            // second array (added), the rest from the first
            // (added); a zero field emits nothing at all.
            if field == 0 {
                return Some(dst);
            }
            let mut litlen = i64::from(field);
            if field == 3 {
                if *len_pos >= len_end {
                    return None;
                }
                litlen = i64::from(lzt.len[*len_pos] & 0x00FF_FFFF);
                *len_pos += 1;
            }
            if litlen == 0 {
                return None;
            }
            litlen -= 1;
            let first = lit_byte(&lzt.lit[1], state.pos[1] as i64);
            state.pos[1] += 1;
            let add_byte = read_out_byte(out, dst + last_offset)?;
            store_out_byte(out, dst, first.wrapping_add(add_byte))?;
            dst += 1;
            let (nd, nlp) = leviathan_lit_chain(
                out,
                dst,
                &lzt.lit[0],
                state.pos[0] as i64,
                litlen,
                true,
                last_offset,
                match_zone_end,
            )?;
            state.pos[0] = nlp as usize;
            dst = nd;
        }
        3 | 5 => {
            // SubAnd3 / SubAndF: per-byte literals from the
            // array selected by the chunk-relative output
            // position, each added to the byte at
            // last_offset.
            let mask: i64 = if chunk_type == 3 { 3 } else { 15 };
            let mut litlen: i64 = match field {
                3 => {
                    if *len_pos >= len_end {
                        return None;
                    }
                    let v = i64::from(lzt.len[*len_pos] & 0x00FF_FFFF);
                    *len_pos += 1;
                    if v > match_zone_end - dst {
                        return None;
                    }
                    v
                }
                1 => 1,
                2 => 2,
                _ => 0,
            };
            while litlen > 0 {
                let slot = ((dst - chunk_start) & mask) as usize;
                let b = lit_byte(&lzt.lit[slot], state.pos[slot] as i64);
                state.pos[slot] += 1;
                let add_byte = read_out_byte(out, dst + last_offset)?;
                store_out_byte(out, dst, b.wrapping_add(add_byte))?;
                dst += 1;
                litlen -= 1;
            }
        }
        _ => {
            // Order-1 (4): each literal is the staged byte
            // for the context (the previous output byte's
            // high nibble), refilled from that context's
            // array.
            match field {
                3 => {
                    if *len_pos >= len_end {
                        return None;
                    }
                    let litlen = lzt.len[*len_pos];
                    *len_pos += 1;
                    if litlen <= 0 {
                        return None;
                    }
                    for _ in 0..litlen {
                        dst = leviathan_o1_emit(lzt, state, out, dst)?;
                    }
                }
                1 => {
                    dst = leviathan_o1_emit(lzt, state, out, dst)?;
                }
                2 => {
                    dst = leviathan_o1_emit(lzt, state, out, dst)?;
                    dst = leviathan_o1_emit(lzt, state, out, dst)?;
                }
                _ => {}
            }
        }
    }
    Some(dst)
}

/// Emit one order-1 literal at `dst` and return the
/// advanced dst (see the Order-1 arm of
/// [`leviathan_copy_literals`]).
fn leviathan_o1_emit(
    lzt: &LeviathanLzTable,
    state: &mut LeviathanLitState,
    out: &mut [u8],
    dst: i64,
) -> Option<i64> {
    let context = read_out_byte(out, dst - 1)?;
    let slot = (context >> 4) as usize;
    let b = state.next_lit[slot];
    store_out_byte(out, dst, b)?;
    state.next_lit[slot] = lit_byte(&lzt.lit[slot], state.pos[slot] as i64);
    state.pos[slot] += 1;
    Some(dst + 1)
}

/// The final literal run after a Leviathan command stream
/// ends (the oracle's `CopyFinalLiterals`): exactly
/// `dst_end - dst` bytes.
#[allow(clippy::too_many_arguments)]
fn leviathan_copy_final_literals(
    chunk_type: i32,
    lzt: &LeviathanLzTable,
    state: &mut LeviathanLitState,
    out: &mut [u8],
    mut dst: i64,
    chunk_start: i64,
    dst_end: i64,
    last_offset: i64,
) -> Option<i64> {
    let mut count = dst_end - dst;
    match chunk_type {
        1 => {
            // Raw: 64-byte blocks, then 8-byte blocks, then
            // single bytes, all plain.
            while count >= 64 {
                for k in 0..8 {
                    copy64_raw(out, dst + 8 * k, &lzt.lit[0], state.pos[0] as i64 + 8 * k)?;
                }
                dst += 64;
                state.pos[0] += 64;
                count -= 64;
            }
            while count >= 8 {
                copy64_raw(out, dst, &lzt.lit[0], state.pos[0] as i64)?;
                dst += 8;
                state.pos[0] += 8;
                count -= 8;
            }
            while count > 0 {
                let b = lit_byte(&lzt.lit[0], state.pos[0] as i64);
                state.pos[0] += 1;
                store_out_byte(out, dst, b)?;
                dst += 1;
                count -= 1;
            }
        }
        0 | 2 => {
            // Sub: 8-byte added blocks, then added bytes.
            // LamSub first emits one byte from the second
            // array, then follows Sub on the first.
            if chunk_type == 2 {
                let first = lit_byte(&lzt.lit[1], state.pos[1] as i64);
                state.pos[1] += 1;
                let add_byte = read_out_byte(out, dst + last_offset)?;
                store_out_byte(out, dst, first.wrapping_add(add_byte))?;
                dst += 1;
                count -= 1;
            }
            while count >= 8 {
                copy64_add_lit(out, dst, &lzt.lit[0], state.pos[0] as i64, dst + last_offset)?;
                dst += 8;
                state.pos[0] += 8;
                count -= 8;
            }
            while count > 0 {
                let b = lit_byte(&lzt.lit[0], state.pos[0] as i64);
                state.pos[0] += 1;
                let add_byte = read_out_byte(out, dst + last_offset)?;
                store_out_byte(out, dst, b.wrapping_add(add_byte))?;
                dst += 1;
                count -= 1;
            }
        }
        3 | 5 => {
            let mask: i64 = if chunk_type == 3 { 3 } else { 15 };
            while count > 0 {
                let slot = ((dst - chunk_start) & mask) as usize;
                let b = lit_byte(&lzt.lit[slot], state.pos[slot] as i64);
                state.pos[slot] += 1;
                let add_byte = read_out_byte(out, dst + last_offset)?;
                store_out_byte(out, dst, b.wrapping_add(add_byte))?;
                dst += 1;
                count -= 1;
            }
        }
        _ => {
            // Order-1.
            while count > 0 {
                dst = leviathan_o1_emit(lzt, state, out, dst)?;
                count -= 1;
            }
        }
    }
    Some(dst)
}

/// The oracle's `Leviathan_ProcessLzRuns`: run one
/// sub-chunk's command stream into `out` at `chunk_start`,
/// producing exactly `dst_count` bytes. Long match lengths
/// pop the BACK of the length stream; literal lengths pop
/// the front; both must meet exactly at the end.
fn leviathan_process_lz(
    chunk_type: i32,
    lzt: &LeviathanLzTable,
    out: &mut [u8],
    chunk_start: usize,
    dst_count: usize,
) -> bool {
    let chunk_start_i = chunk_start as i64;
    let dst_end = chunk_start_i + dst_count as i64;
    let match_zone_end = if dst_count >= 16 { dst_end - 16 } else { chunk_start_i };
    let mut dst: i64 = chunk_start_i + if chunk_start == 0 { 8 } else { 0 };
    let mut state = LeviathanLitState::new(lzt, chunk_type);
    let mut len_pos = 0usize;
    let mut len_end = lzt.len.len();
    let mut offs_pos = 0usize;
    let mut recent = [0i32; 16];
    recent[8..15].fill(-8);
    let mut offset: i64 = -8;
    // Command fetch state: a single stream, or the eight
    // interleaved streams. The current interleaved array is
    // selected by the chunk-relative output position and
    // changes only where a match copy lands (the oracle's
    // pointer discipline), not as literals advance dst.
    let multi = lzt.multi_cmd.is_some();
    let mut cmd_pos = 0usize;
    let mut cmd_left = lzt.cmd_total;
    let mut multi_pos = [0usize; 8];
    let mut multi_slot = ((dst - chunk_start_i) & 7) as usize;
    loop {
        let cmd: u32 = if !multi {
            let stream = lzt.cmd.as_ref().expect("single cmd stream present");
            if cmd_pos >= stream.len() {
                break;
            }
            let c = stream[cmd_pos];
            cmd_pos += 1;
            u32::from(c)
        } else {
            if cmd_left == 0 {
                break;
            }
            cmd_left -= 1;
            let arrays = lzt.multi_cmd.as_ref().expect("multi cmd streams present");
            if multi_pos[multi_slot] >= arrays[multi_slot].len() {
                return false;
            }
            let c = arrays[multi_slot][multi_pos[multi_slot]];
            multi_pos[multi_slot] += 1;
            u32::from(c)
        };
        let offs_index = (cmd >> 5) as usize;
        let mut matchlen = i64::from((cmd & 7) + 2);
        // Stage the next offset; it is consumed only when
        // offs_index selects the staged slot.
        let staged_poison = offs_pos >= lzt.offs.len();
        if !staged_poison {
            recent[15] = lzt.offs[offs_pos];
        }
        dst = match leviathan_copy_literals(
            chunk_type,
            lzt,
            &mut state,
            cmd,
            out,
            dst,
            chunk_start_i,
            &mut len_pos,
            len_end,
            match_zone_end,
            offset,
        ) {
            Some(d) => d,
            None => return false,
        };
        if staged_poison && offs_index == 7 {
            // The command consumes an offset the stream does
            // not carry (the estate Kraken stage refuses the
            // same shape).
            return false;
        }
        offset = i64::from(recent[offs_index + 8]);
        // Permute the recent-offset table (the oracle's SSE
        // shuffle, in scalar form with snapshot semantics),
        // then install the selected offset at the head.
        let old = recent;
        for k in 0..4 {
            recent[offs_index + 1 + k] = old[offs_index + k];
            recent[offs_index + 5 + k] = old[offs_index + 4 + k];
        }
        recent[8] = offset as i32;
        if offs_index == 7 {
            offs_pos += 1;
        }
        let mut copyfrom = dst + offset;
        if copyfrom < 0 {
            return false;
        }
        if matchlen == 9 {
            // Long match: the length pops the back of the
            // length stream.
            if len_pos >= len_end {
                return false;
            }
            len_end -= 1;
            matchlen = i64::from(lzt.len[len_end]) + 6;
            if copy64(out, dst, copyfrom).is_none() || copy64(out, dst + 8, copyfrom + 8).is_none()
            {
                return false;
            }
            let next_dst = dst + matchlen;
            if multi {
                multi_slot = ((next_dst - chunk_start_i) & 7) as usize;
            }
            if matchlen > 16 {
                let bound = dst_end - 8 - dst;
                if bound >= 0 && matchlen > bound {
                    return false;
                }
                if copy64(out, dst + 16, copyfrom + 16).is_none() {
                    return false;
                }
                loop {
                    if copy64(out, dst + 24, copyfrom + 24).is_none() {
                        return false;
                    }
                    matchlen -= 8;
                    dst += 8;
                    copyfrom += 8;
                    if matchlen <= 24 {
                        break;
                    }
                }
            }
            dst = next_dst;
        } else {
            if copy64(out, dst, copyfrom).is_none() {
                return false;
            }
            dst += matchlen;
            if multi {
                multi_slot = ((dst - chunk_start_i) & 7) as usize;
            }
        }
    }
    if offs_pos != lzt.offs.len() || len_pos != len_end {
        return false;
    }
    if dst < dst_end {
        if leviathan_copy_final_literals(
            chunk_type,
            lzt,
            &mut state,
            out,
            dst,
            chunk_start_i,
            dst_end,
            offset,
        )
        .is_none()
        {
            return false;
        }
    } else if dst != dst_end {
        return false;
    }
    true
}

/// The oracle's `Mermaid_DecodeFarOffsets`: read `count`
/// far offsets (3-byte little-endian values, extended by a
/// fourth byte for values ≥ 0xC00000 once the bound reaches
/// 0xBFFFFF); every value must be ≤ `bound`.
fn mermaid_decode_far_offsets(
    data: &[u8],
    pos: &mut i64,
    src_end: i64,
    count: usize,
    bound: i64,
) -> Option<Vec<u32>> {
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if src_end - *pos < 3 {
            return None;
        }
        let p = *pos as usize;
        let mut v = u32::from(data[p]) | (u32::from(data[p + 1]) << 8) | (u32::from(data[p + 2]) << 16);
        *pos += 3;
        if bound >= 0xBF_FFFF && v >= 0xC0_0000 {
            if *pos >= src_end {
                return None;
            }
            v += u32::from(data[*pos as usize]) << 22;
            *pos += 1;
        }
        if i64::from(v) > bound {
            return None;
        }
        out.push(v);
    }
    Some(out)
}

/// The decoded LZ stage tables of one Mermaid sub-chunk.
/// The length stream is the chunk's raw tail: it is read
/// from the chunk bytes at `length_pos` (an absolute index
/// into the stream buffer) up to the chunk end.
struct MermaidLzTable {
    cmd: Vec<u8>,
    cmd2_offs: usize,
    cmd2_offs_end: usize,
    lit: Vec<u8>,
    off16: Vec<u16>,
    off32_1: Vec<u32>,
    off32_2: Vec<u32>,
    length_pos: i64,
}

/// The oracle's `Mermaid_ReadLzTable`: decode the literal
/// and command streams and the near/far offset tables of
/// one sub-chunk. When `chunk_start == 0` (the stream's
/// first sub-chunk), the first eight chunk bytes are raw
/// literals, written into `out` here.
fn mermaid_read_lz_table(
    mode: i32,
    data: &[u8],
    src_start: i64,
    src_end: i64,
    out: &mut [u8],
    chunk_start: usize,
    dst_count: usize,
) -> Option<MermaidLzTable> {
    if mode > 1 {
        return None;
    }
    if src_end - src_start < 10 {
        return None;
    }
    let mut pos = src_start;
    if chunk_start == 0 {
        if dst_count < 8 {
            // The oracle copies eight bytes unconditionally;
            // a first sub-chunk shorter than that has no
            // valid form.
            return None;
        }
        out[chunk_start..chunk_start + 8]
            .copy_from_slice(&data[pos as usize..pos as usize + 8]);
        pos += 8;
    }
    // Scratch accounting, mirroring the oracle's budget:
    // usage = min(2 * dst_count + 32, 0x40000).
    let temp_usage = (2 * dst_count + 32).min(0x4_0000);
    if temp_usage < MERMAID_LZ_TABLE_STRUCT_BYTES {
        return None;
    }
    let mut avail = temp_usage - MERMAID_LZ_TABLE_STRUCT_BYTES;

    let (used, lit) = decode_bytes(data, pos, src_end, avail.min(dst_count), false, avail, 0)?;
    pos += used;
    avail -= lit.len();

    let (used, cmd) = decode_bytes(data, pos, src_end, avail.min(dst_count), false, avail, 0)?;
    pos += used;
    avail -= cmd.len();

    // The command stream split between the two 64 KiB
    // halves: implicit when the output fits in one half,
    // else a u16 in the chunk.
    let cmd2_offs_end = cmd.len();
    let cmd2_offs = if dst_count <= 0x1_0000 {
        cmd2_offs_end
    } else {
        if src_end - pos < 2 {
            return None;
        }
        let v = usize::from(u16::from_le_bytes([data[pos as usize], data[pos as usize + 1]]));
        pos += 2;
        if v > cmd2_offs_end {
            return None;
        }
        v
    };

    if src_end - pos < 2 {
        return None;
    }
    let off16_count = u16::from_le_bytes([data[pos as usize], data[pos as usize + 1]]);
    let off16: Vec<u16> = if off16_count == 0xFFFF {
        // Entropy-coded form: a high-byte array and a
        // low-byte array, decoded separately, counts equal.
        pos += 2;
        let (used, hi) = decode_bytes(data, pos, src_end, avail.min(dst_count >> 1), false, avail, 0)?;
        pos += used;
        avail -= hi.len();
        let (used, lo) = decode_bytes(data, pos, src_end, avail.min(dst_count >> 1), false, avail, 0)?;
        pos += used;
        avail -= lo.len();
        if lo.len() != hi.len() {
            return None;
        }
        // Reserve the combined u16 array against the
        // budget (2-byte aligned), as the oracle does.
        let mut used_total = temp_usage - avail;
        used_total = (used_total + 1) & !1;
        if used_total + lo.len() * 2 > temp_usage {
            return None;
        }
        avail = temp_usage - (used_total + lo.len() * 2);
        lo.iter()
            .zip(hi.iter())
            .map(|(&l, &h)| u16::from(l) | (u16::from(h) << 8))
            .collect()
    } else {
        // Raw form: the array sits in the chunk itself.
        // The oracle reads it in place without a bounds
        // check; the estate refuses a declared array that
        // runs past the chunk end.
        let count = usize::from(off16_count);
        if pos + 2 + (count as i64) * 2 > src_end {
            return None;
        }
        let start = (pos + 2) as usize;
        let mut v = Vec::with_capacity(count);
        for i in 0..count {
            v.push(u16::from_le_bytes([data[start + 2 * i], data[start + 2 * i + 1]]));
        }
        pos += 2 + (count as i64) * 2;
        v
    };

    if src_end - pos < 3 {
        return None;
    }
    let tmp = u32::from(data[pos as usize])
        | (u32::from(data[pos as usize + 1]) << 8)
        | (u32::from(data[pos as usize + 2]) << 16);
    pos += 3;
    let (off32_1, off32_2) = if tmp != 0 {
        let mut size1 = (tmp >> 12) as usize;
        let mut size2 = (tmp & 0xFFF) as usize;
        if size1 == 4095 {
            if src_end - pos < 2 {
                return None;
            }
            size1 = usize::from(u16::from_le_bytes([data[pos as usize], data[pos as usize + 1]]));
            pos += 2;
        }
        if size2 == 4095 {
            if src_end - pos < 2 {
                return None;
            }
            size2 = usize::from(u16::from_le_bytes([data[pos as usize], data[pos as usize + 1]]));
            pos += 2;
        }
        // The oracle reserves both arrays plus 64 bytes of
        // dummy tail against the scratch budget before
        // reading any far offset.
        if temp_usage - avail + 4 * (size1 + size2) + 64 > temp_usage {
            return None;
        }
        let off1 = mermaid_decode_far_offsets(data, &mut pos, src_end, size1, chunk_start as i64)?;
        let off2 = mermaid_decode_far_offsets(
            data,
            &mut pos,
            src_end,
            size2,
            chunk_start as i64 + 0x1_0000,
        )?;
        (off1, off2)
    } else {
        if avail < 32 {
            return None;
        }
        (Vec::new(), Vec::new())
    };

    Some(MermaidLzTable {
        cmd,
        cmd2_offs,
        cmd2_offs_end,
        lit,
        off16,
        off32_1,
        off32_2,
        length_pos: pos,
    })
}

/// Read one Mermaid length-stream value (the long-length
/// encoding shared by commands 0, 1 and 2): a byte L, with
/// L > 251 extended by a following u16 times four.
fn mermaid_read_length(data: &[u8], length_pos: &mut i64, src_end: i64) -> Option<i64> {
    if *length_pos >= src_end {
        return None;
    }
    let mut length = i64::from(data[*length_pos as usize]);
    if length > 251 {
        if src_end - *length_pos < 3 {
            return None;
        }
        length += i64::from(u16::from_le_bytes([
            data[*length_pos as usize + 1],
            data[*length_pos as usize + 2],
        ])) * 4;
        *length_pos += 2;
    }
    *length_pos += 1;
    Some(length)
}

/// The oracle's `Mermaid_Mode0`/`Mermaid_Mode1` (one
/// function; `delta` selects the delta-literal form): run
/// one 64 KiB half of a sub-chunk. State that persists
/// across the two halves (the literal, near-offset and
/// length positions and the saved distance) lives in the
/// caller.
#[allow(clippy::too_many_arguments)]
fn mermaid_mode_run(
    delta: bool,
    lzt: &MermaidLzTable,
    data: &[u8],
    chunk_src_end: i64,
    out: &mut [u8],
    dst_begin: i64,
    dst_size_cur: i64,
    cmd_range: (usize, usize),
    off32: &[u32],
    startoff: i64,
    lit_pos: &mut i64,
    off16_pos: &mut usize,
    length_pos: &mut i64,
    saved_dist: &mut i64,
) -> bool {
    let dst_end = dst_begin + dst_size_cur;
    let mut dst = dst_begin + startoff;
    let mut off32_pos = 0usize;
    for cmd_idx in cmd_range.0..cmd_range.1 {
        let cmd = u32::from(lzt.cmd[cmd_idx]);
        if cmd >= 24 {
            // Short literal run plus a short match at the
            // saved distance (or at a fresh near offset when
            // the command's high bit is clear).
            let new_dist = i64::from(lzt.off16.get(*off16_pos).copied().unwrap_or(0));
            let litlen = i64::from(cmd & 7);
            let copied = if delta {
                copy64_add_lit(out, dst, &lzt.lit, *lit_pos, dst + *saved_dist)
            } else {
                copy64_raw(out, dst, &lzt.lit, *lit_pos)
            };
            if copied.is_none() {
                return false;
            }
            dst += litlen;
            *lit_pos += litlen;
            if cmd < 128 {
                *saved_dist = -new_dist;
                *off16_pos += 1;
            }
            let match_from = dst + *saved_dist;
            if copy64(out, dst, match_from).is_none() || copy64(out, dst + 8, match_from + 8).is_none()
            {
                return false;
            }
            dst += i64::from((cmd >> 3) & 0xF);
        } else if cmd > 2 {
            // Far match with the length in the command byte.
            let length = i64::from(cmd) + 5;
            if off32_pos >= off32.len() {
                return false;
            }
            let match_from = dst_begin - i64::from(off32[off32_pos]);
            off32_pos += 1;
            *saved_dist = match_from - dst;
            if length > dst_end - dst {
                return false;
            }
            for k in 0..4 {
                if copy64(out, dst + 8 * k, match_from + 8 * k).is_none() {
                    return false;
                }
            }
            dst += length;
        } else if cmd == 0 {
            // Long literal run.
            let mut length = match mermaid_read_length(data, length_pos, chunk_src_end) {
                Some(v) => v + 64,
                None => return false,
            };
            if length > dst_end - dst || length > lzt.lit.len() as i64 - *lit_pos {
                return false;
            }
            loop {
                let copied = if delta {
                    copy64_add_lit(out, dst, &lzt.lit, *lit_pos, dst + *saved_dist).and_then(|()| {
                        copy64_add_lit(out, dst + 8, &lzt.lit, *lit_pos + 8, dst + *saved_dist + 8)
                    })
                } else {
                    copy64_raw(out, dst, &lzt.lit, *lit_pos)
                        .and_then(|()| copy64_raw(out, dst + 8, &lzt.lit, *lit_pos + 8))
                };
                if copied.is_none() {
                    return false;
                }
                dst += 16;
                *lit_pos += 16;
                length -= 16;
                if length <= 0 {
                    break;
                }
            }
            dst += length;
            *lit_pos += length;
        } else if cmd == 1 {
            // Long match at a near offset.
            let mut length = match mermaid_read_length(data, length_pos, chunk_src_end) {
                Some(v) => v + 91,
                None => return false,
            };
            if *off16_pos >= lzt.off16.len() {
                return false;
            }
            let mut match_from = dst - i64::from(lzt.off16[*off16_pos]);
            *off16_pos += 1;
            *saved_dist = match_from - dst;
            loop {
                if copy64(out, dst, match_from).is_none()
                    || copy64(out, dst + 8, match_from + 8).is_none()
                {
                    return false;
                }
                dst += 16;
                match_from += 16;
                length -= 16;
                if length <= 0 {
                    break;
                }
            }
            dst += length;
        } else {
            // Command 2: long far match.
            let mut length = match mermaid_read_length(data, length_pos, chunk_src_end) {
                Some(v) => v + 29,
                None => return false,
            };
            if off32_pos >= off32.len() {
                return false;
            }
            let mut match_from = dst_begin - i64::from(off32[off32_pos]);
            off32_pos += 1;
            *saved_dist = match_from - dst;
            loop {
                if copy64(out, dst, match_from).is_none()
                    || copy64(out, dst + 8, match_from + 8).is_none()
                {
                    return false;
                }
                dst += 16;
                match_from += 16;
                length -= 16;
                if length <= 0 {
                    break;
                }
            }
            dst += length;
        }
    }
    // Final literals for this half: 8-byte blocks, then
    // single bytes (delta-added in mode 0).
    let mut length = dst_end - dst;
    while length >= 8 {
        let copied = if delta {
            copy64_add_lit(out, dst, &lzt.lit, *lit_pos, dst + *saved_dist)
        } else {
            copy64_raw(out, dst, &lzt.lit, *lit_pos)
        };
        if copied.is_none() {
            return false;
        }
        dst += 8;
        *lit_pos += 8;
        length -= 8;
    }
    while length > 0 {
        let b = lit_byte(&lzt.lit, *lit_pos);
        *lit_pos += 1;
        if delta {
            let add_byte = match read_out_byte(out, dst + *saved_dist) {
                Some(v) => v,
                None => return false,
            };
            if store_out_byte(out, dst, b.wrapping_add(add_byte)).is_none() {
                return false;
            }
        } else if store_out_byte(out, dst, b).is_none() {
            return false;
        }
        dst += 1;
        length -= 1;
    }
    true
}

/// The oracle's `Mermaid_ProcessLzRuns`: run the two
/// 64 KiB halves of one sub-chunk (the second half takes
/// the second far-offset array and the command stream's
/// tail); the length stream must be consumed exactly to
/// the chunk end.
fn mermaid_process_lz_runs(
    mode: i32,
    lzt: &MermaidLzTable,
    data: &[u8],
    chunk_src_end: i64,
    out: &mut [u8],
    chunk_start: usize,
    dst_count: usize,
) -> bool {
    let mut saved_dist: i64 = -8;
    let mut lit_pos: i64 = 0;
    let mut off16_pos: usize = 0;
    let mut length_pos: i64 = lzt.length_pos;
    let mut remaining = dst_count as i64;
    for iteration in 0..2 {
        let dst_size_cur = remaining.min(0x1_0000);
        let (off32, range) = if iteration == 0 {
            (&lzt.off32_1, (0usize, lzt.cmd2_offs))
        } else {
            (&lzt.off32_2, (lzt.cmd2_offs, lzt.cmd2_offs_end))
        };
        let dst_begin = chunk_start as i64 + i64::from(iteration) * 0x1_0000;
        let startoff = if chunk_start == 0 && iteration == 0 { 8 } else { 0 };
        if !mermaid_mode_run(
            mode == 0,
            lzt,
            data,
            chunk_src_end,
            out,
            dst_begin,
            dst_size_cur,
            range,
            off32,
            startoff,
            &mut lit_pos,
            &mut off16_pos,
            &mut length_pos,
            &mut saved_dist,
        ) {
            return false;
        }
        remaining -= dst_size_cur;
        if remaining == 0 {
            break;
        }
    }
    length_pos == chunk_src_end
}

/// The oracle's `Mermaid_DecodeQuantum` /
/// `Leviathan_DecodeQuantum`: decode one quantum (up to
/// 256 KiB of output) of a Mermaid/Selkie (type 10) or
/// Leviathan (type 12) stream from `data[src_start..src_end]`
/// into `out` at `out_start`. The framing is Kraken's; only
/// the LZ stage differs. Returns bytes consumed, or -1.
fn decode_quantum_typed(
    decoder_type: u8,
    data: &[u8],
    src_start: i64,
    src_end: i64,
    out: &mut [u8],
    out_start: usize,
    quantum_len: usize,
) -> i64 {
    let mut pos = src_start;
    let mut written = 0usize;
    while written < quantum_len {
        let dst_count = (quantum_len - written).min(0x2_0000);
        if src_end - pos < 4 {
            return -1;
        }
        let chunkhdr = (u32::from(data[pos as usize]) << 16)
            | (u32::from(data[pos as usize + 1]) << 8)
            | u32::from(data[pos as usize + 2]);
        if chunkhdr & 0x80_0000 == 0 {
            // Entropy-only sub-chunk.
            let (used, bytes) = match decode_bytes(data, pos, src_end, dst_count, false, SCRATCH_TOTAL, 0) {
                Some(r) => r,
                None => return -1,
            };
            if bytes.len() != dst_count {
                return -1;
            }
            out[out_start + written..out_start + written + dst_count].copy_from_slice(&bytes);
            pos += used;
        } else {
            pos += 3;
            let src_used = i64::from(chunkhdr & 0x7_FFFF);
            let mode = ((chunkhdr >> 19) & 0xF) as i32;
            if src_end - pos < src_used {
                return -1;
            }
            if (src_used as usize) < dst_count {
                let chunk_start = out_start + written;
                let ok = if decoder_type == 10 {
                    match mermaid_read_lz_table(mode, data, pos, pos + src_used, out, chunk_start, dst_count) {
                        Some(lzt) => {
                            mermaid_process_lz_runs(mode, &lzt, data, pos + src_used, out, chunk_start, dst_count)
                        }
                        None => false,
                    }
                } else {
                    match leviathan_read_lz_table(mode, data, pos, pos + src_used, out, chunk_start, dst_count) {
                        Some(lzt) => leviathan_process_lz(mode, &lzt, out, chunk_start, dst_count),
                        None => false,
                    }
                };
                if !ok {
                    return -1;
                }
            } else if (src_used as usize) > dst_count || mode != 0 {
                return -1;
            } else {
                out[out_start + written..out_start + written + dst_count]
                    .copy_from_slice(&data[pos as usize..pos as usize + dst_count]);
            }
            pos += src_used;
        }
        written += dst_count;
    }
    pos - src_start
}
#[cfg(test)]
mod tests {
    use super::*;

    /// Wrap a stream body in a frame-level call with the
    /// given expected output size.
    fn run(stream: &[u8], expected: usize) -> KResult<Vec<u8>> {
        kraken_decompress(stream, expected)
    }

    #[test]
    fn stored_form_copies_payload() {
        let mut stream = vec![0xCC, 0x06];
        stream.extend_from_slice(b"hello kraken");
        let out = run(&stream, 12).expect("stored form decodes");
        assert_eq!(out, b"hello kraken");
    }

    #[test]
    fn stored_form_copies_for_any_valid_type() {
        // The oracle's stored path does not dispatch on the
        // decoder type; a stored Mermaid-typed stream copies.
        let mut stream = vec![0xCC, 0x0A];
        stream.extend_from_slice(b"WORLD");
        let out = run(&stream, 5).expect("stored form decodes");
        assert_eq!(out, b"WORLD");
    }

    #[test]
    fn memset_quantum_fills() {
        // v = (1 << 18) | 0x3FFFF = 0x7FFFF -> 07 FF FF, fill AB.
        let stream = [0x8C, 0x06, 0x07, 0xFF, 0xFF, 0xAB];
        let out = run(&stream, 1000).expect("memset quantum decodes");
        assert!(out.iter().all(|&b| b == 0xAB));
    }

    #[test]
    fn stored_quantum_copies_when_sizes_match() {
        // Quantum header v = 4 -> compressed_size 5 == output 5.
        let mut stream = vec![0x8C, 0x06, 0x00, 0x00, 0x04];
        stream.extend_from_slice(b"HELLO");
        let out = run(&stream, 5).expect("stored quantum decodes");
        assert_eq!(out, b"HELLO");
    }

    #[test]
    fn lz_header_raw_subchunk_copies() {
        // A two-sub-chunk quantum: sub-chunk 1 is the LZ
        // raw form (header 0x820000, src_used == dst count
        // == 0x20000, mode 0) carrying 0x20000 'A' bytes;
        // sub-chunk 2 is the Huffman fixture below. (The
        // raw form's 3-byte header means it can only appear
        // when a sibling sub-chunk compresses enough to keep
        // the quantum's compressed size within its output.)
        let mut stream = vec![0x8C, 0x06, 0x02, 0x00, 0x16];
        stream.extend_from_slice(&[0x82, 0x00, 0x00]);
        stream.extend_from_slice(&vec![b'A'; 0x2_0000]);
        stream.extend_from_slice(&[
            0x20, 0x00, 0xEC, 0x00, 0x0F, 0x00, 0x82, 0x0A, 0x10, 0x03, 0x00, 0xAA, 0xAA, 0x0A,
            0xAA, 0xAA, 0x0A, 0x05, 0x55, 0x55,
        ]);
        let out = run(&stream, 0x2_0000 + 60).expect("raw LZ sub-chunk decodes");
        assert!(out[..0x2_0000].iter().all(|&b| b == b'A'));
        let want: Vec<u8> = (0..60).map(|i| if i % 2 == 0 { b'A' } else { b'B' }).collect();
        assert_eq!(&out[0x2_0000..], want.as_slice());
    }

    #[test]
    fn huffman_two_symbol_stream_decodes() {
        // Hand-built type-1 Huffman chunk: symbols A (code 0)
        // and B (code 1), 60 output bytes "ABAB...". The
        // fixture was cross-checked against the oracle.
        let mut stream = vec![0x8C, 0x06, 0x00, 0x00, 0x13];
        stream.extend_from_slice(&[
            0x20, 0x00, 0xEC, 0x00, 0x0F, // chunk header: src 15, dst 60
            0x00, 0x82, 0x0A, 0x10, // old/sparse table: A,B len 1
            0x03, 0x00, // split_mid = 3
            0xAA, 0xAA, 0x0A, // front stream: A,B,A,B...
            0xAA, 0xAA, 0x0A, // mid stream: A,B,A,B...
            0x05, 0x55, 0x55, // back stream (memory order): B,A,B,A...
        ]);
        let out = run(&stream, 60).expect("huffman chunk decodes");
        let want: Vec<u8> = (0..60).map(|i| if i % 2 == 0 { b'A' } else { b'B' }).collect();
        assert_eq!(out, want);
    }

    #[test]
    fn huffman_single_symbol_is_rejected() {
        // The oracle's single-symbol Huffman path returns a
        // non-positive consumed count, which its caller
        // rejects; the estate decoder reproduces the verdict.
        let mut stream = vec![0x8C, 0x06, 0x00, 0x00, 0x07];
        stream.extend_from_slice(&[
            0x20, 0x00, 0x24, 0x00, 0x03, // chunk header: src 3, dst 10
            0x00, 0x50, 0x40, // old/sparse table: one symbol 'A'
        ]);
        assert!(run(&stream, 10).is_err());
    }

    #[test]
    fn raw_entropy_subchunk_is_rejected_like_the_oracle() {
        // A raw entropy chunk's bytes exceed the quantum's
        // output, so the step-level size check rejects it
        // (the oracle rejects this exact stream).
        let mut stream = vec![0x8C, 0x06, 0x00, 0x00, 0x06, 0x80, 0x05];
        stream.extend_from_slice(b"HELLO");
        assert!(run(&stream, 5).is_err());
    }

    #[test]
    fn lz_match_before_output_start_is_rejected() {
        // Hand-built LZ sub-chunk (mode 1): the command
        // stream's single command selects the unpacked
        // offset -136 with the write cursor at 8 (just past
        // the raw head), claiming a match that starts
        // before the output. The stream is otherwise
        // well-formed (all four entropy streams and the
        // offset reservoir close exactly), so the failure
        // is the out-of-range match itself.
        let mut stream = vec![0x8C, 0x06, 0x00, 0x00, 0x1D, 0x88, 0x00, 0x1B];
        stream.extend_from_slice(b"HELLOWOR"); // raw head (offset 0)
        stream.extend_from_slice(&[0x00, 0x00, 0x04]); // lit stream: raw chunk, 4 bytes
        stream.extend_from_slice(b"ABCD");
        stream.extend_from_slice(&[0x80, 0x01, 0xC0]); // cmd stream: raw chunk, 1 byte
        stream.extend_from_slice(&[0x00, 0x00, 0x01, 0x00]); // offs stream: raw chunk, 1 byte 0x00
        stream.extend_from_slice(&[0x00, 0x00, 0x00]); // len stream: raw chunk, 0 bytes
        stream.extend_from_slice(&[0x80, 0x80]); // offset reservoir
        assert!(run(&stream, 32).is_err());
    }

    #[test]
    fn bad_headers_are_named_errors() {
        assert!(run(&[0x00, 0x06], 0).is_err());
        assert!(run(&[0x8C, 0x07], 0).is_err());
        assert!(run(&[0x8C], 0).is_err());
        assert!(run(&[], 1).is_err());
    }

    #[test]
    fn unimplemented_decoder_type_is_named() {
        // LZNA stream (not stored form): the estate decoder
        // names the codec it does not implement.
        let stream = [0x8C, 0x05, 0x00, 0x00, 0x00];
        let err = run(&stream, 10).expect_err("lzNA is out of scope");
        assert!(err.0.contains("LZNA"), "error names the codec: {}", err.0);
    }

    #[test]
    fn mermaid_truncated_quantum_is_an_error() {
        // A Mermaid stream whose quantum body is cut short
        // fails inside the Mermaid quantum decode, not at
        // the type dispatch.
        let stream = [0x8C, 0x0A, 0x00, 0x00, 0x00];
        let err = run(&stream, 10).expect_err("truncated mermaid quantum");
        assert!(err.0.contains("quantum"), "error names the stage: {}", err.0);
    }

    #[test]
    fn mermaid_hand_built_stream_decodes() {
        // A hand-built Mermaid (type 10, mode 1) stream:
        // an 8-byte raw head, one short command (3 literals
        // plus an 8-byte match at the initial distance) and
        // one long near match filling the rest of the
        // 200-byte quantum. The expected output is the
        // pattern those commands produce.
        let mut stream = vec![0x8C, 0x0A, 0x00, 0x00, 0x1E, 0x88, 0x00, 0x1C];
        stream.extend_from_slice(b"ABCDEFGH");
        stream.extend_from_slice(&[0x00, 0x00, 0x04]);
        stream.extend_from_slice(b"XYZW");
        stream.extend_from_slice(&[0x00, 0x00, 0x02, 0xC3, 0x01]);
        stream.extend_from_slice(&[0x01, 0x00, 0x08, 0x00]);
        stream.extend_from_slice(&[0x00, 0x00, 0x00]);
        stream.push(90);
        let out = run(&stream, 200).expect("hand-built mermaid stream decodes");
        let mut expected = b"ABCDEFGHXYZ".to_vec();
        let pat = b"DEFGHXYZ";
        while expected.len() < 200 {
            let idx = (expected.len() - 11) % 8;
            expected.push(pat[idx]);
        }
        assert_eq!(out, expected);
    }

    #[test]
    fn mermaid_unknown_mode_is_refused() {
        // An LZ sub-chunk with chunk mode 2 (only modes 0
        // and 1 exist) is refused by the table read.
        let mut stream = vec![0x8C, 0x0A, 0x00, 0x00, 0x0C, 0x90, 0x00, 0x0A];
        stream.extend_from_slice(&[0u8; 10]);
        assert!(run(&stream, 100).is_err());
    }

    #[test]
    fn mermaid_far_offset_overrun_is_refused() {
        // The far-offset header declares one stream-2
        // offset but the chunk ends before its 3 bytes.
        let mut stream = vec![0x8C, 0x0A, 0x00, 0x00, 0x15, 0x88, 0x00, 0x13];
        stream.extend_from_slice(b"ABCDEFGH");
        stream.extend_from_slice(&[0x00, 0x00, 0x00]);
        stream.extend_from_slice(&[0x00, 0x00, 0x00]);
        stream.extend_from_slice(&[0x00, 0x00]);
        stream.extend_from_slice(&[0x01, 0x00, 0x00]);
        assert!(run(&stream, 200).is_err());
    }

    #[test]
    fn mermaid_off16_count_mismatch_is_refused() {
        // The entropy-coded off16 form with a 2-byte high
        // array and a 3-byte low array: counts must agree.
        let mut stream = vec![0x8C, 0x0A, 0x00, 0x00, 0x1D, 0x88, 0x00, 0x1B];
        stream.extend_from_slice(b"ABCDEFGH");
        stream.extend_from_slice(&[0x00, 0x00, 0x00]);
        stream.extend_from_slice(&[0x00, 0x00, 0x00]);
        stream.extend_from_slice(&[0xFF, 0xFF]);
        stream.extend_from_slice(&[0x00, 0x00, 0x02, 0xAA, 0xBB]);
        stream.extend_from_slice(&[0x00, 0x00, 0x03, 0xCC, 0xDD, 0xEE]);
        assert!(run(&stream, 200).is_err());
    }

    #[test]
    fn leviathan_unknown_chunk_type_is_refused() {
        // An LZ sub-chunk with chunk type 6 (types run
        // 0..=5) is refused by the table read.
        let mut stream = vec![0x8C, 0x0C, 0x00, 0x00, 0x0F, 0xB0, 0x00, 0x0D];
        stream.extend_from_slice(&[0u8; 13]);
        assert!(run(&stream, 100).is_err());
    }

    #[test]
    fn leviathan_unknown_cmd_marker_is_refused() {
        // A command-stream lead byte with the high bit set
        // that is not the 0x83 multi-array marker is
        // refused.
        let mut stream = vec![0x8C, 0x0C, 0x00, 0x00, 0x14, 0x88, 0x00, 0x12];
        stream.extend_from_slice(b"ABCDEFGH");
        stream.extend_from_slice(&[0x00, 0x00, 0x00]);
        stream.extend_from_slice(&[0x00, 0x00, 0x00]);
        stream.extend_from_slice(&[0x00, 0x00, 0x00]);
        stream.push(0x84);
        assert!(run(&stream, 200).is_err());
    }

    #[test]
    fn truncated_quantum_is_an_error() {
        // Quantum header declares 100 compressed bytes; the
        // stream carries two.
        let stream = [0x8C, 0x06, 0x00, 0x00, 0x63, 0xAA, 0xBB];
        assert!(run(&stream, 10).is_err());
    }

    #[test]
    fn trailing_bytes_are_an_error() {
        let mut stream = vec![0xCC, 0x06];
        stream.extend_from_slice(b"WORLD");
        stream.push(0x00);
        assert!(run(&stream, 5).is_err());
    }

    #[test]
    fn lying_output_size_is_an_error() {
        // Stored form with fewer payload bytes than the
        // declared output.
        let mut stream = vec![0xCC, 0x06];
        stream.extend_from_slice(b"WOR");
        assert!(run(&stream, 5).is_err());
    }
}
