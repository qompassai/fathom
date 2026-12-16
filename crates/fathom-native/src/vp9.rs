//! VP9 tile-size derivation for the CRI USM repair rung.
//!
//! CRI Sofdec's VP9 encoder signals `tile_cols_log2 > 0` but writes no
//! `tile_size` f(32) prefixes (VP9 Bitstream Specification v0.7, section
//! 6.4 requires one before every tile except a frame's last). This module
//! recovers each tile's byte size from the stream's own structure: it runs
//! the spec's full syntax decode (sections 6.2-6.4, 9.2-9.3) over a tile
//! with an unbounded arithmetic decoder and counts the bits the decoder
//! pulls. The pulled-bit count determines the tile size up to the
//! encoder's flush extent (at most 23 bits past the pull: the final
//! partial byte plus the writer's flush byte); the residual ambiguity
//! is resolved by chaining the decode across the frame under the
//! acceptance criterion of the decoder these streams were written
//! for — libvpx's, as recovered statically from the shipped CriVvp9
//! library (see the sofdec-vp9-decoder-static-20261216 record): the
//! per-tile bool marker bit must be 0, the tile's syntax must decode
//! completely, and the bool reader must not overrun the tile (reader
//! error). The flush bits past the pull are never inspected for
//! content: the shipped decoder checks nothing there —
//! `setup_tile_buffers` (FUN_180045130) fails only on a truncated
//! size field or a size overrunning the packet, the tile worker
//! (FUN_180048ed0) checks only the accumulated decode-error flag, and
//! `read_compressed_header` (FUN_180046c00) likewise exits on a
//! reader error rather than a flush check. CRI's encoder leaves
//! nonzero flush bits (a 2-bit residue on the subject keyframe's
//! tile (0,1)), so the all-zero exit-padding closure this module
//! originally applied rejected streams the shipped decoder accepts.
//! The last tile's known remainder closes the chain exactly, under
//! the same flush bound.
//!
//! The decode is syntax-only: no pixel reconstruction is performed, but
//! every syntax element that steers the arithmetic decoder (probability
//! contexts, adapted state arrays, motion-vector prediction) is tracked
//! exactly, because a single wrong context desynchronises the stream.
//!
//! Probability and scan tables live in `vp9_tables.rs`, transcribed
//! mechanically from the specification and cross-verified against the
//! libvpx reference source.

use crate::vp9_tables::*;

pub const VP9_FRAME_BYTES_MAX: usize = 1 << 26; // 64 MiB per coded frame
pub const VP9_TILES_MAX: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vp9Error(pub String);

impl std::fmt::Display for Vp9Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for Vp9Error {}

fn err<T>(msg: impl Into<String>) -> Result<T, Vp9Error> {
    Err(Vp9Error(msg.into()))
}

/// MSB-first f(n) reader for the uncompressed header (spec section 9.1).
pub struct BitReader<'a> {
    data: &'a [u8],
    pub bitpos: usize,
}

impl<'a> BitReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        BitReader { data, bitpos: 0 }
    }
    pub fn f(&mut self, n: usize) -> Result<u32, Vp9Error> {
        let mut v: u32 = 0;
        for _ in 0..n {
            let byte = self
                .data
                .get(self.bitpos >> 3)
                .copied()
                .ok_or_else(|| Vp9Error("bit reader overrun".into()))?;
            let bit = (byte >> (7 - (self.bitpos & 7))) & 1;
            v = (v << 1) | u32::from(bit);
            self.bitpos += 1;
        }
        Ok(v)
    }
    /// s(n): value f(n) then a sign flag f(1) (spec section 4.9.2).
    pub fn s(&mut self, n: usize) -> Result<i32, Vp9Error> {
        let mag = self.f(n)? as i32;
        let sign = self.f(1)?;
        Ok(if sign == 1 { -mag } else { mag })
    }
    pub fn byte_align(&mut self) {
        self.bitpos = (self.bitpos + 7) & !7;
    }
    pub fn bytes_consumed(&self) -> usize {
        (self.bitpos + 7) / 8
    }
}

/// The VP9 arithmetic (boolean) decoder, spec section 9.2, instrumented:
/// `bitpos` counts every bit pulled from the underlying byte stream, which
/// is what makes tile-size derivation possible. Reads past the end of the
/// slice return 0 and set `overrun`.
pub struct BoolReader<'a> {
    data: &'a [u8],
    value: u32,
    range: u32,
    pub bitpos: usize,
    pub overrun: bool,
}

impl<'a> BoolReader<'a> {
    /// init_bool(sz) followed by the marker check is the caller's job;
    /// this constructor performs init_bool over the whole slice.
    pub fn new(data: &'a [u8]) -> Result<Self, Vp9Error> {
        if data.is_empty() {
            return err("bool decoder on empty input");
        }
        let mut br = BoolReader {
            data,
            value: u32::from(data[0]),
            range: 255,
            bitpos: 8,
            overrun: false,
        };
        br.bitpos = 8;
        Ok(br)
    }

    fn pull_bit(&mut self) -> u32 {
        let byte = self.data.get(self.bitpos >> 3).copied().unwrap_or(0);
        if (self.bitpos >> 3) >= self.data.len() {
            self.overrun = true;
        }
        let bit = (byte >> (7 - (self.bitpos & 7))) & 1;
        self.bitpos += 1;
        u32::from(bit)
    }

    pub fn read_bool(&mut self, prob: u32) -> u32 {
        // Spec 9.2.2: BoolValue is compared against split directly (the
        // value window is byte-scale, matching the f(8) initialisation).
        let split = 1 + (((self.range - 1) * prob) >> 8);
        let ret;
        if self.value >= split {
            self.value -= split;
            self.range -= split;
            ret = 1;
        } else {
            self.range = split;
            ret = 0;
        }
        while self.range < 128 {
            let new_bit = self.pull_bit();
            self.value = (self.value << 1) + new_bit;
            self.range <<= 1;
        }
        ret
    }

    /// L(n): literal via n read_bool(128) calls (spec section 9.2).
    pub fn read_literal(&mut self, n: usize) -> u32 {
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) + self.read_bool(128);
        }
        v
    }

}

/// Tree decode (spec section 9.3.3): walk `tree` with probs selected by
/// `prob_at(node_index)` until a non-positive node yields the value.
pub fn tree_decode(
    br: &mut BoolReader,
    tree: &[i32],
    prob_at: &dyn Fn(usize) -> u32,
) -> i32 {
    let mut n: i32 = 0;
    loop {
        let bit = br.read_bool(prob_at((n >> 1) as usize)) as i32;
        n = tree[(n + bit) as usize];
        if n <= 0 {
            return -n;
        }
    }
}

// ---- Small normative tables (spec sections 10.2, 9.3.1, 6.4) ----

pub const B_WIDTH_LOG2: [i32; 13] = [0, 0, 1, 1, 1, 2, 2, 2, 3, 3, 3, 4, 4];
pub const B_HEIGHT_LOG2: [i32; 13] = [0, 1, 0, 1, 2, 1, 2, 3, 2, 3, 4, 3, 4];
pub const NUM_4X4_WIDE: [i32; 13] = [1, 1, 2, 2, 2, 4, 4, 4, 8, 8, 8, 16, 16];
pub const NUM_4X4_HIGH: [i32; 13] = [1, 2, 1, 2, 4, 2, 4, 8, 4, 8, 16, 8, 16];
pub const MI_WIDTH_LOG2: [i32; 13] = [0, 0, 0, 0, 0, 1, 1, 1, 2, 2, 2, 3, 3];
pub const MI_HEIGHT_LOG2: [i32; 13] = [0, 0, 0, 0, 1, 0, 1, 2, 1, 2, 3, 2, 3];
pub const NUM_8X8_WIDE: [i32; 13] = [1, 1, 1, 1, 1, 2, 2, 2, 4, 4, 4, 8, 8];
pub const NUM_8X8_HIGH: [i32; 13] = [1, 1, 1, 1, 2, 1, 2, 4, 2, 4, 8, 4, 8];
pub const SIZE_GROUP_LOOKUP: [usize; 13] = [0, 0, 0, 1, 1, 1, 2, 2, 2, 3, 3, 3, 3];
pub const TX_MODE_TO_BIGGEST: [i32; 5] = [0, 1, 2, 3, 3];
pub const MAX_TXSIZE_LOOKUP: [i32; 13] = [0, 0, 0, 1, 1, 1, 2, 2, 2, 3, 3, 3, 3];
pub const ENERGY_CLASS: [i32; 12] = [0, 1, 2, 3, 3, 4, 4, 5, 5, 5, 5, 5];

pub const SUBSIZE_LOOKUP: [[i32; 13]; 4] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
    [-1, -1, -1, 2, -1, -1, 5, -1, -1, 8, -1, -1, 11],
    [-1, -1, -1, 1, -1, -1, 4, -1, -1, 7, -1, -1, 10],
    [-1, -1, -1, 0, -1, -1, 3, -1, -1, 6, -1, -1, 9],
];

/// mode2txfm_map (spec section 10.2): intra modes 0..9 then inter modes.
pub const MODE2TXFM_MAP: [i32; 14] = [
    0, // DC_PRED -> DCT_DCT
    1, // V_PRED -> ADST_DCT
    2, // H_PRED -> DCT_ADST
    0, // D45_PRED -> DCT_DCT
    3, // D135_PRED -> ADST_ADST
    1, // D117_PRED -> ADST_DCT
    2, // D153_PRED -> DCT_ADST
    2, // D207_PRED -> DCT_ADST
    1, // D63_PRED -> ADST_DCT
    3, // TM_PRED -> ADST_ADST
    0, 0, 0, 0, // inter modes -> DCT_DCT
];

// TxType values (spec section 7.2): DCT_DCT=0, ADST_DCT=1, DCT_ADST=2, ADST_ADST=3.
pub const TX_DCT_DCT: i32 = 0;
pub const TX_ADST_DCT: i32 = 1;
pub const TX_DCT_ADST: i32 = 2;
pub const TX_ADST_ADST: i32 = 3;

pub const PARTITION_TREE: [i32; 6] = [0, 2, -1, 4, -2, -3];
pub const COLS_PARTITION_TREE: [i32; 2] = [-1, -3];
pub const ROWS_PARTITION_TREE: [i32; 2] = [-2, -3];
pub const INTRA_MODE_TREE: [i32; 18] = [
    0, 2, -9, 4, -1, 6, 8, 12, -2, 10, -4, -5, -3, 14, -8, 16, -6, -7,
];
pub const SEGMENT_TREE: [i32; 14] = [2, 4, 6, 8, 10, 12, 0, -1, -2, -3, -4, -5, -6, -7];
pub const BINARY_TREE: [i32; 2] = [-0, -1];
pub const TX_SIZE_32_TREE: [i32; 6] = [0, 2, -1, 4, -2, -3];
pub const TX_SIZE_16_TREE: [i32; 4] = [0, 2, -1, -2];
pub const TX_SIZE_8_TREE: [i32; 2] = [-0, -1];
pub const INTER_MODE_TREE: [i32; 6] = [-2, 2, 0, 4, -1, -3];
pub const INTERP_FILTER_TREE: [i32; 4] = [0, 2, -1, -2];
pub const MV_JOINT_TREE: [i32; 6] = [0, 2, -1, 4, -2, -3];
pub const MV_CLASS_TREE: [i32; 20] = [
    0, 2, -1, 4, 6, 8, -2, -3, 10, 12, -4, -5, -6, 14, 16, 18, -7, -8, -9, -10,
];
pub const MV_FR_TREE: [i32; 6] = [0, 2, -1, 4, -2, -3];
pub const TOKEN_TREE: [i32; 20] = [
    0, 2, -1, 4, 6, 10, -2, 8, -3, -4, 12, 14, -5, -6, 16, 18, -7, -8, -9, -10,
];

/// ss_size_lookup[bsize][subx][suby] (spec 6.4.23); -1 = BLOCK_INVALID.
pub const SS_SIZE_LOOKUP: [[[i32; 2]; 2]; 13] = [
    [[0, -1], [-1, -1]],
    [[1, 0], [-1, -1]],
    [[2, -1], [0, -1]],
    [[3, 2], [1, 0]],
    [[4, 3], [-1, 1]],
    [[5, -1], [3, 2]],
    [[6, 5], [4, 3]],
    [[7, 6], [-1, 4]],
    [[8, -1], [6, 5]],
    [[9, 8], [7, 6]],
    [[10, 9], [-1, 7]],
    [[11, -1], [9, 8]],
    [[12, 11], [10, 9]],
];

pub const EXTRA_BITS: [[i32; 3]; 11] = [
    [0, 0, 0],
    [0, 0, 1],
    [0, 0, 2],
    [0, 0, 3],
    [0, 0, 4],
    [1, 1, 5],
    [2, 2, 7],
    [3, 3, 11],
    [4, 4, 19],
    [5, 5, 35],
    [6, 14, 67],
];

pub const CAT_PROBS: [[u32; 14]; 7] = [
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [159, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [165, 145, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [173, 148, 140, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [176, 155, 140, 135, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [180, 157, 141, 134, 130, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [254, 254, 254, 252, 249, 243, 230, 196, 177, 153, 140, 133, 130, 129],
];

pub const INV_MAP_TABLE: [i32; 255] = [7, 20, 33, 46, 59, 72, 85, 98, 111, 124, 137, 150, 163, 176, 189, 202, 215, 228, 241, 254, 1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 125, 126, 127, 128, 129, 130, 131, 132, 133, 134, 135, 136, 138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 151, 152, 153, 154, 155, 156, 157, 158, 159, 160, 161, 162, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 216, 217, 218, 219, 220, 221, 222, 223, 224, 225, 226, 227, 229, 230, 231, 232, 233, 234, 235, 236, 237, 238, 239, 240, 242, 243, 244, 245, 246, 247, 248, 249, 250, 251, 252, 253, 253];

// ---- Probability contexts (spec sections 8.3, 10.5) ----

#[derive(Clone, PartialEq, Debug)]
pub struct MvProbs {
    pub joints: [u8; 3],
    pub sign: [u8; 2],
    pub class: [[u8; 10]; 2],
    pub class0_bit: [u8; 2],
    pub bits: [[u8; 10]; 2],
    pub class0_fr: [[[u8; 3]; 2]; 2],
    pub fr: [[u8; 3]; 2],
    pub class0_hp: [u8; 2],
    pub hp: [u8; 2],
}

#[derive(Clone, PartialEq, Debug)]
pub struct Probs {
    pub tx_8x8: [[u8; 1]; 2],
    pub tx_16x16: [[u8; 2]; 2],
    pub tx_32x32: [[u8; 3]; 2],
    /// coef_probs[tx][plane][ref][band][ctx][node], ctx in 0..6, node 0..3.
    pub coef: [u8; 1728],
    pub skip: [u8; 3],
    pub inter_mode: [u8; 21],
    pub interp_filter: [u8; 8],
    pub is_inter: [u8; 4],
    pub comp_inter: [u8; 5],
    pub comp_ref: [u8; 5],
    pub single_ref: [u8; 10],
    pub y_mode: [u8; 36],
    pub uv_mode: [u8; 90],
    pub partition: [u8; 48],
    pub mv: MvProbs,
}

pub fn coef_idx(tx: usize, plane: usize, refr: usize, band: usize, ctx: usize, node: usize) -> usize {
    ((((tx * 2 + plane) * 2 + refr) * 6 + band) * 6 + ctx) * 3 + node
}

impl Probs {
    pub fn defaults() -> Probs {
        let n = &DEFAULT_NMV_CONTEXT;
        // nmv_context layout (libvpx vp9_entropymv.h): joints[3], then per
        // component: sign, classes[10], class0_bit, bits[10],
        // class0_fr[2][3], fr[3], class0_hp, hp (33 values per component).
        let mut mv = MvProbs {
            joints: [n[0], n[1], n[2]],
            sign: [0; 2],
            class: [[0; 10]; 2],
            class0_bit: [0; 2],
            bits: [[0; 10]; 2],
            class0_fr: [[[0; 3]; 2]; 2],
            fr: [[0; 3]; 2],
            class0_hp: [0; 2],
            hp: [0; 2],
        };
        for c in 0..2 {
            let b = 3 + c * 33;
            mv.sign[c] = n[b];
            mv.class[c].copy_from_slice(&n[b + 1..b + 11]);
            mv.class0_bit[c] = n[b + 11];
            mv.bits[c].copy_from_slice(&n[b + 12..b + 22]);
            for k in 0..2 {
                mv.class0_fr[c][k].copy_from_slice(&n[b + 22 + k * 3..b + 25 + k * 3]);
            }
            mv.fr[c].copy_from_slice(&n[b + 28..b + 31]);
            mv.class0_hp[c] = n[b + 31];
            mv.hp[c] = n[b + 32];
        }
        let t = &DEFAULT_TX_PROBS_RAW;
        Probs {
            tx_32x32: [[t[0], t[1], t[2]], [t[3], t[4], t[5]]],
            tx_16x16: [[t[6], t[7]], [t[8], t[9]]],
            tx_8x8: [[t[10]], [t[11]]],
            coef: DEFAULT_COEF_PROBS,
            skip: DEFAULT_SKIP_PROBS,
            inter_mode: DEFAULT_INTER_MODE_PROBS,
            interp_filter: DEFAULT_SWITCHABLE_INTERP_PROB,
            is_inter: DEFAULT_INTRA_INTER_PROB,
            comp_inter: DEFAULT_COMP_INTER_PROB,
            comp_ref: DEFAULT_COMP_REF_PROB,
            single_ref: DEFAULT_SINGLE_REF_PROB,
            y_mode: DEFAULT_Y_MODE_PROBS,
            uv_mode: DEFAULT_UV_MODE_PROBS,
            partition: DEFAULT_PARTITION_PROBS,
            mv,
        }
    }

    /// load_probs (spec 8.3): everything except tx and skip probs.
    pub fn load_from(&mut self, ctx: &Probs) {
        let tx8 = self.tx_8x8;
        let tx16 = self.tx_16x16;
        let tx32 = self.tx_32x32;
        let skip = self.skip;
        *self = ctx.clone();
        self.tx_8x8 = tx8;
        self.tx_16x16 = tx16;
        self.tx_32x32 = tx32;
        self.skip = skip;
    }
    /// load_probs2 (spec 8.3): tx and skip probs only.
    pub fn load2_from(&mut self, ctx: &Probs) {
        self.tx_8x8 = ctx.tx_8x8;
        self.tx_16x16 = ctx.tx_16x16;
        self.tx_32x32 = ctx.tx_32x32;
        self.skip = ctx.skip;
    }
    /// save_probs (spec 8.3): all tables.
    pub fn save_into(&self, ctx: &mut Probs) {
        *ctx = self.clone();
    }
}

// ---- Compressed-header probability updates (spec 6.3.3-6.3.6) ----

fn inv_recenter_nonneg(v: i32, m: i32) -> i32 {
    if v > 2 * m {
        v
    } else if v & 1 != 0 {
        m - ((v + 1) >> 1)
    } else {
        m + (v >> 1)
    }
}

fn inv_remap_prob(delta: i32, prob: u8) -> u8 {
    let mut m = i32::from(prob);
    let v = INV_MAP_TABLE[delta as usize];
    m -= 1;
    if (m << 1) <= 255 {
        m = 1 + inv_recenter_nonneg(v, m);
    } else {
        m = 255 - inv_recenter_nonneg(v, 255 - 1 - m);
    }
    m as u8
}

fn decode_term_subexp(br: &mut BoolReader) -> i32 {
    if br.read_literal(1) == 0 {
        return br.read_literal(4) as i32;
    }
    if br.read_literal(1) == 0 {
        return br.read_literal(4) as i32 + 16;
    }
    if br.read_literal(1) == 0 {
        return br.read_literal(5) as i32 + 32;
    }
    let v = br.read_literal(7) as i32;
    if v < 65 {
        return v + 64;
    }
    let bit = br.read_literal(1) as i32;
    (v << 1) - 1 + bit
}

fn diff_update_prob(br: &mut BoolReader, prob: u8) -> u8 {
    if br.read_bool(252) == 1 {
        let delta = decode_term_subexp(br);
        inv_remap_prob(delta, prob)
    } else {
        prob
    }
}

fn update_prob_array(br: &mut BoolReader, arr: &mut [u8]) {
    for i in 0..arr.len() {
        arr[i] = diff_update_prob(br, arr[i]);
    }
}

// ---- Stream state (persists across frames, spec sections 7/8) ----

pub const KEY_FRAME: i32 = 0;
pub const INTER_FRAME: i32 = 1;
pub const INTRA_ONLY: i32 = 2; // pseudo type: inter-coded frame with intra_only

pub struct Vp9Stream {
    pub contexts: [Probs; 4],
    pub ref_width: [i32; 8],
    pub ref_height: [i32; 8],
    pub prev_width: i32,
    pub prev_height: i32,
    pub prev_show_frame: bool,
    pub first_frame: bool,
    pub prev_mvs: Vec<[i32; 4]>,
    pub prev_ref_frames: Vec<[i32; 2]>,
    pub prev_mi_cols: usize,
    pub prev_stride: usize,
    pub prev_mi_rows: usize,
    pub prev_segment_ids: Vec<u8>,
    pub last_frame_type: i32,
    pub frames_seen: u64,
    pub seg_tree_probs: [u8; 7],
    pub seg_pred_prob: [u8; 3],
    pub feature_enabled: [[bool; 4]; 8],
    pub feature_data: [[i32; 4]; 8],
    pub ref_sign_bias: [i32; 8],
    pub working: Probs,
    /// Sequence-level color format, established by color_config (only
    /// keyframes and intra-only frames carry it); inter frames inherit.
    pub subsampling_x: i32,
    pub subsampling_y: i32,
    pub bit_depth: i32,
}

impl Vp9Stream {
    pub fn new() -> Vp9Stream {
        Vp9Stream {
            contexts: [
                Probs::defaults(),
                Probs::defaults(),
                Probs::defaults(),
                Probs::defaults(),
            ],
            ref_width: [0; 8],
            ref_height: [0; 8],
            prev_width: 0,
            prev_height: 0,
            prev_show_frame: false,
            first_frame: true,
            prev_mvs: Vec::new(),
            prev_ref_frames: Vec::new(),
            prev_mi_cols: 0,
            prev_stride: 0,
            prev_mi_rows: 0,
            prev_segment_ids: Vec::new(),
            last_frame_type: KEY_FRAME,
            frames_seen: 0,
            seg_tree_probs: [255; 7],
            seg_pred_prob: [255; 3],
            feature_enabled: [[false; 4]; 8],
            feature_data: [[0; 4]; 8],
            ref_sign_bias: [0; 8],
            working: Probs::defaults(),
            subsampling_x: 1,
            subsampling_y: 1,
            bit_depth: 8,
        }
    }
}

impl Default for Vp9Stream {
    fn default() -> Self {
        Self::new()
    }
}

// ---- Frame state ----

pub const SEG_LVL_ALT_Q: usize = 0;
pub const SEG_LVL_ALT_LF: usize = 1;
pub const SEG_LVL_REF_FRAME: usize = 2;
pub const SEG_LVL_SKIP: usize = 3;
pub const SEG_FEATURE_BITS: [usize; 4] = [8, 6, 2, 0];
pub const SEG_FEATURE_SIGNED: [bool; 4] = [true, true, false, false];

pub const REF_LAST: i32 = 1;
pub const REF_GOLDEN: i32 = 2;
pub const REF_ALTREF: i32 = 3;

#[derive(Clone)]
pub struct Frame {
    pub profile: i32,
    pub bit_depth: i32,
    pub color_space: i32,
    pub subsampling_x: i32,
    pub subsampling_y: i32,
    pub show_existing: bool,
    pub frame_to_show: usize,
    pub frame_type: i32,
    pub show_frame: bool,
    pub error_resilient: bool,
    pub frame_is_intra: bool,
    pub refresh_frame_flags: u32,
    pub ref_frame_idx: [usize; 3],
    pub allow_high_precision_mv: bool,
    pub interpolation_filter: i32,
    pub refresh_frame_context: bool,
    pub frame_parallel: bool,
    pub frame_context_idx: usize,
    pub reset_frame_context: i32,
    pub base_q_idx: i32,
    pub lossless: bool,
    pub seg_enabled: bool,
    pub seg_update_map: bool,
    pub seg_temporal_update: bool,
    pub seg_abs_delta: bool,
    pub feature_enabled: [[bool; 4]; 8],
    pub feature_data: [[i32; 4]; 8],
    pub tile_cols_log2: i32,
    pub tile_rows_log2: i32,
    pub header_size_in_bytes: usize,
    pub frame_width: i32,
    pub frame_height: i32,
    pub mi_cols: usize,
    pub mi_rows: usize,
    pub sb64_cols: usize,
    pub sb64_rows: usize,
    pub use_prev_frame_mvs: bool,
    pub tx_mode: i32,
    pub reference_mode: i32,
    pub comp_fixed_ref: i32,
    pub comp_var_ref: [i32; 2],
    pub uhdr_bytes: usize,
}

impl Frame {
    fn blank() -> Frame {
        Frame {
            profile: 0,
            bit_depth: 8,
            color_space: 0,
            subsampling_x: 1,
            subsampling_y: 1,
            show_existing: false,
            frame_to_show: 0,
            frame_type: KEY_FRAME,
            show_frame: true,
            error_resilient: false,
            frame_is_intra: true,
            refresh_frame_flags: 0,
            ref_frame_idx: [0; 3],
            allow_high_precision_mv: false,
            interpolation_filter: 0,
            refresh_frame_context: false,
            frame_parallel: true,
            frame_context_idx: 0,
            reset_frame_context: 0,
            base_q_idx: 0,
            lossless: false,
            seg_enabled: false,
            seg_update_map: false,
            seg_temporal_update: false,
            seg_abs_delta: false,
            feature_enabled: [[false; 4]; 8],
            feature_data: [[0; 4]; 8],
            tile_cols_log2: 0,
            tile_rows_log2: 0,
            header_size_in_bytes: 0,
            frame_width: 0,
            frame_height: 0,
            mi_cols: 0,
            mi_rows: 0,
            sb64_cols: 0,
            sb64_rows: 0,
            use_prev_frame_mvs: false,
            tx_mode: 0,
            reference_mode: 0,
            comp_fixed_ref: 0,
            comp_var_ref: [0; 2],
            uhdr_bytes: 0,
        }
    }
    pub fn tile_cols(&self) -> usize {
        1usize << self.tile_cols_log2
    }
    pub fn tile_rows(&self) -> usize {
        1usize << self.tile_rows_log2
    }
}

fn compute_image_size(st: &mut Vp9Stream, fr: &mut Frame) {
    fr.mi_cols = ((fr.frame_width + 7) >> 3) as usize;
    fr.mi_rows = ((fr.frame_height + 7) >> 3) as usize;
    fr.sb64_cols = (fr.mi_cols + 7) >> 3;
    fr.sb64_rows = (fr.mi_rows + 7) >> 3;
    let size_changed = st.first_frame
        || fr.frame_width != st.prev_width
        || fr.frame_height != st.prev_height;
    if size_changed {
        st.prev_segment_ids = vec![0; fr.sb64_cols * 8 * (fr.sb64_rows * 8)];
        st.prev_stride = fr.sb64_cols * 8;
    }
    fr.use_prev_frame_mvs = !st.first_frame
        && fr.frame_width == st.prev_width
        && fr.frame_height == st.prev_height
        && st.prev_show_frame
        && !fr.error_resilient
        && !fr.frame_is_intra;
}

/// setup_past_independence (spec 8.5): reset the working probability
/// context and the frame-level feature state.
fn setup_past_independence(st: &mut Vp9Stream, probs: &mut Probs, fr: &mut Frame) {
    *probs = Probs::defaults();
    fr.feature_enabled = [[false; 4]; 8];
    fr.feature_data = [[0; 4]; 8];
    for v in st.prev_segment_ids.iter_mut() {
        *v = 0;
    }
    st.seg_tree_probs = [255; 7];
    st.seg_pred_prob = [255; 3];
}

fn read_prob_bits(r: &mut BitReader) -> Result<u8, Vp9Error> {
    if r.f(1)? == 1 {
        Ok(r.f(8)? as u8)
    } else {
        Ok(255)
    }
}

fn color_config(r: &mut BitReader, fr: &mut Frame) -> Result<(), Vp9Error> {
    if fr.profile >= 2 {
        let ten_or_twelve = r.f(1)?;
        fr.bit_depth = if ten_or_twelve == 1 { 12 } else { 10 };
    } else {
        fr.bit_depth = 8;
    }
    fr.color_space = r.f(3)? as i32;
    if fr.color_space != 7 {
        // not CS_RGB
        let _color_range = r.f(1)?;
        if fr.profile == 1 || fr.profile == 3 {
            fr.subsampling_x = r.f(1)? as i32;
            fr.subsampling_y = r.f(1)? as i32;
            let _reserved = r.f(1)?;
        } else {
            fr.subsampling_x = 1;
            fr.subsampling_y = 1;
        }
    } else {
        if fr.profile == 1 || fr.profile == 3 {
            fr.subsampling_x = 0;
            fr.subsampling_y = 0;
            let _reserved = r.f(1)?;
        }
    }
    Ok(())
}

fn frame_sync_code(r: &mut BitReader) -> Result<(), Vp9Error> {
    let b0 = r.f(8)?;
    let b1 = r.f(8)?;
    let b2 = r.f(8)?;
    if b0 != 0x49 || b1 != 0x83 || b2 != 0x42 {
        return err(format!(
            "frame sync code mismatch: {b0:02x} {b1:02x} {b2:02x}"
        ));
    }
    Ok(())
}

fn frame_size(r: &mut BitReader, st: &mut Vp9Stream, fr: &mut Frame) -> Result<(), Vp9Error> {
    fr.frame_width = r.f(16)? as i32 + 1;
    fr.frame_height = r.f(16)? as i32 + 1;
    compute_image_size(st, fr);
    Ok(())
}

fn render_size(r: &mut BitReader, _fr: &mut Frame) -> Result<(), Vp9Error> {
    if r.f(1)? == 1 {
        let _rw = r.f(16)?;
        let _rh = r.f(16)?;
    }
    Ok(())
}

/// Parse the uncompressed header (spec 6.2). On return, `probs` holds the
/// working context after any setup_past_independence / save_probs actions
/// the header performs; the caller then applies load_probs/load_probs2.
pub fn parse_uncompressed_header(
    st: &mut Vp9Stream,
    data: &[u8],
    probs: &mut Probs,
) -> Result<Frame, Vp9Error> {
    let mut r = BitReader::new(data);
    let mut fr = Frame::blank();
    let marker = r.f(2)?;
    if marker != 2 {
        return err(format!("frame marker {marker} != 2"));
    }
    let low = r.f(1)?;
    let high = r.f(1)?;
    fr.profile = ((high << 1) + low) as i32;
    if fr.profile == 3 {
        let _reserved = r.f(1)?;
    }
    if r.f(1)? == 1 {
        fr.show_existing = true;
        fr.frame_to_show = r.f(3)? as usize;
        fr.header_size_in_bytes = 0;
        fr.uhdr_bytes = r.bytes_consumed();
        return Ok(fr);
    }
    fr.frame_type = r.f(1)? as i32;
    fr.subsampling_x = st.subsampling_x;
    fr.subsampling_y = st.subsampling_y;
    fr.bit_depth = st.bit_depth;
    fr.show_frame = r.f(1)? == 1;
    fr.error_resilient = r.f(1)? == 1;
    if fr.frame_type == KEY_FRAME {
        frame_sync_code(&mut r)?;
        color_config(&mut r, &mut fr)?;
        st.subsampling_x = fr.subsampling_x;
        st.subsampling_y = fr.subsampling_y;
        st.bit_depth = fr.bit_depth;
        frame_size(&mut r, st, &mut fr)?;
        render_size(&mut r, &mut fr)?;
        fr.refresh_frame_flags = 0xFF;
        fr.frame_is_intra = true;
    } else {
        let intra_only = if !fr.show_frame { r.f(1)? == 1 } else { false };
        fr.frame_is_intra = intra_only;
        let reset_frame_context = if !fr.error_resilient { r.f(2)? as i32 } else { 0 };
        if intra_only {
            frame_sync_code(&mut r)?;
            if fr.profile > 0 {
                color_config(&mut r, &mut fr)?;
            } else {
                fr.color_space = 1; // CS_BT_601
                fr.subsampling_x = 1;
                fr.subsampling_y = 1;
                fr.bit_depth = 8;
            }
            st.subsampling_x = fr.subsampling_x;
            st.subsampling_y = fr.subsampling_y;
            st.bit_depth = fr.bit_depth;
            fr.refresh_frame_flags = r.f(8)?;
            frame_size(&mut r, st, &mut fr)?;
            render_size(&mut r, &mut fr)?;
        } else {
            fr.refresh_frame_flags = r.f(8)?;
            for i in 0..3 {
                fr.ref_frame_idx[i] = r.f(3)? as usize;
                st.ref_sign_bias[1 + i] = r.f(1)? as i32;
            }
            // frame_size_with_refs
            let mut found = false;
            for i in 0..3 {
                if r.f(1)? == 1 {
                    let idx = fr.ref_frame_idx[i];
                    fr.frame_width = st.ref_width[idx];
                    fr.frame_height = st.ref_height[idx];
                    if fr.frame_width == 0 {
                        return err("frame size taken from an empty reference slot");
                    }
                    compute_image_size(st, &mut fr);
                    found = true;
                    break;
                }
            }
            if !found {
                frame_size(&mut r, st, &mut fr)?;
            }
            render_size(&mut r, &mut fr)?;
            fr.allow_high_precision_mv = r.f(1)? == 1;
            // read_interpolation_filter
            if r.f(1)? == 1 {
                fr.interpolation_filter = 4; // SWITCHABLE
            } else {
                const LITERAL_TO_TYPE: [i32; 4] = [1, 0, 2, 3];
                fr.interpolation_filter = LITERAL_TO_TYPE[r.f(2)? as usize];
            }
        }
        let _ = reset_frame_context;
        fr.reset_frame_context = reset_frame_context;
    }
    if !fr.error_resilient {
        fr.refresh_frame_context = r.f(1)? == 1;
        fr.frame_parallel = r.f(1)? == 1;
    } else {
        fr.refresh_frame_context = false;
        fr.frame_parallel = true;
    }
    fr.frame_context_idx = r.f(2)? as usize;
    if fr.frame_is_intra || fr.error_resilient {
        setup_past_independence(st, probs, &mut fr);
        if fr.frame_type == KEY_FRAME || fr.error_resilient || fr.reset_frame_context == 3 {
            for i in 0..4 {
                probs.save_into(&mut st.contexts[i]);
            }
        } else if fr.reset_frame_context == 2 {
            let idx = fr.frame_context_idx;
            probs.save_into(&mut st.contexts[idx]);
        }
        fr.frame_context_idx = 0;
    }
    // loop_filter_params (values do not steer syntax decode beyond parsing)
    let _lf_level = r.f(6)?;
    let _lf_sharpness = r.f(3)?;
    if r.f(1)? == 1 {
        // loop_filter_delta_enabled
        if r.f(1)? == 1 {
            // loop_filter_delta_update
            for _ in 0..4 {
                if r.f(1)? == 1 {
                    let _d = r.s(6)?;
                }
            }
            for _ in 0..2 {
                if r.f(1)? == 1 {
                    let _d = r.s(6)?;
                }
            }
        }
    }
    // quantization_params
    fr.base_q_idx = r.f(8)? as i32;
    let mut deltas = [0i32; 3];
    for d in deltas.iter_mut() {
        if r.f(1)? == 1 {
            *d = r.s(4)?;
        }
    }
    fr.lossless = fr.base_q_idx == 0 && deltas.iter().all(|&d| d == 0);
    // segmentation_params
    fr.seg_enabled = r.f(1)? == 1;
    if fr.seg_enabled {
        fr.seg_update_map = r.f(1)? == 1;
        if fr.seg_update_map {
            for i in 0..7 {
                st.seg_tree_probs[i] = read_prob_bits(&mut r)?;
            }
            fr.seg_temporal_update = r.f(1)? == 1;
            for i in 0..3 {
                st.seg_pred_prob[i] = if fr.seg_temporal_update {
                    read_prob_bits(&mut r)?
                } else {
                    255
                };
            }
        }
        if r.f(1)? == 1 {
            // segmentation_update_data
            fr.seg_abs_delta = r.f(1)? == 1;
            for i in 0..8 {
                for j in 0..4 {
                    let enabled = r.f(1)? == 1;
                    fr.feature_enabled[i][j] = enabled;
                    if enabled {
                        let mut v = r.f(SEG_FEATURE_BITS[j])? as i32;
                        if SEG_FEATURE_SIGNED[j] && r.f(1)? == 1 {
                            v = -v;
                        }
                        fr.feature_data[i][j] = v;
                    } else {
                        fr.feature_data[i][j] = 0;
                    }
                }
            }
        } else {
            // feature state persists from the stream (already in fr via clone-in)
            fr.feature_enabled = st.feature_enabled;
            fr.feature_data = st.feature_data;
        }
    }
    // tile_info
    let min_log2 = {
        let mut m = 0i32;
        while (64i32 << m) < fr.sb64_cols as i32 {
            m += 1;
        }
        m
    };
    let max_log2 = {
        let mut m = 1i32;
        while (fr.sb64_cols as i32 >> m) >= 4 {
            m += 1;
        }
        m - 1
    };
    let mut tc = min_log2;
    while tc < max_log2 {
        if r.f(1)? == 1 {
            tc += 1;
        } else {
            break;
        }
    }
    fr.tile_cols_log2 = tc;
    let mut tr = r.f(1)? as i32;
    if tr == 1 {
        tr += r.f(1)? as i32;
    }
    fr.tile_rows_log2 = tr;
    fr.header_size_in_bytes = r.f(16)? as usize;
    // trailing_bits: zero bits to byte alignment (consumed implicitly)
    fr.uhdr_bytes = r.bytes_consumed();
    st.feature_enabled = fr.feature_enabled;
    st.feature_data = fr.feature_data;
    Ok(fr)
}

// ---- Compressed header (spec 6.3) ----

pub const ONLY_4X4: i32 = 0;
pub const ALLOW_8X8: i32 = 1;
pub const ALLOW_16X16: i32 = 2;
pub const ALLOW_32X32: i32 = 3;
pub const TX_MODE_SELECT: i32 = 4;

pub const SINGLE_REFERENCE: i32 = 0;
pub const COMPOUND_REFERENCE: i32 = 1;
pub const REFERENCE_MODE_SELECT: i32 = 2;

fn update_mv_prob(br: &mut BoolReader, prob: u8) -> u8 {
    if br.read_bool(252) == 1 {
        let mv_prob = br.read_literal(7);
        ((mv_prob << 1) | 1) as u8
    } else {
        prob
    }
}

/// Parse the compressed header from `data` (exactly header_size_in_bytes
/// bytes). Applies the diff updates to the working `probs` and sets
/// fr.tx_mode / reference-mode fields. Returns bits pulled by the bool
/// decoder so the caller can run the exit_bool padding check.
pub fn parse_compressed_header(
    st: &Vp9Stream,
    fr: &mut Frame,
    probs: &mut Probs,
    data: &[u8],
) -> Result<usize, Vp9Error> {
    let mut br = BoolReader::new(data)?;
    parse_compressed_header_r(st, fr, probs, &mut br)
}

/// Header parse on a caller-supplied reader (the reader's position after
/// the call is wherever the syntax ended — used by the continuous-stream
/// diagnostic and the CRI layout repair).
pub fn parse_compressed_header_r(
    st: &Vp9Stream,
    fr: &mut Frame,
    probs: &mut Probs,
    mut br: &mut BoolReader,
) -> Result<usize, Vp9Error> {
    if br.read_bool(128) != 0 {
        return err("compressed header bool marker bit is 1".to_string());
    }
    // read_tx_mode
    if fr.lossless {
        fr.tx_mode = ONLY_4X4;
    } else {
        let mut m = br.read_literal(2) as i32;
        if m == ALLOW_32X32 {
            m += br.read_literal(1) as i32;
        }
        fr.tx_mode = m;
    }
    if fr.tx_mode == TX_MODE_SELECT {
        for i in 0..2 {
            for j in 0..1 {
                probs.tx_8x8[i][j] = diff_update_prob(&mut br, probs.tx_8x8[i][j]);
            }
        }
        for i in 0..2 {
            for j in 0..2 {
                probs.tx_16x16[i][j] = diff_update_prob(&mut br, probs.tx_16x16[i][j]);
            }
        }
        for i in 0..2 {
            for j in 0..3 {
                probs.tx_32x32[i][j] = diff_update_prob(&mut br, probs.tx_32x32[i][j]);
            }
        }
    }
    // read_coef_probs
    let max_tx = TX_MODE_TO_BIGGEST[fr.tx_mode as usize];
    for tx in 0..=(max_tx as usize) {
        if br.read_literal(1) == 1 {
            for i in 0..2 {
                for j in 0..2 {
                    for k in 0..6 {
                        let max_l = if k == 0 { 3 } else { 6 };
                        for l in 0..max_l {
                            for m in 0..3 {
                                let idx = coef_idx(tx, i, j, k, l, m);
                                probs.coef[idx] = diff_update_prob(&mut br, probs.coef[idx]);
                            }
                        }
                    }
                }
            }
        }
    }
    // read_skip_prob
    for i in 0..3 {
        probs.skip[i] = diff_update_prob(&mut br, probs.skip[i]);
    }
    if !fr.frame_is_intra {
        // read_inter_mode_probs
        update_prob_array(&mut br, &mut probs.inter_mode);
        // read_interp_filter_probs
        if fr.interpolation_filter == 4 {
            update_prob_array(&mut br, &mut probs.interp_filter);
        }
        // read_is_inter_probs
        update_prob_array(&mut br, &mut probs.is_inter);
        // frame_reference_mode
        let mut compound_allowed = false;
        for i in 1..3 {
            if st.ref_sign_bias[i + 1] != st.ref_sign_bias[1] {
                compound_allowed = true;
            }
        }
        if compound_allowed {
            if br.read_literal(1) == 0 {
                fr.reference_mode = SINGLE_REFERENCE;
            } else if br.read_literal(1) == 0 {
                fr.reference_mode = COMPOUND_REFERENCE;
                setup_compound_reference_mode(st, fr);
            } else {
                fr.reference_mode = REFERENCE_MODE_SELECT;
                setup_compound_reference_mode(st, fr);
            }
        } else {
            fr.reference_mode = SINGLE_REFERENCE;
        }
        // frame_reference_mode_probs
        if fr.reference_mode == REFERENCE_MODE_SELECT {
            update_prob_array(&mut br, &mut probs.comp_inter);
        }
        if fr.reference_mode != COMPOUND_REFERENCE {
            for i in 0..5 {
                probs.single_ref[i * 2] = diff_update_prob(&mut br, probs.single_ref[i * 2]);
                probs.single_ref[i * 2 + 1] =
                    diff_update_prob(&mut br, probs.single_ref[i * 2 + 1]);
            }
        }
        if fr.reference_mode != SINGLE_REFERENCE {
            update_prob_array(&mut br, &mut probs.comp_ref);
        }
        // read_y_mode_probs
        update_prob_array(&mut br, &mut probs.y_mode);
        // read_partition_probs
        update_prob_array(&mut br, &mut probs.partition);
        // mv_probs
        let mv = &mut probs.mv;
        for j in 0..3 {
            mv.joints[j] = update_mv_prob(&mut br, mv.joints[j]);
        }
        for i in 0..2 {
            mv.sign[i] = update_mv_prob(&mut br, mv.sign[i]);
            for j in 0..10 {
                mv.class[i][j] = update_mv_prob(&mut br, mv.class[i][j]);
            }
            mv.class0_bit[i] = update_mv_prob(&mut br, mv.class0_bit[i]);
            for j in 0..10 {
                mv.bits[i][j] = update_mv_prob(&mut br, mv.bits[i][j]);
            }
        }
        for i in 0..2 {
            for j in 0..2 {
                for k in 0..3 {
                    mv.class0_fr[i][j][k] = update_mv_prob(&mut br, mv.class0_fr[i][j][k]);
                }
            }
            for k in 0..3 {
                mv.fr[i][k] = update_mv_prob(&mut br, mv.fr[i][k]);
            }
        }
        if fr.allow_high_precision_mv {
            for i in 0..2 {
                mv.class0_hp[i] = update_mv_prob(&mut br, mv.class0_hp[i]);
                mv.hp[i] = update_mv_prob(&mut br, mv.hp[i]);
            }
        }
    }
    Ok(br.bitpos)
}

fn setup_compound_reference_mode(st: &Vp9Stream, fr: &mut Frame) {
    // LAST_FRAME=1, GOLDEN_FRAME=2, ALTREF_FRAME=3 (spec 6.3.18)
    if st.ref_sign_bias[1] == st.ref_sign_bias[2] {
        fr.comp_fixed_ref = 3;
        fr.comp_var_ref = [1, 2];
    } else if st.ref_sign_bias[1] == st.ref_sign_bias[3] {
        fr.comp_fixed_ref = 2;
        fr.comp_var_ref = [1, 3];
    } else {
        fr.comp_fixed_ref = 1;
        fr.comp_var_ref = [2, 3];
    }
}

// ---- Per-frame decode state (spec 6.4, 6.5) ----

pub const BLOCK_8X8: i32 = 3;
pub const INTRA_FRAME: i32 = 0;
pub const NONE_REF: i32 = -1;
pub const LAST_FRAME: i32 = 1;
pub const GOLDEN_FRAME: i32 = 2;
pub const ALTREF_FRAME: i32 = 3;

pub const MODE_2_COUNTER: [i32; 14] = [9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 0, 0, 3, 1];
pub const COUNTER_TO_CONTEXT: [i32; 19] = [2, 3, 4, 1, 3, 9, 0, 9, 9, 5, 5, 9, 5, 9, 9, 9, 9, 9, 6];
pub const IDX_N_COLUMN_TO_SUBBLOCK: [[usize; 2]; 4] = [[1, 2], [1, 3], [3, 2], [3, 3]];

pub const MV_REF_BLOCKS: [[(i32, i32); 8]; 13] = [
    [(-1, 0), (0, -1), (-1, -1), (-2, 0), (0, -2), (-2, -1), (-1, -2), (-2, -2)],
    [(-1, 0), (0, -1), (-1, -1), (-2, 0), (0, -2), (-2, -1), (-1, -2), (-2, -2)],
    [(-1, 0), (0, -1), (-1, -1), (-2, 0), (0, -2), (-2, -1), (-1, -2), (-2, -2)],
    [(-1, 0), (0, -1), (-1, -1), (-2, 0), (0, -2), (-2, -1), (-1, -2), (-2, -2)],
    [(0, -1), (-1, 0), (1, -1), (-1, -1), (0, -2), (-2, 0), (-2, -1), (-1, -2)],
    [(-1, 0), (0, -1), (-1, 1), (-1, -1), (-2, 0), (0, -2), (-1, -2), (-2, -1)],
    [(-1, 0), (0, -1), (-1, 1), (1, -1), (-1, -1), (-3, 0), (0, -3), (-3, -3)],
    [(0, -1), (-1, 0), (2, -1), (-1, -1), (-1, 1), (0, -3), (-3, 0), (-3, -3)],
    [(-1, 0), (0, -1), (-1, 2), (-1, -1), (1, -1), (-3, 0), (0, -3), (-3, -3)],
    [(-1, 1), (1, -1), (-1, 2), (2, -1), (-1, -1), (-3, 0), (0, -3), (-3, -3)],
    [(0, -1), (-1, 0), (4, -1), (-1, 2), (-1, -1), (0, -3), (-3, 0), (2, -1)],
    [(-1, 0), (0, -1), (-1, 4), (2, -1), (-1, -1), (-3, 0), (0, -3), (-1, 2)],
    [(-1, 3), (3, -1), (-1, 4), (4, -1), (-1, -1), (-1, 0), (0, -1), (-1, 6)],
];

#[derive(Clone)]
pub struct FrameState {
    pub cols: usize,
    pub rows: usize,
    pub skips: Vec<u8>,
    pub tx_sizes: Vec<u8>,
    pub mi_sizes: Vec<u8>,
    pub y_modes: Vec<u8>,
    pub segment_ids: Vec<u8>,
    pub ref_frames: Vec<[i32; 2]>,
    pub interp_filters: Vec<u8>,
    pub mvs: Vec<[i32; 4]>,
    pub sub_mvs: Vec<[i32; 16]>,
    pub sub_modes: Vec<[u8; 4]>,
    pub above_partition: Vec<u8>,
    pub left_partition: Vec<u8>,
    pub above_seg_pred: Vec<u8>,
    pub left_seg_pred: Vec<u8>,
    pub above_nonzero: [Vec<u8>; 3],
    pub left_nonzero: [Vec<u8>; 3],
    pub mode_context: [i32; 4],
}

impl FrameState {
    pub fn new(fr: &Frame) -> FrameState {
        // Cell arrays cover the padded superblock grid: edge blocks write
        // state for cells past the frame's right/bottom edges (the spec's
        // arrays are defined over the whole block grid).
        let cols = fr.sb64_cols * 8;
        let rows = fr.sb64_rows * 8;
        let cells = cols * rows;
        let mut above_nonzero = [Vec::new(), Vec::new(), Vec::new()];
        let mut left_nonzero = [Vec::new(), Vec::new(), Vec::new()];
        for plane in 0..3 {
            let sx = if plane > 0 { fr.subsampling_x } else { 0 } as usize;
            let sy = if plane > 0 { fr.subsampling_y } else { 0 } as usize;
            above_nonzero[plane] = vec![0; (cols * 2) >> sx];
            left_nonzero[plane] = vec![0; (rows * 2) >> sy];
        }
        FrameState {
            cols,
            rows,
            skips: vec![0; cells],
            tx_sizes: vec![0; cells],
            mi_sizes: vec![0; cells],
            y_modes: vec![0; cells],
            segment_ids: vec![0; cells],
            ref_frames: vec![[INTRA_FRAME, NONE_REF]; cells],
            interp_filters: vec![0; cells],
            mvs: vec![[0; 4]; cells],
            sub_mvs: vec![[0; 16]; cells],
            sub_modes: vec![[0; 4]; cells],
            above_partition: vec![0; fr.sb64_cols * 8],
            left_partition: vec![0; fr.sb64_rows * 8],
            above_seg_pred: vec![0; cols],
            left_seg_pred: vec![0; rows],
            above_nonzero,
            left_nonzero,
            mode_context: [0; 4],
        }
    }
    #[inline]
    fn idx(&self, _fr: &Frame, r: usize, c: usize) -> usize {
        r * self.cols + c
    }
    pub fn clear_left(&mut self) {
        for v in self.left_nonzero.iter_mut() {
            v.iter_mut().for_each(|x| *x = 0);
        }
        self.left_partition.iter_mut().for_each(|x| *x = 0);
        self.left_seg_pred.iter_mut().for_each(|x| *x = 0);
    }
}

/// Per-block scratch + the tile decoder proper.
pub struct Dec<'x> {
    pub st: &'x Vp9Stream,
    pub fr: &'x Frame,
    pub probs: &'x Probs,
    pub fs: FrameState,
    // block scratch
    pub mi_row: usize,
    pub mi_col: usize,
    pub mi_size: i32,
    pub avail_u: bool,
    pub avail_l: bool,
    pub segment_id: i32,
    pub skip: bool,
    pub tx_size: i32,
    pub y_mode: i32,
    pub uv_mode: i32,
    pub sub_modes: [i32; 4],
    pub ref_frame: [i32; 2],
    pub interp_filter: i32,
    pub is_inter: bool,
    pub block_mvs: [[[i32; 2]; 4]; 2],
    pub mv: [[i32; 2]; 2],
    pub nearest_mv: [[i32; 2]; 2],
    pub near_mv: [[i32; 2]; 2],
    pub best_mv: [[i32; 2]; 2],
    pub ref_list_mv: [[[i32; 2]; 2]; 2],
    pub eob_total: i32,
    // tile bounds
    pub mi_col_start: usize,
    pub mi_col_end: usize,
    // inter mode info neighbor cache
    pub left_ref_frame: [i32; 2],
    pub above_ref_frame: [i32; 2],
}

impl<'x> Dec<'x> {
    pub fn new(st: &'x Vp9Stream, fr: &'x Frame, probs: &'x Probs) -> Dec<'x> {
        Dec {
            st,
            fr,
            probs,
            fs: FrameState::new(fr),
            mi_row: 0,
            mi_col: 0,
            mi_size: 0,
            avail_u: false,
            avail_l: false,
            segment_id: 0,
            skip: false,
            tx_size: 0,
            y_mode: 0,
            uv_mode: 0,
            sub_modes: [0; 4],
            ref_frame: [INTRA_FRAME, NONE_REF],
            interp_filter: 0,
            is_inter: false,
            block_mvs: [[[0; 2]; 4]; 2],
            mv: [[0; 2]; 2],
            nearest_mv: [[0; 2]; 2],
            near_mv: [[0; 2]; 2],
            best_mv: [[0; 2]; 2],
            ref_list_mv: [[[0; 2]; 2]; 2],
            eob_total: 0,
            mi_col_start: 0,
            mi_col_end: 0,
            left_ref_frame: [INTRA_FRAME, NONE_REF],
            above_ref_frame: [INTRA_FRAME, NONE_REF],
        }
    }

    fn seg_feature_active(&self, feature: usize) -> bool {
        self.fr.seg_enabled && self.fr.feature_enabled[self.segment_id as usize][feature]
    }

    // ---- partition (spec 6.4.3) ----
    pub fn decode_partition(
        &mut self,
        br: &mut BoolReader,
        r: usize,
        c: usize,
        bsize: i32,
    ) -> Result<(), Vp9Error> {
        if r >= self.fr.mi_rows || c >= self.fr.mi_cols {
            return Ok(());
        }
        let num8x8 = NUM_8X8_WIDE[bsize as usize];
        let half = (num8x8 >> 1) as usize;
        let has_rows = (r + half) < self.fr.mi_rows;
        let has_cols = (c + half) < self.fr.mi_cols;
        let partition = if has_rows && has_cols {
            let ctx = self.partition_ctx(r, c, bsize, num8x8);
            tree_decode(br, &PARTITION_TREE, &|node| {
                let probs: &[u8] = if self.fr.frame_is_intra {
                    &KF_PARTITION_PROBS
                } else {
                    &self.probs.partition
                };
                u32::from(probs[ctx * 3 + node])
            })
        } else if has_cols {
            let ctx = self.partition_ctx(r, c, bsize, num8x8);
            tree_decode(br, &COLS_PARTITION_TREE, &|_node| {
                let probs: &[u8] = if self.fr.frame_is_intra {
                    &KF_PARTITION_PROBS
                } else {
                    &self.probs.partition
                };
                u32::from(probs[ctx * 3 + 1])
            })
        } else if has_rows {
            let ctx = self.partition_ctx(r, c, bsize, num8x8);
            tree_decode(br, &ROWS_PARTITION_TREE, &|_node| {
                let probs: &[u8] = if self.fr.frame_is_intra {
                    &KF_PARTITION_PROBS
                } else {
                    &self.probs.partition
                };
                u32::from(probs[ctx * 3 + 2])
            })
        } else {
            3 // PARTITION_SPLIT, no bits read
        };
        let subsize = SUBSIZE_LOOKUP[partition as usize][bsize as usize];
        if subsize < BLOCK_8X8 || partition == 0 {
            self.decode_block(br, r, c, subsize)?;
        } else if partition == 1 {
            // HORZ
            self.decode_block(br, r, c, subsize)?;
            if has_rows {
                self.decode_block(br, r + half, c, subsize)?;
            }
        } else if partition == 2 {
            // VERT
            self.decode_block(br, r, c, subsize)?;
            if has_cols {
                self.decode_block(br, r, c + half, subsize)?;
            }
        } else {
            self.decode_partition(br, r, c, subsize)?;
            self.decode_partition(br, r, c + half, subsize)?;
            self.decode_partition(br, r + half, c, subsize)?;
            self.decode_partition(br, r + half, c + half, subsize)?;
        }
        if bsize == BLOCK_8X8 || partition != 3 {
            for i in 0..num8x8 as usize {
                self.fs.above_partition[c + i] = (15 >> B_WIDTH_LOG2[subsize as usize]) as u8;
                self.fs.left_partition[r + i] = (15 >> B_HEIGHT_LOG2[subsize as usize]) as u8;
            }
        }
        Ok(())
    }

    fn partition_ctx(&self, r: usize, c: usize, bsize: i32, num8x8: i32) -> usize {
        let bsl = MI_WIDTH_LOG2[bsize as usize];
        let boffset = MI_WIDTH_LOG2[12] - bsl;
        let mut above = 0i32;
        let mut left = 0i32;
        for i in 0..num8x8 as usize {
            above |= i32::from(self.fs.above_partition[c + i]);
            left |= i32::from(self.fs.left_partition[r + i]);
        }
        let above = i32::from((above & (1 << boffset)) > 0);
        let left = i32::from((left & (1 << boffset)) > 0);
        (bsl * 4 + left * 2 + above) as usize
    }
}

impl<'x> Dec<'x> {
    // ---- block driver (spec 6.4.4) ----
    pub fn decode_block(
        &mut self,
        br: &mut BoolReader,
        r: usize,
        c: usize,
        subsize: i32,
    ) -> Result<(), Vp9Error> {
        self.mi_row = r;
        self.mi_col = c;
        self.mi_size = subsize;
        self.avail_u = r > 0;
        self.avail_l = c > self.mi_col_start;
        self.mode_info(br)?;
        self.eob_total = 0;
        self.residual(br)?;
        if self.is_inter && subsize >= BLOCK_8X8 && self.eob_total == 0 {
            self.skip = true;
        }
        let nh = NUM_8X8_HIGH[subsize as usize] as usize;
        let nw = NUM_8X8_WIDE[subsize as usize] as usize;
        for y in 0..nh {
            for x in 0..nw {
                let i = self.fs.idx(self.fr, r + y, c + x);
                self.fs.skips[i] = self.skip as u8;
                self.fs.tx_sizes[i] = self.tx_size as u8;
                self.fs.mi_sizes[i] = self.mi_size as u8;
                self.fs.y_modes[i] = self.y_mode as u8;
                self.fs.segment_ids[i] = self.segment_id as u8;
                self.fs.ref_frames[i] = self.ref_frame;
                if self.is_inter {
                    self.fs.interp_filters[i] = self.interp_filter as u8;
                    for rl in 0..2 {
                        self.fs.mvs[i][rl * 2] = self.block_mvs[rl][3][0];
                        self.fs.mvs[i][rl * 2 + 1] = self.block_mvs[rl][3][1];
                        for b in 0..4 {
                            self.fs.sub_mvs[i][rl * 8 + b * 2] = self.block_mvs[rl][b][0];
                            self.fs.sub_mvs[i][rl * 8 + b * 2 + 1] = self.block_mvs[rl][b][1];
                        }
                    }
                } else {
                    self.fs.sub_modes[i] = [
                        self.sub_modes[0] as u8,
                        self.sub_modes[1] as u8,
                        self.sub_modes[2] as u8,
                        self.sub_modes[3] as u8,
                    ];
                }
            }
        }
        Ok(())
    }

    fn mode_info(&mut self, br: &mut BoolReader) -> Result<(), Vp9Error> {
        if self.fr.frame_is_intra {
            self.intra_frame_mode_info(br)
        } else {
            self.inter_frame_mode_info(br)
        }
    }

    fn read_skip(&mut self, br: &mut BoolReader) {
        if self.seg_feature_active(SEG_LVL_SKIP) {
            self.skip = true;
        } else {
            let mut ctx = 0usize;
            if self.avail_u {
                ctx += self.fs.skips[self.fs.idx(self.fr, self.mi_row - 1, self.mi_col)] as usize;
            }
            if self.avail_l {
                ctx += self.fs.skips[self.fs.idx(self.fr, self.mi_row, self.mi_col - 1)] as usize;
            }
            self.skip = br.read_bool(u32::from(self.probs.skip[ctx])) == 1;
        }
    }

    fn read_tx_size(&mut self, br: &mut BoolReader, allow_select: bool) {
        let max_tx = MAX_TXSIZE_LOOKUP[self.mi_size as usize];
        if allow_select && self.fr.tx_mode == TX_MODE_SELECT && self.mi_size >= BLOCK_8X8 {
            let mut above = max_tx;
            let mut left = max_tx;
            if self.avail_u
                && self.fs.skips[self.fs.idx(self.fr, self.mi_row - 1, self.mi_col)] == 0
            {
                above = i32::from(self.fs.tx_sizes[self.fs.idx(self.fr, self.mi_row - 1, self.mi_col)]);
            }
            if self.avail_l
                && self.fs.skips[self.fs.idx(self.fr, self.mi_row, self.mi_col - 1)] == 0
            {
                left = i32::from(self.fs.tx_sizes[self.fs.idx(self.fr, self.mi_row, self.mi_col - 1)]);
            }
            if !self.avail_l {
                left = above;
            }
            if !self.avail_u {
                above = left;
            }
            let ctx = usize::from((above + left) > max_tx);
            self.tx_size = match max_tx {
                3 => tree_decode(br, &TX_SIZE_32_TREE, &|node| {
                    u32::from(self.probs.tx_32x32[ctx][node])
                }),
                2 => tree_decode(br, &TX_SIZE_16_TREE, &|node| {
                    u32::from(self.probs.tx_16x16[ctx][node])
                }),
                _ => tree_decode(br, &TX_SIZE_8_TREE, &|node| {
                    u32::from(self.probs.tx_8x8[ctx][node])
                }),
            };
        } else {
            self.tx_size = max_tx.min(TX_MODE_TO_BIGGEST[self.fr.tx_mode as usize]);
        }
    }

    fn intra_segment_id(&mut self, br: &mut BoolReader) {
        if self.fr.seg_enabled && self.fr.seg_update_map {
            self.segment_id = tree_decode(br, &SEGMENT_TREE, &|node| {
                u32::from(self.st.seg_tree_probs[node])
            });
        } else {
            self.segment_id = 0;
        }
    }

    fn intra_frame_mode_info(&mut self, br: &mut BoolReader) -> Result<(), Vp9Error> {
        self.intra_segment_id(br);
        self.read_skip(br);
        self.read_tx_size(br, true);
        self.ref_frame = [INTRA_FRAME, NONE_REF];
        self.is_inter = false;
        if self.mi_size >= BLOCK_8X8 {
            let mode = self.default_intra_mode(br, 0, 0, true);
            self.y_mode = mode;
            self.sub_modes = [mode; 4];
        } else {
            let n4w = NUM_4X4_WIDE[self.mi_size as usize] as usize;
            let n4h = NUM_4X4_HIGH[self.mi_size as usize] as usize;
            let mut idy = 0usize;
            while idy < 2 {
                let mut idx = 0usize;
                while idx < 2 {
                    let mode = self.default_intra_mode(br, idy, idx, false);
                    for y2 in 0..n4h {
                        for x2 in 0..n4w {
                            self.sub_modes[(idy + y2) * 2 + idx + x2] = mode;
                        }
                    }
                    self.y_mode = mode;
                    idx += n4w;
                }
                idy += n4h;
            }
        }
        let y_mode = self.y_mode;
        self.uv_mode = tree_decode(br, &INTRA_MODE_TREE, &|node| {
            u32::from(KF_UV_MODE_PROBS[(y_mode as usize) * 9 + node])
        });
        Ok(())
    }

    /// default_intra_mode with kf_y_mode_probs (spec 6.4.6, 9.3.2).
    fn default_intra_mode(
        &mut self,
        br: &mut BoolReader,
        idy: usize,
        idx: usize,
        big: bool,
    ) -> i32 {
        let (above_mode, left_mode);
        if big {
            above_mode = if self.avail_u {
                i32::from(self.fs.sub_modes[self.fs.idx(self.fr, self.mi_row - 1, self.mi_col)][2])
            } else {
                0
            };
            left_mode = if self.avail_l {
                i32::from(self.fs.sub_modes[self.fs.idx(self.fr, self.mi_row, self.mi_col - 1)][1])
            } else {
                0
            };
        } else {
            above_mode = if idy > 0 {
                self.sub_modes[idx]
            } else if self.avail_u {
                i32::from(
                    self.fs.sub_modes[self.fs.idx(self.fr, self.mi_row - 1, self.mi_col)][2 + idx],
                )
            } else {
                0
            };
            left_mode = if idx > 0 {
                self.sub_modes[idy * 2]
            } else if self.avail_l {
                i32::from(
                    self.fs.sub_modes[self.fs.idx(self.fr, self.mi_row, self.mi_col - 1)]
                        [1 + idy * 2],
                )
            } else {
                0
            };
        }
        tree_decode(br, &INTRA_MODE_TREE, &|node| {
            u32::from(
                KF_Y_MODE_PROBS
                    [(above_mode as usize) * 90 + (left_mode as usize) * 9 + node],
            )
        })
    }

    fn get_segment_id(&self) -> i32 {
        let bw = NUM_8X8_WIDE[self.mi_size as usize] as usize;
        let bh = NUM_8X8_HIGH[self.mi_size as usize] as usize;
        let xmis = bw.min(self.fr.mi_cols - self.mi_col);
        let ymis = bh.min(self.fr.mi_rows - self.mi_row);
        let mut seg = 7i32;
        for y in 0..ymis {
            for x in 0..xmis {
                let v = i32::from(
                    self.st.prev_segment_ids
                        [(self.mi_row + y) * self.st.prev_stride + self.mi_col + x],
                );
                seg = seg.min(v);
            }
        }
        seg
    }

    fn inter_segment_id(&mut self, br: &mut BoolReader) {
        if !self.fr.seg_enabled {
            self.segment_id = 0;
            return;
        }
        let predicted = self.get_segment_id();
        if self.fr.seg_update_map {
            if self.fr.seg_temporal_update {
                let ctx = usize::from(self.fs.left_seg_pred[self.mi_row])
                    + usize::from(self.fs.above_seg_pred[self.mi_col]);
                let predicted_flag = br.read_bool(u32::from(self.st.seg_pred_prob[ctx])) == 1;
                if predicted_flag {
                    self.segment_id = predicted;
                } else {
                    self.segment_id = tree_decode(br, &SEGMENT_TREE, &|node| {
                        u32::from(self.st.seg_tree_probs[node])
                    });
                }
                let nw = NUM_8X8_WIDE[self.mi_size as usize] as usize;
                let nh = NUM_8X8_HIGH[self.mi_size as usize] as usize;
                for i in 0..nw {
                    self.fs.above_seg_pred[self.mi_col + i] = predicted_flag as u8;
                }
                for i in 0..nh {
                    self.fs.left_seg_pred[self.mi_row + i] = predicted_flag as u8;
                }
            } else {
                self.segment_id = tree_decode(br, &SEGMENT_TREE, &|node| {
                    u32::from(self.st.seg_tree_probs[node])
                });
            }
        } else {
            self.segment_id = predicted;
        }
    }

    fn inter_frame_mode_info(&mut self, br: &mut BoolReader) -> Result<(), Vp9Error> {
        let (r, c) = (self.mi_row, self.mi_col);
        self.above_ref_frame = if self.avail_u {
            self.fs.ref_frames[self.fs.idx(self.fr, r - 1, c)]
        } else {
            [INTRA_FRAME, NONE_REF]
        };
        self.left_ref_frame = if self.avail_l {
            self.fs.ref_frames[self.fs.idx(self.fr, r, c - 1)]
        } else {
            [INTRA_FRAME, NONE_REF]
        };
        self.inter_segment_id(br);
        self.read_skip(br);
        // read_is_inter
        if self.seg_feature_active(SEG_LVL_REF_FRAME) {
            self.is_inter =
                self.fr.feature_data[self.segment_id as usize][SEG_LVL_REF_FRAME] != INTRA_FRAME;
        } else {
            let left_intra = self.left_ref_frame[0] <= INTRA_FRAME;
            let above_intra = self.above_ref_frame[0] <= INTRA_FRAME;
            let ctx = if self.avail_u && self.avail_l {
                if left_intra && above_intra {
                    3
                } else {
                    usize::from(left_intra || above_intra)
                }
            } else if self.avail_u || self.avail_l {
                2 * usize::from(if self.avail_u { above_intra } else { left_intra })
            } else {
                0
            };
            self.is_inter = br.read_bool(u32::from(self.probs.is_inter[ctx])) == 1;
        }
        self.read_tx_size(br, !self.skip || !self.is_inter);
        if self.is_inter {
            self.inter_block_mode_info(br)?;
        } else {
            self.intra_block_mode_info(br)?;
        }
        Ok(())
    }

    fn intra_block_mode_info(&mut self, br: &mut BoolReader) -> Result<(), Vp9Error> {
        self.ref_frame = [INTRA_FRAME, NONE_REF];
        if self.mi_size >= BLOCK_8X8 {
            let ctx = SIZE_GROUP_LOOKUP[self.mi_size as usize];
            let mode = tree_decode(br, &INTRA_MODE_TREE, &|node| {
                u32::from(self.probs.y_mode[ctx * 9 + node])
            });
            self.y_mode = mode;
            self.sub_modes = [mode; 4];
        } else {
            let n4w = NUM_4X4_WIDE[self.mi_size as usize] as usize;
            let n4h = NUM_4X4_HIGH[self.mi_size as usize] as usize;
            let mut idy = 0usize;
            while idy < 2 {
                let mut idx = 0usize;
                while idx < 2 {
                    let mode = tree_decode(br, &INTRA_MODE_TREE, &|node| {
                        u32::from(self.probs.y_mode[node])
                    });
                    for y2 in 0..n4h {
                        for x2 in 0..n4w {
                            self.sub_modes[(idy + y2) * 2 + idx + x2] = mode;
                        }
                    }
                    self.y_mode = mode;
                    idx += n4w;
                }
                idy += n4h;
            }
        }
        let y_mode = self.y_mode;
        self.uv_mode = tree_decode(br, &INTRA_MODE_TREE, &|node| {
            u32::from(self.probs.uv_mode[(y_mode as usize) * 9 + node])
        });
        Ok(())
    }
}

impl<'x> Dec<'x> {
    fn inter_block_mode_info(&mut self, br: &mut BoolReader) -> Result<(), Vp9Error> {
        self.read_ref_frames(br);
        for j in 0..2 {
            if self.ref_frame[j] > INTRA_FRAME {
                self.find_mv_refs(self.ref_frame[j], -1);
                self.find_best_ref_mvs(j);
            }
        }
        let is_compound = self.ref_frame[1] > INTRA_FRAME;
        if self.seg_feature_active(SEG_LVL_SKIP) {
            self.y_mode = 12; // ZEROMV
        } else if self.mi_size >= BLOCK_8X8 {
            let mode = self.read_inter_mode(br);
            self.y_mode = 10 + mode; // NEARESTMV + inter_mode
        }
        if self.fr.interpolation_filter == 4 {
            let left_interp = if self.avail_l && self.left_ref_frame[0] > INTRA_FRAME {
                i32::from(
                    self.fs.interp_filters[self.fs.idx(self.fr, self.mi_row, self.mi_col - 1)],
                )
            } else {
                3
            };
            let above_interp = if self.avail_u && self.above_ref_frame[0] > INTRA_FRAME {
                i32::from(
                    self.fs.interp_filters[self.fs.idx(self.fr, self.mi_row - 1, self.mi_col)],
                )
            } else {
                3
            };
            let ctx = if left_interp == above_interp {
                left_interp
            } else if left_interp == 3 {
                above_interp
            } else if above_interp == 3 {
                left_interp
            } else {
                3
            };
            self.interp_filter = tree_decode(br, &INTERP_FILTER_TREE, &|node| {
                u32::from(self.probs.interp_filter[(ctx as usize) * 2 + node])
            });
        } else {
            self.interp_filter = self.fr.interpolation_filter;
        }
        if self.mi_size < BLOCK_8X8 {
            let n4w = NUM_4X4_WIDE[self.mi_size as usize] as usize;
            let n4h = NUM_4X4_HIGH[self.mi_size as usize] as usize;
            let mut idy = 0usize;
            while idy < 2 {
                let mut idx = 0usize;
                while idx < 2 {
                    let mode = self.read_inter_mode(br);
                    self.y_mode = 10 + mode;
                    if self.y_mode == 10 || self.y_mode == 11 {
                        // NEARESTMV or NEARMV
                        for j in 0..(1 + is_compound as usize) {
                            self.append_sub8x8_mvs((idy * 2 + idx) as i32, j);
                        }
                    }
                    self.assign_mv(br, is_compound)?;
                    for y2 in 0..n4h {
                        for x2 in 0..n4w {
                            let block = (idy + y2) * 2 + idx + x2;
                            for rl in 0..(1 + is_compound as usize) {
                                self.block_mvs[rl][block] = self.mv[rl];
                            }
                        }
                    }
                    idx += n4w;
                }
                idy += n4h;
            }
        } else {
            self.assign_mv(br, is_compound)?;
            for rl in 0..(1 + is_compound as usize) {
                for block in 0..4 {
                    self.block_mvs[rl][block] = self.mv[rl];
                }
            }
        }
        Ok(())
    }

    fn read_inter_mode(&mut self, br: &mut BoolReader) -> i32 {
        let ctx = self.fs.mode_context[self.ref_frame[0] as usize] as usize;
        tree_decode(br, &INTER_MODE_TREE, &|node| {
            u32::from(self.probs.inter_mode[ctx * 3 + node])
        })
    }

    fn read_ref_frames(&mut self, br: &mut BoolReader) {
        if self.seg_feature_active(SEG_LVL_REF_FRAME) {
            self.ref_frame[0] = self.fr.feature_data[self.segment_id as usize][SEG_LVL_REF_FRAME];
            self.ref_frame[1] = NONE_REF;
            return;
        }
        let comp_mode = if self.fr.reference_mode == REFERENCE_MODE_SELECT {
            let ctx = self.comp_mode_ctx();
            br.read_bool(u32::from(self.probs.comp_inter[ctx])) as i32
        } else {
            self.fr.reference_mode
        };
        if comp_mode == COMPOUND_REFERENCE {
            let idx = self.st.ref_sign_bias[self.fr.comp_fixed_ref as usize] as usize;
            let ctx = self.comp_ref_ctx();
            let comp_ref = br.read_bool(u32::from(self.probs.comp_ref[ctx])) as usize;
            self.ref_frame[idx] = self.fr.comp_fixed_ref;
            self.ref_frame[1 - idx] = self.fr.comp_var_ref[comp_ref];
        } else {
            let ctx = self.single_ref_ctx(0);
            let p1 = br.read_bool(u32::from(self.probs.single_ref[ctx * 2])) == 1;
            if p1 {
                let ctx2 = self.single_ref_ctx(1);
                let p2 = br.read_bool(u32::from(self.probs.single_ref[ctx2 * 2 + 1])) == 1;
                self.ref_frame[0] = if p2 { ALTREF_FRAME } else { GOLDEN_FRAME };
            } else {
                self.ref_frame[0] = LAST_FRAME;
            }
            self.ref_frame[1] = NONE_REF;
        }
    }

    fn neighbor_flags(&self) -> (bool, bool, bool, bool) {
        let left_intra = self.left_ref_frame[0] <= INTRA_FRAME;
        let above_intra = self.above_ref_frame[0] <= INTRA_FRAME;
        let left_single = self.left_ref_frame[1] <= NONE_REF;
        let above_single = self.above_ref_frame[1] <= NONE_REF;
        (left_intra, above_intra, left_single, above_single)
    }

    fn comp_mode_ctx(&self) -> usize {
        let fixed = self.fr.comp_fixed_ref;
        let (left_intra, above_intra, left_single, above_single) = self.neighbor_flags();
        let _ = (left_intra, above_intra);
        if self.avail_u && self.avail_l {
            if above_single && left_single {
                usize::from(self.above_ref_frame[0] == fixed)
                    ^ usize::from(self.left_ref_frame[0] == fixed)
            } else if above_single {
                2 + usize::from(self.above_ref_frame[0] == fixed || above_intra)
            } else if left_single {
                2 + usize::from(self.left_ref_frame[0] == fixed || left_intra)
            } else {
                4
            }
        } else if self.avail_u {
            if above_single {
                usize::from(self.above_ref_frame[0] == fixed)
            } else {
                3
            }
        } else if self.avail_l {
            if left_single {
                usize::from(self.left_ref_frame[0] == fixed)
            } else {
                3
            }
        } else {
            1
        }
    }

    fn comp_ref_ctx(&self) -> usize {
        let fixed_idx = self.st.ref_sign_bias[self.fr.comp_fixed_ref as usize];
        let var_idx = (fixed_idx == 0) as usize;
        let var1 = self.fr.comp_var_ref[1];
        let fixed = self.fr.comp_fixed_ref;
        let (left_intra, above_intra, left_single, above_single) = self.neighbor_flags();
        let arf = self.above_ref_frame;
        let lrf = self.left_ref_frame;
        if self.avail_u && self.avail_l {
            if above_intra && left_intra {
                2
            } else if left_intra {
                if above_single {
                    1 + 2 * usize::from(arf[0] != var1)
                } else {
                    1 + 2 * usize::from(arf[var_idx] != var1)
                }
            } else if above_intra {
                if left_single {
                    1 + 2 * usize::from(lrf[0] != var1)
                } else {
                    1 + 2 * usize::from(lrf[var_idx] != var1)
                }
            } else {
                let vrfa = if above_single { arf[0] } else { arf[var_idx] };
                let vrfl = if left_single { lrf[0] } else { lrf[var_idx] };
                if vrfa == vrfl && var1 == vrfa {
                    0
                } else if left_single && above_single {
                    if (vrfa == fixed && vrfl == self.fr.comp_var_ref[0])
                        || (vrfl == fixed && vrfa == self.fr.comp_var_ref[0])
                    {
                        4
                    } else if vrfa == vrfl {
                        3
                    } else {
                        1
                    }
                } else if left_single || above_single {
                    let vrfc = if left_single { vrfa } else { vrfl };
                    let rfs = if above_single { vrfa } else { vrfl };
                    if vrfc == var1 && rfs != var1 {
                        1
                    } else if rfs == var1 && vrfc != var1 {
                        2
                    } else {
                        4
                    }
                } else if vrfa == vrfl {
                    4
                } else {
                    2
                }
            }
        } else if self.avail_u {
            if above_intra {
                2
            } else if above_single {
                3 * usize::from(arf[0] != var1)
            } else {
                4 * usize::from(arf[var_idx] != var1)
            }
        } else if self.avail_l {
            if left_intra {
                2
            } else if left_single {
                3 * usize::from(lrf[0] != var1)
            } else {
                4 * usize::from(lrf[var_idx] != var1)
            }
        } else {
            2
        }
    }

    fn single_ref_ctx(&self, part: usize) -> usize {
        let (left_intra, above_intra, left_single, above_single) = self.neighbor_flags();
        let arf = self.above_ref_frame;
        let lrf = self.left_ref_frame;
        // part 0 tests against LAST_FRAME, part 1 against GOLDEN_FRAME
        let target = if part == 0 { LAST_FRAME } else { GOLDEN_FRAME };
        if self.avail_u && self.avail_l {
            if above_intra && left_intra {
                2
            } else if left_intra {
                if above_single {
                    if part == 1 && arf[0] == LAST_FRAME {
                        3
                    } else {
                        4 * usize::from(arf[0] == target)
                    }
                } else if part == 0 {
                    1 + usize::from(arf[0] == target || arf[1] == target)
                } else {
                    1 + 2 * usize::from(arf[0] == target || arf[1] == target)
                }
            } else if above_intra {
                if left_single {
                    if part == 1 && lrf[0] == LAST_FRAME {
                        3
                    } else {
                        4 * usize::from(lrf[0] == target)
                    }
                } else if part == 0 {
                    1 + usize::from(lrf[0] == target || lrf[1] == target)
                } else {
                    1 + 2 * usize::from(lrf[0] == target || lrf[1] == target)
                }
            } else if above_single && left_single {
                if part == 0 {
                    2 * usize::from(arf[0] == target) + 2 * usize::from(lrf[0] == target)
                } else if arf[0] == LAST_FRAME && lrf[0] == LAST_FRAME {
                    3
                } else if arf[0] == LAST_FRAME {
                    4 * usize::from(lrf[0] == target)
                } else if lrf[0] == LAST_FRAME {
                    4 * usize::from(arf[0] == target)
                } else {
                    2 * usize::from(arf[0] == target) + 2 * usize::from(lrf[0] == target)
                }
            } else if !above_single && !left_single {
                if part == 0 {
                    1 + usize::from(
                        arf[0] == target || arf[1] == target || lrf[0] == target || lrf[1] == target,
                    )
                } else if arf[0] == lrf[0] && arf[1] == lrf[1] {
                    3 * usize::from(arf[0] == target || arf[1] == target)
                } else {
                    2
                }
            } else {
                let rfs = if above_single { arf[0] } else { lrf[0] };
                let crf1 = if above_single { lrf[0] } else { arf[0] };
                let crf2 = if above_single { lrf[1] } else { arf[1] };
                if part == 0 {
                    if rfs == target {
                        3 + usize::from(crf1 == target || crf2 == target)
                    } else {
                        usize::from(crf1 == target || crf2 == target)
                    }
                } else if rfs == GOLDEN_FRAME {
                    3 + usize::from(crf1 == target || crf2 == target)
                } else if rfs == ALTREF_FRAME {
                    usize::from(crf1 == target || crf2 == target)
                } else {
                    1 + 2 * usize::from(crf1 == target || crf2 == target)
                }
            }
        } else if self.avail_u {
            if part == 1
                && (above_intra || (arf[0] == LAST_FRAME && above_single))
            {
                2
            } else if above_intra {
                2
            } else if above_single {
                4 * usize::from(arf[0] == target)
            } else if part == 0 {
                1 + usize::from(arf[0] == target || arf[1] == target)
            } else {
                3 * usize::from(arf[0] == target || arf[1] == target)
            }
        } else if self.avail_l {
            if part == 1 && (left_intra || (lrf[0] == LAST_FRAME && left_single)) {
                2
            } else if left_intra {
                2
            } else if left_single {
                4 * usize::from(lrf[0] == target)
            } else if part == 0 {
                1 + usize::from(lrf[0] == target || lrf[1] == target)
            } else {
                3 * usize::from(lrf[0] == target || lrf[1] == target)
            }
        } else {
            2
        }
    }

    // ---- MV prediction (spec 6.5) ----

    fn is_inside(&self, r: i32, c: i32) -> bool {
        r >= 0
            && (r as usize) < self.fr.mi_rows
            && c >= self.mi_col_start as i32
            && (c as usize) < self.mi_col_end
    }

    fn clamp_mv_row(&self, mvec: i32, border: i32) -> i32 {
        let bh = NUM_8X8_HIGH[self.mi_size as usize];
        let top = -(((self.mi_row as i32) * 8) * 8);
        let bottom = ((self.fr.mi_rows as i32 - bh - self.mi_row as i32) * 8) * 8;
        mvec.clamp(top - border, bottom + border)
    }
    fn clamp_mv_col(&self, mvec: i32, border: i32) -> i32 {
        let bw = NUM_8X8_WIDE[self.mi_size as usize];
        let left = -(((self.mi_col as i32) * 8) * 8);
        let right = ((self.fr.mi_cols as i32 - bw - self.mi_col as i32) * 8) * 8;
        mvec.clamp(left - border, right + border)
    }

    fn find_mv_refs(&mut self, ref_frame: i32, block: i32) {
        // RefListMv workspace kept in self.ref_list_mv[0] (two candidates)
        let mut ref_mv_count = 0usize;
        let mut different_ref_found = false;
        let mut context_counter = 0i32;
        let mut ref_list = [[0i32; 2]; 2];
        let search = MV_REF_BLOCKS[self.mi_size as usize];
        let mut candidate_mv = [[0i32; 2]; 2];
        let mut candidate_frame = [NONE_REF; 2];
        for i in 0..2 {
            let cr = self.mi_row as i32 + search[i].0;
            let cc = self.mi_col as i32 + search[i].1;
            if self.is_inside(cr, cc) {
                different_ref_found = true;
                let ci = self.fs.idx(self.fr, cr as usize, cc as usize);
                context_counter += MODE_2_COUNTER[self.fs.y_modes[ci] as usize];
                for j in 0..2 {
                    if self.fs.ref_frames[ci][j] == ref_frame {
                        // get_sub_block_mv
                        let delta_col = search[i].1;
                        let bidx = if block >= 0 {
                            IDX_N_COLUMN_TO_SUBBLOCK[block as usize][usize::from(delta_col == 0)]
                        } else {
                            3
                        };
                        candidate_mv[j] = [
                            self.fs.sub_mvs[ci][j * 8 + bidx * 2],
                            self.fs.sub_mvs[ci][j * 8 + bidx * 2 + 1],
                        ];
                        // add_mv_ref_list(j)
                        if ref_mv_count < 2
                            && !(ref_mv_count > 0 && candidate_mv[j] == ref_list[0])
                        {
                            ref_list[ref_mv_count] = candidate_mv[j];
                            ref_mv_count += 1;
                        }
                        break;
                    }
                }
            }
        }
        for i in 2..8 {
            let cr = self.mi_row as i32 + search[i].0;
            let cc = self.mi_col as i32 + search[i].1;
            if self.is_inside(cr, cc) {
                different_ref_found = true;
                self.if_same_ref_frame_add_mv(
                    cr,
                    cc,
                    ref_frame,
                    false,
                    &mut candidate_mv,
                    &mut candidate_frame,
                    &mut ref_list,
                    &mut ref_mv_count,
                );
            }
        }
        if self.fr.use_prev_frame_mvs {
            let r = self.mi_row as i32;
            let c = self.mi_col as i32;
            self.if_same_ref_frame_add_mv(
                r,
                c,
                ref_frame,
                true,
                &mut candidate_mv,
                &mut candidate_frame,
                &mut ref_list,
                &mut ref_mv_count,
            );
        }
        if different_ref_found {
            for i in 0..8 {
                let cr = self.mi_row as i32 + search[i].0;
                let cc = self.mi_col as i32 + search[i].1;
                if self.is_inside(cr, cc) {
                    self.if_diff_ref_frame_add_mv(
                        cr,
                        cc,
                        ref_frame,
                        false,
                        &mut candidate_mv,
                        &mut candidate_frame,
                        &mut ref_list,
                        &mut ref_mv_count,
                    );
                }
            }
        }
        if self.fr.use_prev_frame_mvs {
            let r = self.mi_row as i32;
            let c = self.mi_col as i32;
            self.if_diff_ref_frame_add_mv(
                r,
                c,
                ref_frame,
                true,
                &mut candidate_mv,
                &mut candidate_frame,
                &mut ref_list,
                &mut ref_mv_count,
            );
        }
        self.fs.mode_context[ref_frame as usize] = COUNTER_TO_CONTEXT[context_counter as usize];
        for i in 0..2 {
            ref_list[i][0] = self.clamp_mv_row(ref_list[i][0], 128);
            ref_list[i][1] = self.clamp_mv_col(ref_list[i][1], 128);
        }
        // stash for find_best_ref_mvs / append_sub8x8_mvs: keep in ref_list_mv[0]
        self.ref_list_mv[0] = [ref_list[0], ref_list[1]];
        self.ref_list_mv[1] = [ref_list[0], ref_list[1]];
    }

    #[allow(clippy::too_many_arguments)]
    fn get_block_mv(
        &self,
        cr: i32,
        cc: i32,
        j: usize,
        use_prev: bool,
        candidate_mv: &mut [[i32; 2]; 2],
        candidate_frame: &mut [i32; 2],
    ) {
        if use_prev {
            let ci = cr as usize * self.st.prev_stride + cc as usize;
            candidate_mv[j] = [
                self.st.prev_mvs[ci][j * 2],
                self.st.prev_mvs[ci][j * 2 + 1],
            ];
            candidate_frame[j] = self.st.prev_ref_frames[ci][j];
        } else {
            let ci = self.fs.idx(self.fr, cr as usize, cc as usize);
            candidate_mv[j] = [
                self.fs.mvs[ci][j * 2],
                self.fs.mvs[ci][j * 2 + 1],
            ];
            candidate_frame[j] = self.fs.ref_frames[ci][j];
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn if_same_ref_frame_add_mv(
        &self,
        cr: i32,
        cc: i32,
        ref_frame: i32,
        use_prev: bool,
        candidate_mv: &mut [[i32; 2]; 2],
        candidate_frame: &mut [i32; 2],
        ref_list: &mut [[i32; 2]; 2],
        ref_mv_count: &mut usize,
    ) {
        for j in 0..2 {
            self.get_block_mv(cr, cc, j, use_prev, candidate_mv, candidate_frame);
            if candidate_frame[j] == ref_frame {
                if *ref_mv_count < 2
                    && !(*ref_mv_count > 0 && candidate_mv[j] == ref_list[0])
                {
                    ref_list[*ref_mv_count] = candidate_mv[j];
                    *ref_mv_count += 1;
                }
                return;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn if_diff_ref_frame_add_mv(
        &self,
        cr: i32,
        cc: i32,
        ref_frame: i32,
        use_prev: bool,
        candidate_mv: &mut [[i32; 2]; 2],
        candidate_frame: &mut [i32; 2],
        ref_list: &mut [[i32; 2]; 2],
        ref_mv_count: &mut usize,
    ) {
        for j in 0..2 {
            self.get_block_mv(cr, cc, j, use_prev, candidate_mv, candidate_frame);
        }
        let mvs_same = candidate_mv[0] == candidate_mv[1];
        for (j, do_scale) in [(0usize, true), (1usize, true)] {
            let _ = do_scale;
            if candidate_frame[j] > INTRA_FRAME
                && candidate_frame[j] != ref_frame
                && !(j == 1 && mvs_same)
            {
                // scale_mv
                if self.st.ref_sign_bias[candidate_frame[j] as usize]
                    != self.st.ref_sign_bias[ref_frame as usize]
                {
                    candidate_mv[j] = [-candidate_mv[j][0], -candidate_mv[j][1]];
                }
                if *ref_mv_count < 2
                    && !(*ref_mv_count > 0 && candidate_mv[j] == ref_list[0])
                {
                    ref_list[*ref_mv_count] = candidate_mv[j];
                    *ref_mv_count += 1;
                }
            }
        }
    }

    fn use_mv_hp(mv: [i32; 2]) -> bool {
        (mv[0].abs() >> 3) < 8 && (mv[1].abs() >> 3) < 8
    }

    fn find_best_ref_mvs(&mut self, ref_list_idx: usize) {
        let mut list = self.ref_list_mv[0];
        for i in 0..2 {
            let mut dr = list[i][0];
            let mut dc = list[i][1];
            if !self.fr.allow_high_precision_mv || !Self::use_mv_hp(list[i]) {
                if dr & 1 != 0 {
                    dr += if dr > 0 { -1 } else { 1 };
                }
                if dc & 1 != 0 {
                    dc += if dc > 0 { -1 } else { 1 };
                }
            }
            list[i][0] = self.clamp_mv_row(dr, (160 - 4) << 3);
            list[i][1] = self.clamp_mv_col(dc, (160 - 4) << 3);
        }
        self.nearest_mv[ref_list_idx] = list[0];
        self.near_mv[ref_list_idx] = list[1];
        self.best_mv[ref_list_idx] = list[0];
    }

    fn append_sub8x8_mvs(&mut self, block: i32, ref_list_idx: usize) {
        self.find_mv_refs(self.ref_frame[ref_list_idx], block);
        let ref_list = self.ref_list_mv[0];
        let mut sub = [[0i32; 2]; 2];
        let mut dst = 0usize;
        if block == 0 {
            for i in 0..2 {
                sub[dst] = ref_list[i];
                dst += 1;
            }
        } else if block <= 2 {
            sub[dst] = self.block_mvs[ref_list_idx][0];
            dst += 1;
        } else {
            sub[dst] = self.block_mvs[ref_list_idx][2];
            dst += 1;
            let mut idx = 1i32;
            while idx >= 0 && dst < 2 {
                if self.block_mvs[ref_list_idx][idx as usize] != sub[0] {
                    sub[dst] = self.block_mvs[ref_list_idx][idx as usize];
                    dst += 1;
                }
                idx -= 1;
            }
        }
        for n in 0..2 {
            if dst >= 2 {
                break;
            }
            if ref_list[n] != sub[0] {
                sub[dst] = ref_list[n];
                dst += 1;
            }
        }
        if dst < 2 {
            sub[dst] = [0, 0];
        }
        self.nearest_mv[ref_list_idx] = sub[0];
        self.near_mv[ref_list_idx] = sub[1];
    }

    fn assign_mv(&mut self, br: &mut BoolReader, is_compound: bool) -> Result<(), Vp9Error> {
        self.mv[1] = [0, 0];
        for i in 0..(1 + is_compound as usize) {
            if self.y_mode == 13 {
                // NEWMV
                self.read_mv(br, i)?;
            } else if self.y_mode == 10 {
                self.mv[i] = self.nearest_mv[i];
            } else if self.y_mode == 11 {
                self.mv[i] = self.near_mv[i];
            } else {
                self.mv[i] = [0, 0];
            }
        }
        Ok(())
    }

    fn read_mv(&mut self, br: &mut BoolReader, ref_idx: usize) -> Result<(), Vp9Error> {
        let use_hp = self.fr.allow_high_precision_mv && Self::use_mv_hp(self.best_mv[ref_idx]);
        let mut diff = [0i32; 2];
        let joint = tree_decode(br, &MV_JOINT_TREE, &|node| {
            u32::from(self.probs.mv.joints[node])
        });
        if joint == 2 || joint == 3 {
            diff[0] = self.read_mv_component(br, 0, use_hp)?;
        }
        if joint == 1 || joint == 3 {
            diff[1] = self.read_mv_component(br, 1, use_hp)?;
        }
        self.mv[ref_idx] = [
            self.best_mv[ref_idx][0] + diff[0],
            self.best_mv[ref_idx][1] + diff[1],
        ];
        let limit = (1 << 14) - 1;
        if !(self.mv[ref_idx][0] > -limit - 1 && self.mv[ref_idx][0] < limit)
            || !(self.mv[ref_idx][1] > -limit - 1 && self.mv[ref_idx][1] < limit)
        {
            return err(format!(
                "motion vector out of range: {:?}",
                self.mv[ref_idx]
            ));
        }
        Ok(())
    }

    fn read_mv_component(
        &mut self,
        br: &mut BoolReader,
        comp: usize,
        use_hp: bool,
    ) -> Result<i32, Vp9Error> {
        let probs = &self.probs.mv;
        let sign = br.read_bool(u32::from(probs.sign[comp]));
        let class = tree_decode(br, &MV_CLASS_TREE, &|node| {
            u32::from(probs.class[comp][node])
        });
        let mag;
        if class == 0 {
            let class0_bit = br.read_bool(u32::from(probs.class0_bit[comp]));
            let fr = tree_decode(br, &MV_FR_TREE, &|node| {
                u32::from(probs.class0_fr[comp][class0_bit as usize][node])
            });
            let hp = if use_hp {
                br.read_bool(u32::from(probs.class0_hp[comp]))
            } else {
                1
            };
            mag = ((class0_bit << 3) | ((fr as u32) << 1) | hp) as i32 + 1;
        } else {
            let mut d = 0i32;
            for i in 0..class {
                let bit = br.read_bool(u32::from(probs.bits[comp][i as usize]));
                d |= (bit as i32) << i;
            }
            let mut m = 2 << (class + 2);
            let fr = tree_decode(br, &MV_FR_TREE, &|node| {
                u32::from(probs.fr[comp][node])
            });
            let hp = if use_hp {
                br.read_bool(u32::from(probs.hp[comp]))
            } else {
                1
            };
            m += ((d << 3) | ((fr as i32) << 1) | hp as i32) + 1;
            mag = m;
        }
        Ok(if sign == 1 { -mag } else { mag })
    }
}

impl<'x> Dec<'x> {
    fn get_uv_tx_size(&self) -> i32 {
        if self.mi_size < BLOCK_8X8 {
            return 0;
        }
        let plane_size = SS_SIZE_LOOKUP[self.mi_size as usize][self.fr.subsampling_x as usize]
            [self.fr.subsampling_y as usize];
        self.tx_size.min(MAX_TXSIZE_LOOKUP[plane_size as usize])
    }

    fn get_plane_block_size(&self, subsize: i32, plane: usize) -> i32 {
        let subx = if plane > 0 { self.fr.subsampling_x } else { 0 };
        let suby = if plane > 0 { self.fr.subsampling_y } else { 0 };
        SS_SIZE_LOOKUP[subsize as usize][subx as usize][suby as usize]
    }

    fn get_scan(&self, plane: usize, tx_sz: i32, block_idx: usize) -> &'static [u16] {
        let tx_type = if plane > 0 || tx_sz == 3 {
            TX_DCT_DCT
        } else if tx_sz == 0 {
            if self.fr.lossless || self.is_inter {
                TX_DCT_DCT
            } else {
                MODE2TXFM_MAP[if self.mi_size < BLOCK_8X8 {
                    self.sub_modes[block_idx] as usize
                } else {
                    self.y_mode as usize
                }]
            }
        } else {
            MODE2TXFM_MAP[self.y_mode as usize]
        };
        let (off, len) = match tx_sz {
            0 => (0usize, 16usize),
            1 => (64, 64),
            2 => (320, 256),
            _ => (1344, 1024),
        };
        let idx = off + (tx_type as usize) * len;
        &SCAN_ORDERS[idx..idx + len]
    }

    fn pareto(node: i32, prob: u32) -> u32 {
        if node < 2 || prob == 0 {
            return prob;
        }
        let x = ((prob - 1) / 2) as usize;
        let col = (node - 2) as usize;
        if prob & 1 == 1 {
            u32::from(PARETO_TABLE[x * 8 + col])
        } else {
            (u32::from(PARETO_TABLE[x * 8 + col])
                + u32::from(PARETO_TABLE[(x + 1) * 8 + col]))
                >> 1
        }
    }

    fn tokens(
        &mut self,
        br: &mut BoolReader,
        plane: usize,
        start_x: i32,
        start_y: i32,
        tx_sz: i32,
        block_idx: usize,
    ) -> Result<i32, Vp9Error> {
        let seg_eob = 16 << (tx_sz << 1);
        let scan = self.get_scan(plane, tx_sz, block_idx);
        let tx_type = if plane > 0 || tx_sz == 3 {
            TX_DCT_DCT
        } else if tx_sz == 0 {
            if self.fr.lossless || self.is_inter {
                TX_DCT_DCT
            } else {
                MODE2TXFM_MAP[if self.mi_size < BLOCK_8X8 {
                    self.sub_modes[block_idx] as usize
                } else {
                    self.y_mode as usize
                }]
            }
        } else {
            MODE2TXFM_MAP[self.y_mode as usize]
        };
        let mut token_cache = [0i32; 1024];
        let mut check_eob = true;
        let mut c = 0i32;
        while c < seg_eob {
            let pos = scan[c as usize] as usize;
            let band = if tx_sz == 0 {
                COEFBAND_4X4[c as usize]
            } else {
                COEFBAND_8X8PLUS[c as usize]
            } as usize;
            if check_eob {
                let ctx = if c == 0 {
                    let sx = if plane > 0 { self.fr.subsampling_x } else { 0 };
                    let sy = if plane > 0 { self.fr.subsampling_y } else { 0 };
                    let max_x = ((2 * self.fr.mi_cols as i32) >> sx) as usize;
                    let max_y = ((2 * self.fr.mi_rows as i32) >> sy) as usize;
                    let numpts = 1usize << tx_sz;
                    let x4 = (start_x >> 2) as usize;
                    let y4 = (start_y >> 2) as usize;
                    let mut above = 0i32;
                    let mut left = 0i32;
                    for i in 0..numpts {
                        if x4 + i < max_x {
                            above |= i32::from(self.fs.above_nonzero[plane][x4 + i]);
                        }
                        if y4 + i < max_y {
                            left |= i32::from(self.fs.left_nonzero[plane][y4 + i]);
                        }
                    }
                    (above + left) as usize
                } else {
                    let n = 4 << tx_sz;
                    let i = pos as i32 / n;
                    let j = pos as i32 % n;
                    let (nb0, nb1);
                    if i > 0 && j > 0 {
                        let a = ((i - 1) * n + j) as usize;
                        let a2 = (i * n + j - 1) as usize;
                        if tx_type == TX_DCT_ADST {
                            nb0 = a;
                            nb1 = a;
                        } else if tx_type == TX_ADST_DCT {
                            nb0 = a2;
                            nb1 = a2;
                        } else {
                            nb0 = a;
                            nb1 = a2;
                        }
                    } else if i > 0 {
                        nb0 = ((i - 1) * n + j) as usize;
                        nb1 = nb0;
                    } else {
                        nb0 = (i * n + j - 1) as usize;
                        nb1 = nb0;
                    }
                    ((1 + token_cache[nb0] + token_cache[nb1]) >> 1) as usize
                };
                let prob = self.probs.coef[coef_idx(
                    tx_sz as usize,
                    usize::from(plane > 0),
                    usize::from(self.is_inter),
                    band,
                    ctx,
                    0,
                )];
                let more = br.read_bool(u32::from(prob));
                if more == 0 {
                    break;
                }
            }
            // token T with pareto probability selection
            let ctx = {
                let n = 4 << tx_sz;
                let i = pos as i32 / n;
                let j = pos as i32 % n;
                if c == 0 {
                    let sx = if plane > 0 { self.fr.subsampling_x } else { 0 };
                    let sy = if plane > 0 { self.fr.subsampling_y } else { 0 };
                    let max_x = ((2 * self.fr.mi_cols as i32) >> sx) as usize;
                    let max_y = ((2 * self.fr.mi_rows as i32) >> sy) as usize;
                    let numpts = 1usize << tx_sz;
                    let x4 = (start_x >> 2) as usize;
                    let y4 = (start_y >> 2) as usize;
                    let mut above = 0i32;
                    let mut left = 0i32;
                    for k in 0..numpts {
                        if x4 + k < max_x {
                            above |= i32::from(self.fs.above_nonzero[plane][x4 + k]);
                        }
                        if y4 + k < max_y {
                            left |= i32::from(self.fs.left_nonzero[plane][y4 + k]);
                        }
                    }
                    (above + left) as usize
                } else {
                    let (nb0, nb1);
                    if i > 0 && j > 0 {
                        let a = ((i - 1) * n + j) as usize;
                        let a2 = (i * n + j - 1) as usize;
                        if tx_type == TX_DCT_ADST {
                            nb0 = a;
                            nb1 = a;
                        } else if tx_type == TX_ADST_DCT {
                            nb0 = a2;
                            nb1 = a2;
                        } else {
                            nb0 = a;
                            nb1 = a2;
                        }
                    } else if i > 0 {
                        nb0 = ((i - 1) * n + j) as usize;
                        nb1 = nb0;
                    } else {
                        nb0 = (i * n + j - 1) as usize;
                        nb1 = nb0;
                    }
                    ((1 + token_cache[nb0] + token_cache[nb1]) >> 1) as usize
                }
            };
            let probs = &self.probs;
            let token = tree_decode(br, &TOKEN_TREE, &|node| {
                let p = probs.coef[coef_idx(
                    tx_sz as usize,
                    usize::from(plane > 0),
                    usize::from(self.is_inter),
                    band,
                    ctx,
                    (1 + node).min(2),
                )];
                Self::pareto(node as i32, u32::from(p))
            });
            token_cache[pos] = ENERGY_CLASS[token as usize];
            if token == 0 {
                check_eob = false;
            } else {
                let _coef = self.read_coef(br, token)?;
                let _sign = br.read_literal(1);
                check_eob = true;
            }
            c += 1;
        }
        let nonzero = i32::from(c > 0);
        self.eob_total += nonzero;
        Ok(nonzero)
    }

    fn read_coef(&mut self, br: &mut BoolReader, token: i32) -> Result<i32, Vp9Error> {
        let cat = EXTRA_BITS[token as usize][0];
        let num_extra = EXTRA_BITS[token as usize][1];
        let mut coef = EXTRA_BITS[token as usize][2];
        if token == 10 {
            // DCT_VAL_CATEGORY6
            for e in 0..(self.fr.bit_depth - 8) {
                let high_bit = br.read_bool(255);
                coef += (high_bit as i32) << (5 + self.fr.bit_depth - e);
            }
        }
        for e in 0..num_extra {
            let bit = br.read_bool(CAT_PROBS[cat as usize][e as usize]);
            coef += (bit as i32) << (num_extra - 1 - e);
        }
        Ok(coef)
    }

    fn residual(&mut self, br: &mut BoolReader) -> Result<(), Vp9Error> {
        let bsize = if self.mi_size < BLOCK_8X8 {
            BLOCK_8X8
        } else {
            self.mi_size
        };
        for plane in 0..3usize {
            let tx_sz = if plane > 0 { self.get_uv_tx_size() } else { self.tx_size };
            let step = 1usize << tx_sz;
            let plane_sz = self.get_plane_block_size(bsize, plane);
            let num4w = NUM_4X4_WIDE[plane_sz as usize] as usize;
            let num4h = NUM_4X4_HIGH[plane_sz as usize] as usize;
            let sub_x = if plane > 0 { self.fr.subsampling_x } else { 0 };
            let sub_y = if plane > 0 { self.fr.subsampling_y } else { 0 };
            let base_x = ((self.mi_col as i32 * 8) >> sub_x) as usize;
            let base_y = ((self.mi_row as i32 * 8) >> sub_y) as usize;
            let max_x = ((self.fr.mi_cols * 8) >> sub_x as usize) as i32;
            let max_y = ((self.fr.mi_rows * 8) >> sub_y as usize) as i32;
            let mut block_idx = 0usize;
            let mut y = 0usize;
            while y < num4h {
                let mut x = 0usize;
                while x < num4w {
                    let start_x = (base_x + 4 * x) as i32;
                    let start_y = (base_y + 4 * y) as i32;
                    let mut nonzero = 0i32;
                    if start_x < max_x && start_y < max_y && !self.skip {
                        nonzero = self.tokens(br, plane, start_x, start_y, tx_sz, block_idx)?;
                    }
                    for i in 0..step {
                        self.fs.above_nonzero[plane][(start_x >> 2) as usize + i] =
                            nonzero as u8;
                        self.fs.left_nonzero[plane][(start_y >> 2) as usize + i] =
                            nonzero as u8;
                    }
                    block_idx += 1;
                    x += step;
                }
                y += step;
            }
        }
        Ok(())
    }

    /// Decode one tile's blocks from `br` (spec 6.4.2).
    pub fn decode_tile(
        &mut self,
        br: &mut BoolReader,
        row_start: usize,
        row_end: usize,
        col_start: usize,
        col_end: usize,
    ) -> Result<(), Vp9Error> {
        self.mi_col_start = col_start;
        self.mi_col_end = col_end;
        let mut r = row_start;
        while r < row_end {
            self.fs.clear_left();
            let mut c = col_start;
            while c < col_end {
                self.decode_partition(br, r, c, 12)?; // BLOCK_64X64
                c += 8;
            }
            r += 8;
        }
        Ok(())
    }
}

/// get_tile_offset (spec 6.4.1).
pub fn get_tile_offset(tile_num: usize, mis: usize, log2: i32) -> usize {
    let sbs = (mis + 7) >> 3;
    (((tile_num * sbs) >> log2) << 3).min(mis)
}

// ---- Frame driver, tile-size derivation, and repair (spec 6.1, 6.4) ----

pub struct FrameOutcome {
    /// Derived tile sizes in row-major order (empty when the frame needed
    /// no prefixes: single tile or show_existing).
    pub tile_sizes: Vec<usize>,
    /// The repaired frame bytes (== input when no prefixes were missing).
    pub repaired: Vec<u8>,
    pub show_existing: bool,
    /// True when the frame already carried conformant tile_size
    /// prefixes and passed through unchanged.
    pub already_standard: bool,
    pub frame_type: i32,
    pub tile_count: usize,
}

/// Decode one tile at `data[offset..]` with an unbounded bool reader and
/// return (bits pulled, post-decode state). The state's evolution does not
/// depend on the tile's true size, only on its symbols.
fn decode_tile_unbounded(
    st: &Vp9Stream,
    fr: &Frame,
    probs: &Probs,
    fs: FrameState,
    data: &[u8],
    offset: usize,
    tile_row: usize,
    tile_col: usize,
) -> Result<(usize, FrameState), Vp9Error> {
    let mut dec = Dec::new(st, fr, probs);
    dec.fs = fs;
    let row_start = get_tile_offset(tile_row, fr.mi_rows, fr.tile_rows_log2);
    let row_end = get_tile_offset(tile_row + 1, fr.mi_rows, fr.tile_rows_log2);
    let col_start = get_tile_offset(tile_col, fr.mi_cols, fr.tile_cols_log2);
    let col_end = get_tile_offset(tile_col + 1, fr.mi_cols, fr.tile_cols_log2);
    let mut br = BoolReader::new(&data[offset..])?;
    let marker = br.read_bool(128);
    if marker != 0 {
        return err(format!(
            "tile ({tile_row},{tile_col}) at offset {offset}: bool marker bit is 1"
        ));
    }
    dec.decode_tile(&mut br, row_start, row_end, col_start, col_end)?;
    Ok((br.bitpos, dec.fs))
}

/// Bounded decode of one tile over exactly `slice`, under libvpx's
/// end-of-tile criterion: the bool marker must be 0, the grid must
/// complete without the reader overrunning the slice (reader error),
/// and the pull must stop within the encoder's flush extent (23 bits)
/// of the slice end. The flush bits past the pull are not inspected;
/// the shipped decoder never reads them. Returns the post-tile state.
#[allow(clippy::too_many_arguments)]
fn decode_tile_bounded(
    st: &Vp9Stream,
    fr: &Frame,
    probs: &Probs,
    fs: FrameState,
    slice: &[u8],
    tile_row: usize,
    tile_col: usize,
    what: &str,
) -> Result<FrameState, Vp9Error> {
    let mut dec = Dec::new(st, fr, probs);
    dec.fs = fs;
    let row_start = get_tile_offset(tile_row, fr.mi_rows, fr.tile_rows_log2);
    let row_end = get_tile_offset(tile_row + 1, fr.mi_rows, fr.tile_rows_log2);
    let col_start = get_tile_offset(tile_col, fr.mi_cols, fr.tile_cols_log2);
    let col_end = get_tile_offset(tile_col + 1, fr.mi_cols, fr.tile_cols_log2);
    let mut br = BoolReader::new(slice)?;
    if br.read_bool(128) != 0 {
        return err(format!("{what}: bool marker bit is 1"));
    }
    dec.decode_tile(&mut br, row_start, row_end, col_start, col_end)?;
    if br.overrun {
        return err(format!("{what}: bool decoder overran the tile end"));
    }
    let total_bits = slice.len() * 8;
    if total_bits - br.bitpos > 23 {
        return err(format!(
            "{what}: pull span {} bits exceeds the flush bound",
            total_bits - br.bitpos
        ));
    }
    Ok(dec.fs)
}

/// If `tile_data` already carries conformant tile_size prefixes (the
/// frame is already a standard VP9 frame), verify every tile against
/// its stored size and return the stored sizes with the post-frame
/// state; otherwise None.
fn verify_prefixed(
    st: &Vp9Stream,
    fr: &Frame,
    probs: &Probs,
    tile_data: &[u8],
    tiles: &[(usize, usize)],
) -> Option<(Vec<usize>, FrameState)> {
    let mut fs = FrameState::new(fr);
    let mut sizes = Vec::with_capacity(tiles.len());
    let mut off = 0usize;
    for (i, &(tr, tc)) in tiles.iter().enumerate() {
        if i + 1 == tiles.len() {
            let slice = &tile_data[off..];
            fs = decode_tile_bounded(st, fr, probs, fs, slice, tr, tc, "stored last tile").ok()?;
            sizes.push(slice.len());
        } else {
            if off + 4 > tile_data.len() {
                return None;
            }
            let sz = u32::from_be_bytes(tile_data[off..off + 4].try_into().ok()?) as usize;
            if sz == 0 || off + 4 + sz > tile_data.len() {
                return None;
            }
            let slice = &tile_data[off + 4..off + 4 + sz];
            fs = decode_tile_bounded(st, fr, probs, fs, slice, tr, tc, "stored tile").ok()?;
            sizes.push(sz);
            off += 4 + sz;
        }
    }
    Some((sizes, fs))
}

/// Recursive chain resolution: decode tile `t` at `offset`; on success the
/// post-tile state seeds tile t+1 at each candidate offset in turn.
#[allow(clippy::too_many_arguments)]
fn derive_chain(
    st: &Vp9Stream,
    fr: &Frame,
    probs: &Probs,
    fs: FrameState,
    data: &[u8],
    tiles: &[(usize, usize)],
    t: usize,
    offset: usize,
    sizes: &mut Vec<usize>,
) -> Result<FrameState, Vp9Error> {
    let (tile_row, tile_col) = tiles[t];
    let last = t + 1 == tiles.len();
    if last {
        // Bounded decode over the exact remainder: the last tile's
        // extent is the known remainder of the frame.
        let slice = &data[offset..];
        let done = decode_tile_bounded(
            st,
            fr,
            probs,
            fs,
            slice,
            tile_row,
            tile_col,
            &format!("last tile ({tile_row},{tile_col}) at offset {offset}"),
        )?;
        sizes.push(slice.len());
        return Ok(done);
    }
    let (bits, next_fs) = decode_tile_unbounded(st, fr, probs, fs, data, offset, tile_row, tile_col)?;
    // Candidate sizes: every byte count whose span past the pull stays
    // within the encoder's flush extent (23 bits), smallest first. A
    // candidate is judged only by whether the chain closes through it
    // (libvpx's reader-error criterion at every tile; the last tile is
    // bounded by the known remainder) — never by its flush bits'
    // content, which the shipped decoder does not inspect.
    let base = bits.div_ceil(8);
    let max_cand = (bits + 23) / 8;
    let mut last_err = String::new();
    for cand in base..=max_cand {
        if offset + cand > data.len() {
            continue;
        }
        sizes.push(cand);
        match derive_chain(
            st,
            fr,
            probs,
            next_fs.clone(),
            data,
            tiles,
            t + 1,
            offset + cand,
            sizes,
        ) {
            Ok(done) => return Ok(done),
            Err(e) => {
                last_err = e.0;
                sizes.pop();
            }
        }
    }
    err(format!(
        "tile ({tile_row},{tile_col}) at offset {offset}: no candidate size closes the chain ({last_err})"
    ))
}

/// Repair one coded frame (or superframe member). `st` carries the stream
/// state across calls; on error the stream state is unspecified and the
/// caller should abandon the stream.
pub fn repair_frame(st: &mut Vp9Stream, data: &[u8]) -> Result<FrameOutcome, Vp9Error> {
    if data.len() > VP9_FRAME_BYTES_MAX {
        return err(format!("frame of {} bytes exceeds the bound", data.len()));
    }
    let mut probs = std::mem::replace(&mut st.working, Probs::defaults());
    let result = repair_frame_inner(st, &mut probs, data);
    st.working = probs;
    result
}

fn repair_frame_inner(
    st: &mut Vp9Stream,
    probs: &mut Probs,
    data: &[u8],
) -> Result<FrameOutcome, Vp9Error> {
    let fr = parse_uncompressed_header(st, data, probs)?;
    if fr.show_existing {
        st.frames_seen += 1;
        return Ok(FrameOutcome {
            tile_sizes: Vec::new(),
            repaired: data.to_vec(),
            show_existing: true,
            already_standard: false,
            frame_type: fr.frame_type,
            tile_count: 0,
        });
    }
    if !fr.error_resilient && !fr.frame_parallel {
        return err(
            "frame requires count-based probability adaptation \
             (error_resilient_mode=0 and frame_parallel_decoding_mode=0), \
             which is outside this rung's envelope"
                .to_string(),
        );
    }
    probs.load_from(&st.contexts[fr.frame_context_idx].clone());
    probs.load2_from(&st.contexts[fr.frame_context_idx].clone());
    let hdr_start = fr.uhdr_bytes;
    let hdr_end = hdr_start + fr.header_size_in_bytes;
    if hdr_end > data.len() {
        return err("compressed header overruns the frame".to_string());
    }
    let mut fr2 = fr.clone();
    // No exit-padding validation on the header partition: its declared
    // byte size is the encoder's flush extent, whose trailing bits are
    // not required to be zero; the parse is validated by the reader's
    // own error propagation, exactly as in libvpx.
    let _ = parse_compressed_header(st, &mut fr2, probs, &data[hdr_start..hdr_end])?;
    let fr = fr2;
    let tile_data = &data[hdr_end..];
    let tiles_wide = fr.tile_cols();
    let tiles_high = fr.tile_rows();
    let tile_count = tiles_wide * tiles_high;
    if tile_count > VP9_TILES_MAX {
        return err(format!("tile count {tile_count} exceeds the bound"));
    }
    let mut tiles: Vec<(usize, usize)> = Vec::with_capacity(tile_count);
    for tr in 0..tiles_high {
        for tc in 0..tiles_wide {
            tiles.push((tr, tc));
        }
    }
    let mut sizes: Vec<usize> = Vec::new();
    let mut already_standard = false;
    let fs = if tile_count == 1 {
        // No prefix exists to restore; verify the single tile decodes
        // against its known size.
        let mut one = Vec::new();
        let done = derive_chain(
            st,
            &fr,
            probs,
            FrameState::new(&fr),
            tile_data,
            &tiles,
            0,
            0,
            &mut one,
        )?;
        sizes = one;
        done
    } else if let Some((stored, done)) = verify_prefixed(st, &fr, probs, tile_data, &tiles) {
        // The frame already carries conformant tile_size prefixes;
        // it passes through unchanged.
        already_standard = true;
        sizes = stored;
        done
    } else {
        derive_chain(
            st,
            &fr,
            probs,
            FrameState::new(&fr),
            tile_data,
            &tiles,
            0,
            0,
            &mut sizes,
        )?
    };
    // refresh_probs (adaptation was refused above when it could apply)
    if fr.refresh_frame_context {
        let idx = fr.frame_context_idx;
        probs.save_into(&mut st.contexts[idx]);
    }
    // Reference store + previous-frame state (spec 8.10)
    for i in 0..8 {
        if (fr.refresh_frame_flags >> i) & 1 == 1 {
            st.ref_width[i] = fr.frame_width;
            st.ref_height[i] = fr.frame_height;
        }
    }
    st.prev_mvs = fs.mvs.clone();
    st.prev_ref_frames = fs.ref_frames.clone();
    st.prev_mi_cols = fr.mi_cols;
    st.prev_stride = fs.cols;
    st.prev_mi_rows = fr.mi_rows;
    st.prev_segment_ids = fs.segment_ids.clone();
    st.prev_width = fr.frame_width;
    st.prev_height = fr.frame_height;
    st.prev_show_frame = fr.show_frame;
    st.first_frame = false;
    st.last_frame_type = fr.frame_type;
    st.frames_seen += 1;
    // Assemble the repaired frame.
    let repaired = if tile_count <= 1 || already_standard {
        data.to_vec()
    } else {
        let mut out = Vec::with_capacity(data.len() + 4 * (tile_count - 1));
        out.extend_from_slice(&data[..hdr_end]);
        let mut off = 0usize;
        for (i, &sz) in sizes.iter().enumerate() {
            if i + 1 < sizes.len() {
                out.extend_from_slice(&(sz as u32).to_be_bytes());
            }
            out.extend_from_slice(&tile_data[off..off + sz]);
            off += sz;
        }
        out
    };
    Ok(FrameOutcome {
        tile_sizes: if tile_count <= 1 { Vec::new() } else { sizes },
        repaired,
        show_existing: false,
        already_standard,
        frame_type: fr.frame_type,
        tile_count,
    })
}

/// Split a packet into its frames per Annex B (superframe index), or
/// return the packet as a single frame.
pub fn split_superframe(packet: &[u8]) -> Vec<&[u8]> {
    if packet.len() < 2 {
        return vec![packet];
    }
    let marker = packet[packet.len() - 1];
    if (marker & 0xe0) != 0xc0 {
        return vec![packet];
    }
    let frames = ((marker & 0x7) + 1) as usize;
    let mag = (((marker >> 3) & 0x3) + 1) as usize;
    let index_sz = 2 + mag * frames;
    if packet.len() < index_sz || packet[packet.len() - index_sz] != marker {
        return vec![packet];
    }
    let mut out = Vec::with_capacity(frames);
    let mut off = 0usize;
    let base = packet.len() - index_sz + 1;
    for i in 0..frames {
        let mut sz = 0usize;
        for j in 0..mag {
            sz |= (packet[base + i * mag + j] as usize) << (8 * j);
        }
        if off + sz > packet.len() - index_sz {
            return vec![packet];
        }
        out.push(&packet[off..off + sz]);
        off += sz;
    }
    if off != packet.len() - index_sz {
        return vec![packet];
    }
    out
}

/// Repair every frame in an IVF stream; returns the repaired IVF bytes
/// and per-frame outcomes. Fails on the first unrepairable frame.
pub fn repair_ivf(data: &[u8]) -> Result<(Vec<u8>, Vec<FrameOutcome>), Vp9Error> {
    if data.len() < 32 || &data[0..4] != b"DKIF" {
        return err("input is not an IVF stream (missing DKIF signature)".to_string());
    }
    let hdr_len = u16::from_le_bytes([data[6], data[7]]) as usize;
    if hdr_len < 32 || hdr_len > data.len() {
        return err("IVF header length is out of range".to_string());
    }
    let mut st = Vp9Stream::new();
    let mut out = Vec::with_capacity(data.len() + data.len() / 8);
    out.extend_from_slice(&data[..hdr_len]);
    let mut outcomes = Vec::new();
    let mut off = hdr_len;
    while off < data.len() {
        if off + 12 > data.len() {
            return err("truncated IVF frame record header".to_string());
        }
        let size = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
            as usize;
        let ts = &data[off + 4..off + 12];
        if off + 12 + size > data.len() {
            return err("truncated IVF frame record".to_string());
        }
        let packet = &data[off + 12..off + 12 + size];
        let frame_no = outcomes.len();
        let members = split_superframe(packet);
        if members.len() == 1 {
            let outcome = repair_frame(&mut st, members[0])
                .map_err(|e| Vp9Error(format!("frame {frame_no}: {}", e.0)))?;
            out.extend_from_slice(&(outcome.repaired.len() as u32).to_le_bytes());
            out.extend_from_slice(ts);
            out.extend_from_slice(&outcome.repaired);
            outcomes.push(outcome);
        } else {
            // Rebuild the superframe with repaired members + a fresh index.
            let mut body = Vec::new();
            let mut member_sizes = Vec::new();
            for m in &members {
                let outcome = repair_frame(&mut st, m)
                    .map_err(|e| Vp9Error(format!("frame {frame_no}: {}", e.0)))?;
                member_sizes.push(outcome.repaired.len());
                body.extend_from_slice(&outcome.repaired);
                outcomes.push(outcome);
            }
            let max_sz = *member_sizes.iter().max().unwrap_or(&0);
            let mag = if max_sz < 256 {
                1usize
            } else if max_sz < 65536 {
                2
            } else if max_sz < 16777216 {
                3
            } else {
                4
            };
            let marker = 0xc0u8 | (((mag - 1) as u8) << 3) | ((members.len() - 1) as u8);
            body.push(marker);
            for &sz in &member_sizes {
                for j in 0..mag {
                    body.push((sz >> (8 * j)) as u8);
                }
            }
            body.push(marker);
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(ts);
            out.extend_from_slice(&body);
        }
        off += 12 + size;
    }
    Ok((out, outcomes))
}

