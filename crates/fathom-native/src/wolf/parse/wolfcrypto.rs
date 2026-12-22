//! WOLF Pro key-derivation primitives: the MSVC CRT `rand()`, the custom
//! three-generator RNG chain (`WolfRng.hpp`), `aesKeyGen`, and AES-128 with
//! the Wolf key schedule in CTR mode.
//!
//! Ported for wolfparse from the formats documented by UberWolfLib /
//! unwolf 0.2.0 (MIT) and verified byte-exact against this corpus: the
//! derived Game.wolf key, AES key/IV, and decrypted-pool hash are pinned
//! as golden vectors in the tests below and in the GAP-3 record.

/// The Microsoft CRT `rand()` linear congruential generator.
#[derive(Debug, Clone)]
pub struct MsvcRand {
    state: u32,
}

impl MsvcRand {
    /// Equivalent of `srand(seed)`.
    pub fn new(seed: u32) -> Self {
        Self { state: seed }
    }

    /// Equivalent of `rand()`: a value in `0..=0x7FFF`.
    pub fn next_u32(&mut self) -> u32 {
        self.state = self.state.wrapping_mul(214_013).wrapping_add(2_531_011);
        (self.state >> 16) & 0x7FFF
    }
}

const OUTER_LEN: usize = 0x20;
const INNER_LEN: usize = 0x100;
/// Number of bytes produced by [`aes_key_gen`] before the shuffle.
pub const DATA_LEN: usize = 0x30;

/// State shared by the three custom generators.
#[derive(Clone)]
pub struct RngData {
    seed1: u32,
    seed2: u32,
    counter: u32,
    data: Box<[[u32; INNER_LEN]; OUTER_LEN]>,
}

impl Default for RngData {
    fn default() -> Self {
        Self {
            seed1: 0,
            seed2: 0,
            counter: 0,
            data: Box::new([[0; INNER_LEN]; OUTER_LEN]),
        }
    }
}

impl RngData {
    fn rng1(&mut self) -> u32 {
        let s1 = self.seed1;
        let seed_p1 = s1 ^ (((s1 << 11) ^ s1) >> 8);
        let seed = (s1 << 11) ^ seed_p1;
        let mut state = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let modv = if (13u32.wrapping_mul(seed_p1).wrapping_add(95) & 1) == 0 {
            state / 8
        } else {
            state.wrapping_mul(4)
        };
        state ^= modv;
        let modv = if state & 0x400 != 0 {
            state ^= state << 21;
            state >> 9
        } else {
            state ^= state.wrapping_mul(4);
            state >> 22
        };
        state ^= modv;
        if state & 0xFFFFF == 0 {
            state = state.wrapping_add(256);
        }
        self.seed1 = state;
        state
    }

    fn rng2(&mut self) -> u32 {
        let seed = self.seed1;
        let mut state = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let shift = (seed & 7) + 1;
        match state % 3 {
            0 => state ^= state << shift,
            1 => state ^= state >> shift,
            _ => state = (!state).wrapping_add(state << shift),
        }
        if state != 0 {
            if state as u16 == 0 {
                state ^= 0x55AA_55AA;
            }
        } else {
            state = 0x0017_3BEF;
        }
        self.seed1 = state;
        state
    }

    fn rng3(&mut self) -> u32 {
        let seed = self.seed2;
        let mut state = seed.wrapping_mul(1_566_083_941) ^ seed.wrapping_mul(292_331_520);
        state ^= (state >> 17) ^ (state ^ (state >> 17)).wrapping_mul(32);
        // C precedence: `a ^ b & c` is `a ^ (b & c)`.
        state = 69_069u32.wrapping_mul(state ^ ((state ^ (state >> 11)) & 0x3FFF_FFFF));
        if state != 0 {
            if state as u16 == 0 {
                state ^= 0x59A6_F141;
            }
            if state & 0xFFFFF == 0 {
                state = state.wrapping_add(256);
            }
        } else {
            state = 1_566_083_941;
        }
        self.seed2 = state;
        state
    }

    /// `rngChain`: refill one row of the table.
    fn chain(&mut self, row: &mut [u32; INNER_LEN]) {
        for (i, d) in row.iter_mut().enumerate() {
            let rn = self.rng2();
            *d = rn ^ self.rng3();
            self.counter = self.counter.wrapping_add(1);
            if self.counter & 1 == 0 {
                *d = d.wrapping_add(self.rng3());
            }
            let c = self.counter;
            if c.is_multiple_of(3) {
                *d ^= self.rng1().wrapping_add(3);
            }
            if c.is_multiple_of(7) {
                *d = d.wrapping_add(self.rng3().wrapping_add(1));
            }
            if c & 7 == 0 {
                *d = d.wrapping_mul(self.rng1());
            }
            if (i as u32).wrapping_add(self.seed1).is_multiple_of(5) {
                *d ^= self.rng1();
            }
            if c.is_multiple_of(9) {
                *d = d.wrapping_add(self.rng2().wrapping_add(4));
            }
            if c.is_multiple_of(0x18) {
                *d = d.wrapping_add(self.rng2().wrapping_add(7));
            }
            if c.is_multiple_of(0x1F) {
                *d = d.wrapping_add(self.rng3().wrapping_mul(3));
            }
            if c.is_multiple_of(0x3D) {
                *d = d.wrapping_add(self.rng3().wrapping_add(1));
            }
            if c.is_multiple_of(0xA1) {
                *d = d.wrapping_add(self.rng2());
            }
            if rn as u16 == 256 {
                *d = d.wrapping_add(self.rng3().wrapping_mul(3));
            }
        }
    }

    fn chain_row(&mut self, idx: usize) {
        let mut row = self.data[idx];
        self.chain(&mut row);
        self.data[idx] = row;
    }

    /// `runRngChain`: reseed and refill the whole table.
    pub fn run_chain(&mut self, seed1: u32, seed2: u32) {
        self.seed1 = seed1;
        self.seed2 = seed2;
        self.counter = 0;
        for i in 0..OUTER_LEN {
            self.chain_row(i);
        }
    }

    /// `aLotOfRngStuff`.
    fn mix(&mut self, mut a2: u32, mut a3: u32, idx: usize, out: &mut [u8; DATA_LEN]) {
        let mut itrs = 20u32;
        let mut i = 0u32;
        while i < itrs {
            let idx1 = ((a2 ^ self.rng1()) & 0x1F) as usize;
            let idx2 = ((a3 ^ self.rng2()) & 0xFF) as usize;
            a3 = self.data[idx1][idx2];
            match a2.wrapping_add(self.counter) % 0x14 {
                1 => self.chain_row((a2.wrapping_add(5) & 0x1F) as usize),
                2 => a3 ^= self.rng1(),
                5 if a2 & 0xFFFFF == 0 => out[idx] ^= self.rng3() as u8,
                9 | 0xE => {
                    let j = (self.rng2() % DATA_LEN as u32) as usize;
                    out[j] = out[j].wrapping_add(a3 as u8);
                }
                0xB => out[idx] ^= self.rng1() as u8,
                0x11 => itrs += 1,
                0x13 if a2 as u16 == 0 => out[idx] ^= self.rng2() as u8,
                _ => {}
            }
            a2 = a2.wrapping_add(self.rng3());
            if itrs > 50 {
                itrs = 50;
            }
            i += 1;
        }
        out[idx] = out[idx].wrapping_add(a3 as u8);
    }
}

/// `aesKeyGen`: derive a 16-byte AES key and a 16-byte IV from four seed
/// bytes. Note the chain is (re)seeded from `seed_bytes[0..2]` inside, so
/// any prior `run_chain` state does not affect the result.
pub fn aes_key_gen(seed_bytes: [u8; 4], rd: &mut RngData) -> ([u8; 16], [u8; 16]) {
    rd.run_chain(u32::from(seed_bytes[0]), u32::from(seed_bytes[1]));
    let mut data = [0u8; DATA_LEN];
    for i in 0..DATA_LEN as u32 {
        rd.mix(
            i.wrapping_add(u32::from(seed_bytes[3])),
            u32::from(seed_bytes[2]).wrapping_sub(i),
            i as usize,
            &mut data,
        );
    }

    let mut indexes: [u8; DATA_LEN] = std::array::from_fn(|i| i as u8);
    let mut rand = MsvcRand::new(u32::from(seed_bytes[1] ^ seed_bytes[2]));
    for i in 0..DATA_LEN {
        let j = (rand.next_u32() % DATA_LEN as u32) as usize;
        indexes.swap(i, j);
    }
    let shuffled: [u8; DATA_LEN] = std::array::from_fn(|i| data[indexes[i] as usize]);

    let mut key = [0u8; 16];
    let mut iv = [0u8; 16];
    key.copy_from_slice(&shuffled[..16]);
    iv.copy_from_slice(&shuffled[16..32]);
    (key, iv)
}

const SBOX: [u8; 256] = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
];

const RCON: [u8; 11] = [
    0x8D, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36,
];
const ROUNDS: usize = 10;
const BLOCK: usize = 16;

/// An expanded AES-128 key using the Wolf key schedule: the round function
/// is standard AES, but the `RotWord`/`SubWord` step alters three of the
/// four S-box results.
#[derive(Clone)]
pub struct Aes128 {
    round_keys: [u8; 176],
}

impl Aes128 {
    pub fn new_wolf(key: &[u8; 16]) -> Self {
        let mut rk = [0u8; 176];
        rk[..16].copy_from_slice(key);
        for i in 4..44 {
            let k = (i - 1) * 4;
            let mut t = [rk[k], rk[k + 1], rk[k + 2], rk[k + 3]];
            if i % 4 == 0 {
                let rotated = [t[1], t[2], t[3], t[0]];
                t = [
                    SBOX[rotated[0] as usize] ^ RCON[i / 4],
                    SBOX[rotated[1] as usize] >> 4,
                    !SBOX[rotated[2] as usize],
                    SBOX[rotated[3] as usize].rotate_right(7),
                ];
            }
            let j = i * 4;
            let p = (i - 4) * 4;
            for n in 0..4 {
                rk[j + n] = rk[p + n] ^ t[n];
            }
        }
        Self { round_keys: rk }
    }

    pub fn encrypt_block(&self, state: &mut [u8; BLOCK]) {
        self.add_round_key(state, 0);
        for round in 1..ROUNDS {
            sub_bytes(state);
            shift_rows(state);
            mix_columns(state);
            self.add_round_key(state, round);
        }
        sub_bytes(state);
        shift_rows(state);
        self.add_round_key(state, ROUNDS);
    }

    fn add_round_key(&self, state: &mut [u8; BLOCK], round: usize) {
        for (s, k) in state.iter_mut().zip(&self.round_keys[round * BLOCK..]) {
            *s ^= k;
        }
    }
}

fn sub_bytes(state: &mut [u8; BLOCK]) {
    for s in state.iter_mut() {
        *s = SBOX[*s as usize];
    }
}

fn shift_rows(s: &mut [u8; BLOCK]) {
    let t = s[1];
    s[1] = s[5];
    s[5] = s[9];
    s[9] = s[13];
    s[13] = t;
    s.swap(2, 10);
    s.swap(6, 14);
    let t = s[3];
    s[3] = s[15];
    s[15] = s[11];
    s[11] = s[7];
    s[7] = t;
}

fn xtime(x: u8) -> u8 {
    (x << 1) ^ (((x >> 7) & 1) * 0x1B)
}

fn mix_columns(state: &mut [u8; BLOCK]) {
    for c in state.as_chunks_mut::<4>().0.iter_mut() {
        let t = c[0];
        let all = c[0] ^ c[1] ^ c[2] ^ c[3];
        let c01 = xtime(c[0] ^ c[1]);
        let c12 = xtime(c[1] ^ c[2]);
        let c23 = xtime(c[2] ^ c[3]);
        let c30 = xtime(c[3] ^ t);
        c[0] ^= all ^ c01;
        c[1] ^= all ^ c12;
        c[2] ^= all ^ c23;
        c[3] ^= all ^ c30;
    }
}

/// AES-CTR with a 128-bit big-endian counter starting at the IV.
#[derive(Clone)]
pub struct AesCtr {
    aes: Aes128,
    iv: u128,
}

impl AesCtr {
    pub fn new(aes: Aes128, iv: [u8; 16]) -> Self {
        Self {
            aes,
            iv: u128::from_be_bytes(iv),
        }
    }

    /// XOR `data` in place, treating it as one region starting at the IV.
    pub fn xor_region(&self, data: &mut [u8]) {
        let mut block_idx: u64 = 0;
        let mut pos = 0usize;
        while pos < data.len() {
            let mut ks = self.iv.wrapping_add(u128::from(block_idx)).to_be_bytes();
            self.aes.encrypt_block(&mut ks);
            let n = BLOCK.min(data.len() - pos);
            for (d, k) in data[pos..pos + n].iter_mut().zip(&ks[..n]) {
                *d ^= k;
            }
            pos += n;
            block_idx += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn msvc_matches_known_sequence() {
        // Well-known MSVC output for the default seed 1.
        let mut r = MsvcRand::new(1);
        let got: Vec<u32> = (0..5).map(|_| r.next_u32()).collect();
        assert_eq!(got, [41, 18467, 6334, 26500, 19169]);
    }

    #[test]
    fn aes_key_gen_golden_from_corpus() {
        // Golden vector from this corpus's Game.wolf (GAP-3 record):
        // seed_bytes 065d26ef -> the AES key/IV that decrypt the pool.
        let mut rd = RngData::default();
        let (key, iv) = aes_key_gen([0x06, 0x5D, 0x26, 0xEF], &mut rd);
        assert_eq!(key.to_vec(), unhex("c871f1b1879010dea8032df1cbdcc2b9"));
        assert_eq!(iv.to_vec(), unhex("2f68aea46e5f7e13b1a22df4031048fa"));
    }
}
