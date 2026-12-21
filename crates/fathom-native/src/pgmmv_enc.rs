//! PGMMV (Pixel Game Maker MV / AGTK) `enc` resource decryption.
//!
//! Scheme (recovered statically 2026-12-05 for Agnietta/Boragon Doll,
//! proven again on Reconquista and Slave Farm Maker 2026-12-20):
//! - `Resources/data/info.json` carries a base64 `key`: the entered key
//!   *wrapped* by CBC decryption under "Weakfish" (a fixed keyless rotate
//!   permutation) with the fixed IV below. The operative key is the
//!   unwrapped byte string with trailing NUL padding stripped (other
//!   trailing bytes, e.g. a space, are significant).
//! - Each resource file is `"enc"` + one padding-count byte + ciphertext.
//!   Plaintext length = file size - 4 - pad byte.
//! - Operative key <= 8 bytes: resources decrypt by Weakfish-CBC.
//!   Longer keys: Twofish-CBC with a per-file subkey made by XOR-ing the
//!   plaintext length (little-endian, trailing zero bytes dropped) into
//!   the key prefix, replacing any resulting 0x00 byte with 0x01.
//!
//! Twofish here is a port of Niels Ferguson's public reference
//! implementation (v0.3, almost-unrestricted licence), re-expressed in
//! Rust: the q-boxes and MDS tables are generated from the defining
//! nibble tables at key-setup time, exactly as in the reference.

pub const PGMMV_IV: [u8; 16] = [
    0xA0, 0x47, 0xE9, 0x3D, 0x23, 0x0A, 0x4C, 0x62, 0xA7, 0x44, 0xB1, 0xA4, 0xEE, 0x85, 0x7F, 0xBA,
];

// ---------------------------------------------------------------- Weakfish

fn rol4(bs: &[u8], n: usize) -> [u8; 4] {
    let mut o = [0u8; 4];
    for i in 0..4 {
        o[i] = bs[(i + n) % 4];
    }
    o
}
fn ror4(bs: &[u8], n: usize) -> [u8; 4] {
    let mut o = [0u8; 4];
    for i in 0..4 {
        o[i] = bs[(i + 4 - n) % 4];
    }
    o
}

/// One Weakfish block decryption (the fixed keyless permutation).
pub fn weakfish_decrypt_block(block: &[u8; 16]) -> [u8; 16] {
    let a = ror4(&block[0..4], 1);
    let b = rol4(&block[4..8], 1);
    let c = ror4(&block[8..12], 1);
    let d = rol4(&block[12..16], 1);
    let joined: [u8; 16] = [
        a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3], c[0], c[1], c[2], c[3], d[0], d[1], d[2],
        d[3],
    ];
    // rotate the whole 16-byte block right by 8 bytes
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&joined[8..]);
    out[8..].copy_from_slice(&joined[..8]);
    out
}

fn xor16(a: &[u8], b: &[u8]) -> [u8; 16] {
    let mut o = [0u8; 16];
    for i in 0..16 {
        o[i] = a[i] ^ b[i];
    }
    o
}

/// CBC decryption given a block-decrypt function.
fn cbc_dec<F: Fn(&[u8; 16]) -> [u8; 16]>(data: &[u8], iv: &[u8; 16], dec: F) -> Vec<u8> {
    assert!(data.len() % 16 == 0, "CBC input must be block-aligned");
    let mut out = Vec::with_capacity(data.len());
    let mut prev: [u8; 16] = *iv;
    for chunk in data.chunks_exact(16) {
        let blk: &[u8; 16] = chunk.try_into().unwrap();
        out.extend_from_slice(&xor16(&dec(blk), &prev));
        prev = *blk;
    }
    out
}

/// Unwrap the operative key from the base64-decoded `info.json` key bytes.
pub fn unwrap_key(stored: &[u8]) -> Vec<u8> {
    assert!(stored.len() % 16 == 0 && !stored.is_empty());
    let raw = cbc_dec(stored, &PGMMV_IV, weakfish_decrypt_block);
    let mut end = raw.len();
    while end > 0 && raw[end - 1] == 0 {
        end -= 1;
    }
    raw[..end].to_vec()
}

// ---------------------------------------------------------------- Twofish

const T_TABLE: [[[u8; 16]; 4]; 2] = [
    [
        [0x8, 0x1, 0x7, 0xD, 0x6, 0xF, 0x3, 0x2, 0x0, 0xB, 0x5, 0x9, 0xE, 0xC, 0xA, 0x4],
        [0xE, 0xC, 0xB, 0x8, 0x1, 0x2, 0x3, 0x5, 0xF, 0x4, 0xA, 0x6, 0x7, 0x0, 0x9, 0xD],
        [0xB, 0xA, 0x5, 0xE, 0x6, 0xD, 0x9, 0x0, 0xC, 0x8, 0xF, 0x3, 0x2, 0x4, 0x7, 0x1],
        [0xD, 0x7, 0xF, 0x4, 0x1, 0x2, 0x6, 0xE, 0x9, 0xB, 0x3, 0x0, 0x8, 0x5, 0xC, 0xA],
    ],
    [
        [0x2, 0x8, 0xB, 0xD, 0xF, 0x7, 0x6, 0xE, 0x3, 0x1, 0x9, 0x4, 0x0, 0xA, 0xC, 0x5],
        [0x1, 0xE, 0x2, 0xB, 0x4, 0xC, 0x3, 0x7, 0x6, 0xD, 0xA, 0x5, 0xF, 0x9, 0x0, 0x8],
        [0x4, 0xC, 0x7, 0x5, 0x1, 0x6, 0x9, 0xA, 0x0, 0xE, 0xD, 0x8, 0x2, 0xB, 0x3, 0xF],
        [0xB, 0x9, 0x5, 0x1, 0xC, 0x3, 0xD, 0xE, 0x6, 0x4, 0x7, 0xF, 0x2, 0x0, 0x8, 0xA],
    ],
];

fn ror4by1(x: u8) -> u8 {
    (x >> 1) | ((x << 3) & 0x8)
}

fn make_q_table(t: &[[u8; 16]; 4]) -> [u8; 256] {
    let mut q = [0u8; 256];
    for i in 0..256usize {
        let mut ae = (i >> 4) as u8;
        let mut be = (i & 0xf) as u8;
        let mut ao = ae ^ be;
        let mut bo = ae ^ ror4by1(be) ^ ((ae << 3) & 8);
        ae = t[0][ao as usize];
        be = t[1][bo as usize];
        ao = ae ^ be;
        bo = ae ^ ror4by1(be) ^ ((ae << 3) & 8);
        ae = t[2][ao as usize];
        be = t[3][bo as usize];
        q[i] = (be << 4) | ae;
    }
    q
}

struct Tables {
    q: [[u8; 256]; 2],
    mds: [[u32; 256]; 4],
}

fn build_tables() -> Tables {
    let q = [make_q_table(&T_TABLE[0]), make_q_table(&T_TABLE[1])];
    let mut mds = [[0u32; 256]; 4];
    for i in 0..256usize {
        let qq = q[0][i] as u32;
        let qef0 = (qq >> 1) ^ if qq & 1 == 1 { 0xb4 } else { 0 };
        let q5b0 = (qef0 >> 1) ^ if qef0 & 1 == 1 { 0xb4 } else { 0 } ^ qq;
        let qef0 = qef0 ^ q5b0;
        mds[1][i] = (qq << 24) | (q5b0 << 16) | (qef0 << 8) | qef0;
        mds[3][i] = (q5b0 << 24) | (qef0 << 16) | (qq << 8) | q5b0;
        let qq = q[1][i] as u32;
        let qef1 = (qq >> 1) ^ if qq & 1 == 1 { 0xb4 } else { 0 };
        let q5b1 = (qef1 >> 1) ^ if qef1 & 1 == 1 { 0xb4 } else { 0 } ^ qq;
        let qef1 = qef1 ^ q5b1;
        mds[0][i] = (qef1 << 24) | (qef1 << 16) | (q5b1 << 8) | qq;
        mds[2][i] = (qef1 << 24) | (qq << 16) | (qef1 << 8) | q5b1;
    }
    Tables { q, mds }
}

/// One column of the h() function. `l` is the spaced key-byte array.
fn h_col(tab: &Tables, col: usize, mut y: u8, l: &[u8], cycles: usize) -> u32 {
    const INNER: [usize; 4] = [0, 1, 0, 1];
    const OUTER: [usize; 4] = [0, 0, 1, 1];
    const P3: [usize; 4] = [1, 1, 0, 0];
    const P4: [usize; 4] = [1, 0, 0, 1];
    if cycles == 4 {
        y = tab.q[P4[col]][y as usize] ^ l[24 + col];
    }
    if cycles >= 3 {
        y = tab.q[P3[col]][y as usize] ^ l[16 + col];
    }
    let inner = tab.q[INNER[col]][y as usize] ^ l[8 + col];
    let outer = tab.q[OUTER[col]][inner as usize] ^ l[col];
    tab.mds[col][outer as usize]
}

fn h(tab: &Tables, k: u8, l: &[u8], cycles: usize) -> u32 {
    h_col(tab, 0, k, l, cycles)
        ^ h_col(tab, 1, k, l, cycles)
        ^ h_col(tab, 2, k, l, cycles)
        ^ h_col(tab, 3, k, l, cycles)
}

pub struct Twofish {
    k: [u32; 40],
    s: [[u32; 256]; 4],
}

impl Twofish {
    pub fn new(key: &[u8]) -> Twofish {
        assert!(key.len() <= 32, "Twofish key too long");
        let tab = build_tables();
        let mut big_k = [0u8; 68];
        big_k[..key.len()].copy_from_slice(key);
        let mut cycles = (key.len() + 7) >> 3;
        if cycles < 2 {
            cycles = 2;
        }
        let mut xkey = Twofish {
            k: [0; 40],
            s: [[0; 256]; 4],
        };
        for i in (0..40).step_by(2) {
            let a = h(&tab, i as u8, &big_k, cycles);
            let mut b = h(&tab, (i + 1) as u8, &big_k[4..], cycles);
            b = b.rotate_left(8);
            let a2 = a.wrapping_add(b);
            let b2 = b.wrapping_add(a2);
            xkey.k[i] = a2;
            xkey.k[i + 1] = b2.rotate_left(9);
        }
        // RS reduction to build the S vector (stored at big_k[32..]).
        let mut kptr = 8 * cycles;
        let mut sptr = 32usize;
        while kptr > 0 {
            kptr -= 8;
            for j in 0..4 {
                big_k[sptr + j] = 0;
            }
            let chunk: [u8; 8] = big_k[kptr..kptr + 8].try_into().unwrap();
            big_k[sptr + 4..sptr + 12].copy_from_slice(&chunk);
            let mut t = sptr + 11;
            while t > sptr + 3 {
                let b = big_k[t] as u32;
                let bx = ((b << 1) ^ if b >> 7 == 1 { 0x14d } else { 0 }) as u8;
                let bxx = ((b >> 1) ^ if b & 1 == 1 { 0xa6 } else { 0 }) as u8 ^ bx;
                big_k[t - 1] ^= bxx;
                big_k[t - 2] ^= bx;
                big_k[t - 3] ^= bxx;
                big_k[t - 4] ^= b as u8;
                t -= 1;
            }
            sptr += 8;
        }
        let s_vec: Vec<u8> = big_k[32..].to_vec();
        for col in 0..4 {
            for i in 0..256usize {
                xkey.s[col][i] = h_col(&tab, col, i as u8, &s_vec, cycles);
            }
        }
        xkey
    }

    fn g0(&self, x: u32) -> u32 {
        self.s[0][(x & 0xff) as usize]
            ^ self.s[1][((x >> 8) & 0xff) as usize]
            ^ self.s[2][((x >> 16) & 0xff) as usize]
            ^ self.s[3][((x >> 24) & 0xff) as usize]
    }
    fn g1(&self, x: u32) -> u32 {
        self.s[0][((x >> 24) & 0xff) as usize]
            ^ self.s[1][(x & 0xff) as usize]
            ^ self.s[2][((x >> 8) & 0xff) as usize]
            ^ self.s[3][((x >> 16) & 0xff) as usize]
    }

    pub fn encrypt_block(&self, p: &[u8; 16]) -> [u8; 16] {
        let mut a = u32::from_le_bytes(p[0..4].try_into().unwrap()) ^ self.k[0];
        let mut b = u32::from_le_bytes(p[4..8].try_into().unwrap()) ^ self.k[1];
        let mut c = u32::from_le_bytes(p[8..12].try_into().unwrap()) ^ self.k[2];
        let mut d = u32::from_le_bytes(p[12..16].try_into().unwrap()) ^ self.k[3];
        for r in 0..8 {
            // two rounds per cycle, with the half-swap between them
            let (t0, t1) = (self.g0(a), self.g1(b));
            c = (c ^ t0.wrapping_add(t1).wrapping_add(self.k[8 + 4 * r])).rotate_right(1);
            d = d.rotate_left(1) ^ t0.wrapping_add(t1.wrapping_mul(2)).wrapping_add(self.k[8 + 4 * r + 1]);
            let (t0, t1) = (self.g0(c), self.g1(d));
            a = (a ^ t0.wrapping_add(t1).wrapping_add(self.k[8 + 4 * r + 2])).rotate_right(1);
            b = b.rotate_left(1) ^ t0.wrapping_add(t1.wrapping_mul(2)).wrapping_add(self.k[8 + 4 * r + 3]);
        }
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&(c ^ self.k[4]).to_le_bytes());
        out[4..8].copy_from_slice(&(d ^ self.k[5]).to_le_bytes());
        out[8..12].copy_from_slice(&(a ^ self.k[6]).to_le_bytes());
        out[12..16].copy_from_slice(&(b ^ self.k[7]).to_le_bytes());
        out
    }

    pub fn decrypt_block(&self, ciph: &[u8; 16]) -> [u8; 16] {
        let mut a = u32::from_le_bytes(ciph[0..4].try_into().unwrap()) ^ self.k[4];
        let mut b = u32::from_le_bytes(ciph[4..8].try_into().unwrap()) ^ self.k[5];
        let mut c = u32::from_le_bytes(ciph[8..12].try_into().unwrap()) ^ self.k[6];
        let mut d = u32::from_le_bytes(ciph[12..16].try_into().unwrap()) ^ self.k[7];
        for r in (0..8).rev() {
            // DECRYPT_RND on (a,b,c,d) with round 2r+1
            let (t0, t1) = (self.g0(a), self.g1(b));
            c = c.rotate_left(1) ^ t0.wrapping_add(t1).wrapping_add(self.k[8 + 4 * r + 2]);
            d = (d ^ t0.wrapping_add(t1.wrapping_mul(2)).wrapping_add(self.k[8 + 4 * r + 3])).rotate_right(1);
            // DECRYPT_RND on (c,d,a,b) with round 2r
            let (t0, t1) = (self.g0(c), self.g1(d));
            a = a.rotate_left(1) ^ t0.wrapping_add(t1).wrapping_add(self.k[8 + 4 * r]);
            b = (b ^ t0.wrapping_add(t1.wrapping_mul(2)).wrapping_add(self.k[8 + 4 * r + 1])).rotate_right(1);
        }
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&(c ^ self.k[0]).to_le_bytes());
        out[4..8].copy_from_slice(&(d ^ self.k[1]).to_le_bytes());
        out[8..12].copy_from_slice(&(a ^ self.k[2]).to_le_bytes());
        out[12..16].copy_from_slice(&(b ^ self.k[3]).to_le_bytes());
        out
    }
}

// ---------------------------------------------------------------- PGMMV layer

/// Derive the per-file Twofish subkey for a plaintext length.
pub fn derive_subkey(key: &[u8], pt_len: usize) -> Vec<u8> {
    let le = (pt_len as u64).to_le_bytes();
    let mut n = 8;
    while n > 0 && le[n - 1] == 0 {
        n -= 1;
    }
    let mut xk: Vec<u8> = le[..n]
        .iter()
        .zip(key.iter())
        .map(|(a, b)| a ^ b)
        .map(|v| if v == 0 { 1 } else { v })
        .collect();
    xk.extend_from_slice(&key[xk.len()..]);
    xk
}

/// Decrypt one `enc`-framed resource. Non-`enc` input is returned as-is.
pub fn decrypt_resource(data: &[u8], key: &[u8]) -> Vec<u8> {
    if data.len() < 4 || &data[..3] != b"enc" {
        return data.to_vec();
    }
    let pt_len = data.len() - 4 - data[3] as usize;
    let body = &data[4..];
    if key.len() <= 8 {
        return cbc_dec(body, &PGMMV_IV, weakfish_decrypt_block)[..pt_len].to_vec();
    }
    let sub = derive_subkey(key, pt_len);
    let tf = Twofish::new(&sub);
    cbc_dec(body, &PGMMV_IV, |b| tf.decrypt_block(b))[..pt_len].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|v| format!("{v:02x}")).collect()
    }

    #[test]
    fn twofish_zero_vectors() {
        // Zero-key / zero-block vectors, verified against libgcrypt
        // (TWOFISH128 and TWOFISH-256) on primo 2026-12-20.
        let tf = Twofish::new(&[0u8; 16]);
        assert_eq!(hex(&tf.encrypt_block(&[0u8; 16])), "9f589f5cf6122c32b6bfec2f2ae8c35a");
        let tf = Twofish::new(&[0u8; 32]);
        assert_eq!(hex(&tf.encrypt_block(&[0u8; 16])), "57ff739d4dc92c1bd7fc01700cc8216f");
        for n in [16usize, 24, 32] {
            let tf = Twofish::new(&vec![0u8; n]);
            let ct = tf.encrypt_block(&[0u8; 16]);
            assert_eq!(tf.decrypt_block(&ct), [0u8; 16], "roundtrip {n}");
        }
    }

    #[test]
    fn twofish_odd_key_roundtrip() {
        // PGMMV subkeys are odd lengths (e.g. 17 bytes): must roundtrip.
        let key: Vec<u8> = (0..17u8).collect();
        let tf = Twofish::new(&key);
        let pt = *b"hello twofish!!!";
        let ct = tf.encrypt_block(&pt);
        assert_ne!(ct, pt);
        assert_eq!(tf.decrypt_block(&ct), pt);
    }

    #[test]
    fn weakfish_unwrap_known_title() {
        // Slave Farm Maker / Boragon Doll stored key (info.json "key",
        // base64-decoded) unwraps to a 17-byte operative key with
        // sha256 33a4802bdfd883cadee301e61bdeaba7d0d8d805a132ffb5fa855438e543447b
        // (derived-key records, 2026-12-05 / 2026-12-20).
        let stored: [u8; 32] = [
            0x75, 0x88, 0x95, 0x97, 0x89, 0xd7, 0xbd, 0x46, 0x76, 0xdd, 0x08, 0x91, 0x53, 0x12,
            0x3e, 0x74, 0xdd, 0x08, 0x91, 0x76, 0x74, 0x53, 0x12, 0x3e, 0x88, 0x95, 0x97, 0x55,
            0x46, 0x89, 0xd7, 0xbd,
        ];
        let key = unwrap_key(&stored);
        assert_eq!(key.len(), 17);
        assert_eq!(&key[..16], b"1145148101919893");
        assert_eq!(key[16], 0x20);
    }
}
