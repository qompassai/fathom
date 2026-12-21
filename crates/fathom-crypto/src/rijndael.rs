// Rijndael block cipher with 256-bit block and 256-bit key (Nb=8, Nk=8, Nr=14),
// CBC mode with PKCS7 padding. Clean-room implementation from the published
// algorithm (FIPS-197 generalised; shift offsets for Nb=8 are 0,1,3,4).

fn build_sboxes() -> ([u8; 256], [u8; 256]) {
    // generate via GF(2^8) log/exp tables
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    for i in 0..255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        let hi = x & 0x80;
        x ^= ((x << 1) & 0xff) ^ if hi != 0 { 0x1b } else { 0 };
    }
    for i in 255..512 { exp[i] = exp[i - 255]; }
    let mut s = [0u8; 256];
    let mut inv = [0u8; 256];
    for i in 0..256usize {
        let v = if i == 0 { 0 } else { exp[255 - log[i] as usize] };
        let mut r = v;
        r ^= v.rotate_left(1);
        r ^= v.rotate_left(2);
        r ^= v.rotate_left(3);
        r ^= v.rotate_left(4);
        s[i] = r ^ 0x63;
        inv[s[i] as usize] = i as u8;
    }
    (s, inv)
}

fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 { p ^= a; }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 { a ^= 0x1b; }
        b >>= 1;
    }
    p
}

const NB: usize = 8;
const NK: usize = 8;
const NR: usize = 14;
const SH: [usize; 4] = [0, 1, 3, 4];

pub struct Rijndael256 {
    w: [[u8; 4]; 120],
    sbox: [u8; 256],
    inv_sbox: [u8; 256],
}

impl Rijndael256 {
    pub fn new(key: &[u8; 32]) -> Self {
        let (sbox, inv_sbox) = build_sboxes();
        let mut w = [[0u8; 4]; 120];
        for i in 0..NK { w[i].copy_from_slice(&key[4 * i..4 * i + 4]); }
        let mut rcon = 1u8;
        for i in NK..NB * (NR + 1) {
            let mut t = w[i - 1];
            if i % NK == 0 {
                t = [sbox[t[1] as usize] ^ rcon, sbox[t[2] as usize], sbox[t[3] as usize], sbox[t[0] as usize]];
                rcon = gmul(rcon, 2);
            } else if i % NK == 4 {
                t = [sbox[t[0] as usize], sbox[t[1] as usize], sbox[t[2] as usize], sbox[t[3] as usize]];
            }
            for j in 0..4 { w[i][j] = w[i - NK][j] ^ t[j]; }
        }
        Rijndael256 { w, sbox, inv_sbox }
    }
    fn ark(&self, st: &mut [u8; 32], round: usize) {
        for c in 0..NB { for i in 0..4 { st[4 * c + i] ^= self.w[round * NB + c][i]; } }
    }
    fn shift(&self, st: &[u8; 32], inverse: bool) -> [u8; 32] {
        let mut out = [0u8; 32];
        for r in 0..4 {
            for c in 0..NB {
                let src = if inverse { (c + NB - SH[r]) % NB } else { (c + SH[r]) % NB };
                out[4 * c + r] = st[4 * src + r];
            }
        }
        out
    }
    fn mix(&self, st: &[u8; 32], inverse: bool) -> [u8; 32] {
        let mut out = [0u8; 32];
        for c in 0..NB {
            let a = [st[4 * c], st[4 * c + 1], st[4 * c + 2], st[4 * c + 3]];
            let o = if !inverse {
                [gmul(a[0], 2) ^ gmul(a[1], 3) ^ a[2] ^ a[3],
                 a[0] ^ gmul(a[1], 2) ^ gmul(a[2], 3) ^ a[3],
                 a[0] ^ a[1] ^ gmul(a[2], 2) ^ gmul(a[3], 3),
                 gmul(a[0], 3) ^ a[1] ^ a[2] ^ gmul(a[3], 2)]
            } else {
                [gmul(a[0], 14) ^ gmul(a[1], 11) ^ gmul(a[2], 13) ^ gmul(a[3], 9),
                 gmul(a[0], 9) ^ gmul(a[1], 14) ^ gmul(a[2], 11) ^ gmul(a[3], 13),
                 gmul(a[0], 13) ^ gmul(a[1], 9) ^ gmul(a[2], 14) ^ gmul(a[3], 11),
                 gmul(a[0], 11) ^ gmul(a[1], 13) ^ gmul(a[2], 9) ^ gmul(a[3], 14)]
            };
            out[4 * c..4 * c + 4].copy_from_slice(&o);
        }
        out
    }
    pub fn encrypt_block(&self, input: &[u8; 32]) -> [u8; 32] {
        let mut st = *input;
        self.ark(&mut st, 0);
        for r in 1..NR {
            for b in st.iter_mut() { *b = self.sbox[*b as usize]; }
            st = self.shift(&st, false);
            st = self.mix(&st, false);
            self.ark(&mut st, r);
        }
        for b in st.iter_mut() { *b = self.sbox[*b as usize]; }
        st = self.shift(&st, false);
        self.ark(&mut st, NR);
        st
    }
    pub fn decrypt_block(&self, input: &[u8; 32]) -> [u8; 32] {
        let mut st = *input;
        self.ark(&mut st, NR);
        for r in (1..NR).rev() {
            st = self.shift(&st, true);
            for b in st.iter_mut() { *b = self.inv_sbox[*b as usize]; }
            self.ark(&mut st, r);
            st = self.mix(&st, true);
        }
        st = self.shift(&st, true);
        for b in st.iter_mut() { *b = self.inv_sbox[*b as usize]; }
        self.ark(&mut st, 0);
        st
    }
}

#[derive(Debug, PartialEq)]
pub enum DecryptError { BadLength, BadPadding }

pub fn cbc_encrypt(key: &[u8; 32], iv: &[u8; 32], data: &[u8]) -> Vec<u8> {
    let c = Rijndael256::new(key);
    let pad = 32 - (data.len() % 32);
    let mut buf = data.to_vec();
    buf.extend(std::iter::repeat(pad as u8).take(pad));
    let mut out = Vec::with_capacity(buf.len());
    let mut prev = *iv;
    for chunk in buf.chunks_exact(32) {
        let mut blk = [0u8; 32];
        for i in 0..32 { blk[i] = chunk[i] ^ prev[i]; }
        let enc = c.encrypt_block(&blk);
        out.extend_from_slice(&enc);
        prev = enc;
    }
    out
}

pub fn cbc_decrypt(key: &[u8; 32], iv: &[u8; 32], data: &[u8]) -> Result<Vec<u8>, DecryptError> {
    if data.is_empty() || data.len() % 32 != 0 { return Err(DecryptError::BadLength); }
    let c = Rijndael256::new(key);
    let mut out = Vec::with_capacity(data.len());
    let mut prev = *iv;
    for chunk in data.chunks_exact(32) {
        let mut blk = [0u8; 32];
        blk.copy_from_slice(chunk);
        let dec = c.decrypt_block(&blk);
        for i in 0..32 { out.push(dec[i] ^ prev[i]); }
        prev = blk;
    }
    let pad = *out.last().unwrap() as usize;
    if pad == 0 || pad > 32 { return Err(DecryptError::BadPadding); }
    if out[out.len() - pad..].iter().any(|&b| b as usize != pad) { return Err(DecryptError::BadPadding); }
    out.truncate(out.len() - pad);
    Ok(out)
}

