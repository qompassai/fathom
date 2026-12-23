//! WOLF RPG Editor Pro v3.5 save-format parser (Lanhua GAP-4).
//!
//! Format derivation (from the title's own bytes; see the lane RECORD):
//! `SystemData.sav` is obfuscated with a repeating 128-byte XOR keystream.
//! The key was recovered by modal analysis per key residue: the plaintext
//! is dominated by zero-filled arrays (51.0% zero bytes after decoding),
//! so the modal ciphertext byte at each residue is the key byte itself.
//! Validation: with this key, 57.8% of aligned i32 words are
//! small-magnitude (<= 300_000), versus ~0.07% for every other key shift
//! and for add/subtract transforms — the shift-0 XOR reading is unique.
//!
//! The decoded plaintext is partitioned into a section map that covers
//! 100% of the input: zero runs, runs of small-magnitude i32 words, and
//! opaque spans (characterised in the output, never silently dropped).

use serde::Serialize;

/// Length of the repeating XOR keystream, in bytes.
pub const KEY_LEN: usize = 128;

/// The recovered 128-byte XOR keystream for this title's save files.
/// sha256 of the key bytes: 605e71dc4b7985cd8aec64654e83fab94b1041697
/// fd1b0e307b3628f3a836495.
pub const KEY: [u8; KEY_LEN] = [
    0xf3, 0x42, 0x76, 0x71, 0x9b, 0xf5, 0x9d, 0x27, 0x5e, 0x42, 0x26, 0x75, 0x9c, 0x9b, 0x8b, 0x84,
    0xc6, 0x40, 0xeb, 0x8d, 0x23, 0xd0, 0x5e, 0x88, 0x1a, 0x96, 0xc3, 0x35, 0x38, 0x24, 0x7f, 0x6f,
    0x68, 0xe4, 0x1f, 0xf8, 0x1f, 0x5f, 0x29, 0x48, 0xc7, 0x11, 0x32, 0x57, 0x39, 0xcb, 0x60, 0x68,
    0x53, 0x04, 0x08, 0xcf, 0xf2, 0x53, 0xaf, 0x63, 0xe9, 0x7b, 0x6f, 0x7a, 0x76, 0xdc, 0x43, 0x52,
    0x37, 0xd9, 0xc4, 0x9b, 0x7b, 0x8f, 0xfc, 0x13, 0xf1, 0x1b, 0x82, 0x81, 0x83, 0x35, 0x6f, 0x7d,
    0x77, 0xac, 0xbf, 0xd6, 0x83, 0xdf, 0x43, 0x82, 0x47, 0x14, 0xe9, 0x39, 0xe3, 0x62, 0x2f, 0x6b,
    0x39, 0x03, 0x66, 0xf4, 0xf5, 0x27, 0xba, 0x05, 0x26, 0xf1, 0x60, 0x6d, 0x3e, 0xb2, 0x28, 0x63,
    0xb9, 0x01, 0xfa, 0x52, 0x65, 0xbf, 0x6f, 0x3d, 0xb9, 0xe1, 0x82, 0xe9, 0xda, 0x42, 0xc7, 0xaa,
];

/// Bound for an i32 word to count as "small-magnitude" in section mapping.
pub const SMALL_I32_BOUND: i32 = 300_000;
/// Minimum zero-run length classified as its own section.
pub const ZERO_RUN_MIN: usize = 16;
/// Minimum number of consecutive small i32 words for an int-array section.
pub const INT_RUN_MIN_WORDS: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    Empty,
    Trailing { offset: usize },
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParseError::Empty => write!(f, "empty input at offset 0"),
            ParseError::Trailing { offset } => {
                write!(f, "unconsumed input at offset {offset}")
            }
        }
    }
}

impl std::error::Error for ParseError {}

/// Apply (or remove — XOR is an involution) the save obfuscation.
pub fn apply_keystream(data: &[u8]) -> Vec<u8> {
    data.iter()
        .enumerate()
        .map(|(i, b)| b ^ KEY[i % KEY_LEN])
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SectionKind {
    ZeroRun,
    IntArray,
    Opaque,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Section {
    pub offset: usize,
    pub len: usize,
    pub kind: SectionKind,
    /// For IntArray sections: the decoded words. Empty otherwise.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub words: Vec<i32>,
    /// For Opaque sections: Shannon entropy of the span, bits/byte x1000.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entropy_milli: Option<u32>,
    /// For Opaque sections: first 16 bytes as hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix_hex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SaveFile {
    pub source_len: usize,
    pub zero_bytes: usize,
    pub small_i32_words: usize,
    pub total_i32_words: usize,
    pub sections: Vec<Section>,
}

fn entropy_milli(data: &[u8]) -> u32 {
    if data.is_empty() {
        return 0;
    }
    let mut counts = [0usize; 256];
    for b in data {
        counts[*b as usize] += 1;
    }
    let n = data.len() as f64;
    let mut h = 0.0f64;
    for c in counts {
        if c > 0 {
            let p = c as f64 / n;
            h -= p * p.log2();
        }
    }
    (h * 1000.0).round() as u32
}

fn hex_prefix(data: &[u8]) -> String {
    data.iter().take(16).map(|b| format!("{b:02x}")).collect()
}

fn small_word(data: &[u8], offset: usize) -> Option<i32> {
    let chunk = data.get(offset..offset + 4)?;
    let v = i32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    if v.abs() <= SMALL_I32_BOUND {
        Some(v)
    } else {
        None
    }
}

/// Partition decoded plaintext into a section map covering 100% of it.
pub fn section_map(plain: &[u8]) -> Vec<Section> {
    let mut sections = Vec::new();
    let mut i = 0usize;
    while i < plain.len() {
        // Zero run?
        let mut z = i;
        while z < plain.len() && plain[z] == 0 {
            z += 1;
        }
        if z - i >= ZERO_RUN_MIN {
            sections.push(Section {
                offset: i,
                len: z - i,
                kind: SectionKind::ZeroRun,
                words: Vec::new(),
                entropy_milli: None,
                prefix_hex: None,
            });
            i = z;
            continue;
        }
        // Int-array run (4-byte aligned from the current offset)?
        let mut words = Vec::new();
        let mut j = i;
        while let Some(v) = small_word(plain, j) {
            words.push(v);
            j += 4;
        }
        if words.len() >= INT_RUN_MIN_WORDS {
            sections.push(Section {
                offset: i,
                len: j - i,
                kind: SectionKind::IntArray,
                words,
                entropy_milli: None,
                prefix_hex: None,
            });
            i = j;
            continue;
        }
        // Opaque: extend until a zero run or an int-array run begins.
        let start = i;
        i += 1;
        while i < plain.len() {
            let mut z = i;
            while z < plain.len() && plain[z] == 0 && z - i < ZERO_RUN_MIN {
                z += 1;
            }
            if z - i >= ZERO_RUN_MIN {
                break;
            }
            let mut w = 0usize;
            let mut j = i;
            while small_word(plain, j).is_some() {
                w += 1;
                j += 4;
            }
            if w >= INT_RUN_MIN_WORDS {
                break;
            }
            i += 1;
        }
        let span = &plain[start..i];
        sections.push(Section {
            offset: start,
            len: span.len(),
            kind: SectionKind::Opaque,
            words: Vec::new(),
            entropy_milli: Some(entropy_milli(span)),
            prefix_hex: Some(hex_prefix(span)),
        });
    }
    sections
}

/// Reassemble decoded plaintext from a section map. Opaque spans are
/// taken from `plain` (they are carried by offset/len, not by value),
/// so this checks the map's coverage, not opaque content.
pub fn reassemble(sections: &[Section], plain: &[u8]) -> Result<Vec<u8>, ParseError> {
    let mut out = Vec::with_capacity(plain.len());
    let mut expect = 0usize;
    for s in sections {
        if s.offset != expect {
            return Err(ParseError::Trailing { offset: expect });
        }
        match s.kind {
            SectionKind::ZeroRun => out.extend(std::iter::repeat_n(0u8, s.len)),
            SectionKind::IntArray => {
                for v in &s.words {
                    out.extend_from_slice(&v.to_le_bytes());
                }
            }
            SectionKind::Opaque => {
                let end = s.offset + s.len;
                let span = plain
                    .get(s.offset..end)
                    .ok_or(ParseError::Trailing { offset: s.offset })?;
                out.extend_from_slice(span);
            }
        }
        expect += s.len;
    }
    if expect != plain.len() {
        return Err(ParseError::Trailing { offset: expect });
    }
    Ok(out)
}

/// Parse an obfuscated save file: de-obfuscate, then section-map.
/// 100% consumption is enforced by construction and re-checked.
pub fn parse_save(cipher: &[u8]) -> Result<SaveFile, ParseError> {
    if cipher.is_empty() {
        return Err(ParseError::Empty);
    }
    let plain = apply_keystream(cipher);
    let sections = section_map(&plain);
    let covered: usize = sections.iter().map(|s| s.len).sum();
    if covered != plain.len() {
        return Err(ParseError::Trailing { offset: covered });
    }
    let total_words = plain.len() / 4;
    let mut small = 0usize;
    for w in 0..total_words {
        if small_word(&plain, w * 4).is_some() {
            small += 1;
        }
    }
    Ok(SaveFile {
        source_len: cipher.len(),
        zero_bytes: plain.iter().filter(|b| **b == 0).count(),
        small_i32_words: small,
        total_i32_words: total_words,
        sections,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synth_save() -> Vec<u8> {
        let mut plain = Vec::new();
        plain.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4, 5, 6, 7, 8]);
        plain.extend(std::iter::repeat_n(0u8, 64));
        for v in [10i32, -20001, 0, 7, -1001, 42] {
            plain.extend_from_slice(&v.to_le_bytes());
        }
        plain.extend(std::iter::repeat_n(0u8, 32));
        plain.extend_from_slice(&[9, 8, 7]);
        apply_keystream(&plain)
    }

    #[test]
    fn round_trip_byte_identity() {
        let cipher = synth_save();
        let parsed = parse_save(&cipher).expect("parse");
        assert_eq!(parsed.source_len, cipher.len());
        let plain = apply_keystream(&cipher);
        let back = reassemble(&parsed.sections, &plain).expect("reassemble");
        assert_eq!(back, plain);
        assert_eq!(apply_keystream(&back), cipher);
    }

    #[test]
    fn truncation_sweep_never_panics() {
        let cipher = synth_save();
        for n in 0..cipher.len() {
            let _ = parse_save(&cipher[..n]);
        }
        assert_eq!(parse_save(&[]), Err(ParseError::Empty));
    }

    #[test]
    fn mutation_sweep_never_panics() {
        let cipher = synth_save();
        for i in (0..cipher.len()).step_by(7) {
            let mut m = cipher.clone();
            m[i] ^= 0xFF;
            let _ = parse_save(&m);
        }
    }

    #[test]
    fn key_is_involution() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(apply_keystream(&apply_keystream(&data)), data);
    }

    #[test]
    fn corpus_system_data() {
        // Corpus gate: runs only when the seat file is present.
        let path = concat!(
            env!("HOME"),
            "/.local/share/pax/lanhua-xuanlan-20261222/game/Save/SystemData.sav"
        );
        let Ok(cipher) = std::fs::read(path) else {
            return;
        };
        assert_eq!(cipher.len(), 11_188);
        let parsed = parse_save(&cipher).expect("corpus parse");
        // Key validation statistics measured at derivation time.
        assert!(parsed.zero_bytes > cipher.len() / 3);
        assert!(parsed.small_i32_words * 2 > parsed.total_i32_words);
        let plain = apply_keystream(&cipher);
        let back = reassemble(&parsed.sections, &plain).expect("reassemble");
        assert_eq!(back, plain);
        assert_eq!(apply_keystream(&back), cipher);
    }
}
