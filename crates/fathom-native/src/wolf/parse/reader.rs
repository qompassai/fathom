//! Bounded byte reader with explicit error contracts.
//!
//! Every read is bounds-checked against the remaining input; counts are
//! validated against the remaining byte budget *before* any allocation, so
//! malformed input (truncated files, bogus counts) produces a `ParseError`,
//! never a panic and never an unbounded allocation.

use std::fmt;

/// Hard cap on any single count-driven allocation (elements, not bytes).
pub const MAX_COUNT: usize = 1 << 24;
/// Hard cap on a decompressed LZ4 body.
pub const MAX_DECOMPRESSED: usize = 1 << 28;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// Ran out of bytes: at `at`, needed `need`, only `have` remain.
    Eof { at: usize, need: usize, have: usize },
    /// A fixed magic/indicator did not match.
    BadMagic { at: usize, what: &'static str },
    /// A value was structurally invalid (bad terminator, bad enum range, ...).
    BadValue {
        at: usize,
        what: &'static str,
        found: i64,
    },
    /// A count exceeds the remaining byte budget or the hard cap.
    BadCount {
        at: usize,
        what: &'static str,
        count: u64,
    },
    /// A string failed strict UTF-8 decoding.
    BadUtf8 { at: usize },
    /// Bytes remain after a complete parse.
    Trailing { at: usize, remaining: usize },
    /// LZ4 block decompression failed.
    Lz4 { what: String },
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::Eof { at, need, have } => {
                write!(
                    f,
                    "unexpected end of input at byte {at}: need {need}, have {have}"
                )
            }
            ParseError::BadMagic { at, what } => write!(f, "bad magic for {what} at byte {at}"),
            ParseError::BadValue { at, what, found } => {
                write!(f, "invalid {what} at byte {at}: {found}")
            }
            ParseError::BadCount { at, what, count } => {
                write!(f, "implausible count for {what} at byte {at}: {count}")
            }
            ParseError::BadUtf8 { at } => write!(f, "invalid UTF-8 in string at byte {at}"),
            ParseError::Trailing { at, remaining } => {
                write!(f, "{remaining} unexplained trailing bytes at byte {at}")
            }
            ParseError::Lz4 { what } => write!(f, "LZ4 failure: {what}"),
        }
    }
}

impl std::error::Error for ParseError {}

pub type Result<T> = std::result::Result<T, ParseError>;

/// Running totals of decoded strings, for the corpus reconciliation.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct StringStats {
    pub strings: u64,
    pub string_chars: u64,
    pub cjk_chars: u64,
}

impl StringStats {
    pub fn add(&mut self, other: &StringStats) {
        self.strings += other.strings;
        self.string_chars += other.string_chars;
        self.cjk_chars += other.cjk_chars;
    }
}

/// CJK ranges used by the Phase 1 heuristic estimate (kana, CJK ext A,
/// CJK unified, compatibility ideographs, fullwidth forms).
pub fn is_cjk(c: char) -> bool {
    matches!(c,
        '\u{3040}'..='\u{30FF}'
        | '\u{3400}'..='\u{4DBF}'
        | '\u{4E00}'..='\u{9FFF}'
        | '\u{F900}'..='\u{FAFF}'
        | '\u{FF00}'..='\u{FF60}')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextEncoding {
    Utf8,
    ShiftJis,
}

/// A bounded cursor over one input buffer (or one decompressed body).
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    enc: TextEncoding,
    pub stats: StringStats,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8], enc: TextEncoding) -> Self {
        Reader {
            buf,
            pos: 0,
            enc,
            stats: StringStats::default(),
        }
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    /// Step back `n` bytes (used for the map tile-data sentinel rewind).
    pub fn rewind(&mut self, n: usize) {
        debug_assert!(n <= self.pos);
        self.pos -= n;
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub fn is_done(&self) -> bool {
        self.pos == self.buf.len()
    }

    /// Require exact end of input.
    pub fn finish(&self) -> Result<()> {
        if self.is_done() {
            Ok(())
        } else {
            Err(ParseError::Trailing {
                at: self.pos,
                remaining: self.remaining(),
            })
        }
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.remaining() < n {
            return Err(ParseError::Eof {
                at: self.pos,
                need: n,
                have: self.remaining(),
            });
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.bytes(1)?[0])
    }

    pub fn u32(&mut self) -> Result<u32> {
        let b = self.bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn i32(&mut self) -> Result<i32> {
        let b = self.bytes(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn expect(&mut self, magic: &[u8], what: &'static str) -> Result<()> {
        let at = self.pos;
        let got = self.bytes(magic.len())?;
        if got == magic {
            Ok(())
        } else {
            Err(ParseError::BadMagic { at, what })
        }
    }

    /// Like `expect`, but the byte at `flag_index` is exempt from the
    /// comparison and returned instead (the WOLF family stores a text-mode
    /// flag, 0x55 for UTF-8, inside several magics).
    pub fn expect_magic_flag(
        &mut self,
        magic: &[u8],
        flag_index: usize,
        what: &'static str,
    ) -> Result<u8> {
        let at = self.pos;
        let got = self.bytes(magic.len())?;
        let flag = got[flag_index];
        let matches = got
            .iter()
            .enumerate()
            .all(|(i, &b)| i == flag_index || b == magic[i]);
        if matches {
            Ok(flag)
        } else {
            Err(ParseError::BadMagic { at, what })
        }
    }

    /// Validate `count` elements of at least `min_elem` bytes each against the
    /// remaining budget and the hard cap. Call before any count-driven loop.
    pub fn guard_count(&self, count: u32, min_elem: usize, what: &'static str) -> Result<usize> {
        let count = count as usize;
        let budget = self.remaining() / min_elem.max(1);
        if count > MAX_COUNT || count > budget {
            return Err(ParseError::BadCount {
                at: self.pos,
                what,
                count: count as u64,
            });
        }
        Ok(count)
    }

    pub fn u32_vec(&mut self, count: u32, what: &'static str) -> Result<Vec<u32>> {
        let n = self.guard_count(count, 4, what)?;
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(self.u32()?);
        }
        Ok(v)
    }

    pub fn byte_vec(&mut self, count: u32, what: &'static str) -> Result<Vec<u8>> {
        let n = self.guard_count(count, 1, what)?;
        Ok(self.bytes(n)?.to_vec())
    }

    /// WOLF string: u32 byte length *including* one trailing NUL (length >= 1),
    /// then the bytes. Decoded strictly (UTF-8) or via Shift-JIS per reader.
    pub fn string(&mut self) -> Result<String> {
        let at = self.pos;
        let len = self.u32()? as usize;
        if len == 0 || len > self.remaining() {
            return Err(ParseError::BadCount {
                at,
                what: "string length",
                count: len as u64,
            });
        }
        let raw = self.bytes(len)?;
        let body = if raw.last() == Some(&0) {
            &raw[..raw.len() - 1]
        } else {
            raw
        };
        let text = match self.enc {
            TextEncoding::Utf8 => match std::str::from_utf8(body) {
                Ok(s) => s.to_owned(),
                Err(_) => return Err(ParseError::BadUtf8 { at }),
            },
            TextEncoding::ShiftJis => {
                let (cow, _, _) = encoding_rs::SHIFT_JIS.decode(body);
                cow.into_owned()
            }
        };
        self.stats.strings += 1;
        self.stats.string_chars += text.chars().count() as u64;
        self.stats.cjk_chars += text.chars().filter(|&c| is_cjk(c)).count() as u64;
        Ok(text)
    }

    pub fn string_vec(&mut self, count: u32, what: &'static str) -> Result<Vec<String>> {
        // A string costs at least 5 bytes on disk (u32 length + NUL).
        let n = self.guard_count(count, 5, what)?;
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(self.string()?);
        }
        Ok(v)
    }
}

/// One LZ4 pack as used by `.dat` bodies and `.mps` v0x65+ bodies:
/// `[decompressed u32][compressed u32][block]` spanning the whole input.
pub fn lz4_pack(packed: &[u8]) -> Result<Vec<u8>> {
    if packed.len() < 8 {
        return Err(ParseError::Eof {
            at: 0,
            need: 8,
            have: packed.len(),
        });
    }
    let dec = u32::from_le_bytes([packed[0], packed[1], packed[2], packed[3]]) as usize;
    let enc = u32::from_le_bytes([packed[4], packed[5], packed[6], packed[7]]) as usize;
    if dec > MAX_DECOMPRESSED {
        return Err(ParseError::BadCount {
            at: 0,
            what: "LZ4 decompressed size",
            count: dec as u64,
        });
    }
    if 8usize
        .checked_add(enc) != Some(packed.len())
    {
        return Err(ParseError::BadValue {
            at: 4,
            what: "LZ4 compressed size does not span the input",
            found: enc as i64,
        });
    }
    let out = lz4_flex::decompress(&packed[8..], dec).map_err(|e| ParseError::Lz4 {
        what: e.to_string(),
    })?;
    if out.len() != dec {
        return Err(ParseError::Lz4 {
            what: format!("decompressed {} bytes, header promised {dec}", out.len()),
        });
    }
    Ok(out)
}

/// Measured characterisation of an opaque byte region: the GAP-3
/// disposition for regions whose semantics are not established. Every
/// number is computed from the bytes themselves, so a "characterised"
/// region is evidence, not a shrug.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RegionStats {
    pub len: usize,
    pub sha256: String,
    pub min: u8,
    pub max: u8,
    /// Distinct byte values present.
    pub distinct: usize,
    pub zero_count: usize,
    /// Shannon entropy in millibits per byte (8000 = full 8-bit entropy).
    pub entropy_milli: u32,
    /// First 32 bytes, hex.
    pub prefix_hex: String,
}

pub fn region_stats(bytes: &[u8]) -> RegionStats {
    use sha2::{Digest, Sha256};
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let n = bytes.len().max(1) as f64;
    let entropy: f64 = counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum();
    RegionStats {
        len: bytes.len(),
        sha256: hex(&Sha256::digest(bytes)),
        min: bytes.iter().copied().min().unwrap_or(0),
        max: bytes.iter().copied().max().unwrap_or(0),
        distinct: counts.iter().filter(|&&c| c > 0).count(),
        zero_count: counts[0],
        entropy_milli: (entropy * 1000.0).round() as u32,
        prefix_hex: hex(&bytes[..bytes.len().min(32)]),
    }
}

/// Hex-encode bytes (for opaque-field fingerprints in the JSON output).
pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}
