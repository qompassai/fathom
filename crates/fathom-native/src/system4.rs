//! AliceSoft System4 census rung: AIN scenario containers,
//! AFA archives, and EX data tables.
//!
//! Commissioned by the Dohna Dohna harvest record
//! (originals-cleanroom programme #58): fathom had no
//! System4 fingerprint and no AIN/AFA/EX reader. The
//! commission names three decryption layers — the AIN MSG
//! string table, the AFA v3 index, and the EX DATA tables.
//! The harvest record's own key-recovery battery (affine
//! and chained XOR keystreams, reversed strings,
//! global-position keys, per-string phase brute force)
//! failed on all three, and the rung originally reported
//! each layer as measured-but-not-decoded. The follow-on
//! key spike (SYSTEM4-KEY-SPIKE.md) then recovered the
//! MSG transform statically — the battery had searched
//! the XOR family only; the true transform is a
//! per-string additive position ramp whose origin is a
//! single integer, seat-held by the operator. This rung
//! therefore decodes the MSG layer when the operator
//! provides that key file at runtime (never embedded,
//! never emitted). The EX DATA layer has since been
//! recovered in full by static analysis — see the EX
//! bullet below; no key material exists for it. The
//! AFA v3 index has since been decoded in full by
//! static analysis as well — see the AFA bullet below;
//! no key material exists for it either:
//!
//! * AIN: the `AI2\0` header and the zlib stream at
//!   offset 16 inflate exactly; VERS and CODE walk by
//!   their declared fields; the MSG section walks its
//!   length-prefixed records and must land on its declared
//!   count; ENUM walks its name table and must land
//!   exactly on EOF; the remaining count sections (FUNC,
//!   GLOB, STRT, HLL) are located by a chain scan whose
//!   candidates are accepted only when the whole remaining
//!   chain tiles — a file whose chain does not tile is
//!   refused, never partially censused. MSG string content
//!   is never emitted: without a key, counts, lengths, and
//!   a byte distribution only; with the operator's key,
//!   decoded-distribution statistics (printability,
//!   language likelihood, Shift_JIS decodability) gated by
//!   a fail-closed likelihood validation — a wrong key is
//!   reported as a failed validation, never as a decode.
//! * AFA v3: the `AFAH` header is parsed and the index
//!   region [8, 8 + index_field) is decoded in full —
//!   stream A's name-code table and zlib stream yield
//!   the entry directory (names, offsets, sizes) — and
//!   the byte profile (size, distinct bytes, entropy)
//!   is computed over that same decoded region. Entry
//!   names are decoded under the validated table-XOR
//!   mapping to their CP932 bytes and converted to
//!   Unicode text. The plain, contiguous file data is
//!   also censused by signature carving with closing
//!   controls (QNT headers with parsed dimensions; Ogg
//!   pages whose BOS count must be reported beside the
//!   EOS count; EX HEAD/EXTF pairs).
//! * EX: the chunk walk (HEAD/DATA) must tile the file;
//!   HEAD declares the EXTF field family and the field
//!   count. The DATA layer's scramble is a fixed,
//!   parameter-free transform of the format — recovered
//!   by the System4 EX spike from the engine's own
//!   decoder, no key material exists — so DATA payloads
//!   are decoded (per-byte popcount-rotation descramble,
//!   then a streaming inflate bounded to the cleartext
//!   size header) and the inflated table is walked under
//!   the six-type grammar the engine's readers define:
//!   field-counted named entries whose size words must
//!   match the walk, type-4 sub-tables with field
//!   definitions and dense self-typed cell rows, type-5
//!   lists whose element size words must match, and
//!   type-6 named sub-table groups. The walk must land
//!   exactly on the inflated size. An AFA v3 target is
//!   carved for its EX HEAD/DATA pairs and each pair is
//!   decoded the same way. Decoded content is never
//!   emitted: counts and structural validation only.
//!
//! Proving artefacts (programme record, item #58):
//! `dohnadohna.ain` (VERS 14; 37,737 FUNC / 263 GLOB /
//! 1,210 STRT / 59,650 MSG / 36 HLL / 136 ENUM declared),
//! the four `AFAH` v3 archives (4,222 QNT in CG; 1,035
//! BOS=EOS Ogg streams in Sound; 22,427 in Voice; 195 EX
//! HEAD/EXTF pairs in Pact), and `dohnadohnaEx.ex` (HEAD +
//! one 909,377-byte DATA chunk, 4 trailing bytes).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::cp932::cp932_to_string;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::{
    PAK_TARGET_BYTES_MAX, SYSTEM4_AFA_INDEX_MAX, SYSTEM4_AFA_INFLATED_MAX, SYSTEM4_AIN_BYTES_MAX,
    SYSTEM4_AIN_INFLATED_MAX, SYSTEM4_EX_BYTES_MAX, SYSTEM4_EX_DEPTH_MAX, SYSTEM4_EX_INFLATED_MAX,
    SYSTEM4_EX_PAYLOAD_BYTES_MAX, SYSTEM4_EX_VALUES_MAX, SYSTEM4_MSG_STRINGS_MAX,
    SYSTEM4_SECTIONS_MAX,
};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, FathomError>;

fn mismatch(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let slice = bytes.get(at..at + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Shannon entropy in bits per byte, and the number of
/// distinct byte values present.
fn byte_profile(bytes: &[u8]) -> (f64, usize) {
    let mut counts = [0u64; 256];
    for byte in bytes {
        counts[*byte as usize] += 1;
    }
    let distinct = counts.iter().filter(|count| **count > 0).count();
    if bytes.is_empty() {
        return (0.0, 0);
    }
    let total = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for count in counts.iter().filter(|count| **count > 0) {
        let p = *count as f64 / total;
        entropy -= p * p.log2();
    }
    (entropy, distinct)
}

fn rounded(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

// ----------------------------------------------------------------
// AIN

const AIN_MAGIC: &[u8; 4] = b"AI2\0";

/// Canonical AIN section order after CODE. The fourth
/// byte of MSG and HLL tags varies (`MSG0`/`MSG1`,
/// `HLL0`), so those two match on a three-byte prefix.
const AIN_CHAIN: [&str; 6] = ["FUNC", "GLOB", "STRT", "MSG", "HLL", "ENUM"];

#[derive(Clone)]
struct AinSection {
    /// Section tag as found (four bytes).
    tag: String,
    /// The u32 field after the tag: a record count for
    /// the count sections, a byte size for CODE, the
    /// version for VERS.
    declared: u64,
    /// Byte offset of the tag inside the inflated stream.
    offset: usize,
    /// Payload bytes between the 8-byte section header
    /// and the next section (or EOF).
    payload_bytes: usize,
    /// How the payload boundary was established:
    /// `declared_size`, `msg_record_walk`,
    /// `enum_name_walk`, or `chain_scan` (located, with
    /// the whole remaining chain tiling exactly).
    walk: &'static str,
}

struct AinParsed {
    version: u32,
    /// Inflated stream length.
    inflated_bytes: usize,
    sections: Vec<AinSection>,
    /// MSG walk facts when an MSG section is present:
    /// (records walked, string bytes, trailing bytes
    /// between the walk's end and the next section).
    msg_walk: Option<(u64, u64, usize)>,
    /// Byte profile of the MSG payload, when present.
    msg_profile: Option<(f64, usize)>,
    /// Byte span (offset, length) of every MSG record's
    /// payload inside the inflated stream, when an MSG
    /// section is present — the decode pass's input.
    msg_spans: Option<Vec<(usize, usize)>>,
}

fn ain_tag_matches(raw: &[u8], at: usize, canonical: &str) -> bool {
    let Some(tag) = raw.get(at..at + 4) else {
        return false;
    };
    match canonical {
        "MSG" | "HLL" => &tag[..3] == canonical.as_bytes() && tag[3].is_ascii_digit(),
        _ => tag == canonical.as_bytes(),
    }
}

/// Walk the MSG record series: one header word, then
/// `count` records of `[u32 length][bytes]`. Returns the
/// end offset and total string bytes on success.
fn ain_msg_walk(raw: &[u8], start: usize, count: u64) -> Option<(usize, u64)> {
    if count as usize > SYSTEM4_MSG_STRINGS_MAX {
        return None;
    }
    let mut pos = start.checked_add(4)?;
    let mut string_bytes = 0u64;
    for _ in 0..count {
        let length = u32_at(raw, pos)? as usize;
        pos = pos.checked_add(4)?.checked_add(length)?;
        if pos > raw.len() {
            return None;
        }
        string_bytes += length as u64;
    }
    Some((pos, string_bytes))
}

/// Collect the byte span of every MSG record's
/// payload, walking exactly as `ain_msg_walk` does.
/// Returns the spans in record order.
fn ain_msg_spans(raw: &[u8], start: usize, count: u64) -> Option<Vec<(usize, usize)>> {
    if count as usize > SYSTEM4_MSG_STRINGS_MAX {
        return None;
    }
    let mut pos = start.checked_add(4)?;
    let mut spans = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let length = u32_at(raw, pos)? as usize;
        let body = pos.checked_add(4)?;
        pos = body.checked_add(length)?;
        if pos > raw.len() {
            return None;
        }
        spans.push((body, length));
    }
    Some(spans)
}

/// Walk the ENUM name table: `count` NUL-terminated
/// names. Returns the end offset.
fn ain_enum_walk(raw: &[u8], start: usize, count: u64) -> Option<usize> {
    let mut pos = start;
    for _ in 0..count {
        let nul = raw.get(pos..)?.iter().position(|byte| *byte == 0)?;
        pos += nul + 1;
    }
    Some(pos)
}

/// Whether a plausible MSG or ENUM header (tag match
/// with a bounded count field) occurs in
/// `raw[from..to]`. Those two sections carry the
/// rung's exact walks; a scan section may never
/// silently swallow one, even a corrupt one — a
/// present-but-unwalkable MSG/ENUM is a refusal, not
/// a skip.
fn ain_encrypted_section_present(raw: &[u8], from: usize, to: usize) -> bool {
    (from..to).any(|at| {
        ["MSG", "ENUM"].iter().any(|canonical| {
            ain_tag_matches(raw, at, canonical)
                && u32_at(raw, at + 4)
                    .is_some_and(|count| count > 0 && (count as usize) <= 10_000_000)
        })
    })
}

/// Resolve the section chain from `pos`, where the next
/// section is one of `AIN_CHAIN[next..]`. A candidate is
/// accepted only if the whole remaining chain tiles.
/// Returns the sections found from `pos` onward.
fn ain_resolve_chain(raw: &[u8], pos: usize, next: usize) -> Option<Vec<AinSection>> {
    if pos == raw.len() {
        return Some(Vec::new());
    }
    if next >= AIN_CHAIN.len() {
        return None;
    }
    for (index, canonical) in AIN_CHAIN.iter().enumerate().skip(next) {
        if !ain_tag_matches(raw, pos, canonical) {
            continue;
        }
        let declared = u32_at(raw, pos + 4)? as u64;
        let payload_start = pos + 8;
        let tag = String::from_utf8_lossy(&raw[pos..pos + 4]).into_owned();
        match *canonical {
            "MSG" => {
                let (walk_end, _string_bytes) = ain_msg_walk(raw, payload_start, declared)?;
                // The real artefact carries 8 trailing
                // bytes after the last record; accept the
                // walk end or walk end + 8 as the boundary.
                for end in [walk_end, walk_end + 8] {
                    if end > raw.len() {
                        continue;
                    }
                    if let Some(rest) = ain_resolve_chain(raw, end, index + 1) {
                        let mut sections = vec![AinSection {
                            tag: tag.clone(),
                            declared,
                            offset: pos,
                            payload_bytes: end - payload_start,
                            walk: "msg_record_walk",
                        }];
                        sections.extend(rest);
                        return Some(sections);
                    }
                    if end == raw.len() {
                        return Some(vec![AinSection {
                            tag: tag.clone(),
                            declared,
                            offset: pos,
                            payload_bytes: end - payload_start,
                            walk: "msg_record_walk",
                        }]);
                    }
                }
                return None;
            }
            "ENUM" => {
                let end = ain_enum_walk(raw, payload_start, declared)?;
                if end != raw.len() {
                    return None;
                }
                return Some(vec![AinSection {
                    tag,
                    declared,
                    offset: pos,
                    payload_bytes: end - payload_start,
                    walk: "enum_name_walk",
                }]);
            }
            _ => {
                // Scan section: try every later tag
                // position in order, then EOF; the first
                // candidate whose remaining chain tiles
                // wins.
                let mut candidates: Vec<usize> = Vec::new();
                let mut scan = payload_start;
                while scan + 4 <= raw.len() && candidates.len() < 128 {
                    let is_candidate = (index + 1..AIN_CHAIN.len())
                        .any(|later| ain_tag_matches(raw, scan, AIN_CHAIN[later]));
                    if is_candidate
                        && u32_at(raw, scan + 4)
                            .is_some_and(|count| count > 0 && (count as usize) <= 10_000_000)
                    {
                        candidates.push(scan);
                    }
                    scan += 1;
                }
                // EOF may close a scan section only when
                // no later canonical tag occurs anywhere
                // in its payload: otherwise a corrupt or
                // lying later section could be silently
                // swallowed into this one.
                let later_tag_present = (payload_start..raw.len().saturating_sub(3)).any(|at| {
                    (index + 1..AIN_CHAIN.len())
                        .any(|later| ain_tag_matches(raw, at, AIN_CHAIN[later]))
                });
                if !later_tag_present {
                    candidates.push(raw.len());
                }
                candidates.retain(|end| !ain_encrypted_section_present(raw, payload_start, *end));
                for end in candidates {
                    if let Some(rest) = ain_resolve_chain(raw, end, index + 1) {
                        let mut sections = vec![AinSection {
                            tag: tag.clone(),
                            declared,
                            offset: pos,
                            payload_bytes: end - payload_start,
                            walk: "chain_scan",
                        }];
                        sections.extend(rest);
                        return Some(sections);
                    }
                }
                return None;
            }
        }
    }
    None
}

/// Parse the inflated AIN stream: VERS and CODE by their
/// declared fields, then the canonical section chain.
fn parse_ain(raw: &[u8]) -> Result<AinParsed> {
    if raw.len() < 16 || &raw[0..4] != b"VERS" {
        return Err(mismatch(
            "ain inflated stream does not open with a VERS section".into(),
        ));
    }
    let version = u32_at(raw, 4).ok_or_else(|| mismatch("ain VERS field is unreadable".into()))?;
    let mut sections = vec![AinSection {
        tag: "VERS".into(),
        declared: version as u64,
        offset: 0,
        payload_bytes: 0,
        walk: "declared_size",
    }];
    if raw.get(8..12) != Some(b"CODE".as_slice()) {
        return Err(mismatch(
            "ain inflated stream has no CODE section after VERS".into(),
        ));
    }
    let code_size = u32_at(raw, 12)
        .ok_or_else(|| mismatch("ain CODE size field is unreadable".into()))?
        as usize;
    let code_end = 16usize
        .checked_add(code_size)
        .filter(|end| *end <= raw.len())
        .ok_or_else(|| mismatch("ain CODE section overruns the inflated stream".into()))?;
    sections.push(AinSection {
        tag: "CODE".into(),
        declared: code_size as u64,
        offset: 8,
        payload_bytes: code_size,
        walk: "declared_size",
    });
    let chain = ain_resolve_chain(raw, code_end, 0)
        .ok_or_else(|| mismatch("ain section chain does not tile the inflated stream".into()))?;
    if sections.len() + chain.len() > SYSTEM4_SECTIONS_MAX {
        return Err(mismatch(
            "ain section count exceeds the census bound".into(),
        ));
    }
    let mut msg_walk = None;
    let mut msg_profile = None;
    let mut msg_spans = None;
    for section in &chain {
        if section.tag.starts_with("MSG") {
            let payload_start = section.offset + 8;
            if let Some((walk_end, string_bytes)) =
                ain_msg_walk(raw, payload_start, section.declared)
            {
                msg_walk = Some((
                    section.declared,
                    string_bytes,
                    section.offset + 8 + section.payload_bytes - walk_end,
                ));
                msg_spans = ain_msg_spans(raw, payload_start, section.declared);
            }
            let payload = &raw[payload_start..payload_start + section.payload_bytes];
            msg_profile = Some(byte_profile(payload));
        }
    }
    sections.extend(chain);
    Ok(AinParsed {
        version,
        inflated_bytes: raw.len(),
        sections,
        msg_walk,
        msg_profile,
        msg_spans,
    })
}

/// Inflate the zlib stream of an AIN file body (the
/// stream begins at offset 16, after the `AI2\0` header
/// and three header words).
fn inflate_ain(file_bytes: &[u8]) -> Result<Vec<u8>> {
    if file_bytes.len() < 16 || &file_bytes[0..4] != AIN_MAGIC {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            "target lacks the AI2 magic of a System4 AIN scenario",
        ));
    }
    use std::io::Read as _;
    let mut decoder = flate2::read::ZlibDecoder::new(&file_bytes[16..]);
    let mut plain = Vec::new();
    decoder
        .by_ref()
        .take(SYSTEM4_AIN_INFLATED_MAX + 1)
        .read_to_end(&mut plain)
        .map_err(|error| mismatch(format!("ain zlib stream does not inflate: {error}")))?;
    if plain.len() as u64 > SYSTEM4_AIN_INFLATED_MAX {
        return Err(mismatch(
            "ain inflated stream exceeds the census bound".into(),
        ));
    }
    Ok(plain)
}

// ----------------------------------------------------------------
// MSG decode (key provided by the operator at runtime)

/// Environment variable naming the file that holds the
/// MSG key parameter: a single integer, the additive
/// ramp origin, recovered by the System4 key spike
/// (SYSTEM4-KEY-SPIKE.md) and seat-held by the operator.
/// The estate's Ghidra/blutter pattern: the key is read
/// at runtime from that file, never embedded in code or
/// config, and its value is never logged or emitted.
/// Absent means the layer is reported key-not-provided,
/// never faked.
const MSG_KEY_FILE_ENV: &str = "FATHOM_SYSTEM4_MSG_KEY_FILE";

/// The likelihood bound of the spike's validation gate.
/// Under the byte model below, genuine decoded text
/// scores about -1.47 log10-probability per byte and a
/// wrong origin about -3.74 — while still scoring 0.71
/// "printable", which is why printability is not the
/// discriminator and likelihood is.
const MSG_LOGLIK_MIN: f64 = -1.8;

fn rounded4(value: f64) -> f64 {
    (value * 10000.0).round() / 10000.0
}

/// log10 byte probabilities for the key spike's English
/// model: a floor for unlisted bytes, listed frequencies
/// for letters and common punctuation, capitals at
/// 0.12x the lowercase rate. Identical to the spike's
/// standalone decoder so the rung reproduces its gate.
fn msg_log_freq() -> [f64; 256] {
    let mut freq = [1e-5f64; 256];
    let base: &[(u8, f64)] = &[
        (b' ', 0.180),
        (b'e', 0.102),
        (b't', 0.075),
        (b'a', 0.065),
        (b'o', 0.061),
        (b'i', 0.057),
        (b'n', 0.057),
        (b's', 0.053),
        (b'r', 0.049),
        (b'h', 0.049),
        (b'l', 0.033),
        (b'd', 0.033),
        (b'c', 0.022),
        (b'u', 0.022),
        (b'm', 0.020),
        (b'w', 0.020),
        (b'f', 0.018),
        (b'g', 0.016),
        (b'y', 0.016),
        (b'p', 0.015),
        (b'b', 0.012),
        (b'v', 0.008),
        (b'k', 0.006),
        (b'x', 0.0015),
        (b'j', 0.0012),
        (b'q', 0.001),
        (b'z', 0.0008),
        (b'.', 0.006),
        (b',', 0.006),
        (b'\'', 0.004),
        (b'!', 0.002),
        (b'?', 0.002),
        (b'-', 0.002),
        (b'"', 0.002),
    ];
    for &(byte, probability) in base {
        freq[byte as usize] = probability;
        if byte.is_ascii_alphabetic() {
            freq[byte.to_ascii_uppercase() as usize] = probability * 0.12;
        }
    }
    freq.map(|probability| probability.log10())
}

/// Structural Shift_JIS decodability: ASCII and
/// halfwidth katakana are single-byte; the two-byte
/// ranges must pair a lead byte with a trail byte.
/// This is a decodability walk, not a glyph mapping —
/// it classifies bytes and never produces text.
fn sjis_decodable(bytes: &[u8]) -> bool {
    let mut pos = 0;
    while pos < bytes.len() {
        match bytes[pos] {
            0x00..=0x7f | 0xa1..=0xdf => pos += 1,
            0x81..=0x9f | 0xe0..=0xfc => {
                let Some(trail) = bytes.get(pos + 1) else {
                    return false;
                };
                if !(0x40..=0x7e).contains(trail) && !(0x80..=0xfc).contains(trail) {
                    return false;
                }
                pos += 2;
            }
            _ => return false,
        }
    }
    true
}

/// Decoded-distribution statistics for one MSG table
/// under one candidate origin. Aggregates only: no
/// decoded string is retained or emitted anywhere.
struct MsgDecodeStats {
    records: u64,
    string_bytes: u64,
    printable_fraction: f64,
    space_fraction: f64,
    control_strings: u64,
    mean_log_likelihood: f64,
    ascii_strings: u64,
    sjis_strings: u64,
    unexplained_strings: u64,
}

impl MsgDecodeStats {
    /// The spike's gate, fail-closed: the mean
    /// log-likelihood must clear the bound, no decoded
    /// string may carry control bytes, and every string
    /// must classify (all-ASCII or SJIS-decodable).
    fn validated(&self) -> bool {
        self.mean_log_likelihood >= MSG_LOGLIK_MIN
            && self.control_strings == 0
            && self.unexplained_strings == 0
    }
}

/// Decode every MSG record under `origin` (stored byte
/// minus origin plus the byte's index within its
/// string, mod 256) and aggregate the distribution.
fn msg_decode_stats(raw: &[u8], spans: &[(usize, usize)], origin: u8) -> MsgDecodeStats {
    let log_freq = msg_log_freq();
    let mut stats = MsgDecodeStats {
        records: 0,
        string_bytes: 0,
        printable_fraction: 0.0,
        space_fraction: 0.0,
        control_strings: 0,
        mean_log_likelihood: 0.0,
        ascii_strings: 0,
        sjis_strings: 0,
        unexplained_strings: 0,
    };
    let mut printable = 0u64;
    let mut spaces = 0u64;
    let mut log_likelihood = 0.0f64;
    let mut decoded: Vec<u8> = Vec::new();
    for &(offset, length) in spans {
        let stored = &raw[offset..offset + length];
        decoded.clear();
        decoded.extend(
            stored
                .iter()
                .enumerate()
                .map(|(index, byte)| byte.wrapping_sub(origin.wrapping_add(index as u8))),
        );
        stats.records += 1;
        stats.string_bytes += length as u64;
        let mut all_ascii = true;
        let mut control = false;
        for byte in &decoded {
            if (0x20..0x7f).contains(byte) {
                printable += 1;
            }
            if *byte == 0x20 {
                spaces += 1;
            }
            if *byte >= 0x80 {
                all_ascii = false;
            }
            if *byte < 0x09 {
                control = true;
            }
            log_likelihood += log_freq[*byte as usize];
        }
        if control {
            stats.control_strings += 1;
        }
        if all_ascii {
            stats.ascii_strings += 1;
        } else if sjis_decodable(&decoded) {
            stats.sjis_strings += 1;
        } else {
            stats.unexplained_strings += 1;
        }
    }
    if stats.string_bytes > 0 {
        let total = stats.string_bytes as f64;
        stats.printable_fraction = printable as f64 / total;
        stats.space_fraction = spaces as f64 / total;
        stats.mean_log_likelihood = log_likelihood / total;
    }
    stats
}

/// Where the operator's MSG key file is, when the
/// environment names one.
fn msg_key_file() -> Option<PathBuf> {
    std::env::var(MSG_KEY_FILE_ENV)
        .ok()
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// Read the ramp origin from the operator's key file,
/// whose on-disk form is a single integer (the spike's
/// format). The value itself is never placed in an
/// error, a log, or a finding; failures name the file
/// and the failure class only.
fn read_msg_key(path: &Path) -> Result<u8> {
    let text = std::fs::read_to_string(path).map_err(|error| {
        FathomError::new(
            ErrorCode::UnreadableOutput,
            format!(
                "cannot read system4 msg key file {}: {error}",
                path.display()
            ),
        )
    })?;
    let value: i64 = text.trim().parse().map_err(|_| {
        mismatch(format!(
            "system4 msg key file {} does not hold a single integer",
            path.display()
        ))
    })?;
    Ok(value.rem_euclid(256) as u8)
}

pub fn inspect_system4_ain(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, SYSTEM4_AIN_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let mut evidence = Evidence::new("inspect_system4_ain", "system4");
    evidence.subject = Some(subject);
    let file_bytes =
        std::fs::read(&path).map_err(|error| mismatch(format!("cannot read ain file: {error}")))?;
    let header_words: Vec<String> = (0..3)
        .map(|index| format!("{:#010x}", u32_at(&file_bytes, 4 + index * 4).unwrap_or(0)))
        .collect();
    let raw = inflate_ain(&file_bytes)?;
    let parsed = parse_ain(&raw)?;
    let rows: Vec<Value> = parsed
        .sections
        .iter()
        .map(|section| {
            json!({
                "declared": section.declared,
                "offset": section.offset,
                "payload_bytes": section.payload_bytes,
                "tag": section.tag,
                "walk": section.walk,
            })
        })
        .collect();
    let document = json!({
        "format": "AliceSoft System4 AIN",
        "header_words": header_words,
        "inflated_bytes": parsed.inflated_bytes,
        "sections": rows,
        "version": parsed.version,
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "system4_ain_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.add_finding(Finding::new(
        "ain_container",
        Confidence::Observed,
        json!({
            "export_digest": digest,
            "format": "AliceSoft System4 AIN",
            "inflated_bytes": parsed.inflated_bytes,
            "sections": parsed.sections.len(),
            "target_sha256": sha256,
            "version": parsed.version,
        }),
    ));
    evidence.add_finding(Finding::new(
        "sections",
        Confidence::Observed,
        json!({"returned": rows.len(), "sections": rows, "total": rows.len()}),
    ));
    if let Some((records, string_bytes, trailing)) = parsed.msg_walk {
        let (entropy, distinct) = parsed.msg_profile.unwrap_or((0.0, 0));
        let mut facts = json!({
            "distinct_bytes": distinct,
            "entropy_bits_per_byte": rounded(entropy),
            "records_walked": records,
            "string_bytes_total": string_bytes,
            "trailing_bytes_after_walk": trailing,
        });
        match (parsed.msg_spans.as_deref(), msg_key_file()) {
            (Some(spans), Some(key_path)) => match read_msg_key(&key_path) {
                Ok(origin) => {
                    let stats = msg_decode_stats(&raw, spans, origin);
                    let validated = stats.validated();
                    facts["decoded"] = json!({
                        "ascii_strings": stats.ascii_strings,
                        "control_bearing_strings": stats.control_strings,
                        "mean_log_likelihood_per_byte": rounded(stats.mean_log_likelihood),
                        "printable_fraction": rounded4(stats.printable_fraction),
                        "records_decoded": stats.records,
                        "sjis_strings": stats.sjis_strings,
                        "space_fraction": rounded4(stats.space_fraction),
                        "unexplained_strings": stats.unexplained_strings,
                        "validation": if validated { "passed" } else { "failed" },
                        "validation_log_likelihood_min": MSG_LOGLIK_MIN,
                    });
                    if validated {
                        facts["status"] = json!("decoded");
                    } else {
                        facts["status"] = json!("key_validation_failed");
                        evidence.add_unknown(
                            "msg key validation",
                            format!(
                                "the provided MSG key failed the decode validation: mean \
                                 log-likelihood {} per byte against the {} bound, {} \
                                 control-bearing strings, {} unexplained strings — the \
                                 layer is reported as not validated, never as decoded \
                                 (key spike gate: likelihood is the discriminator, \
                                 printability is not)",
                                rounded(stats.mean_log_likelihood),
                                MSG_LOGLIK_MIN,
                                stats.control_strings,
                                stats.unexplained_strings,
                            ),
                        );
                    }
                }
                Err(error) => {
                    facts["status"] = json!("key_unreadable");
                    evidence.add_unknown("msg key file", error.message.clone());
                }
            },
            _ => {
                facts["status"] = json!("key_not_provided");
                evidence.add_unknown(
                    "msg string table",
                    "the MSG transform is recovered (per-string additive ramp, key \
                     spike SYSTEM4-KEY-SPIKE.md) but no key was provided to this run: \
                     set FATHOM_SYSTEM4_MSG_KEY_FILE to the operator's seat-held key \
                     file to decode; until then the census reports counts, lengths, \
                     and distribution only — string content is never emitted",
                );
            }
        }
        evidence.add_finding(Finding::new(
            "msg_string_table",
            Confidence::Observed,
            facts,
        ));
    }
    if parsed
        .sections
        .iter()
        .any(|section| section.walk == "chain_scan")
    {
        evidence.add_unknown(
            "section record grammars",
            "FUNC/GLOB/STRT/HLL payloads are located by chain scan validated by the \
             MSG record walk and the ENUM name walk tiling exactly to EOF; their \
             per-record grammars are not decoded by this rung",
        );
    }
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

// ----------------------------------------------------------------
// AFA

struct AfaHeader {
    /// The u32 at offset 4: the index region's declared
    /// size in every v3 artefact examined.
    index_field: u32,
    version: u32,
    /// The u32 at offset 12, carried uninterpreted.
    word_3: u32,
}

fn parse_afa_header(bytes: &[u8]) -> Result<AfaHeader> {
    if bytes.len() < 16 || &bytes[0..4] != b"AFAH" {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            "target lacks the AFAH magic of a System4 AFA archive",
        ));
    }
    let version = u32_at(bytes, 8).unwrap_or(0);
    if version != 3 {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            format!("afa version {version} is not the v3 form this rung censuses"),
        ));
    }
    Ok(AfaHeader {
        index_field: u32_at(bytes, 4).unwrap_or(0),
        version,
        word_3: u32_at(bytes, 12).unwrap_or(0),
    })
}

// ----------------------------------------------------------------
// AFA index decode (SYSTEM4-AFA-FILL)
//
// The v3 index is not encrypted and carries no key material
// (SYSTEM4-AFA-SPIKE): it is a pair of MSB-first bit streams.
// Stream A (the index region after the version word) holds a
// one-bit flag, a name-code table, and a zlib stream; the
// inflated stream B holds the entry directory. In both streams
// every name is stored as a length word followed by that many
// symbols in the clear, each symbol preceded by a pseudo-random
// 1..=4-bit skip. The skip sequence comes from a 521-word
// linear generator seeded by the symbol count alone, so the
// "table" of at most 521 entries the engine builds (0x4c6e30)
// is the generator state, not a probability model: the code is
// neither Huffman nor arithmetic — it is a generator-paced bit
// interleave over clear-stored symbols. The generator's seeding
// constant 0x5D588B65 is in the engine of record (see the fill
// record for provenance and the binary's hash).
//
// Entry names are code units over the stream-A table; the
// code-to-text mapping is a single XOR: the text byte for a
// code is the table symbol XOR 0xA4, and the resulting byte
// string is CP932 (Shift_JIS) text. The mapping was recovered
// by known-plaintext alignment inside the holdings and
// validated held-out over every entry of the four proving
// archives (SYSTEM4-AFA-NAME-SPIKE): the decoded names are
// the files' real names (numbered .ogg voice clips, the
// embedded timemap_*.ex tables, .qnt/.ajp image names,
// .pactex paths), and each extension class agrees with the
// content signature at the entry's own offset.

/// Largest name (in symbols) the AFA index decoder will walk;
/// the proving artefacts peak at 189 table symbols and
/// 62-symbol entry names.
const AFA_NAME_SYMBOLS_MAX: u32 = 100_000;

/// Largest entry count the AFA index decoder will walk; the
/// proving artefacts peak at 22,428 entries.
const AFA_ENTRIES_MAX: u32 = 1_000_000;

/// The XOR applied to a name-code table symbol to recover
/// the text byte it stands for (SYSTEM4-AFA-NAME-SPIKE).
const AFA_NAME_XOR: u32 = 0xA4;

/// MSB-first bit reader over one AFA stream. Every read is
/// bounds-checked; an overrun is a named mismatch, never a
/// panic or a silent short read.
struct AfaBitReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> AfaBitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        AfaBitReader { bytes, pos: 0 }
    }

    fn bits_left(&self) -> usize {
        self.bytes.len() * 8 - self.pos
    }

    fn read_bit(&mut self) -> Result<u32> {
        if self.pos >= self.bytes.len() * 8 {
            return Err(mismatch("afa bit stream overruns its buffer".into()));
        }
        let bit = (self.bytes[self.pos >> 3] >> (7 - (self.pos & 7))) & 1;
        self.pos += 1;
        Ok(u32::from(bit))
    }

    fn skip_bits(&mut self, count: usize) -> Result<()> {
        if count > self.bits_left() {
            return Err(mismatch("afa bit stream skip overruns its buffer".into()));
        }
        self.pos += count;
        Ok(())
    }

    fn read_bits(&mut self, count: usize) -> Result<u32> {
        let mut value = 0u32;
        for _ in 0..count {
            value = (value << 1) | self.read_bit()?;
        }
        Ok(value)
    }

    fn read_byte(&mut self) -> Result<u8> {
        Ok(self.read_bits(8)? as u8)
    }

    /// Bit-assembled little-endian u32: four bytes, each read
    /// MSB-first, composed low byte first.
    fn read_u32(&mut self) -> Result<u32> {
        let b0 = u32::from(self.read_byte()?);
        let b1 = u32::from(self.read_byte()?);
        let b2 = u32::from(self.read_byte()?);
        let b3 = u32::from(self.read_byte()?);
        Ok(b0 | (b1 << 8) | (b2 << 16) | (b3 << 24))
    }
}

/// The 521-word linear generator that paces name decoding.
/// Seeded by a name's symbol count; the engine rebuilds this
/// state per name (0x4c6e30). Arithmetic is wrapping u32,
/// exactly as the engine's.
struct AfaSkipRng {
    state: [u32; 521],
    index: i32,
}

impl AfaSkipRng {
    fn seeded(seed: u32) -> Self {
        let mut rng = AfaSkipRng {
            state: [0; 521],
            index: -1,
        };
        let mut x = seed;
        for slot in rng.state[..17].iter_mut() {
            let mut word = 0u32;
            for _ in 0..32 {
                x = x.wrapping_mul(0x5D58_8B65);
                word >>= 1;
                x = x.wrapping_add(1);
                word |= x & 0x8000_0000;
            }
            *slot = word;
        }
        rng.state[16] = (rng.state[16] << 23) ^ (rng.state[0] >> 9) ^ rng.state[15];
        for j in 0..504 {
            rng.state[17 + j] = (rng.state[j] << 23) ^ (rng.state[j + 1] >> 9) ^ rng.state[16 + j];
        }
        for _ in 0..4 {
            rng.regen();
        }
        rng
    }

    fn regen(&mut self) {
        for i in 0..32 {
            self.state[i] ^= self.state[i + 489];
        }
        for i in 32..521 {
            self.state[i] ^= self.state[i - 32];
        }
    }

    fn advance(&mut self) -> u32 {
        self.index += 1;
        if self.index >= 521 {
            self.regen();
            self.index = 0;
        }
        self.state[self.index as usize]
    }
}

/// Read one name: a u32 symbol count, then per symbol a
/// generator-paced skip of 1..=4 bits, a second generator
/// advance (its word is discarded by the engine's walk), and
/// the symbol in the clear — one byte in narrow streams, a
/// bit-assembled u16 in wide ones. Returned as u32 symbols.
fn afa_read_name(reader: &mut AfaBitReader, wide: bool) -> Result<Vec<u32>> {
    let count = reader.read_u32()?;
    if count > AFA_NAME_SYMBOLS_MAX {
        return Err(mismatch(format!(
            "afa name symbol count {count} exceeds the decoder bound"
        )));
    }
    let mut rng = AfaSkipRng::seeded(count);
    let mut symbols = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let pace = rng.advance();
        reader.skip_bits(((pace & 3) + 1) as usize)?;
        rng.advance();
        if wide {
            let lo = u32::from(reader.read_byte()?);
            let hi = u32::from(reader.read_byte()?);
            symbols.push(lo | (hi << 8));
        } else {
            symbols.push(u32::from(reader.read_byte()?));
        }
    }
    Ok(symbols)
}

/// One decoded AFA index entry. The name is carried both as
/// its decoded code units and as its decoded text bytes
/// (CP932, via the validated table-XOR mapping); the rung
/// reports name statistics and decode counts only and never
/// emits name content.
#[derive(Debug)]
struct AfaEntry {
    name_codes: Vec<u32>,
    name: Vec<u8>,
    filetime_lo: u32,
    filetime_hi: u32,
    /// Offset relative to the data region (the bytes after
    /// the index region).
    offset: u32,
    size: u32,
}

/// A fully decoded AFA v3 index.
#[derive(Debug)]
struct AfaIndex {
    /// The stream-A flag bit after the version word.
    flag: u32,
    /// The stream-A name-code table (narrow symbols).
    table: Vec<u32>,
    entries: Vec<AfaEntry>,
    /// Bits consumed of stream B, and stream B's total bits.
    entry_stream_bits: usize,
    entry_stream_total_bits: usize,
}

/// Inflate one AFA entry stream to exactly its declared size;
/// any other outcome is a named mismatch.
fn afa_inflate_bounded(body: &[u8], declared: usize) -> Result<Vec<u8>> {
    if body.len() < 2
        || body[0] != 0x78
        || (u16::from(body[0]) * 256 + u16::from(body[1])) % 31 != 0
    {
        return Err(mismatch(
            "afa entry body fails the zlib header check".into(),
        ));
    }
    if declared as u64 > SYSTEM4_AFA_INFLATED_MAX {
        return Err(mismatch(format!(
            "afa declared uncompressed size {declared} exceeds the census bound"
        )));
    }
    use std::io::Read as _;
    let mut decoder = flate2::read::ZlibDecoder::new(body).take(declared as u64 + 1);
    let mut plain = Vec::with_capacity(declared.min(1 << 26));
    let mut chunk = [0u8; 1 << 16];
    loop {
        if plain.len() == declared {
            return Ok(plain);
        }
        match decoder.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                plain.extend_from_slice(&chunk[..read]);
                if plain.len() > declared {
                    return Err(mismatch(format!(
                        "afa entry stream produces more than its declared {declared} bytes"
                    )));
                }
            }
            Err(error) => {
                if plain.len() == declared {
                    return Ok(plain);
                }
                return Err(mismatch(format!(
                    "afa entry stream does not inflate to its declared size: {error}"
                )));
            }
        }
    }
    if plain.len() == declared {
        Ok(plain)
    } else {
        Err(mismatch(format!(
            "afa entry stream ends at {} of its declared {declared} bytes",
            plain.len()
        )))
    }
}

/// Decode one AFA v3 index region: the bytes
/// [8, 8 + index_field) of the archive — the version word,
/// then stream A. Malformed input is refused by name.
fn parse_afa_index(region: &[u8]) -> Result<AfaIndex> {
    let mut stream_a = AfaBitReader::new(region);
    let version = stream_a.read_u32()?;
    if version != 3 {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            format!("afa index version {version} is not the v3 form this rung decodes"),
        ));
    }
    let flag = stream_a.read_bit()?;
    let table = afa_read_name(&mut stream_a, false)?;
    let comp_len = stream_a.read_u32()? as usize;
    let decl_len = stream_a.read_u32()? as usize;
    if comp_len > stream_a.bits_left() / 8 {
        return Err(mismatch(format!(
            "afa entry body of {comp_len} bytes overruns the index stream"
        )));
    }
    let mut body = Vec::with_capacity(comp_len);
    for _ in 0..comp_len {
        body.push(stream_a.read_byte()?);
    }
    let plain = afa_inflate_bounded(&body, decl_len)?;
    let mut stream_b = AfaBitReader::new(&plain);
    stream_b.skip_bits(1)?;
    let count = stream_b.read_u32()?;
    if count > AFA_ENTRIES_MAX {
        return Err(mismatch(format!(
            "afa entry count {count} exceeds the decoder bound"
        )));
    }
    let mut entries = Vec::with_capacity(count as usize);
    for _ in 0..count {
        stream_b.skip_bits(2)?;
        let name_codes = afa_read_name(&mut stream_b, true)?;
        let filetime_lo = stream_b.read_u32()?;
        let filetime_hi = stream_b.read_u32()?;
        let offset = stream_b.read_u32()?;
        let size = stream_b.read_u32()?;
        let mut name = Vec::with_capacity(name_codes.len());
        for &code in &name_codes {
            let Some(&symbol) = table.get(code as usize) else {
                return Err(mismatch(format!(
                    "afa entry name code {code} has no symbol in the archive's name-code table"
                )));
            };
            name.push((symbol ^ AFA_NAME_XOR) as u8);
        }
        entries.push(AfaEntry {
            name_codes,
            name,
            filetime_lo,
            filetime_hi,
            offset,
            size,
        });
    }
    Ok(AfaIndex {
        flag,
        table,
        entries,
        entry_stream_bits: stream_b.pos,
        entry_stream_total_bits: plain.len() * 8,
    })
}

/// Signature-carve tallies over AFA file data.
#[derive(Default)]
struct AfaCarve {
    qnt_headers: u64,
    qnt_dims: BTreeMap<(u32, u32, u32), u64>,
    ogg_pages: u64,
    ogg_bos: u64,
    ogg_eos: u64,
    ex_head_pairs: u64,
}

const QNT_NEED: usize = 32;
const OGG_NEED: usize = 6;
const EXHEAD_NEED: usize = 12;

/// Streaming signature scanner: feed it chunks, it
/// counts every complete signature exactly once.
struct CarveScanner {
    buffer: Vec<u8>,
    scan_from: usize,
    carve: AfaCarve,
}

impl CarveScanner {
    fn new() -> Self {
        CarveScanner {
            buffer: Vec::new(),
            scan_from: 0,
            carve: AfaCarve::default(),
        }
    }

    fn count_one(&mut self, at: usize, kind: &str) {
        match kind {
            "qnt" => {
                let version = u32_at(&self.buffer, at + 4).unwrap_or(0);
                let width = u32_at(&self.buffer, at + 20).unwrap_or(0);
                let height = u32_at(&self.buffer, at + 24).unwrap_or(0);
                let bpp = u32_at(&self.buffer, at + 28).unwrap_or(0);
                if version == 2
                    && (1..=16384).contains(&width)
                    && (1..=16384).contains(&height)
                    && matches!(bpp, 8 | 16 | 24 | 32)
                {
                    self.carve.qnt_headers += 1;
                    *self.carve.qnt_dims.entry((width, height, bpp)).or_insert(0) += 1;
                }
            }
            "ogg" => {
                if self.buffer[at + 4] == 0 {
                    self.carve.ogg_pages += 1;
                    let flags = self.buffer[at + 5];
                    if flags & 0x02 != 0 {
                        self.carve.ogg_bos += 1;
                    }
                    if flags & 0x04 != 0 {
                        self.carve.ogg_eos += 1;
                    }
                }
            }
            "exhead" => {
                // An EX HEAD chunk whose payload opens
                // with the EXTF family tag.
                if &self.buffer[at + 8..at + 12] == b"EXTF" {
                    self.carve.ex_head_pairs += 1;
                }
            }
            _ => {}
        }
    }

    fn push(&mut self, data: &[u8], final_chunk: bool) {
        self.buffer.extend_from_slice(data);
        // Single pass: at each position, test the three
        // signatures whose full header bytes are in view.
        // A position with any signature still incomplete
        // waits for the next chunk (or is dropped at EOF).
        let mut pos = self.scan_from;
        while pos < self.buffer.len() {
            let byte = self.buffer[pos];
            let kind = match byte {
                b'Q' if self.buffer[pos..].starts_with(b"QNT\0") => Some("qnt"),
                b'O' if self.buffer[pos..].starts_with(b"OggS") => Some("ogg"),
                b'H' if self.buffer[pos..].starts_with(b"HEAD") => Some("exhead"),
                _ => None,
            };
            let Some(kind) = kind else {
                // A tail shorter than a signature that is
                // a signature prefix may complete in the
                // next chunk; do not pass it yet.
                if !final_chunk
                    && self.buffer.len() - pos < 4
                    && [b"QNT\0".as_slice(), b"OggS".as_slice(), b"HEAD".as_slice()]
                        .iter()
                        .any(|pattern| pattern.starts_with(&self.buffer[pos..]))
                {
                    break;
                }
                pos += 1;
                continue;
            };
            let need = match kind {
                "qnt" => QNT_NEED,
                "ogg" => OGG_NEED,
                _ => EXHEAD_NEED,
            };
            if pos + need > self.buffer.len() {
                if final_chunk {
                    pos += 1;
                    continue;
                }
                break;
            }
            self.count_one(pos, kind);
            pos += 1;
        }
        self.scan_from = pos;
        if !final_chunk {
            // Every start below `scan_from` has been
            // examined with a full signature's bytes in
            // view; drop the examined prefix so the
            // buffer stays bounded.
            let drop = self.scan_from.min(self.buffer.len());
            self.buffer.drain(..drop);
            self.scan_from -= drop;
        }
    }
}

/// Carve a whole in-memory buffer (the test surface
/// for the streaming scanner the handler drives).
#[cfg(test)]
fn carve_bytes(bytes: &[u8]) -> AfaCarve {
    let mut scanner = CarveScanner::new();
    scanner.push(bytes, true);
    scanner.carve
}

/// Read the AFA index region — the bytes
/// [8, 8 + index_field) of the archive: the version
/// word, then stream A — under the census bound. The
/// handler's byte profile and the index decoder consume
/// this one buffer, so the profile can never drift from
/// the region the decoder reads. (The pre-cure profile
/// window started at offset 16 — eight bytes into the
/// region — and ran eight bytes past its end.)
fn read_afa_index_region(file: &mut File, header: &AfaHeader) -> Result<Vec<u8>> {
    if u64::from(header.index_field) > SYSTEM4_AFA_INDEX_MAX {
        return Err(mismatch(format!(
            "afa index field {} exceeds the census bound",
            header.index_field
        )));
    }
    let mut region = vec![0u8; header.index_field as usize];
    file.seek(std::io::SeekFrom::Start(8))
        .map_err(|error| mismatch(format!("cannot seek to afa index region: {error}")))?;
    file.read_exact(&mut region)
        .map_err(|error| mismatch(format!("cannot read afa index region: {error}")))?;
    Ok(region)
}

pub fn inspect_system4_afa(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, PAK_TARGET_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let file_len = subject.size_bytes;
    let mut evidence = Evidence::new("inspect_system4_afa", "system4");
    evidence.subject = Some(subject);
    let mut file =
        File::open(&path).map_err(|error| mismatch(format!("cannot open afa archive: {error}")))?;
    let mut head = vec![0u8; 16];
    file.read_exact(&mut head)
        .map_err(|error| mismatch(format!("cannot read afa header: {error}")))?;
    let header = parse_afa_header(&head)?;
    // Index region (SYSTEM4-AFA-FILL): the bytes
    // [8, 8 + index_field) — the version word, then
    // stream A. The byte profile and the decoder consume
    // the same buffer, read once. A v3 index that does
    // not decode fails the census closed, by name.
    let region = read_afa_index_region(&mut file, &header)?;
    let (index_entropy, index_distinct) = byte_profile(&region);
    let index = parse_afa_index(&region)?;
    let data_start = 8u64 + u64::from(header.index_field);
    let entry_count = index.entries.len() as u64;
    let entries_bytes: u64 = index
        .entries
        .iter()
        .map(|entry| u64::from(entry.size))
        .sum();
    let entries_max_size = index
        .entries
        .iter()
        .map(|entry| entry.size)
        .max()
        .unwrap_or(0);
    let entries_end = index
        .entries
        .iter()
        .map(|entry| data_start + u64::from(entry.offset) + u64::from(entry.size))
        .max()
        .unwrap_or(0);
    let entries_with_filetime = index
        .entries
        .iter()
        .filter(|entry| entry.filetime_lo != 0 || entry.filetime_hi != 0)
        .count() as u64;
    let (name_codes_max, name_codes_distinct) = {
        let mut seen = std::collections::BTreeSet::new();
        let mut max = 0u32;
        for entry in &index.entries {
            for &code in &entry.name_codes {
                seen.insert(code);
                max = max.max(code);
            }
        }
        (max, seen.len() as u64)
    };
    let name_text_sjis_decodable = index
        .entries
        .iter()
        .filter(|entry| sjis_decodable(&entry.name))
        .count() as u64;
    // Name text (SYSTEM4-AFA-NAMETEXT): every decoded name
    // converts CP932 -> Unicode through the estate converter;
    // a name that does not convert fails the census closed,
    // by name — no placeholder text is ever emitted.
    let mut name_texts: Vec<String> = Vec::with_capacity(index.entries.len());
    for (entry_index, entry) in index.entries.iter().enumerate() {
        let text = cp932_to_string(&entry.name).map_err(|error| {
            mismatch(format!(
                "afa entry {entry_index} name does not convert from cp932: {}",
                error.message
            ))
        })?;
        name_texts.push(text);
    }
    let name_text_unicode = name_texts.len() as u64;
    let name_text_sample: Vec<String> = name_texts.iter().take(8).cloned().collect();
    // Carve the whole file (header and index included;
    // validated signatures do not occur there in the
    // proving artefacts).
    file.rewind()
        .map_err(|error| mismatch(format!("cannot rewind afa archive: {error}")))?;
    let mut scanner = CarveScanner::new();
    let mut chunk = vec![0u8; 1 << 20];
    loop {
        let read = file
            .read(&mut chunk)
            .map_err(|error| mismatch(format!("cannot read afa archive: {error}")))?;
        if read == 0 {
            scanner.push(&[], true);
            break;
        }
        scanner.push(&chunk[..read], false);
    }
    let carve = scanner.carve;
    let top_dims: Vec<Value> = {
        let mut dims: Vec<(&(u32, u32, u32), &u64)> = carve.qnt_dims.iter().collect();
        dims.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        dims.iter()
            .take(10)
            .map(|((width, height, bpp), count)| {
                json!({"bpp": bpp, "count": count, "height": height, "width": width})
            })
            .collect()
    };
    let document = json!({
        "index": {
            "data_start": data_start,
            "entries": entry_count,
            "entries_bytes": entries_bytes,
            "entries_end": entries_end,
            "entries_max_size": entries_max_size,
            "entries_with_filetime": entries_with_filetime,
            "entry_stream_bits": index.entry_stream_bits,
            "entry_stream_total_bits": index.entry_stream_total_bits,
            "flag": index.flag,
            "name_codes_distinct": name_codes_distinct,
            "name_codes_max": name_codes_max,
            "name_table_symbols": index.table.len(),
            "name_text_decoded": entry_count,
            "name_text_sjis_decodable": name_text_sjis_decodable,
            "name_text_unicode": name_text_unicode,
            "name_texts": name_texts,
            "status": "decoded",
        },
        "carve": {
            "ex_head_pairs": carve.ex_head_pairs,
            "ogg_bos": carve.ogg_bos,
            "ogg_eos": carve.ogg_eos,
            "ogg_pages": carve.ogg_pages,
            "qnt_headers": carve.qnt_headers,
            "qnt_top_dims": top_dims,
        },
        "format": "AliceSoft System4 AFA",
        "index_field": header.index_field,
        "version": header.version,
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "system4_afa_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.add_finding(Finding::new(
        "afa_archive",
        Confidence::Observed,
        json!({
            "export_digest": digest,
            "file_bytes": file_len,
            "format": "AliceSoft System4 AFA",
            "header_word_3": format!("{:#010x}", header.word_3),
            "index_distinct_bytes": index_distinct,
            "index_entropy_bits_per_byte": rounded(index_entropy),
            "index_entries": entry_count,
            "index_entries_bytes": entries_bytes,
            "index_entries_end": entries_end,
            "index_entries_max_size": entries_max_size,
            "index_entries_with_filetime": entries_with_filetime,
            "index_field": header.index_field,
            "index_name_codes_distinct": name_codes_distinct,
            "index_name_codes_max": name_codes_max,
            "index_name_table_symbols": index.table.len(),
            "index_name_text_decoded": entry_count,
            "index_name_text_sample": name_text_sample,
            "index_name_text_sjis_decodable": name_text_sjis_decodable,
            "index_name_text_unicode": name_text_unicode,
            "index_status": "decoded",
            "target_sha256": sha256,
            "version": header.version,
        }),
    ));
    evidence.add_finding(Finding::new(
        "carve",
        Confidence::Observed,
        json!({
            "ex_head_pairs": carve.ex_head_pairs,
            "ogg_bos": carve.ogg_bos,
            "ogg_bos_eos_match": carve.ogg_bos == carve.ogg_eos,
            "ogg_eos": carve.ogg_eos,
            "ogg_pages": carve.ogg_pages,
            "qnt_headers": carve.qnt_headers,
            "qnt_top_dims": top_dims,
        }),
    ));
    evidence.add_finding(Finding::new(
        "afa_index_names",
        Confidence::Observed,
        json!({
            "decoded": entry_count,
            "mapping": "name text byte = name-code table symbol XOR 0xa4; the byte string is CP932 (Shift_JIS) text, converted to Unicode by the estate CP932 converter (SYSTEM4-AFA-NAMETEXT)",
            "sjis_decodable": name_text_sjis_decodable,
            "unicode_text": name_text_unicode,
            "validation": "known-plaintext recovery, held-out exact over the four proving archives (SYSTEM4-AFA-NAME-SPIKE)",
        }),
    ));
    evidence.add_unknown(
        "afa entry extraction",
        "entry names are decoded under the validated mapping and emitted as Unicode text in the retained census document, but no entry extraction is offered by this rung",
    );
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

// ----------------------------------------------------------------
// EX

/// One EX chunk: its tag and payload size, the HEAD
/// declaration when it is one, and the DATA byte
/// profile plus decoded-table census when it is one.
struct ExChunk {
    tag: String,
    size: u32,
    head: Option<(String, u32, u32)>,
    data_profile: Option<(f64, usize, u64)>,
    data_census: Option<ExTableCensus>,
}

struct ExParsed {
    chunks: Vec<ExChunk>,
    trailing_bytes: usize,
}

/// Structural census of one decoded EX table: the
/// grammar walk's counts. No decoded content is ever
/// retained — names, strings, and values are consumed
/// by the walk and only their shapes are counted.
#[derive(Debug, Default)]
struct ExWalk {
    /// Values walked, by type code (index 1..=6):
    /// 1 int32, 2 float32, 3 string, 4 sub-table,
    /// 5 list, 6 named sub-table group.
    by_type: [u64; 7],
    /// Field definitions across all type-4 sub-tables.
    field_defs: u64,
    /// Field definitions carrying a default value.
    field_defaults: u64,
    /// Rows across all type-4 sub-tables.
    rows: u64,
    /// Cells across all type-4 rows.
    cells: u64,
    /// Elements across all type-5 lists.
    list_elements: u64,
    /// Type-6 group nodes walked.
    groups: u64,
    /// Named values: top-level entries plus group
    /// single-value nodes.
    named_values: u64,
    /// Deepest value nesting reached.
    max_depth: usize,
    /// Total values walked (the walk bound's counter).
    values: u64,
}

impl ExWalk {
    fn absorb(&mut self, other: &ExWalk) {
        for index in 0..self.by_type.len() {
            self.by_type[index] += other.by_type[index];
        }
        self.field_defs += other.field_defs;
        self.field_defaults += other.field_defaults;
        self.rows += other.rows;
        self.cells += other.cells;
        self.list_elements += other.list_elements;
        self.groups += other.groups;
        self.named_values += other.named_values;
        self.max_depth = self.max_depth.max(other.max_depth);
        self.values += other.values;
    }
}

/// One decoded DATA payload: its declared (and, by
/// the bounded inflate's construction, actual)
/// uncompressed size and the grammar walk's census.
#[derive(Debug)]
struct ExTableCensus {
    declared_bytes: u32,
    walk: ExWalk,
}

/// Walk the EX chunk series `[tag][u32 size][payload]`;
/// the walk must tile the file (a short tail is
/// reported, never silently absorbed).
fn parse_ex(bytes: &[u8]) -> Result<ExParsed> {
    if bytes.len() < 8 || &bytes[0..4] != b"HEAD" {
        return Err(FathomError::new(
            ErrorCode::UnsupportedTarget,
            "target does not open with an EX HEAD chunk",
        ));
    }
    let mut chunks = Vec::new();
    let mut current_head: Option<(String, u32, u32)> = None;
    let mut pos = 0usize;
    while pos + 8 <= bytes.len() {
        let tag = String::from_utf8_lossy(&bytes[pos..pos + 4]).into_owned();
        let size = u32_at(bytes, pos + 4)
            .ok_or_else(|| mismatch("ex chunk size is unreadable".into()))?
            as usize;
        let end = pos
            .checked_add(8)
            .and_then(|at| at.checked_add(size))
            .filter(|end| *end <= bytes.len())
            .ok_or_else(|| mismatch(format!("ex chunk {tag} overruns the file")))?;
        let payload = &bytes[pos + 8..end];
        let head_info = if tag == "HEAD" && payload.len() >= 12 {
            Some((
                String::from_utf8_lossy(&payload[0..4]).into_owned(),
                u32_at(payload, 4).unwrap_or(0),
                u32_at(payload, 8).unwrap_or(0),
            ))
        } else if tag == "HEAD" {
            return Err(mismatch("ex HEAD chunk payload is truncated".into()));
        } else {
            None
        };
        if head_info.is_some() {
            current_head = head_info.clone();
        }
        let data_profile = if tag == "DATA" {
            let (entropy, distinct) = byte_profile(payload);
            // Count printable runs of length >= 4
            // terminated by a NUL (random data produces
            // these incidentally; the count is a
            // distribution fact, not a string census).
            let mut strings = 0u64;
            let mut run = 0usize;
            for byte in payload {
                if (0x20..0x7f).contains(byte) {
                    run += 1;
                } else {
                    if *byte == 0 && run >= 4 {
                        strings += 1;
                    }
                    run = 0;
                }
            }
            Some((entropy, distinct, strings))
        } else {
            None
        };
        let data_census = if tag == "DATA" {
            let Some((family, version, fields)) = &current_head else {
                return Err(mismatch(
                    "ex DATA chunk precedes any HEAD declaration".into(),
                ));
            };
            if family != "EXTF" || *version != 1 {
                return Err(mismatch(format!(
                    "ex DATA chunk follows an unsupported HEAD declaration ({family} version {version})"
                )));
            }
            Some(ex_decode_payload(payload, *fields)?)
        } else {
            None
        };
        chunks.push(ExChunk {
            tag,
            size: size as u32,
            head: head_info,
            data_profile,
            data_census,
        });
        pos = end;
    }
    Ok(ExParsed {
        chunks,
        trailing_bytes: bytes.len() - pos,
    })
}

/// The EX DATA descramble's shift for one byte
/// (engine routine 0x47d100): the byte's popcount,
/// or its complement to 8 when the popcount is odd.
/// Popcount is invariant under rotation, so the same
/// shift is computable from the stored byte.
fn ex_shift(byte: u8) -> u32 {
    let popcount = byte.count_ones();
    if popcount.is_multiple_of(2) {
        popcount
    } else {
        8 - popcount
    }
}

/// Decode-direction byte table: stored bytes are
/// rol(plain, shift), so plain is ror(stored, shift).
fn ex_decode_table() -> [u8; 256] {
    let mut table = [0u8; 256];
    for (index, slot) in table.iter_mut().enumerate() {
        let byte = index as u8;
        *slot = byte.rotate_right(ex_shift(byte) & 7);
    }
    table
}

fn ex_apply_table(bytes: &[u8], table: &[u8; 256]) -> Vec<u8> {
    bytes.iter().map(|byte| table[*byte as usize]).collect()
}

/// Streaming-inflate a descrambled EX DATA body to
/// exactly `declared` bytes — the engine's bounded
/// inflate (0x72e4f0). The deflate stream is stored
/// unterminated (no final block, no checksum), so
/// success is reaching the declared size: a stream
/// that yields more is refused as oversized, one
/// that yields fewer as truncated.
fn ex_inflate_bounded(body: &[u8], declared: usize) -> Result<Vec<u8>> {
    if body.len() < 2
        || body[0] != 0x78
        || (u16::from(body[0]) * 256 + u16::from(body[1])) % 31 != 0
    {
        return Err(mismatch(
            "ex data body fails the zlib header check after descramble".into(),
        ));
    }
    if declared as u64 > SYSTEM4_EX_INFLATED_MAX {
        return Err(mismatch(format!(
            "ex declared uncompressed size {declared} exceeds the census bound"
        )));
    }
    use std::io::Read as _;
    let mut decoder = flate2::read::ZlibDecoder::new(body).take(declared as u64 + 1);
    let mut plain = Vec::with_capacity(declared.min(1 << 26));
    let mut chunk = [0u8; 1 << 16];
    loop {
        if plain.len() == declared {
            return Ok(plain);
        }
        match decoder.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                plain.extend_from_slice(&chunk[..read]);
                if plain.len() > declared {
                    return Err(mismatch(format!(
                        "ex data stream produces more than its declared {declared} bytes"
                    )));
                }
            }
            Err(error) => {
                if plain.len() == declared {
                    return Ok(plain);
                }
                return Err(mismatch(format!(
                    "ex data stream does not inflate to its declared size: {error}"
                )));
            }
        }
    }
    if plain.len() == declared {
        Ok(plain)
    } else {
        Err(mismatch(format!(
            "ex data stream ends at {} of its declared {declared} bytes",
            plain.len()
        )))
    }
}

/// Bounds-checked cursor over one inflated EX table.
struct ExCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl ExCursor<'_> {
    fn u32(&mut self) -> Result<u32> {
        let value = u32_at(self.bytes, self.pos).ok_or_else(|| {
            mismatch(format!(
                "ex table walk overruns the inflated table at {}",
                self.pos
            ))
        })?;
        self.pos += 4;
        Ok(value)
    }

    fn take(&mut self, count: usize) -> Result<()> {
        let end = self
            .pos
            .checked_add(count)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| {
                mismatch(format!(
                    "ex table walk overruns the inflated table at {}",
                    self.pos
                ))
            })?;
        self.pos = end;
        Ok(())
    }
}

/// Walk one value of the given type code (engine
/// dispatch 0x47d180): 1 int32, 2 float32, 3 string,
/// 4 sub-table, 5 list, 6 named sub-table group.
/// Any other code is refused by name.
fn ex_walk_value(cursor: &mut ExCursor, walk: &mut ExWalk, kind: u32, depth: usize) -> Result<()> {
    if !(1..=6).contains(&kind) {
        return Err(mismatch(format!(
            "ex value type {kind} at {} is not one of the six reader types",
            cursor.pos
        )));
    }
    if depth > SYSTEM4_EX_DEPTH_MAX {
        return Err(mismatch("ex grammar walk exceeds the nesting bound".into()));
    }
    walk.values += 1;
    if walk.values as usize > SYSTEM4_EX_VALUES_MAX {
        return Err(mismatch("ex grammar walk exceeds the value bound".into()));
    }
    walk.by_type[kind as usize] += 1;
    walk.max_depth = walk.max_depth.max(depth);
    match kind {
        1 | 2 => cursor.take(4)?,
        3 => {
            let len = cursor.u32()? as usize;
            cursor.take(len)?;
        }
        4 => {
            let field_count = cursor.u32()?;
            for _ in 0..field_count {
                walk.field_defs += 1;
                let field_type = cursor.u32()?;
                let name_len = cursor.u32()? as usize;
                cursor.take(name_len)?;
                let has_default = cursor.u32()?;
                cursor.u32()?; // flag word, carried uninterpreted
                if has_default == 1 {
                    walk.field_defaults += 1;
                    ex_walk_default(cursor, field_type)?;
                }
            }
            let rows = cursor.u32()?;
            let cols = cursor.u32()?;
            walk.rows += u64::from(rows);
            for _ in 0..u64::from(rows) * u64::from(cols) {
                walk.cells += 1;
                let cell_type = cursor.u32()?;
                ex_walk_value(cursor, walk, cell_type, depth + 1)?;
            }
        }
        5 => {
            let count = cursor.u32()?;
            for _ in 0..count {
                walk.list_elements += 1;
                let element_type = cursor.u32()?;
                let size_word = cursor.u32()?;
                let start = cursor.pos;
                ex_walk_value(cursor, walk, element_type, depth + 1)?;
                if cursor.pos - start != size_word as usize {
                    return Err(mismatch(format!(
                        "ex list element size word {size_word} disagrees with the walked value at {start}"
                    )));
                }
            }
        }
        6 => {
            let name_len = cursor.u32()? as usize;
            cursor.take(name_len)?;
            ex_walk_group(cursor, walk, depth + 1)?;
        }
        _ => unreachable!(),
    }
    Ok(())
}

/// Walk a field definition's default value (engine
/// reader family 0x47d220): only the int, float, and
/// string types carry defaults.
fn ex_walk_default(cursor: &mut ExCursor, kind: u32) -> Result<()> {
    match kind {
        1 | 2 => cursor.take(4)?,
        3 => {
            let len = cursor.u32()? as usize;
            cursor.take(len)?;
        }
        _ => {
            return Err(mismatch(format!(
                "ex field default of type {kind} has no default-value reader"
            )));
        }
    }
    Ok(())
}

/// Walk one type-6 group node (engine 0x47d950): a
/// leading word of 1 prefixes a single named value,
/// and a counted series of named child groups always
/// follows — the engine's single-value path falls
/// through into the child loop.
fn ex_walk_group(cursor: &mut ExCursor, walk: &mut ExWalk, depth: usize) -> Result<()> {
    if depth > SYSTEM4_EX_DEPTH_MAX {
        return Err(mismatch("ex grammar walk exceeds the nesting bound".into()));
    }
    walk.groups += 1;
    walk.max_depth = walk.max_depth.max(depth);
    let lead = cursor.u32()?;
    if lead == 1 {
        let kind = cursor.u32()?;
        let size_word = cursor.u32()?;
        let start = cursor.pos;
        let name_len = cursor.u32()? as usize;
        cursor.take(name_len)?;
        walk.named_values += 1;
        ex_walk_value(cursor, walk, kind, depth)?;
        if cursor.pos - start != size_word as usize {
            return Err(mismatch(format!(
                "ex group value size word {size_word} disagrees with the walked value at {start}"
            )));
        }
    }
    let children = cursor.u32()?;
    for _ in 0..children {
        let name_len = cursor.u32()? as usize;
        cursor.take(name_len)?;
        ex_walk_group(cursor, walk, depth + 1)?;
    }
    Ok(())
}

/// Walk one inflated EX table: `field_count` named
/// entries (engine DATA parser 0x47cc40), each
/// [type][size word][name length][name][value] whose
/// size word must equal the walked body size. The
/// walk must land exactly on the inflated size.
fn ex_walk_table(bytes: &[u8], field_count: u32) -> Result<ExWalk> {
    let mut cursor = ExCursor { bytes, pos: 0 };
    let mut walk = ExWalk::default();
    for _ in 0..field_count {
        let kind = cursor.u32()?;
        let size_word = cursor.u32()?;
        let start = cursor.pos;
        let name_len = cursor.u32()? as usize;
        cursor.take(name_len)?;
        walk.named_values += 1;
        ex_walk_value(&mut cursor, &mut walk, kind, 0)?;
        if cursor.pos - start != size_word as usize {
            return Err(mismatch(format!(
                "ex entry size word {size_word} disagrees with the walked entry at {start}"
            )));
        }
    }
    if cursor.pos != bytes.len() {
        return Err(mismatch(format!(
            "ex table walk ends {} bytes short of the inflated table",
            bytes.len() - cursor.pos
        )));
    }
    Ok(walk)
}

/// Decode one EX DATA payload: the cleartext u32
/// size header, the popcount-rotation descramble,
/// the bounded inflate, and the grammar walk under
/// the HEAD declaration's field count.
fn ex_decode_payload(payload: &[u8], field_count: u32) -> Result<ExTableCensus> {
    if payload.len() < 4 {
        return Err(mismatch(
            "ex data payload is shorter than its size header".into(),
        ));
    }
    let declared = u32_at(payload, 0).unwrap_or(0);
    let body = ex_apply_table(&payload[4..], &ex_decode_table());
    let plain = ex_inflate_bounded(&body, declared as usize)?;
    let walk = ex_walk_table(&plain, field_count)?;
    Ok(ExTableCensus {
        declared_bytes: declared,
        walk,
    })
}

/// The census JSON for one decoded table (or an
/// absorbed aggregate of several).
fn ex_census_json(declared_bytes: u64, walk: &ExWalk) -> Value {
    json!({
        "cells": walk.cells,
        "declared_uncompressed_bytes": declared_bytes,
        "field_defaults": walk.field_defaults,
        "field_definitions": walk.field_defs,
        "groups": walk.groups,
        "list_elements": walk.list_elements,
        "max_depth": walk.max_depth,
        "named_values": walk.named_values,
        "rows": walk.rows,
        "values_by_type": {
            "float": walk.by_type[2],
            "int": walk.by_type[1],
            "list": walk.by_type[5],
            "ref": walk.by_type[6],
            "string": walk.by_type[3],
            "table": walk.by_type[4],
        },
    })
}

/// Carve EX HEAD/DATA pairs out of an AFA container's
/// plain file data (the pairs lie contiguously; the
/// encrypted index is not consulted). A candidate is
/// structural only: a HEAD chunk whose payload opens
/// with the EXTF v1 declaration, immediately followed
/// by a DATA chunk whose declared size fits the file.
/// Returns (field count, DATA payload) pairs.
///
/// Retained as the test oracle for the streaming
/// carve (`carve_ex_pairs_streaming` is the production
/// path); the two must accept exactly the same pairs.
#[cfg(test)]
fn carve_ex_pairs(bytes: &[u8]) -> Vec<(u32, &[u8])> {
    let mut pairs = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= bytes.len() {
        let Some(found) = bytes[pos..].windows(4).position(|window| window == b"HEAD") else {
            break;
        };
        let at = pos + found;
        pos = at + 1;
        if at + 20 > bytes.len() {
            break;
        }
        let head_size = u32_at(bytes, at + 4).unwrap_or(0) as usize;
        if head_size < 12 || &bytes[at + 8..at + 12] != b"EXTF" {
            continue;
        }
        if u32_at(bytes, at + 12).unwrap_or(0) != 1 {
            continue;
        }
        let fields = u32_at(bytes, at + 16).unwrap_or(0);
        let data_at = at + 8 + head_size;
        if data_at + 8 > bytes.len() || &bytes[data_at..data_at + 4] != b"DATA" {
            continue;
        }
        let data_size = u32_at(bytes, data_at + 4).unwrap_or(0) as usize;
        let Some(end) = (data_at + 8)
            .checked_add(data_size)
            .filter(|end| *end <= bytes.len())
        else {
            continue;
        };
        pairs.push((fields, &bytes[data_at + 8..end]));
        pos = end;
    }
    pairs
}

/// Chunk size of the streaming EX carve's sequential
/// scan. The scan window never exceeds one chunk plus
/// the three carry bytes a HEAD magic can straddle.
const EX_CARVE_CHUNK_BYTES: usize = 1_048_576;

/// Sequential HEAD-magic scanner over a file: yields
/// candidate offsets in increasing order, reading the
/// file in bounded chunks with a three-byte carry so a
/// magic straddling a chunk boundary is still found.
/// The streaming twin of `carve_ex_pairs`' whole-buffer
/// search — same candidates, same order.
struct HeadScanner {
    chunk: usize,
    cursor: u64,
    eof: bool,
    file: File,
    window: Vec<u8>,
    window_start: u64,
}

impl HeadScanner {
    fn with_chunk(path: &Path, chunk: usize) -> Result<Self> {
        let file = File::open(path)
            .map_err(|error| mismatch(format!("cannot open ex container: {error}")))?;
        Ok(Self {
            chunk: chunk.max(4),
            cursor: 0,
            eof: false,
            file,
            window: Vec::new(),
            window_start: 0,
        })
    }

    /// The next HEAD candidate at or after the cursor,
    /// or None at end of file. The cursor advances one
    /// byte past a returned candidate, exactly as the
    /// whole-buffer carve advances past a candidate it
    /// has examined.
    fn next_candidate(&mut self) -> Result<Option<u64>> {
        loop {
            let from = (self.cursor - self.window_start) as usize;
            if self.window.len() - from >= 4 {
                match self.window[from..]
                    .windows(4)
                    .position(|window| window == b"HEAD")
                {
                    Some(found) => {
                        let at = self.cursor + found as u64;
                        self.cursor = at + 1;
                        return Ok(Some(at));
                    }
                    None => {
                        // Only the window's last three
                        // bytes can still open a HEAD.
                        self.cursor = self.window_start + self.window.len() as u64 - 3;
                    }
                }
            }
            if self.eof {
                return Ok(None);
            }
            self.refill()?;
        }
    }

    /// Resume scanning at `at`, discarding everything
    /// before it (a consumed pair's end).
    fn skip_to(&mut self, at: u64) {
        if at >= self.window_start && at <= self.window_start + self.window.len() as u64 {
            self.cursor = at;
        } else {
            self.window.clear();
            self.window_start = at;
            self.cursor = at;
            self.eof = false;
        }
    }

    fn refill(&mut self) -> Result<()> {
        let drop = (self.cursor - self.window_start) as usize;
        self.window.drain(..drop);
        self.window_start = self.cursor;
        let at = self.window_start + self.window.len() as u64;
        self.file
            .seek(SeekFrom::Start(at))
            .map_err(|error| mismatch(format!("cannot seek ex container: {error}")))?;
        let mut chunk = vec![0_u8; self.chunk];
        let read = self
            .file
            .read(&mut chunk)
            .map_err(|error| mismatch(format!("cannot read ex container: {error}")))?;
        if read == 0 {
            self.eof = true;
        } else {
            self.window.extend_from_slice(&chunk[..read]);
        }
        Ok(())
    }
}

/// Seek-read exactly `len` bytes at `at` from a
/// container's validation handle.
fn read_exact_at(file: &mut File, at: u64, len: usize) -> Result<Vec<u8>> {
    file.seek(SeekFrom::Start(at))
        .map_err(|error| mismatch(format!("cannot seek ex container: {error}")))?;
    let mut out = vec![0_u8; len];
    file.read_exact(&mut out)
        .map_err(|error| mismatch(format!("cannot read ex container: {error}")))?;
    Ok(out)
}

/// One carved pair as the streaming container path
/// found it: the HEAD declaration's field count and
/// the DATA payload's file extent. The payload bytes
/// are read only when the pair is decoded, and only
/// under `SYSTEM4_EX_PAYLOAD_BYTES_MAX`.
struct CarvedPair {
    data_at: u64,
    data_size: u64,
    fields: u32,
}

/// Stream-carve the EX HEAD/DATA pairs of an AFA
/// container: the structural twin of `carve_ex_pairs`
/// with identical acceptance — a HEAD chunk whose
/// payload opens with the EXTF v1 declaration,
/// immediately followed by a DATA chunk whose declared
/// size fits the file. Memory is bounded by the scan
/// chunk and one pair's validation reads, never by
/// the container's size.
fn carve_ex_pairs_streaming(path: &Path, file_len: u64, chunk: usize) -> Result<Vec<CarvedPair>> {
    let mut scanner = HeadScanner::with_chunk(path, chunk)?;
    let mut probe =
        File::open(path).map_err(|error| mismatch(format!("cannot open ex container: {error}")))?;
    let mut pairs = Vec::new();
    while let Some(at) = scanner.next_candidate()? {
        if at + 20 > file_len {
            break;
        }
        let head = read_exact_at(&mut probe, at, 20)?;
        let head_size = u64::from(u32_at(&head, 4).unwrap_or(0));
        if head_size < 12 || &head[8..12] != b"EXTF" {
            continue;
        }
        if u32_at(&head, 12).unwrap_or(0) != 1 {
            continue;
        }
        let fields = u32_at(&head, 16).unwrap_or(0);
        let data_at = at + 8 + head_size;
        if data_at + 8 > file_len {
            continue;
        }
        let data_head = read_exact_at(&mut probe, data_at, 8)?;
        if &data_head[..4] != b"DATA" {
            continue;
        }
        let data_size = u64::from(u32_at(&data_head, 4).unwrap_or(0));
        let Some(end) = (data_at + 8)
            .checked_add(data_size)
            .filter(|end| *end <= file_len)
        else {
            continue;
        };
        pairs.push(CarvedPair {
            data_at,
            data_size,
            fields,
        });
        scanner.skip_to(end);
    }
    Ok(pairs)
}

pub fn inspect_system4_ex(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    // The container leg is decided by the magic alone:
    // an AFA container's pairs are carved by streaming
    // under the archive bound, so its EX tables are
    // reachable at any container size (Voice.afa's
    // table sat behind the standalone whole-file bound
    // before this path existed). A standalone EX file
    // keeps the whole-file bound it always had.
    let is_container = {
        let mut probe = [0_u8; 4];
        match File::open(&path).and_then(|mut file| file.read(&mut probe)) {
            Ok(_) => &probe == b"AFAH",
            Err(_) => false,
        }
    };
    if is_container {
        let subject = subject_for_file_with_bound(&path, PAK_TARGET_BYTES_MAX)?;
        let sha256 = subject.sha256.clone();
        let file_len = subject.size_bytes;
        let mut evidence = Evidence::new("inspect_system4_ex", "system4");
        evidence.subject = Some(subject);
        return inspect_system4_ex_container(config, &mut evidence, &path, file_len, &sha256);
    }
    let subject = subject_for_file_with_bound(&path, SYSTEM4_EX_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let mut evidence = Evidence::new("inspect_system4_ex", "system4");
    evidence.subject = Some(subject);
    let bytes =
        std::fs::read(&path).map_err(|error| mismatch(format!("cannot read ex file: {error}")))?;
    let parsed = parse_ex(&bytes)?;
    let rows: Vec<Value> = parsed
        .chunks
        .iter()
        .map(|chunk| {
            let mut row = json!({"payload_bytes": chunk.size, "tag": chunk.tag});
            if let Some((family, version, fields)) = &chunk.head {
                row["family"] = json!(family);
                row["family_version"] = json!(version);
                row["field_definitions"] = json!(fields);
            }
            if let Some((entropy, distinct, strings)) = &chunk.data_profile {
                row["distinct_bytes"] = json!(distinct);
                row["entropy_bits_per_byte"] = json!(rounded(*entropy));
                row["printable_runs_ge4"] = json!(strings);
            }
            if let Some(census) = &chunk.data_census {
                row["decode"] = ex_census_json(u64::from(census.declared_bytes), &census.walk);
                row["status"] = json!("decoded");
            }
            row
        })
        .collect();
    let document = json!({
        "chunks": rows,
        "format": "AliceSoft System4 EX",
        "trailing_bytes": parsed.trailing_bytes,
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "system4_ex_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.add_finding(Finding::new(
        "ex_table",
        Confidence::Observed,
        json!({
            "chunks": parsed.chunks.len(),
            "export_digest": digest,
            "format": "AliceSoft System4 EX",
            "target_sha256": sha256,
            "trailing_bytes": parsed.trailing_bytes,
        }),
    ));
    evidence.add_finding(Finding::new(
        "chunks",
        Confidence::Observed,
        json!({"chunks": rows, "returned": rows.len(), "total": rows.len()}),
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

/// The AFA-container path of `inspect_system4_ex`:
/// the archive's EX HEAD/DATA pairs are carved from
/// its plain file data by the streaming carve and each
/// pair is decoded and walked exactly as a standalone
/// table. A pair that fails to decode is counted and
/// named, never silently absorbed; a pair whose
/// declared payload overruns
/// `SYSTEM4_EX_PAYLOAD_BYTES_MAX` is counted failed
/// with the bound named, its bytes never read. The
/// encrypted AFA index is not consulted and remains an
/// unknown of this census.
fn inspect_system4_ex_container(
    config: &Config,
    evidence: &mut Evidence,
    path: &Path,
    file_len: u64,
    sha256: &str,
) -> Result<Value> {
    let header_bytes = {
        let mut file = File::open(path)
            .map_err(|error| mismatch(format!("cannot open ex container: {error}")))?;
        let mut buf = vec![0_u8; 16];
        let read = file
            .read(&mut buf)
            .map_err(|error| mismatch(format!("cannot read ex container: {error}")))?;
        buf.truncate(read);
        buf
    };
    let header = parse_afa_header(&header_bytes)?;
    let pairs = carve_ex_pairs_streaming(path, file_len, EX_CARVE_CHUNK_BYTES)?;
    let mut probe =
        File::open(path).map_err(|error| mismatch(format!("cannot open ex container: {error}")))?;
    let mut aggregate = ExWalk::default();
    let mut declared_total = 0u64;
    let mut decoded = 0usize;
    let mut first_failure: Option<String> = None;
    for pair in &pairs {
        if pair.data_size > SYSTEM4_EX_PAYLOAD_BYTES_MAX as u64 {
            if first_failure.is_none() {
                first_failure = Some(format!(
                    "ex data payload declares {} bytes, over SYSTEM4_EX_PAYLOAD_BYTES_MAX ({SYSTEM4_EX_PAYLOAD_BYTES_MAX})",
                    pair.data_size
                ));
            }
            continue;
        }
        let payload = read_exact_at(&mut probe, pair.data_at + 8, pair.data_size as usize)?;
        match ex_decode_payload(&payload, pair.fields) {
            Ok(census) => {
                decoded += 1;
                declared_total += u64::from(census.declared_bytes);
                aggregate.absorb(&census.walk);
            }
            Err(error) => {
                if first_failure.is_none() {
                    first_failure = Some(error.message.clone());
                }
            }
        }
    }
    let failed = pairs.len() - decoded;
    let mut census = ex_census_json(declared_total, &aggregate);
    census["status"] = json!(if failed == 0 && decoded > 0 {
        "decoded"
    } else {
        "partial"
    });
    let document = json!({
        "census": census,
        "container": "afa_v3",
        "format": "AliceSoft System4 EX",
        "pairs": {"carved": pairs.len(), "decoded": decoded, "failed": failed},
    });
    let (digest, retention_note) =
        match proof::retain_export(config, sha256, "system4_ex_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    evidence.add_finding(Finding::new(
        "ex_tables",
        Confidence::Observed,
        json!({
            "container": "afa_v3",
            "container_version": header.version,
            "decoded": decoded,
            "export_digest": digest,
            "failed": failed,
            "format": "AliceSoft System4 EX",
            "pairs_carved": pairs.len(),
            "target_sha256": sha256,
        }),
    ));
    evidence.add_finding(Finding::new(
        "ex_table_census",
        Confidence::Observed,
        census,
    ));
    evidence.add_unknown(
        "afa index",
        "the AFA v3 index is encrypted and not decoded; EX tables are reached by \
         carving their HEAD/DATA pairs from the plain file data, so a table the \
         carve cannot see structurally is not censused here",
    );
    if let Some(failure) = first_failure {
        evidence.add_unknown(
            "ex table decode",
            format!("{failed} carved EX table(s) failed to decode; first failure: {failure}"),
        );
    }
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_section(out: &mut Vec<u8>, tag: &str, field: u32, payload: &[u8]) {
        out.extend_from_slice(tag.as_bytes());
        out.extend_from_slice(&field.to_le_bytes());
        out.extend_from_slice(payload);
    }

    /// A synthetic AIN stream in the real artefact's
    /// shape: VERS 14, a 4-byte CODE, FUNC and GLOB scan
    /// sections, an MSG1 section whose record walk must
    /// land on its declared count (with the artefact's
    /// 8 trailing bytes), an HLL0 scan section, and an
    /// ENUM name table tiling exactly to EOF.
    fn build_ain_fixture() -> Vec<u8> {
        let mut out = Vec::new();
        push_section(&mut out, "VERS", 14, &[]);
        push_section(&mut out, "CODE", 4, &[0xaa; 4]);
        push_section(&mut out, "FUNC", 2, &[0x11; 37]);
        push_section(&mut out, "GLOB", 3, &[0x22; 19]);
        let mut msg_payload = Vec::new();
        msg_payload.extend_from_slice(&0u32.to_le_bytes()); // header word
        msg_payload.extend_from_slice(&3u32.to_le_bytes());
        msg_payload.extend_from_slice(&[0x80, 0x81, 0x82]);
        msg_payload.extend_from_slice(&0u32.to_le_bytes());
        msg_payload.extend_from_slice(&2u32.to_le_bytes());
        msg_payload.extend_from_slice(&[0x90, 0x91]);
        msg_payload.extend_from_slice(&[0u8; 8]); // trailing
        push_section(&mut out, "MSG1", 3, &msg_payload);
        push_section(&mut out, "HLL0", 1, &[0x33; 11]);
        let mut enum_payload = Vec::new();
        enum_payload.extend_from_slice(b"Alpha\0Beta\0");
        push_section(&mut out, "ENUM", 2, &enum_payload);
        out
    }

    fn build_afa_fixture() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"AFAH");
        out.extend_from_slice(&8u32.to_le_bytes());
        out.extend_from_slice(&3u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&[0xff; 8]); // index region
        // Planted QNT control: 123x45 @ 24bpp.
        let mut qnt = Vec::new();
        qnt.extend_from_slice(b"QNT\0");
        qnt.extend_from_slice(&2u32.to_le_bytes());
        qnt.extend_from_slice(&[0u8; 12]);
        qnt.extend_from_slice(&123u32.to_le_bytes());
        qnt.extend_from_slice(&45u32.to_le_bytes());
        qnt.extend_from_slice(&24u32.to_le_bytes());
        out.extend_from_slice(&qnt);
        // Two Ogg pages: BOS then EOS (the closing
        // control pair).
        out.extend_from_slice(b"OggS");
        out.extend_from_slice(&[0, 0x02]);
        out.extend_from_slice(b"OggS");
        out.extend_from_slice(&[0, 0x04]);
        // One EX HEAD/EXTF pair.
        out.extend_from_slice(b"HEAD");
        out.extend_from_slice(&12u32.to_le_bytes());
        out.extend_from_slice(b"EXTF");
        out
    }

    // -- EX fixture builders ------------------------------------

    /// Encode-direction byte table for fixtures:
    /// stored = rol(plain, shift), the production
    /// descramble's inverse.
    fn fixture_ex_encode_table() -> [u8; 256] {
        let mut table = [0u8; 256];
        for (index, slot) in table.iter_mut().enumerate() {
            let byte = index as u8;
            *slot = byte.rotate_left(ex_shift(byte) & 7);
        }
        table
    }

    /// A genuinely unterminated zlib stream — header
    /// plus one non-final stored deflate block, no
    /// final block and no checksum — the engine's
    /// storage form for EX DATA bodies.
    fn fixture_unterminated_zlib(data: &[u8]) -> Vec<u8> {
        assert!(data.len() <= u16::MAX as usize);
        let mut out = vec![0x78, 0x9c, 0x00];
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
        out.extend_from_slice(&(!(data.len() as u16)).to_le_bytes());
        out.extend_from_slice(data);
        out
    }

    fn push_u32(out: &mut Vec<u8>, value: u32) {
        out.extend_from_slice(&value.to_le_bytes());
    }

    /// One named entry: [type][size word][name
    /// length][name][value], the size word covering
    /// the [length][name][value] body.
    fn push_ex_entry(out: &mut Vec<u8>, kind: u32, name: &[u8], value: &[u8]) {
        push_u32(out, kind);
        push_u32(out, (4 + name.len() + value.len()) as u32);
        push_u32(out, name.len() as u32);
        out.extend_from_slice(name);
        out.extend_from_slice(value);
    }

    fn ex_string_value(text: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        push_u32(&mut out, text.len() as u32);
        out.extend_from_slice(text);
        out
    }

    /// The six-type grammar fixture table: one entry
    /// per type — a type-4 sub-table (three field
    /// definitions, two of them defaulted; a 2x2 row
    /// of int / float / string / list cells), a
    /// two-element list, and a type-6 group holding
    /// one named string value and one child group.
    fn build_ex_table_fixture() -> Vec<u8> {
        let mut table = Vec::new();
        // Type 1: int.
        push_ex_entry(&mut table, 1, b"a", &7u32.to_le_bytes());
        // Type 2: float.
        push_ex_entry(&mut table, 2, b"b", &1.5f32.to_bits().to_le_bytes());
        // Type 3: string.
        push_ex_entry(&mut table, 3, b"c", &ex_string_value(b"xyz"));
        // Type 4: sub-table.
        let mut sub = Vec::new();
        push_u32(&mut sub, 3); // field definitions
        // def 1: int field "f1", defaulted to 9.
        push_u32(&mut sub, 1);
        push_u32(&mut sub, 2);
        sub.extend_from_slice(b"f1");
        push_u32(&mut sub, 1); // has default
        push_u32(&mut sub, 0); // flag
        sub.extend_from_slice(&9u32.to_le_bytes());
        // def 2: string field "f2", no default.
        push_u32(&mut sub, 3);
        push_u32(&mut sub, 2);
        sub.extend_from_slice(b"f2");
        push_u32(&mut sub, 0);
        push_u32(&mut sub, 1);
        // def 3: string field "f3", defaulted to "dflt".
        push_u32(&mut sub, 3);
        push_u32(&mut sub, 2);
        sub.extend_from_slice(b"f3");
        push_u32(&mut sub, 1); // has default
        push_u32(&mut sub, 0); // flag
        sub.extend_from_slice(&ex_string_value(b"dflt"));
        push_u32(&mut sub, 2); // rows
        push_u32(&mut sub, 2); // cols
        // cells: int, float, string, list-of-one-int.
        push_u32(&mut sub, 1);
        sub.extend_from_slice(&3u32.to_le_bytes());
        push_u32(&mut sub, 2);
        sub.extend_from_slice(&2.5f32.to_bits().to_le_bytes());
        push_u32(&mut sub, 3);
        sub.extend_from_slice(&ex_string_value(b"hi"));
        push_u32(&mut sub, 5);
        push_u32(&mut sub, 1); // list count
        push_u32(&mut sub, 1); // element type int
        push_u32(&mut sub, 4); // element size word
        sub.extend_from_slice(&11u32.to_le_bytes());
        push_ex_entry(&mut table, 4, b"d", &sub);
        // Type 5: list of float + string.
        let mut list = Vec::new();
        push_u32(&mut list, 2);
        push_u32(&mut list, 2);
        push_u32(&mut list, 4);
        list.extend_from_slice(&0.5f32.to_bits().to_le_bytes());
        push_u32(&mut list, 3);
        let string = ex_string_value(b"z");
        push_u32(&mut list, string.len() as u32);
        list.extend_from_slice(&string);
        push_ex_entry(&mut table, 5, b"e", &list);
        // Type 6: named sub-table group.
        let mut group = Vec::new();
        push_u32(&mut group, 3); // reference name length
        group.extend_from_slice(b"tbl");
        push_u32(&mut group, 1); // lead: one named value
        push_u32(&mut group, 3); // value type string
        let named = ex_string_value(b"hi");
        push_u32(&mut group, (4 + 2 + named.len()) as u32); // size word
        push_u32(&mut group, 2);
        group.extend_from_slice(b"nv");
        group.extend_from_slice(&named);
        push_u32(&mut group, 1); // one child group
        push_u32(&mut group, 3);
        group.extend_from_slice(b"kid");
        push_u32(&mut group, 0); // child lead: no value
        push_u32(&mut group, 0); // child has no children
        push_ex_entry(&mut table, 6, b"f", &group);
        table
    }

    /// Wrap table bytes as a DATA payload: cleartext
    /// size header plus the rotated unterminated
    /// zlib stream.
    fn build_ex_payload(table: &[u8]) -> Vec<u8> {
        build_ex_payload_with(table, &fixture_ex_encode_table(), table.len() as u32)
    }

    fn build_ex_payload_with(table: &[u8], encode: &[u8; 256], declared: u32) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&declared.to_le_bytes());
        let body = fixture_unterminated_zlib(table);
        payload.extend_from_slice(&ex_apply_table(&body, encode));
        payload
    }

    fn build_ex_fixture() -> Vec<u8> {
        let table = build_ex_table_fixture();
        let payload = build_ex_payload(&table);
        let mut out = Vec::new();
        out.extend_from_slice(b"HEAD");
        out.extend_from_slice(&12u32.to_le_bytes());
        out.extend_from_slice(b"EXTF");
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&6u32.to_le_bytes());
        out.extend_from_slice(b"DATA");
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&payload);
        out
    }

    // -- validation ------------------------------------------------

    #[test]
    fn validation_ain_chain_tiles_and_msg_walk_lands() {
        let parsed = parse_ain(&build_ain_fixture()).expect("parse");
        assert_eq!(parsed.version, 14);
        let tags: Vec<&str> = parsed.sections.iter().map(|s| s.tag.as_str()).collect();
        assert_eq!(
            tags,
            ["VERS", "CODE", "FUNC", "GLOB", "MSG1", "HLL0", "ENUM"]
        );
        let (records, string_bytes, trailing) = parsed.msg_walk.expect("msg walk");
        assert_eq!(records, 3);
        assert_eq!(string_bytes, 5);
        assert_eq!(trailing, 8);
    }

    #[test]
    fn validation_ain_inflate_round_trip() {
        let stream = build_ain_fixture();
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        use std::io::Write as _;
        encoder.write_all(&stream).expect("compress");
        let packed = encoder.finish().expect("finish");
        let mut file = Vec::new();
        file.extend_from_slice(b"AI2\0");
        file.extend_from_slice(&[0u8; 12]);
        file.extend_from_slice(&packed);
        let inflated = inflate_ain(&file).expect("inflate");
        assert_eq!(inflated, stream);
    }

    #[test]
    fn validation_afa_carve_counts_planted_controls() {
        let carve = carve_bytes(&build_afa_fixture());
        assert_eq!(carve.qnt_headers, 1);
        // Positive control: the planted dimensions are
        // the ones the census reports.
        assert_eq!(carve.qnt_dims.get(&(123, 45, 24)), Some(&1));
        assert_eq!(carve.ogg_pages, 2);
        assert_eq!(carve.ogg_bos, 1);
        assert_eq!(carve.ogg_eos, 1);
        assert_eq!(carve.ex_head_pairs, 1);
    }

    #[test]
    fn validation_afa_header_v3() {
        let header = parse_afa_header(&build_afa_fixture()).expect("header");
        assert_eq!(header.version, 3);
        assert_eq!(header.index_field, 8);
    }

    #[test]
    fn validation_ex_chunk_walk_tiles() {
        let parsed = parse_ex(&build_ex_fixture()).expect("parse");
        assert_eq!(parsed.chunks.len(), 2);
        assert_eq!(parsed.trailing_bytes, 0);
        let (family, version, fields) = parsed.chunks[0].head.clone().expect("head info");
        assert_eq!(family, "EXTF");
        assert_eq!(version, 1);
        assert_eq!(fields, 6);
        let census = parsed.chunks[1].data_census.as_ref().expect("data census");
        assert_eq!(
            census.declared_bytes as usize,
            build_ex_table_fixture().len()
        );
        assert_eq!(census.walk.named_values, 7);
    }

    #[test]
    fn validation_ex_decode_walks_six_type_grammar() {
        let table = build_ex_table_fixture();
        let census = ex_decode_payload(&build_ex_payload(&table), 6).expect("decode");
        assert_eq!(census.declared_bytes as usize, table.len());
        let walk = &census.walk;
        assert_eq!(walk.by_type[1], 3);
        assert_eq!(walk.by_type[2], 3);
        assert_eq!(walk.by_type[3], 4);
        assert_eq!(walk.by_type[4], 1);
        assert_eq!(walk.by_type[5], 2);
        assert_eq!(walk.by_type[6], 1);
        assert_eq!(walk.field_defs, 3);
        assert_eq!(walk.field_defaults, 2);
        assert_eq!(walk.rows, 2);
        assert_eq!(walk.cells, 4);
        assert_eq!(walk.list_elements, 3);
        assert_eq!(walk.groups, 2);
        assert_eq!(walk.named_values, 7);
        assert_eq!(walk.max_depth, 2);
    }

    #[test]
    fn validation_ex_bounded_inflate_recovers_unterminated_stream() {
        let data: Vec<u8> = (0..5000u32).map(|index| (index % 251) as u8).collect();
        let body = fixture_unterminated_zlib(&data);
        let plain = ex_inflate_bounded(&body, data.len()).expect("inflate");
        assert_eq!(plain, data);
    }

    #[test]
    fn validation_ex_empty_table_decodes() {
        let census = ex_decode_payload(&build_ex_payload(&[]), 0).expect("decode");
        assert_eq!(census.declared_bytes, 0);
        assert_eq!(census.walk.named_values, 0);
        assert_eq!(census.walk.values, 0);
    }

    #[test]
    fn validation_ex_carve_finds_pairs_in_afa_container() {
        let table = build_ex_table_fixture();
        let payload = build_ex_payload(&table);
        let mut container = Vec::new();
        container.extend_from_slice(b"AFAH");
        container.extend_from_slice(&16u32.to_le_bytes());
        container.extend_from_slice(&3u32.to_le_bytes());
        container.extend_from_slice(&0u32.to_le_bytes());
        container.extend_from_slice(&[0xa5; 16]); // index region filler
        container.extend_from_slice(b"HEAD");
        container.extend_from_slice(&12u32.to_le_bytes());
        container.extend_from_slice(b"EXTF");
        container.extend_from_slice(&1u32.to_le_bytes());
        container.extend_from_slice(&6u32.to_le_bytes());
        container.extend_from_slice(b"DATA");
        container.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        container.extend_from_slice(&payload);
        container.extend_from_slice(&[0x77; 9]); // trailing file data
        let pairs = carve_ex_pairs(&container);
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].0, 6);
        let census = ex_decode_payload(pairs[0].1, pairs[0].0).expect("decode carved pair");
        assert_eq!(census.walk.named_values, 7);
    }

    /// Build the AFA container fixture the carve tests
    /// share: one EX HEAD/DATA pair behind an index
    /// region, with `declared_size` standing in for the
    /// payload's real length when it overstates it.
    fn build_ex_container(payload: &[u8], declared_size: u32, trailing: &[u8]) -> Vec<u8> {
        let mut container = Vec::new();
        container.extend_from_slice(b"AFAH");
        container.extend_from_slice(&16u32.to_le_bytes());
        container.extend_from_slice(&3u32.to_le_bytes());
        container.extend_from_slice(&0u32.to_le_bytes());
        container.extend_from_slice(&[0xa5; 16]); // index region filler
        container.extend_from_slice(b"HEAD");
        container.extend_from_slice(&12u32.to_le_bytes());
        container.extend_from_slice(b"EXTF");
        container.extend_from_slice(&1u32.to_le_bytes());
        container.extend_from_slice(&6u32.to_le_bytes());
        container.extend_from_slice(b"DATA");
        container.extend_from_slice(&declared_size.to_le_bytes());
        container.extend_from_slice(payload);
        container.extend_from_slice(trailing);
        container
    }

    fn write_temp_container(test_name: &str, bytes: &[u8]) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "fathom-ex-stream-{test_name}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("container.afa");
        std::fs::write(&path, bytes).unwrap();
        (dir, path)
    }

    #[test]
    fn validation_ex_streaming_carve_matches_whole_buffer() {
        // The streaming carve must accept exactly the
        // pairs the whole-buffer carve accepts, HEAD
        // magics straddling scan-chunk boundaries
        // included (the scan chunk here is seven bytes).
        let payload = build_ex_payload(&build_ex_table_fixture());
        let container = build_ex_container(&payload, payload.len() as u32, &[0x77; 9]);
        let expected = carve_ex_pairs(&container);
        assert_eq!(expected.len(), 1);
        let (dir, path) = write_temp_container("match", &container);
        let carved = carve_ex_pairs_streaming(&path, container.len() as u64, 7).unwrap();
        assert_eq!(carved.len(), expected.len());
        assert_eq!(carved[0].fields, expected[0].0);
        let start = (carved[0].data_at + 8) as usize;
        let end = start + carved[0].data_size as usize;
        assert_eq!(&container[start..end], expected[0].1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn adversarial_ex_streaming_carve_overrun_payload_not_carved() {
        // A DATA chunk whose declared size runs past the
        // container's end is not carved — the same
        // fail-closed acceptance as the whole-buffer
        // carve.
        let payload = build_ex_payload(&build_ex_table_fixture());
        let container = build_ex_container(&payload, (payload.len() + 4096) as u32, &[]);
        assert!(carve_ex_pairs(&container).is_empty());
        let (dir, path) = write_temp_container("overrun", &container);
        let carved = carve_ex_pairs_streaming(&path, container.len() as u64, 7).unwrap();
        assert!(carved.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validation_afa_streaming_carve_matches_whole_buffer() {
        // The handler feeds the scanner in chunks; the
        // chunked path must count exactly what the
        // whole-buffer path counts, signatures straddling
        // chunk boundaries included.
        let fixture = build_afa_fixture();
        let whole = carve_bytes(&fixture);
        let mut scanner = CarveScanner::new();
        for chunk in fixture.chunks(7) {
            scanner.push(chunk, false);
        }
        scanner.push(&[], true);
        let streamed = scanner.carve;
        assert_eq!(streamed.qnt_headers, whole.qnt_headers);
        assert_eq!(streamed.ogg_pages, whole.ogg_pages);
        assert_eq!(streamed.ogg_bos, whole.ogg_bos);
        assert_eq!(streamed.ogg_eos, whole.ogg_eos);
        assert_eq!(streamed.ex_head_pairs, whole.ex_head_pairs);
        assert_eq!(streamed.qnt_dims, whole.qnt_dims);
    }

    // -- adversarial -----------------------------------------------

    #[test]
    fn adversarial_ain_bad_magic_is_refused() {
        let mut file = Vec::new();
        file.extend_from_slice(b"AI9\0");
        file.extend_from_slice(&[0u8; 12]);
        file.extend_from_slice(&[0u8; 8]);
        assert!(inflate_ain(&file).is_err());
    }

    #[test]
    fn adversarial_ain_corrupt_zlib_is_refused() {
        let mut file = Vec::new();
        file.extend_from_slice(b"AI2\0");
        file.extend_from_slice(&[0u8; 12]);
        file.extend_from_slice(&[0x78, 0x9c, 0xff, 0xff, 0xff, 0xff]);
        assert!(inflate_ain(&file).is_err());
    }

    #[test]
    fn adversarial_ain_lying_msg_count_is_refused() {
        let mut fixture = build_ain_fixture();
        // MSG1 header field: find the tag and inflate the
        // declared count beyond the records present.
        let at = fixture
            .windows(4)
            .position(|window| window == b"MSG1")
            .expect("tag");
        fixture[at + 4..at + 8].copy_from_slice(&99u32.to_le_bytes());
        assert!(parse_ain(&fixture).is_err());
    }

    #[test]
    fn adversarial_ain_truncated_enum_is_refused() {
        let mut fixture = build_ain_fixture();
        fixture.truncate(fixture.len() - 1);
        assert!(parse_ain(&fixture).is_err());
    }

    #[test]
    fn adversarial_afa_wrong_version_is_refused() {
        let mut fixture = build_afa_fixture();
        fixture[8..12].copy_from_slice(&2u32.to_le_bytes());
        assert!(parse_afa_header(&fixture).is_err());
    }

    #[test]
    fn adversarial_afa_truncated_qnt_is_not_counted() {
        let mut fixture = build_afa_fixture();
        // Keep the QNT magic but cut the header short of
        // the 32 bytes its fields need.
        let at = fixture
            .windows(4)
            .position(|window| window == b"QNT\0")
            .expect("qnt");
        fixture.truncate(at + 10);
        let carve = carve_bytes(&fixture);
        assert_eq!(carve.qnt_headers, 0);
    }

    #[test]
    fn adversarial_ex_chunk_overrun_is_refused() {
        let mut fixture = build_ex_fixture();
        let at = fixture
            .windows(4)
            .position(|window| window == b"DATA")
            .expect("data");
        fixture[at + 4..at + 8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_ex(&fixture).is_err());
    }

    // -- MSG decode ------------------------------------------------

    /// Synthetic ramp origin for the MSG fixtures: a
    /// test-local constant, not key material.
    const MSG_TEST_ORIGIN: u8 = 0x5a;

    fn ramp_encrypt(plain: &[u8], origin: u8) -> Vec<u8> {
        plain
            .iter()
            .enumerate()
            .map(|(index, byte)| byte.wrapping_add(origin.wrapping_add(index as u8)))
            .collect()
    }

    /// An AIN fixture in the real artefact's shape whose
    /// MSG section carries the given (already ramped)
    /// records, with the artefact's 8 trailing bytes.
    fn build_ain_fixture_with_msg(cipher_records: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        push_section(&mut out, "VERS", 14, &[]);
        push_section(&mut out, "CODE", 4, &[0xaa; 4]);
        push_section(&mut out, "FUNC", 2, &[0x11; 37]);
        push_section(&mut out, "GLOB", 3, &[0x22; 19]);
        let mut msg_payload = Vec::new();
        msg_payload.extend_from_slice(&0u32.to_le_bytes()); // header word
        for record in cipher_records {
            msg_payload.extend_from_slice(&(record.len() as u32).to_le_bytes());
            msg_payload.extend_from_slice(record);
        }
        msg_payload.extend_from_slice(&[0u8; 8]); // trailing
        push_section(&mut out, "MSG1", cipher_records.len() as u32, &msg_payload);
        push_section(&mut out, "HLL0", 1, &[0x33; 11]);
        let mut enum_payload = Vec::new();
        enum_payload.extend_from_slice(b"Alpha\0Beta\0");
        push_section(&mut out, "ENUM", 2, &enum_payload);
        out
    }

    /// Plaintexts for the decode gates: four copies of an
    /// English paragraph (long enough for the likelihood
    /// model to be decisive), one SJIS string, and one
    /// empty record.
    fn msg_plaintexts() -> Vec<Vec<u8>> {
        let paragraph = b"The quick brown fox jumps over the lazy dog. \
            Pack my box with five dozen liquor jugs, and then \
            how vexingly quick daft zebras jump! The five boxing \
            wizards jump quickly whenever the bright summer sun \
            rises over the quiet harbor town, and every sailor \
            tells the same story about the storm that came in \
            from the sea long before any of us were born."
            .to_vec();
        vec![
            paragraph.clone(),
            paragraph.clone(),
            paragraph.clone(),
            paragraph,
            vec![0x82, 0xa0, 0x82, 0xa2, 0x82, 0xa4], // SJIS three-kana string
            Vec::new(),
        ]
    }

    /// The MSG decode fixture: the inflated stream and
    /// its parse, built once so the spans index the very
    /// bytes the stats pass reads.
    fn msg_fixture() -> (Vec<u8>, AinParsed) {
        let cipher: Vec<Vec<u8>> = msg_plaintexts()
            .iter()
            .map(|plain| ramp_encrypt(plain, MSG_TEST_ORIGIN))
            .collect();
        let raw = build_ain_fixture_with_msg(&cipher);
        let parsed = parse_ain(&raw).expect("parse");
        (raw, parsed)
    }

    #[test]
    fn validation_msg_spans_match_the_walk() {
        let parsed = parse_ain(&build_ain_fixture()).expect("parse");
        let (_, string_bytes, _) = parsed.msg_walk.expect("msg walk");
        let spans = parsed.msg_spans.expect("spans");
        assert_eq!(spans.len(), 3);
        let spanned: usize = spans.iter().map(|(_, length)| length).sum();
        assert_eq!(spanned as u64, string_bytes);
    }

    #[test]
    fn validation_msg_decode_reproduces_the_planted_profile() {
        let (raw, parsed) = msg_fixture();
        let spans = parsed.msg_spans.expect("spans");
        let stats = msg_decode_stats(&raw, &spans, MSG_TEST_ORIGIN);
        assert_eq!(stats.records, 6);
        let planted_bytes: usize = msg_plaintexts().iter().map(Vec::len).sum();
        assert_eq!(stats.string_bytes, planted_bytes as u64);
        assert_eq!(stats.ascii_strings, 5);
        assert_eq!(stats.sjis_strings, 1);
        assert_eq!(stats.unexplained_strings, 0);
        assert_eq!(stats.control_strings, 0);
        assert!(stats.printable_fraction > 0.95 && stats.printable_fraction < 1.0);
        assert!(stats.space_fraction > 0.10);
        assert!(stats.validated());
    }

    #[test]
    fn validation_msg_key_file_parses_a_single_integer() {
        let dir = std::env::temp_dir();
        let plain = dir.join("fathom-system4-msg-key-plain.txt");
        std::fs::write(&plain, " 1234\n").expect("write");
        assert_eq!(read_msg_key(&plain).expect("key"), 210); // 1234 mod 256
        let negative = dir.join("fathom-system4-msg-key-negative.txt");
        std::fs::write(&negative, "-5").expect("write");
        assert_eq!(read_msg_key(&negative).expect("key"), 251);
        std::fs::remove_file(&plain).ok();
        std::fs::remove_file(&negative).ok();
    }

    #[test]
    fn validation_sjis_walk_accepts_paired_forms() {
        assert!(sjis_decodable(&[]));
        assert!(sjis_decodable(b"plain ascii"));
        assert!(sjis_decodable(&[0xa1])); // halfwidth katakana
        assert!(sjis_decodable(&[0x82, 0xa0])); // paired lead/trail
        assert!(sjis_decodable(&[0xe0, 0x40])); // trail low bound
    }

    #[test]
    fn adversarial_msg_wrong_key_fails_the_likelihood_validation() {
        // The spike's lesson, planted: a constant-origin
        // error leaves the decode deceptively printable
        // while the likelihood collapses. The validation
        // must fail on likelihood, by name.
        let (raw, parsed) = msg_fixture();
        let spans = parsed.msg_spans.expect("spans");
        let wrong = MSG_TEST_ORIGIN.wrapping_add(37);
        let stats = msg_decode_stats(&raw, &spans, wrong);
        assert!(
            stats.printable_fraction > 0.6,
            "control premise: wrong key still looks printable ({})",
            stats.printable_fraction
        );
        assert!(
            stats.mean_log_likelihood < -2.5,
            "wrong key likelihood {} must collapse below -2.5",
            stats.mean_log_likelihood
        );
        assert!(!stats.validated());
    }

    #[test]
    fn adversarial_msg_key_file_garbage_is_refused() {
        let dir = std::env::temp_dir();
        let garbage = dir.join("fathom-system4-msg-key-garbage.txt");
        std::fs::write(&garbage, "not an integer").expect("write");
        assert!(read_msg_key(&garbage).is_err());
        std::fs::remove_file(&garbage).ok();
        let missing = dir.join("fathom-system4-msg-key-absent.txt");
        assert!(read_msg_key(&missing).is_err());
    }

    #[test]
    fn adversarial_sjis_walk_rejects_broken_forms() {
        assert!(!sjis_decodable(&[0x82])); // lone lead byte
        assert!(!sjis_decodable(&[0x82, 0x20])); // trail below range
        assert!(!sjis_decodable(&[0x82, 0xfd])); // trail above range
        assert!(!sjis_decodable(&[0x80])); // unmapped single
        assert!(!sjis_decodable(&[0xff])); // unmapped single
    }

    #[test]
    fn adversarial_ex_wrong_direction_rotation_is_refused() {
        // Planted control (the EX spike's shape): the
        // payload encoded by rotating the wrong way.
        // The header check cannot discriminate this on
        // its own — the first stored bytes have
        // popcount 4, where the directions agree — so
        // the refusal must come from the full
        // inflate-to-declared-size gate.
        let mut wrong = [0u8; 256];
        for (index, slot) in wrong.iter_mut().enumerate() {
            let byte = index as u8;
            *slot = byte.rotate_right(ex_shift(byte) & 7);
        }
        let table = build_ex_table_fixture();
        let payload = build_ex_payload_with(&table, &wrong, table.len() as u32);
        assert!(ex_decode_payload(&payload, 6).is_err());
    }

    #[test]
    fn adversarial_ex_inverted_parity_rotation_is_refused() {
        // Planted control: the payload encoded with
        // the parity rule inverted (odd popcount keeps
        // the popcount, even takes the complement).
        let mut inverted = [0u8; 256];
        for (index, slot) in inverted.iter_mut().enumerate() {
            let byte = index as u8;
            let popcount = byte.count_ones();
            let shift = if popcount.is_multiple_of(2) {
                8 - popcount
            } else {
                popcount
            };
            *slot = byte.rotate_left(shift & 7);
        }
        let table = build_ex_table_fixture();
        let payload = build_ex_payload_with(&table, &inverted, table.len() as u32);
        assert!(ex_decode_payload(&payload, 6).is_err());
    }

    #[test]
    fn adversarial_ex_unrotated_body_is_refused() {
        // Planted control: the plain zlib stream
        // stored with no rotation at all — after the
        // descramble, the zlib header check fails.
        let table = build_ex_table_fixture();
        let mut payload = Vec::new();
        payload.extend_from_slice(&(table.len() as u32).to_le_bytes());
        payload.extend_from_slice(&fixture_unterminated_zlib(&table));
        let error = ex_decode_payload(&payload, 6).expect_err("must refuse");
        assert!(
            error.message.contains("zlib header check"),
            "{}",
            error.message
        );
    }

    #[test]
    fn adversarial_ex_declared_size_too_large_is_refused() {
        // The declared size overstates the stream:
        // the bounded inflate ends short and the
        // payload is refused as truncated.
        let table = build_ex_table_fixture();
        let payload =
            build_ex_payload_with(&table, &fixture_ex_encode_table(), table.len() as u32 + 16);
        let error = ex_decode_payload(&payload, 6).expect_err("must refuse");
        assert!(error.message.contains("declared"), "{}", error.message);
    }

    #[test]
    fn adversarial_ex_declared_size_too_small_is_refused() {
        // The declared size understates the stream:
        // the bounded inflate produces more than the
        // declared size and the payload is refused.
        let table = build_ex_table_fixture();
        let payload =
            build_ex_payload_with(&table, &fixture_ex_encode_table(), table.len() as u32 - 4);
        assert!(ex_decode_payload(&payload, 6).is_err());
    }

    #[test]
    fn adversarial_ex_unknown_value_type_is_refused() {
        let mut table = Vec::new();
        push_ex_entry(&mut table, 9, b"a", &7u32.to_le_bytes());
        let payload = build_ex_payload(&table);
        let error = ex_decode_payload(&payload, 1).expect_err("must refuse");
        assert!(error.message.contains("type 9"), "{}", error.message);
    }

    #[test]
    fn adversarial_ex_lying_entry_size_word_is_refused() {
        let mut table = Vec::new();
        // The entry's size word overstates its body
        // by 4; the walk must catch the disagreement.
        push_u32(&mut table, 1);
        push_u32(&mut table, 4 + 1 + 4 + 4);
        push_u32(&mut table, 1);
        table.extend_from_slice(b"a");
        table.extend_from_slice(&7u32.to_le_bytes());
        let payload = build_ex_payload(&table);
        let error = ex_decode_payload(&payload, 1).expect_err("must refuse");
        assert!(error.message.contains("size word"), "{}", error.message);
    }

    #[test]
    fn adversarial_ex_lying_list_size_word_is_refused() {
        let mut table = Vec::new();
        let mut list = Vec::new();
        push_u32(&mut list, 1); // one element
        push_u32(&mut list, 1); // element type int
        push_u32(&mut list, 8); // size word lies: the value is 4 bytes
        list.extend_from_slice(&7u32.to_le_bytes());
        push_ex_entry(&mut table, 5, b"e", &list);
        let payload = build_ex_payload(&table);
        let error = ex_decode_payload(&payload, 1).expect_err("must refuse");
        assert!(error.message.contains("size word"), "{}", error.message);
    }
}

// ----------------------------------------------------------------
// AFA index decode tests (SYSTEM4-AFA-FILL)

#[cfg(test)]
mod afa_fill_tests {
    use super::*;
    use std::io::Write as _;

    /// Known answers cross-checked against the independent
    /// Python model of the generator (the lane's sim.py): the
    /// first four outputs per seed must match exactly, or every
    /// name walk desynchronises.
    #[test]
    fn validation_afa_skip_rng_known_answers() {
        let cases: [(u32, [u32; 4]); 5] = [
            (
                0,
                [658_119_067, 1_197_358_342, 1_913_192_518, 1_057_561_957],
            ),
            (1, [1_108_741_070, 2_997_198_034, 153_029_924, 764_396_051]),
            (
                5,
                [3_092_820_007, 2_886_053_828, 3_959_371_906, 2_138_744_223],
            ),
            (
                62,
                [3_647_516_951, 4_184_376_611, 3_122_314_315, 4_250_837_974],
            ),
            (
                183,
                [3_665_513_559, 4_242_908_109, 984_879_604, 3_645_515_277],
            ),
        ];
        for (seed, want) in cases {
            let mut rng = AfaSkipRng::seeded(seed);
            for expected in want {
                assert_eq!(rng.advance(), expected, "seed {seed}");
            }
        }
    }

    /// MSB-first bit writer mirroring AfaBitReader, for
    /// synthetic index fixtures.
    struct BitWriter {
        bytes: Vec<u8>,
        pos: usize,
    }

    impl BitWriter {
        fn new() -> Self {
            BitWriter {
                bytes: Vec::new(),
                pos: 0,
            }
        }

        fn write_bit(&mut self, bit: u32) {
            if self.pos.is_multiple_of(8) {
                self.bytes.push(0);
            }
            if bit & 1 == 1 {
                let at = self.pos / 8;
                self.bytes[at] |= 1 << (7 - (self.pos % 8));
            }
            self.pos += 1;
        }

        fn write_bits(&mut self, value: u32, count: usize) {
            for i in (0..count).rev() {
                self.write_bit((value >> i) & 1);
            }
        }

        fn write_byte(&mut self, byte: u8) {
            self.write_bits(u32::from(byte), 8);
        }

        fn write_u32(&mut self, value: u32) {
            for shift in [0, 8, 16, 24] {
                self.write_byte((value >> shift) as u8);
            }
        }

        fn write_name(&mut self, symbols: &[u32], wide: bool) {
            self.write_u32(symbols.len() as u32);
            let mut rng = AfaSkipRng::seeded(symbols.len() as u32);
            for &symbol in symbols {
                let pace = rng.advance();
                self.write_bits(0, ((pace & 3) + 1) as usize);
                rng.advance();
                if wide {
                    self.write_byte(symbol as u8);
                    self.write_byte((symbol >> 8) as u8);
                } else {
                    self.write_byte(symbol as u8);
                }
            }
        }

        fn flip_bit(&mut self, at: usize) {
            let byte = at / 8;
            self.bytes[byte] ^= 1 << (7 - (at % 8));
        }
    }

    /// (name codes, filetime lo, filetime hi, offset, size)
    type FixtureEntry = (Vec<u32>, u32, u32, u32, u32);

    fn fixture_entries() -> Vec<FixtureEntry> {
        vec![
            (vec![0, 1, 2, 3, 3], 0x1111_2222, 0x3333_4444, 0, 43_067),
            (vec![0, 4, 4, 1, 2, 3, 3], 0, 0, 43_067, 30_795),
            (vec![7], 9, 8, 73_862, 42_577),
        ]
    }

    /// Build a synthetic index region. When `flip_b_bit` is
    /// set, that bit of the plain entry stream is flipped
    /// before compression.
    fn build_afa_index_fixture(flip_b_bit: Option<usize>) -> Vec<u8> {
        build_afa_index_fixture_for(&fixture_entries(), flip_b_bit)
    }

    fn build_afa_index_fixture_for(
        entries: &[FixtureEntry],
        flip_b_bit: Option<usize>,
    ) -> Vec<u8> {
        let table: Vec<u32> = (0..100u32).map(|i| (i * 37 + 11) % 256).collect();
        let mut stream_b = BitWriter::new();
        stream_b.write_bit(0);
        stream_b.write_u32(entries.len() as u32);
        for (codes, lo, hi, off, size) in entries {
            stream_b.write_bits(0, 2);
            stream_b.write_name(codes, true);
            stream_b.write_u32(*lo);
            stream_b.write_u32(*hi);
            stream_b.write_u32(*off);
            stream_b.write_u32(*size);
        }
        if let Some(at) = flip_b_bit {
            stream_b.flip_bit(at);
        }
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&stream_b.bytes).unwrap();
        let body = encoder.finish().unwrap();
        let mut stream_a = BitWriter::new();
        stream_a.write_u32(3);
        stream_a.write_bit(1);
        stream_a.write_name(&table, false);
        stream_a.write_u32(body.len() as u32);
        stream_a.write_u32(stream_b.bytes.len() as u32);
        for byte in &body {
            stream_a.write_byte(*byte);
        }
        stream_a.bytes
    }

    #[test]
    fn validation_afa_index_round_trip() {
        let region = build_afa_index_fixture(None);
        let index = parse_afa_index(&region).expect("synthetic index decodes");
        assert_eq!(index.flag, 1);
        assert_eq!(index.table.len(), 100);
        let want = fixture_entries();
        assert_eq!(index.entries.len(), want.len());
        // Known answers under the mapping: the fixture table
        // is (i * 37 + 11) % 256, so code 0 stands for byte
        // 11 ^ 0xA4, code 1 for 48 ^ 0xA4, and so on.
        let want_names: Vec<Vec<u8>> = vec![
            vec![0xAF, 0x94, 0xF1, 0xDE, 0xDE],
            vec![0xAF, 0x3B, 0x3B, 0x94, 0xF1, 0xDE, 0xDE],
            vec![0xAA],
        ];
        for (i, (got, (codes, lo, hi, off, size))) in
            index.entries.iter().zip(&want).enumerate()
        {
            assert_eq!(&got.name_codes, codes);
            assert_eq!(got.name, want_names[i], "entry {i} decoded name");
            assert_eq!(got.filetime_lo, *lo);
            assert_eq!(got.filetime_hi, *hi);
            assert_eq!(got.offset, *off);
            assert_eq!(got.size, *size);
        }
        assert!(index.entry_stream_bits <= index.entry_stream_total_bits);
        assert!(index.entry_stream_total_bits - index.entry_stream_bits < 8);
    }

    #[test]
    fn adversarial_afa_index_wrong_version_is_refused() {
        let mut region = build_afa_index_fixture(None);
        // The version word is the first 32 stream bits, low
        // byte first; flipping its low bit turns 3 into 2.
        region[0] ^= 0x01;
        let error = parse_afa_index(&region).unwrap_err();
        assert!(error.message.contains("version"), "{}", error.message);
    }

    #[test]
    fn adversarial_afa_index_truncated_stream_is_refused() {
        let region = build_afa_index_fixture(None);
        let cut = &region[..region.len() / 2];
        assert!(parse_afa_index(cut).is_err());
    }

    #[test]
    fn adversarial_afa_index_corrupt_table_reference_is_refused() {
        // Stream A whose table name claims 0xFFFF_FFFF symbols:
        // refused by the decoder bound, by name.
        let mut stream_a = BitWriter::new();
        stream_a.write_u32(3);
        stream_a.write_bit(0);
        stream_a.write_u32(0xFFFF_FFFF);
        let error = parse_afa_index(&stream_a.bytes).unwrap_err();
        assert!(error.message.contains("bound"), "{}", error.message);
    }

    #[test]
    fn adversarial_afa_index_bit_slip_mid_name_is_refused() {
        // Stream B layout: 1 skip bit, the 32-bit entry count,
        // 2 skip bits, then the first entry's 32-bit name
        // length (low byte first, MSB first per byte). Bit 59
        // is the first bit of the length's high byte; flipping
        // it explodes the count past the decoder bound and the
        // parse refuses by name instead of walking off.
        let region = build_afa_index_fixture(Some(59));
        let error = parse_afa_index(&region).unwrap_err();
        assert!(error.message.contains("bound"), "{}", error.message);
    }

    #[test]
    fn adversarial_afa_index_name_code_outside_table_is_refused() {
        // An entry whose name code has no symbol in the
        // archive's 100-symbol table cannot be mapped to
        // text; the parse refuses by name rather than
        // substituting a placeholder byte.
        let entries = vec![(vec![150], 0, 0, 0, 1)];
        let region = build_afa_index_fixture_for(&entries, None);
        let error = parse_afa_index(&region).unwrap_err();
        assert!(
            error.message.contains("name-code table"),
            "{}",
            error.message
        );
    }

    #[test]
    fn adversarial_afa_index_corrupt_zlib_is_refused() {
        let mut region = build_afa_index_fixture(None);
        // The last stream-A byte sits inside the zlib body;
        // corrupting it breaks the stream's integrity check.
        let last = region.len() - 1;
        region[last] ^= 0xFF;
        assert!(parse_afa_index(&region).is_err());
    }

    /// Write a synthetic AFA archive — `AFAH` magic, the
    /// declared index field, the index region, then
    /// trailing data bytes — to a temp file and return
    /// its path. The region's first four bytes double as
    /// the header's version word, exactly as in a real
    /// v3 archive.
    fn write_afa_archive_fixture(tag: &str, region: &[u8], trailing: &[u8]) -> std::path::PathBuf {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"AFAH");
        bytes.extend_from_slice(&(region.len() as u32).to_le_bytes());
        bytes.extend_from_slice(region);
        bytes.extend_from_slice(trailing);
        let path =
            std::env::temp_dir().join(format!("fathom-system4-afa-{tag}-{}", std::process::id()));
        std::fs::write(&path, &bytes).expect("write afa fixture");
        path
    }

    #[test]
    fn validation_afa_profile_window_is_the_decoder_region() {
        // The byte profile must cover exactly the region
        // the decoder reads — [8, 8 + index_field) — not
        // the pre-cure window that started at offset 16.
        let region = build_afa_index_fixture(None);
        let path = write_afa_archive_fixture("profile-region", &region, &[0xEE; 64]);
        let mut file = File::open(&path).expect("open fixture");
        let mut head = vec![0u8; 16];
        file.read_exact(&mut head).expect("read head");
        let header = parse_afa_header(&head).expect("v3 header");
        let read_back = read_afa_index_region(&mut file, &header).expect("read region");
        assert_eq!(
            read_back, region,
            "the region read is [8, 8 + index_field), byte for byte"
        );
        // Profile and decoder consume the same buffer:
        // the read-back's profile is the fixture region's
        // profile, and the read-back decodes to the
        // fixture's entries, offsets and sizes included.
        assert_eq!(byte_profile(&read_back), byte_profile(&region));
        let index = parse_afa_index(&read_back).expect("region decodes");
        let want = fixture_entries();
        assert_eq!(index.entries.len(), want.len());
        for (got, (_, _, _, off, size)) in index.entries.iter().zip(&want) {
            assert_eq!(got.offset, *off);
            assert_eq!(got.size, *size);
        }
        // The pre-cure window [16, 16 + len) is a
        // different byte string: it drops the region's
        // first eight bytes and absorbs eight trailing
        // data bytes instead.
        let raw = std::fs::read(&path).expect("read fixture");
        let old_window = &raw[16..16 + region.len()];
        assert_ne!(old_window, &read_back[..]);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn adversarial_afa_byte_shifted_region_is_refused_by_name() {
        // Planted control: shift the index region one
        // byte right while the header still declares the
        // same index field. The reconciled path must
        // refuse by name — never silently profile or
        // decode the shifted bytes as if they were the
        // region.
        let region = build_afa_index_fixture(None);
        let mut shifted_region = vec![0u8];
        shifted_region.extend_from_slice(&region[..region.len() - 1]);
        let error = parse_afa_index(&shifted_region).unwrap_err();
        assert!(error.message.contains("version"), "{}", error.message);
        // The same shift at the file level is refused by
        // the header's version check, by name.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"AFAH");
        bytes.extend_from_slice(&(region.len() as u32).to_le_bytes());
        bytes.push(0u8);
        bytes.extend_from_slice(&region);
        let path =
            std::env::temp_dir().join(format!("fathom-system4-afa-shifted-{}", std::process::id()));
        std::fs::write(&path, &bytes).expect("write shifted fixture");
        let mut head = vec![0u8; 16];
        File::open(&path)
            .expect("open shifted fixture")
            .read_exact(&mut head)
            .expect("read head");
        let error = match parse_afa_header(&head) {
            Ok(_) => panic!("the shifted header parses"),
            Err(error) => error,
        };
        assert!(error.message.contains("version"), "{}", error.message);
        std::fs::remove_file(&path).ok();
    }

    /// Corpus gate for the profile reconciliation (not
    /// run by the default suite): for each of the four
    /// Dohna archives, the handler's region reader
    /// returns exactly the bytes [8, 8 + index_field) —
    /// checked against an independent slice read — the
    /// byte profile over that buffer is the profile the
    /// census reports, and the same buffer decodes to
    /// the carved ground truth, entry for entry (offsets
    /// and sizes; CG has no carved ground truth and must
    /// simply decode in full).
    #[test]
    #[ignore = "corpus gate: set AFA_CORPUS_DIR to the Dohna harvest seat"]
    fn corpus_afa_profile_agrees_with_decoder_region() {
        let dir = std::env::var("AFA_CORPUS_DIR").expect("AFA_CORPUS_DIR");
        let root = Path::new(&dir);
        let cases = [
            ("dohnadohnaSound.afa", Some("gt-sound.json"), 1_036usize),
            ("dohnadohnaVoice.afa", Some("gt-voice.json"), 22_428usize),
            ("dohnadohnaPact.afa", Some("gt-pact.json"), 195usize),
            ("dohnadohnaCG.afa", None, 14_353usize),
        ];
        for (afa, gt_name, want) in cases {
            let path = root.join(afa);
            let mut file = File::open(&path).expect("open archive");
            let mut head = vec![0u8; 16];
            file.read_exact(&mut head).expect("read header");
            let header = parse_afa_header(&head).expect("v3 header");
            let region = read_afa_index_region(&mut file, &header).expect("read region");
            // Independent slice of the same file, read
            // without the production helper.
            let mut slice_file = File::open(&path).expect("reopen archive");
            let mut slice = vec![0u8; header.index_field as usize];
            slice_file.seek(std::io::SeekFrom::Start(8)).expect("seek");
            slice_file.read_exact(&mut slice).expect("read slice");
            assert_eq!(region, slice, "{afa} region bytes");
            assert_eq!(
                byte_profile(&region),
                byte_profile(&slice),
                "{afa} profile agreement"
            );
            let index = parse_afa_index(&region).expect("index decodes");
            assert_eq!(index.entries.len(), want, "{afa} entry count");
            if let Some(gt_name) = gt_name {
                let gt: Vec<(u64, u64)> =
                    serde_json::from_str(&std::fs::read_to_string(root.join(gt_name)).unwrap())
                        .unwrap();
                assert_eq!(gt.len(), want, "{afa} ground truth count");
                let data_start = 8u64 + u64::from(header.index_field);
                for (i, (entry, (abs, size))) in index.entries.iter().zip(&gt).enumerate() {
                    assert_eq!(
                        data_start + u64::from(entry.offset),
                        *abs,
                        "{afa} entry {i} offset"
                    );
                    assert_eq!(u64::from(entry.size), *size, "{afa} entry {i} size");
                }
            }
        }
    }

    /// Corpus gate (not run by the default suite): point
    /// AFA_CORPUS_DIR at a directory holding the four Dohna
    /// archives of record and the spike's carved ground-truth
    /// JSON files. Sound is the fit archive; Voice is held out
    /// (its first 464 carved entries are the engine-captured
    /// set the spike validated); Pact is carved; CG has no
    /// carved ground truth and must simply decode in full.
    /// Name ground truth (gt-names-*.json: hex CP932 bytes
    /// per entry, in stream order) comes from the
    /// name-mapping spike's validated Python model
    /// (SYSTEM4-AFA-NAME-SPIKE) for all four archives, CG
    /// included, and is compared byte for byte.
    #[test]
    #[ignore = "corpus gate: set AFA_CORPUS_DIR to the Dohna harvest seat"]
    fn corpus_afa_index_matches_carved_ground_truth() {
        use std::io::Read as _;
        let dir = std::env::var("AFA_CORPUS_DIR").expect("AFA_CORPUS_DIR");
        let root = Path::new(&dir);

        fn read_region(path: &Path) -> (AfaHeader, Vec<u8>) {
            let mut file = File::open(path).expect("open archive");
            let mut head = vec![0u8; 16];
            file.read_exact(&mut head).expect("read header");
            let header = parse_afa_header(&head).expect("v3 header");
            let mut region = vec![0u8; header.index_field as usize];
            file.seek(std::io::SeekFrom::Start(8)).expect("seek");
            file.read_exact(&mut region).expect("read index region");
            (header, region)
        }

        fn hex(bytes: &[u8]) -> String {
            bytes.iter().map(|b| format!("{b:02x}")).collect()
        }

        let cases = [
            (
                "dohnadohnaSound.afa",
                "gt-sound.json",
                "gt-names-sound.json",
                1_036usize,
            ),
            (
                "dohnadohnaVoice.afa",
                "gt-voice.json",
                "gt-names-voice.json",
                22_428usize,
            ),
            (
                "dohnadohnaPact.afa",
                "gt-pact.json",
                "gt-names-pact.json",
                195usize,
            ),
        ];
        for (afa, gt_name, gt_names_name, want) in cases {
            let (header, region) = read_region(&root.join(afa));
            let index = parse_afa_index(&region).expect("index decodes");
            let gt: Vec<(u64, u64)> =
                serde_json::from_str(&std::fs::read_to_string(root.join(gt_name)).unwrap())
                    .unwrap();
            assert_eq!(index.entries.len(), want, "{afa} entry count");
            assert_eq!(gt.len(), want, "{afa} ground truth count");
            let gt_names: Vec<String> =
                serde_json::from_str(&std::fs::read_to_string(root.join(gt_names_name)).unwrap())
                    .unwrap();
            assert_eq!(gt_names.len(), want, "{afa} name ground truth count");
            let data_start = 8u64 + u64::from(header.index_field);
            for (i, (entry, (abs, size))) in index.entries.iter().zip(&gt).enumerate() {
                assert_eq!(
                    data_start + u64::from(entry.offset),
                    *abs,
                    "{afa} entry {i} offset"
                );
                assert_eq!(u64::from(entry.size), *size, "{afa} entry {i} size");
                assert_eq!(hex(&entry.name), gt_names[i], "{afa} entry {i} name");
                let text = cp932_to_string(&entry.name)
                    .unwrap_or_else(|_| panic!("{afa} entry {i} name converts to text"));
                assert_eq!(
                    crate::cp932::string_to_cp932(&text).expect("re-encode"),
                    entry.name,
                    "{afa} entry {i} name text round-trips to the ground-truth bytes"
                );
            }
            assert!(
                index.entry_stream_total_bits - index.entry_stream_bits < 8,
                "{afa} entry stream fully consumed"
            );
        }

        let (_header, region) = read_region(&root.join("dohnadohnaCG.afa"));
        let index = parse_afa_index(&region).expect("CG index decodes");
        assert_eq!(index.entries.len(), 14_353, "CG entry count");
        let gt_names_cg: Vec<String> =
            serde_json::from_str(&std::fs::read_to_string(root.join("gt-names-cg.json")).unwrap())
                .unwrap();
        assert_eq!(gt_names_cg.len(), 14_353, "CG name ground truth count");
        for (i, entry) in index.entries.iter().enumerate() {
            assert_eq!(hex(&entry.name), gt_names_cg[i], "CG entry {i} name");
            let text = cp932_to_string(&entry.name)
                .unwrap_or_else(|_| panic!("CG entry {i} name converts to text"));
            assert_eq!(
                crate::cp932::string_to_cp932(&text).expect("re-encode"),
                entry.name,
                "CG entry {i} name text round-trips to the ground-truth bytes"
            );
        }
    }
}
