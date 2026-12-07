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
//! never emitted), and still reports the AFA and EX
//! layers as measured-but-not-decoded instead of
//! guessing:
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
//! * AFA v3: the `AFAH` header is parsed, the index region
//!   is measured (size, distinct bytes, entropy) and
//!   reported as encrypted-not-decoded, and the plain,
//!   contiguous file data is censused by signature carving
//!   with closing controls (QNT headers with parsed
//!   dimensions; Ogg pages whose BOS count must be
//!   reported beside the EOS count; EX HEAD/EXTF pairs).
//!   Entry extraction needs the index and is not offered.
//! * EX: the chunk walk (HEAD/DATA) must tile the file;
//!   HEAD declares the EXTF field family, DATA payloads
//!   are measured and reported as scrambled-not-decoded
//!   when their distribution says so.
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
use std::io::{Read, Seek};
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::{
    PAK_TARGET_BYTES_MAX, SYSTEM4_AFA_INDEX_MAX, SYSTEM4_AIN_BYTES_MAX, SYSTEM4_AIN_INFLATED_MAX,
    SYSTEM4_EX_BYTES_MAX, SYSTEM4_MSG_STRINGS_MAX, SYSTEM4_SECTIONS_MAX,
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
    // Index region profile: the bytes right after the
    // header, bounded by the declared field and the cap.
    let index_len = (header.index_field as u64).min(SYSTEM4_AFA_INDEX_MAX);
    let mut index_bytes = vec![0u8; index_len as usize];
    file.read_exact(&mut index_bytes)
        .map_err(|error| mismatch(format!("cannot read afa index region: {error}")))?;
    let (index_entropy, index_distinct) = byte_profile(&index_bytes);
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
            "index_field": header.index_field,
            "index_status": "encrypted_not_decoded",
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
    evidence.add_unknown(
        "afa index",
        "the AFA v3 index is encrypted; its key material is not present in the holding \
         (harvest record #58), so entries are censused by signature carving of the \
         plain file data and no entry extraction is offered",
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
/// profile when it is one.
struct ExChunk {
    tag: String,
    size: u32,
    head: Option<(String, u32, u32)>,
    data_profile: Option<(f64, usize, u64)>,
}

struct ExParsed {
    chunks: Vec<ExChunk>,
    trailing_bytes: usize,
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
        chunks.push(ExChunk {
            tag,
            size: size as u32,
            head: head_info,
            data_profile,
        });
        pos = end;
    }
    Ok(ExParsed {
        chunks,
        trailing_bytes: bytes.len() - pos,
    })
}

pub fn inspect_system4_ex(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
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
                row["status"] = json!(if *entropy > 7.5 {
                    "scrambled_not_decoded"
                } else {
                    "plain_profile"
                });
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
    if parsed
        .chunks
        .iter()
        .any(|chunk| chunk.tag == "DATA" && chunk.data_profile.is_some_and(|(e, _, _)| e > 7.5))
    {
        evidence.add_unknown(
            "ex data tables",
            "the EX DATA payload is scrambled to a uniform distribution; its key material \
             is not present in the holding (harvest record #58), so the census reports \
             the chunk structure and distribution only",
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

    fn build_ex_fixture() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"HEAD");
        out.extend_from_slice(&12u32.to_le_bytes());
        out.extend_from_slice(b"EXTF");
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&126u32.to_le_bytes());
        out.extend_from_slice(b"DATA");
        out.extend_from_slice(&5u32.to_le_bytes());
        out.extend_from_slice(&[7, 8, 9, 10, 11]);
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
        assert_eq!(fields, 126);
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
}
