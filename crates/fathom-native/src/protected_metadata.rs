//! `decode_protected_metadata`: invert the vendor metadata
//! repack family characterised by the Hypnosis2 metadata rung
//! (record `hypnosis2-metadata-rung-20261215`, seal PRESENT
//! `c0ca00fe…`; its §8 names this tool and its `assemble2.py`
//! is the reference implementation).
//!
//! The family, as measured on the rung subject: a standard
//! IL2CPP v29.1 `global-metadata.dat` repacked with an extra
//! block inserted after the 256-byte header region, body
//! sections in standard order, several sections encrypted with
//! a byte-wise counter-XOR keystream `ks[i] = (i + φ) & 0xFF`
//! at the section's absolute file offsets (per-section phase
//! φ), the method table repacked from 32-byte to 36-byte
//! entries, the property table's final entry overlapping the
//! method table by 8 bytes, one byte inserted at the start of
//! the string heap, and the events / default-value /
//! custom-attribute payloads not carried in recoverable form.
//!
//! Nothing about the subject's layout is hardcoded: the head
//! size and phases are fitted from in-file anchors (the
//! string-literal chain tiling, the string-heap anchor
//! strings, ECMA token signatures, literal UTF-8 validity),
//! the section counts come from the plaintext type-definition
//! table, and every fitted quantity is cross-checked before
//! any output byte is produced (method↔typedef arbitration,
//! the generic container chain, the parameter chain total, the
//! maximum referenced string index). A file that fails any
//! stage is refused with the stage named; no partial output
//! exists.
//!
//! Named residuals, carried in every manifest (rung record
//! §6): event payloads are not recovered (placeholder entries
//! are synthesized); the default-value quartet and the
//! custom-attribute data blob are emitted empty; the method
//! repack's c5 column is dropped (its identity is unpinned);
//! method 0's flags/iflags/slot are synthesized (they are
//! shared with the property table's final entry and are
//! unrecoverable); the attributeDataRange table is synthesized
//! as graceful-miss entries sized from the images' true
//! custom-attribute windows.
//!
//! The string heap's size is derived by layout consistency —
//! cumulative standard-layout accounting anchored at the
//! measured property-table start — not copied from any header:
//! the protected head's values are pair-permuted and sparsely
//! deviated, and the rung record itself calls the heap's tail
//! beyond the last string "unaccounted". The derivation is
//! verified against the maximum referenced string index.

use serde_json::{Value, json};
use std::fmt;
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, sha256_hex};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

const STD_MAGIC: u32 = 0xFAB1_1BAF;
const HEADER_SIZE: usize = 256;
const SECTION_COUNT: usize = 31;
const TYPE_DEF_SIZE: usize = 88;
const METHOD_REPACK_SIZE: usize = 36;
const PROPERTY_DEF_SIZE: usize = 20;
const EVENT_DEF_SIZE: usize = 24;
const PARAM_DEF_SIZE: usize = 12;
const FIELD_DEF_SIZE: usize = 12;
const GENERIC_PARAM_SIZE: usize = 16;
const GENERIC_CONTAINER_SIZE: usize = 16;
const IMAGE_DEF_SIZE: usize = 40;
const ASSEMBLY_DEF_SIZE: usize = 64;
const ATTR_RANGE_SIZE: usize = 8;
const TOKEN_TYPE_DEF: u32 = 0x0200_0000;
const TOKEN_METHOD: u32 = 0x0600_0000;
const TOKEN_FIELD: u32 = 0x0400_0000;
const TOKEN_PARAM: u32 = 0x0800_0000;
const TOKEN_PROPERTY: u32 = 0x1700_0000;
const TOKEN_EVENT: u32 = 0x1400_0000;

/// Why a decode was refused. Every variant names the stage at
/// which the file stopped being a member of the family this
/// tool inverts; a refusal never carries partial output.
#[derive(Debug)]
pub enum DecodeError {
    /// The input carries the standard IL2CPP magic: it is not
    /// a protected file.
    NotProtected,
    /// A stage needed bytes past the end of the input.
    Truncated { stage: &'static str },
    /// No candidate fit satisfied a stage's anchors.
    NoFit { stage: &'static str },
    /// More than one candidate fit satisfied a stage.
    Ambiguous { stage: &'static str },
    /// A cross-check between independently fitted quantities
    /// failed.
    Inconsistent { stage: &'static str, detail: String },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::NotProtected => write!(
                f,
                "not a protected metadata file: the input carries the standard IL2CPP magic 0xFAB11BAF"
            ),
            DecodeError::Truncated { stage } => {
                write!(
                    f,
                    "truncated input: stage '{stage}' ran past the end of the file"
                )
            }
            DecodeError::NoFit { stage } => {
                write!(
                    f,
                    "no fit at stage '{stage}': the file does not carry this repack family's anchors there"
                )
            }
            DecodeError::Ambiguous { stage } => {
                write!(
                    f,
                    "ambiguous fit at stage '{stage}': more than one candidate satisfies the anchors"
                )
            }
            DecodeError::Inconsistent { stage, detail } => {
                write!(f, "inconsistent at stage '{stage}': {detail}")
            }
        }
    }
}

impl std::error::Error for DecodeError {}

fn truncated(stage: &'static str) -> DecodeError {
    DecodeError::Truncated { stage }
}

fn inconsistent(stage: &'static str, detail: impl Into<String>) -> DecodeError {
    DecodeError::Inconsistent {
        stage,
        detail: detail.into(),
    }
}

/// The counter-XOR keystream byte at absolute offset `at`
/// under phase `phase`: `((at + phase) & 0xFF)`.
fn ks(at: usize, phase: u8) -> u8 {
    ((at + usize::from(phase)) & 0xFF) as u8
}

fn dec_byte(data: &[u8], at: usize, phase: u8) -> u8 {
    data[at] ^ ks(at, phase)
}

fn raw_u32(data: &[u8], at: usize) -> Option<u32> {
    let b = data.get(at..at + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn raw_i32(data: &[u8], at: usize) -> Option<i32> {
    raw_u32(data, at).map(|v| v as i32)
}

fn dec_u32(data: &[u8], at: usize, phase: u8) -> Option<u32> {
    let b = data.get(at..at + 4)?;
    Some(u32::from_le_bytes([
        b[0] ^ ks(at, phase),
        b[1] ^ ks(at + 1, phase),
        b[2] ^ ks(at + 2, phase),
        b[3] ^ ks(at + 3, phase),
    ]))
}

fn dec_i32(data: &[u8], at: usize, phase: u8) -> Option<i32> {
    dec_u32(data, at, phase).map(|v| v as i32)
}

fn dec_span(
    data: &[u8],
    start: usize,
    len: usize,
    phase: u8,
    stage: &'static str,
) -> Result<Vec<u8>, DecodeError> {
    let end = start
        .checked_add(len)
        .filter(|e| *e <= data.len())
        .ok_or_else(|| truncated(stage))?;
    Ok((start..end).map(|i| dec_byte(data, i, phase)).collect())
}

fn raw_span(
    data: &[u8],
    start: usize,
    len: usize,
    stage: &'static str,
) -> Result<Vec<u8>, DecodeError> {
    let end = start
        .checked_add(len)
        .filter(|e| *e <= data.len())
        .ok_or_else(|| truncated(stage))?;
    Ok(data[start..end].to_vec())
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_i32(out: &mut Vec<u8>, v: i32) {
    put_u32(out, v as u32);
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// The phase under which the ECMA token `token` sits at
/// absolute offset `at`, if the four decrypted bytes spell it
/// exactly. Byte 0 determines the phase; bytes 1–3 verify it.
fn phase_for_token(data: &[u8], at: usize, token: u32) -> Option<u8> {
    let first = data.get(at)?;
    let want0 = (token & 0xFF) as u8;
    let phase = (first ^ want0).wrapping_sub((at & 0xFF) as u8);
    if dec_u32(data, at, phase) == Some(token) {
        Some(phase)
    } else {
        None
    }
}

struct LiteralFit {
    head: usize,
    phase: u8,
    /// (byte length, data index) per literal, in table order.
    entries: Vec<(i32, i32)>,
    data_size: usize,
    heap_start: usize,
    heap_phase: u8,
}

/// The string heap's anchor strings, in standard (output)
/// frame coordinates: the heap's first string is `mscorlib`,
/// `mscorlib.dll` sits at 29 and `<Module>` at 42 — the
/// canonical checks of the rung record (§4), confirmed against
/// the banked reconstruction.
const HEAP_ANCHORS: &[(usize, &[u8])] =
    &[(0, b"mscorlib"), (29, b"mscorlib.dll"), (42, b"<Module>")];

fn heap_anchor_ok(data: &[u8], heap_start: usize, phase: u8) -> bool {
    // Content byte j sits at heap_start + 1 + j (the protector
    // inserted one byte ahead of the heap body).
    for &(off, text) in HEAP_ANCHORS {
        for (k, &want) in text.iter().enumerate() {
            let at = heap_start + 1 + off + k;
            match data.get(at) {
                Some(&b) if b ^ ks(at, phase) == want => {}
                _ => return false,
            }
        }
        let nul_at = heap_start + 1 + off + text.len();
        match data.get(nul_at) {
            Some(&b) if b ^ ks(nul_at, phase) == 0 => {}
            _ => return false,
        }
    }
    true
}

fn fit_heap_phase(data: &[u8], heap_start: usize) -> Option<u8> {
    let mut found: Option<u8> = None;
    for phase in 0..=255u8 {
        if heap_anchor_ok(data, heap_start, phase) {
            if found.is_some() {
                return None;
            }
            found = Some(phase);
        }
    }
    found
}

/// Fit the literal chain: for each candidate head size and
/// phase, the (length, dataIndex) entries decrypted at
/// absolute offsets must tile the literal-data blob exactly
/// (dataIndex starts at 0 and advances by each length), and
/// the implied heap start must carry the heap anchors under
/// exactly one heap phase.
fn fit_literals(data: &[u8]) -> Result<LiteralFit, DecodeError> {
    let mut passing: Vec<LiteralFit> = Vec::new();
    for k in 0..=6usize {
        let head = HEADER_SIZE + 128 * k;
        for phase in 0..=255u8 {
            let mut entries: Vec<(i32, i32)> = Vec::new();
            let mut expect: i64 = 0;
            let mut pos = head;
            loop {
                let (len, idx) = match (dec_i32(data, pos, phase), dec_i32(data, pos + 4, phase)) {
                    (Some(l), Some(i)) => (l, i),
                    _ => break,
                };
                if i64::from(idx) != expect || len < 0 {
                    break;
                }
                expect += i64::from(len);
                entries.push((len, idx));
                pos += 8;
                if entries.len() >= 4_000_000 {
                    break;
                }
            }
            if entries.len() >= 3 && expect > 0 {
                let heap_start = head + 8 * entries.len() + expect as usize;
                if heap_start < data.len() {
                    if let Some(heap_phase) = fit_heap_phase(data, heap_start) {
                        passing.push(LiteralFit {
                            head,
                            phase,
                            data_size: expect as usize,
                            entries,
                            heap_start,
                            heap_phase,
                        });
                    }
                }
            }
        }
    }
    match passing.len() {
        0 => Err(DecodeError::NoFit {
            stage: "literal chain",
        }),
        1 => Ok(passing.pop().expect("one fit")),
        _ => Err(DecodeError::Ambiguous {
            stage: "literal chain",
        }),
    }
}

/// Fit the literal-data phase by UTF-8 validity: the literal
/// chain's lengths are byte counts into this blob, so under
/// the true phase the sampled literals are valid UTF-8.
fn fit_literal_data_phase(
    data: &[u8],
    lit_data_start: usize,
    entries: &[(i32, i32)],
) -> Result<u8, DecodeError> {
    let sample: Vec<&(i32, i32)> = entries.iter().take(1024).collect();
    let mut best: Option<(u8, usize)> = None;
    let mut second = 0usize;
    for phase in 0..=255u8 {
        let mut valid = 0usize;
        for &&(len, idx) in &sample {
            let start = lit_data_start + idx as usize;
            let bytes: Option<Vec<u8>> = (0..len as usize)
                .map(|j| data.get(start + j).map(|&b| b ^ ks(start + j, phase)))
                .collect();
            if bytes
                .map(|b| std::str::from_utf8(&b).is_ok())
                .unwrap_or(false)
            {
                valid += 1;
            }
        }
        match best {
            Some((_, bv)) if valid <= bv => {
                if valid > second {
                    second = valid;
                }
            }
            _ => {
                if let Some((_, bv)) = best {
                    second = bv;
                }
                best = Some((phase, valid));
            }
        }
    }
    let (phase, valid) = best.expect("256 phases scored");
    let need = (sample.len() * 9).div_ceil(10);
    if valid < need || valid <= second {
        return Err(DecodeError::NoFit {
            stage: "literal data phase",
        });
    }
    Ok(phase)
}

struct TypeDefRec {
    generic_container: i32,
    field_start: i32,
    method_start: i32,
    event_start: i32,
    property_start: i32,
    nested_start: i32,
    method_count: u32,
    property_count: u32,
    field_count: u32,
    event_count: u32,
    nested_count: u32,
    vtable_count: u32,
    interface_count: u32,
    interface_offset_count: u32,
}

struct TypeDefs {
    start: usize,
    records: Vec<TypeDefRec>,
    method_total: usize,
    property_total: usize,
    field_total: usize,
    event_total: usize,
    nested_total: usize,
    vtable_total: usize,
    interface_total: usize,
    interface_offset_total: usize,
}

/// The type-definition table is plaintext standard v29 (rung
/// record §3/§5): locate it as the longest run of 88-byte
/// records whose token field (+84) carries the 0x02 table
/// byte. The tokens themselves are NOT a consecutive series
/// in this family — measured on the subject: 5,280
/// breaks over 16,082 records, 1,591 distinct values, the
/// value 0x02000001 appearing once per image (168 times);
/// the rung copies the table verbatim and no reader checks
/// the series, so the sustained table byte is the locator
/// (on the subject the longest such run is exactly the
/// 16,082-record table, unique in the file).
fn scan_typedefs(data: &[u8], lo: usize) -> Result<TypeDefs, DecodeError> {
    let mut valid: Vec<TypeDefs> = Vec::new();
    let mut pos = lo;
    while pos + 2 * TYPE_DEF_SIZE <= data.len() {
        // Evaluate only maximal run starts: a position whose
        // stride-predecessor also carries the table byte is a
        // suffix of a run that starts earlier, and skipping
        // whole runs would let an unrelated run's skip jump
        // over the true start — so every position is
        // stepped, and maximality is what names the start.
        let maximal = pos < TYPE_DEF_SIZE
            || raw_u32(data, pos - TYPE_DEF_SIZE + 84).map(|t| t >> 24)
                != Some(TOKEN_TYPE_DEF >> 24);
        if maximal
            && raw_u32(data, pos + 84).map(|t| t >> 24) == Some(TOKEN_TYPE_DEF >> 24)
            && raw_u32(data, pos + TYPE_DEF_SIZE + 84).map(|t| t >> 24)
                == Some(TOKEN_TYPE_DEF >> 24)
        {
            let mut len = 2usize;
            while pos + (len + 1) * TYPE_DEF_SIZE <= data.len()
                && raw_u32(data, pos + len * TYPE_DEF_SIZE + 84).map(|t| t >> 24)
                    == Some(TOKEN_TYPE_DEF >> 24)
            {
                len += 1;
            }
            if let Some(td) = parse_typedefs(data, pos, len) {
                valid.push(td);
            }
        }
        pos += 1;
    }
    match valid.len() {
        0 => Err(DecodeError::NoFit {
            stage: "type definitions",
        }),
        1 => Ok(valid.pop().expect("one fit")),
        _ => Err(DecodeError::Ambiguous {
            stage: "type definitions",
        }),
    }
}

/// Parse one candidate run's records and check the chain
/// invariants the family measures: for each of the five
/// start/count chains (methods, properties, fields, events,
/// nested types), a zero-count record's start is the -1
/// sentinel (measured universal on the subject) or a
/// cumulative value a standard writer leaves there — it
/// carries no interval either way — a positive-count
/// record's start is non-negative, and the
/// positive-count records' [start, start + count) intervals
/// tile [0, total) exactly when sorted — the records are
/// stored permuted, so the tiling is a property of the
/// interval set, not of the record order (measured on the
/// subject: all five chains tile exactly over 16,082
/// records, and every zero-count start is -1). Returns None
/// on any violation.
fn parse_typedefs(data: &[u8], start: usize, count: usize) -> Option<TypeDefs> {
    let mut records = Vec::with_capacity(count);
    let mut sums = [0usize; 8];
    for i in 0..count {
        let at = start + i * TYPE_DEF_SIZE;
        let rd = |off: usize| raw_i32(data, at + off);
        let ru = |off: usize| -> Option<u32> {
            data.get(at + off..at + off + 2)
                .map(|b| u32::from(u16::from_le_bytes([b[0], b[1]])))
        };
        let rec = TypeDefRec {
            generic_container: rd(24)?,
            field_start: rd(32)?,
            method_start: rd(36)?,
            event_start: rd(40)?,
            property_start: rd(44)?,
            nested_start: rd(48)?,
            method_count: ru(64)?,
            property_count: ru(66)?,
            field_count: ru(68)?,
            event_count: ru(70)?,
            nested_count: ru(72)?,
            vtable_count: ru(74)?,
            interface_count: ru(76)?,
            interface_offset_count: ru(78)?,
        };
        sums[0] += rec.method_count as usize;
        sums[1] += rec.property_count as usize;
        sums[2] += rec.field_count as usize;
        sums[3] += rec.event_count as usize;
        sums[4] += rec.nested_count as usize;
        sums[5] += rec.vtable_count as usize;
        sums[6] += rec.interface_count as usize;
        sums[7] += rec.interface_offset_count as usize;
        records.push(rec);
    }
    let totals = [sums[0], sums[1], sums[2], sums[3], sums[4]];
    for (ci, &total) in totals.iter().enumerate() {
        let mut ivs: Vec<(i64, i64)> = Vec::new();
        for r in &records {
            let (s, c) = [
                (r.method_start, r.method_count),
                (r.property_start, r.property_count),
                (r.field_start, r.field_count),
                (r.event_start, r.event_count),
                (r.nested_start, r.nested_count),
            ][ci];
            if c == 0 {
                if s < -1 {
                    return None;
                }
            } else {
                if s < 0 {
                    return None;
                }
                ivs.push((i64::from(s), i64::from(s) + i64::from(c)));
            }
        }
        ivs.sort_unstable();
        let mut expect = 0i64;
        for (s, e) in ivs {
            if s != expect {
                return None;
            }
            expect = e;
        }
        if expect != total as i64 {
            return None;
        }
    }
    if sums[0] == 0 {
        return None;
    }
    Some(TypeDefs {
        start,
        records,
        method_total: sums[0],
        property_total: sums[1],
        field_total: sums[2],
        event_total: sums[3],
        nested_total: sums[4],
        vtable_total: sums[5],
        interface_total: sums[6],
        interface_offset_total: sums[7],
    })
}

/// The method table is the only repacked section (36-byte
/// entries). Its start is the unique position whose entry
/// tokens, decrypted under the phase byte 0 of the first token
/// implies, follow the method token rule for the whole table:
/// every token carries the 0x06 table byte and each token is
/// its predecessor plus one, or restarts the series — the
/// per-image token segmentation measured on the subject
/// (164 restarts over 114,174 methods, every restart to
/// 0x06000001).
fn scan_methods(
    data: &[u8],
    lo: usize,
    hi: usize,
    method_total: usize,
) -> Result<(usize, u8), DecodeError> {
    if method_total == 0 {
        return Err(inconsistent(
            "methods",
            "type definitions declare zero methods",
        ));
    }
    let mut found: Vec<(usize, u8)> = Vec::new();
    let mut pos = lo;
    while pos + METHOD_REPACK_SIZE + 32 + 4 <= hi.min(data.len()) {
        if let Some(phase) = phase_for_token(data, pos + 32, TOKEN_METHOD + 1) {
            if phase_for_token(data, pos + METHOD_REPACK_SIZE + 32, TOKEN_METHOD + 2) == Some(phase)
            {
                let mut e = 1usize;
                let mut prev = TOKEN_METHOD + 1;
                while e < method_total {
                    match dec_u32(data, pos + e * METHOD_REPACK_SIZE + 32, phase) {
                        Some(t) if t >> 24 == 0x06 && (t == prev + 1 || t == TOKEN_METHOD + 1) => {
                            prev = t;
                            e += 1;
                        }
                        _ => break,
                    }
                }
                if e == method_total {
                    found.push((pos, phase));
                }
            }
        }
        pos += 1;
    }
    match found.len() {
        0 => Err(DecodeError::NoFit { stage: "methods" }),
        1 => Ok(found[0]),
        _ => Err(DecodeError::Ambiguous { stage: "methods" }),
    }
}

/// The field table is encrypted (12-byte entries, token at
/// +8) and follows the same per-image token segmentation as
/// the methods (151 restarts over 70,118 fields on the
/// subject, every restart to 0x04000001). Its start is the
/// unique position whose entries follow that rule for the
/// whole table under the phase byte 0 of the first token
/// implies.
fn scan_fields(
    data: &[u8],
    lo: usize,
    hi: usize,
    field_total: usize,
) -> Result<(usize, u8), DecodeError> {
    if field_total == 0 {
        return Err(inconsistent(
            "fields",
            "type definitions declare zero fields",
        ));
    }
    let mut found: Vec<(usize, u8)> = Vec::new();
    let mut pos = lo;
    while pos + FIELD_DEF_SIZE + 8 + 4 <= hi.min(data.len()) {
        if let Some(phase) = phase_for_token(data, pos + 8, TOKEN_FIELD + 1) {
            if phase_for_token(data, pos + FIELD_DEF_SIZE + 8, TOKEN_FIELD + 2) == Some(phase) {
                let mut e = 1usize;
                let mut prev = TOKEN_FIELD + 1;
                while e < field_total {
                    match dec_u32(data, pos + e * FIELD_DEF_SIZE + 8, phase) {
                        Some(t) if t >> 24 == 0x04 && (t == prev + 1 || t == TOKEN_FIELD + 1) => {
                            prev = t;
                            e += 1;
                        }
                        _ => break,
                    }
                }
                if e == field_total {
                    found.push((pos, phase));
                }
            }
        }
        pos += 1;
    }
    match found.len() {
        0 => Err(DecodeError::NoFit { stage: "fields" }),
        1 => Ok(found[0]),
        _ => Err(DecodeError::Ambiguous { stage: "fields" }),
    }
}

/// Fit a section phase by its ECMA token signature: every
/// entry but the last must carry its token series' table byte.
/// (The last entry is excluded: in the property table its tail
/// is the overlap bytes, and in any section a boundary entry
/// is the one a repack can share.)
fn fit_token_phase(
    data: &[u8],
    start: usize,
    count: usize,
    entry_size: usize,
    token_off: usize,
    table: u32,
    stage: &'static str,
) -> Result<u8, DecodeError> {
    if count < 2 {
        return Err(inconsistent(
            stage,
            "fewer than two entries to fit a phase from",
        ));
    }
    let probe = (count - 1).min(128);
    let mut found: Vec<u8> = Vec::new();
    for phase in 0..=255u8 {
        let ok = (0..probe).all(|e| {
            dec_u32(data, start + e * entry_size + token_off, phase)
                .map(|t| t & 0xFF00_0000 == table)
                .unwrap_or(false)
        });
        if ok {
            found.push(phase);
        }
    }
    match found.len() {
        0 => Err(DecodeError::NoFit { stage }),
        1 => Ok(found[0]),
        _ => Err(DecodeError::Ambiguous { stage }),
    }
}

/// Stage 1 of the method decode: read the nine repack columns
/// per method and arbitrate them against the typedef ranges —
/// the positive-count ranges must partition [0, total) as a
/// set (the records are stored permuted; a zero-count record
/// carries the -1 start sentinel and owns nothing) and each
/// method's c3 must name the typedef whose range contains it
/// (the rung measured this exact on the subject:
/// 114,174/114,174).
fn decode_method_columns(
    data: &[u8],
    start: usize,
    phase: u8,
    typedefs: &TypeDefs,
) -> Result<Vec<[i32; 9]>, DecodeError> {
    let total = typedefs.method_total;
    let mut cols: Vec<[i32; 9]> = Vec::with_capacity(total);
    for e in 0..total {
        let at = start + e * METHOD_REPACK_SIZE;
        let mut c = [0i32; 9];
        for (j, slot) in c.iter_mut().enumerate() {
            *slot = dec_i32(data, at + 4 * j, phase).ok_or_else(|| truncated("methods"))?;
        }
        cols.push(c);
    }
    let mut owner: Vec<i32> = vec![-1; total];
    for (ti, rec) in typedefs.records.iter().enumerate() {
        if rec.method_count == 0 {
            continue;
        }
        let s = rec.method_start;
        if s < 0 {
            return Err(inconsistent(
                "methods",
                format!("typedef {ti} has negative methodStart"),
            ));
        }
        for m in s as usize..(s as usize + rec.method_count as usize) {
            match owner.get_mut(m) {
                Some(slot) if *slot == -1 => *slot = ti as i32,
                _ => {
                    return Err(inconsistent(
                        "methods",
                        format!(
                            "typedef method ranges do not partition the method table (method {m})"
                        ),
                    ));
                }
            }
        }
    }
    if owner.iter().any(|&o| o == -1) {
        return Err(inconsistent(
            "methods",
            "typedef method ranges leave methods unowned",
        ));
    }
    for (e, c) in cols.iter().enumerate() {
        if c[3] != owner[e] {
            return Err(inconsistent(
                "methods",
                format!(
                    "method {e} declares typedef {} but the typedef ranges place it in {}",
                    c[3], owner[e]
                ),
            ));
        }
    }
    Ok(cols)
}

/// Stage 2: close the c6 parameter chain against the
/// parameter total measured from the parameter table itself,
/// then assemble the standard 32-byte entries exactly as the
/// reference implementation does. A consuming method's count
/// is the gap to the next consuming start (the total, for the
/// last); a non-consuming method's parameterStart is the
/// running total at its position. Method 0's c0/c1 are
/// unrecoverable (they are the property table's shared tail):
/// its flags/iflags/slot are synthesized to the rung record's
/// values (flags 0x0093, iflags 0, slot 0xFFFF) and only its
/// parameterCount comes from the chain. The repack's c5
/// column is dropped — its identity is unpinned and the v29
/// reader does not read it.
fn assemble_methods(cols: &[[i32; 9]], param_total: usize) -> Result<Vec<u8>, DecodeError> {
    let total = cols.len();
    let consuming: Vec<bool> = cols.iter().map(|c| c[6] >= 0).collect();
    let cons: Vec<usize> = (0..total).filter(|&e| consuming[e]).collect();
    let mut starts = vec![0i32; total];
    let mut counts = vec![0i32; total];
    for (i, &e) in cons.iter().enumerate() {
        starts[e] = cols[e][6];
        let end = if i + 1 < cons.len() {
            cols[cons[i + 1]][6]
        } else {
            param_total as i32
        };
        counts[e] = end - cols[e][6];
        if counts[e] < 0 || counts[e] > 0xFFFF {
            return Err(inconsistent(
                "methods",
                "parameter chain gives an out-of-range count",
            ));
        }
    }
    let chain_total: i32 = counts.iter().sum();
    if chain_total < 0 || chain_total as usize != param_total {
        return Err(inconsistent(
            "methods",
            format!("parameter chain totals {chain_total}, parameter table holds {param_total}"),
        ));
    }
    let mut run: i32 = 0;
    for e in 0..total {
        if counts[e] > 0 || consuming[e] {
            run = starts[e] + counts[e];
        } else {
            starts[e] = run;
        }
    }
    let mut out = Vec::with_capacity(total * 32);
    for (e, c) in cols.iter().enumerate() {
        put_i32(&mut out, c[2]); // nameIndex
        put_i32(&mut out, c[3]); // declaringType
        put_i32(&mut out, c[4]); // returnType
        put_i32(&mut out, starts[e]); // parameterStart
        put_i32(&mut out, c[7]); // genericContainerIndex
        put_i32(&mut out, c[8]); // token
        if e == 0 {
            put_u16(&mut out, 0x0093); // flags (synthesized)
            put_u16(&mut out, 0); // iflags (synthesized)
            put_u16(&mut out, 0xFFFF); // slot (synthesized)
        } else {
            put_u16(&mut out, (c[0] & 0xFFFF) as u16); // flags
            put_u16(&mut out, ((c[0] >> 16) & 0xFFFF) as u16); // iflags
            put_u16(&mut out, (c[1] & 0xFFFF) as u16); // slot
        }
        put_u16(&mut out, counts[e] as u16); // parameterCount
    }
    Ok(out)
}

/// The parameter table is plaintext and sits somewhere after
/// the method table's end (an uncharacterised gap of the
/// repack lies between the two on the subject), ending exactly
/// where the field table begins. Its start is the first
/// position whose first entry carries token 0x08000001, whose
/// distance to the field table is a whole number of entries,
/// whose implied total closes the method parameter chain with
/// a final count in [1, 4096], and whose every entry carries
/// the 0x08 token table byte — the invariants the subject
/// measures (120,356 entries, no table-byte break; the series
/// itself is not consecutive, so no stronger rule is used).
/// The implied total is the parameter total the method chain
/// must close against.
fn scan_params(
    data: &[u8],
    lo: usize,
    fields_start: usize,
    last_consumer_start: usize,
) -> Result<(usize, usize), DecodeError> {
    let mut pos = lo;
    while pos + PARAM_DEF_SIZE <= fields_start {
        if raw_u32(data, pos + 4) == Some(TOKEN_PARAM + 1)
            && (fields_start - pos) % PARAM_DEF_SIZE == 0
        {
            let total = (fields_start - pos) / PARAM_DEF_SIZE;
            let last_count = total as i64 - last_consumer_start as i64;
            if (1..=4096).contains(&last_count) {
                let ok = (0..total).all(|e| {
                    raw_u32(data, pos + e * PARAM_DEF_SIZE + 4)
                        .map(|t| t >> 24 == 0x08)
                        .unwrap_or(false)
                });
                if ok {
                    return Ok((pos, total));
                }
            }
        }
        pos += 1;
    }
    Err(DecodeError::NoFit {
        stage: "parameters",
    })
}

struct GenericFit {
    gp_start: usize,
    gp_count: usize,
    constraints_start: usize,
    constraint_count: usize,
    containers_start: usize,
    container_count: usize,
}

/// Partition the region between the field table's end and the
/// nested-type table's start into generic parameters,
/// constraint entries and generic containers. The parameter
/// chain is self-describing (each entry's constraintsStart is
/// the running sum of the counts before it); for each
/// candidate parameter count the remainder must divide into
/// 16-byte containers whose type_argc chain covers exactly
/// the parameters, whose per-parameter owner runs match, and
/// whose typedef/method back-pointers agree. Exactly one
/// candidate may pass.
fn fit_generics(
    data: &[u8],
    start: usize,
    end: usize,
    typedefs: &TypeDefs,
    method_cols: &[[i32; 9]],
) -> Result<GenericFit, DecodeError> {
    // Parse the parameter records as far as they stay sane.
    // (Their constraintsStart values do not chain in stored
    // order — measured on the subject: the intervals tile
    // [0, C) as a set, so the chain is checked per candidate
    // below, not during this parse.)
    let mut owners: Vec<i32> = Vec::new();
    let mut cstarts: Vec<i32> = Vec::new();
    let mut prefix: Vec<usize> = vec![0]; // prefix[k] = constraints in first k params
    let mut csum: i32 = 0;
    loop {
        let at = start + owners.len() * GENERIC_PARAM_SIZE;
        if at + GENERIC_PARAM_SIZE > end {
            break;
        }
        // constraintsStart/Count are the i16 fields at +8/+10;
        // ownerIndex is the i32 at +0.
        let rd16 = |off: usize| {
            data.get(at + off..at + off + 2)
                .map(|b| i32::from(i16::from_le_bytes([b[0], b[1]])))
        };
        let (owner, cs, cc) = match (raw_i32(data, at), rd16(8), rd16(10)) {
            (Some(o), Some(s), Some(c)) => (o, s, c),
            _ => break,
        };
        if cs < 0 || cc < 0 || owner < 0 {
            break;
        }
        csum += cc;
        owners.push(owner);
        cstarts.push(cs);
        prefix.push(csum as usize);
    }
    let parsed = owners.len();
    let mut passing: Vec<GenericFit> = Vec::new();
    for k in 1..=parsed {
        let c_count = prefix[k];
        let c_start = start + k * GENERIC_PARAM_SIZE;
        let g_start = c_start + c_count * 4;
        if g_start > end || (end - g_start) % GENERIC_CONTAINER_SIZE != 0 {
            continue;
        }
        let g_count = (end - g_start) / GENERIC_CONTAINER_SIZE;
        // The first k parameters' constraint intervals must
        // tile [0, c_count) as a set.
        let mut civs: Vec<(i64, i64)> = (0..k)
            .filter(|&i| prefix[i + 1] > prefix[i])
            .map(|i| {
                let s = i64::from(cstarts[i]);
                (s, s + (prefix[i + 1] - prefix[i]) as i64)
            })
            .collect();
        civs.sort_unstable();
        let mut cexpect = 0i64;
        let mut ctile = true;
        for (s, e) in civs {
            if s != cexpect {
                ctile = false;
                break;
            }
            cexpect = e;
        }
        if !ctile || cexpect != c_count as i64 {
            continue;
        }
        // Container chain validation.
        let mut containers: Vec<(i32, i32, i32, i32)> = Vec::with_capacity(g_count);
        let mut chain_ok = true;
        let mut run: i32 = 0;
        for j in 0..g_count {
            let at = g_start + j * GENERIC_CONTAINER_SIZE;
            let (owner, argc, is_method, gp_start) = match (
                raw_i32(data, at),
                raw_i32(data, at + 4),
                raw_i32(data, at + 8),
                raw_i32(data, at + 12),
            ) {
                (Some(a), Some(b), Some(c), Some(d)) => (a, b, c, d),
                _ => {
                    chain_ok = false;
                    break;
                }
            };
            if !(0..=1).contains(&is_method) || !(0..=100_000).contains(&argc) || gp_start != run {
                chain_ok = false;
                break;
            }
            run += argc;
            containers.push((owner, argc, is_method, gp_start));
        }
        if !chain_ok || run as usize != k {
            continue;
        }
        // Per-parameter owner runs must match the containers:
        // generic parameter idx is owned by container j
        // exactly when idx lies in j's [start, start+argc).
        let mut runs_ok = true;
        for (j, &(_, argc, _, gp_start)) in containers.iter().enumerate() {
            for idx in gp_start as usize..(gp_start + argc) as usize {
                if owners.get(idx) != Some(&(j as i32)) {
                    runs_ok = false;
                    break;
                }
            }
            if !runs_ok {
                break;
            }
        }
        if !runs_ok {
            continue;
        }
        // Back-pointers: typedefs point at type containers,
        // methods at method containers, each naming its owner.
        let mut back_ok = true;
        for (ti, rec) in typedefs.records.iter().enumerate() {
            if rec.generic_container >= 0 {
                match containers.get(rec.generic_container as usize) {
                    Some(&(owner, _, is_method, _)) if is_method == 0 && owner == ti as i32 => {}
                    _ => {
                        back_ok = false;
                        break;
                    }
                }
            }
        }
        if back_ok {
            for (mi, c) in method_cols.iter().enumerate() {
                if c[7] >= 0 {
                    match containers.get(c[7] as usize) {
                        Some(&(owner, _, is_method, _)) if is_method == 1 && owner == mi as i32 => {
                        }
                        _ => {
                            back_ok = false;
                            break;
                        }
                    }
                }
            }
        }
        if !back_ok {
            continue;
        }
        passing.push(GenericFit {
            gp_start: start,
            gp_count: k,
            constraints_start: c_start,
            constraint_count: c_count,
            containers_start: g_start,
            container_count: g_count,
        });
    }
    match passing.len() {
        0 => Err(DecodeError::NoFit {
            stage: "generic containers",
        }),
        1 => Ok(passing.pop().expect("one fit")),
        _ => Err(DecodeError::Ambiguous {
            stage: "generic containers",
        }),
    }
}

struct Images {
    count: usize,
    /// max over images of customAttributeStart + customAttributeCount.
    max_ca_end: i64,
}

/// Walk the image table from the typedef table's end: 40-byte
/// entries whose typeCount must accumulate to exactly the
/// typedef count, with cumulative typeStart.
fn walk_images(data: &[u8], start: usize, type_total: usize) -> Result<Images, DecodeError> {
    let mut count = 0usize;
    let mut tsum: usize = 0;
    let mut max_ca_end: i64 = 0;
    loop {
        if tsum == type_total {
            break;
        }
        let at = start + count * IMAGE_DEF_SIZE;
        if at + IMAGE_DEF_SIZE > data.len() {
            return Err(truncated("images"));
        }
        let type_start = raw_i32(data, at + 8).ok_or_else(|| truncated("images"))?;
        let type_count = raw_u32(data, at + 12).ok_or_else(|| truncated("images"))?;
        if type_start < 0 || type_start as usize != tsum {
            return Err(inconsistent(
                "images",
                format!("image {count} typeStart {type_start} != running total {tsum}"),
            ));
        }
        tsum += type_count as usize;
        if tsum > type_total {
            return Err(inconsistent(
                "images",
                "image typeCounts overshoot the typedef count",
            ));
        }
        let ca_start = raw_i32(data, at + 32).ok_or_else(|| truncated("images"))?;
        let ca_count = raw_u32(data, at + 36).ok_or_else(|| truncated("images"))?;
        max_ca_end = max_ca_end.max(i64::from(ca_start) + i64::from(ca_count));
        count += 1;
        if count > 1_000_000 {
            return Err(inconsistent("images", "image walk does not terminate"));
        }
    }
    if count == 0 {
        return Err(inconsistent(
            "images",
            "no images for a nonzero typedef table",
        ));
    }
    Ok(Images { count, max_ca_end })
}

/// Fit the assemblies phase by the family's measured
/// assembly-record signature (all 168 records on the
/// subject): field +0 is the record's own sequential index,
/// field +4 is a token carrying the 0x20 table byte, and
/// field +16 is the nameIndex, landing on a nonempty valid
/// UTF-8 heap string (mscorlib, UnityEngine.CoreModule, —).
fn fit_assemblies_phase(
    data: &[u8],
    start: usize,
    count: usize,
    heap: &[u8],
) -> Result<u8, DecodeError> {
    fn heap_str(heap: &[u8], idx: i32) -> Option<&[u8]> {
        if idx < 0 {
            return None;
        }
        let s = heap.get(idx as usize..)?;
        let end = s.iter().position(|&b| b == 0)?;
        Some(&s[..end])
    }
    let mut found: Vec<u8> = Vec::new();
    for phase in 0..=255u8 {
        let ok = (0..count).all(|a| {
            let base = start + a * ASSEMBLY_DEF_SIZE;
            dec_i32(data, base, phase) == Some(a as i32)
                && dec_u32(data, base + 4, phase).map(|t| t >> 24) == Some(0x20)
                && dec_i32(data, base + 16, phase)
                    .and_then(|idx| heap_str(heap, idx))
                    .map(|s| !s.is_empty() && std::str::from_utf8(s).is_ok())
                    .unwrap_or(false)
        });
        if ok {
            found.push(phase);
        }
    }
    match found.len() {
        0 => Err(DecodeError::NoFit {
            stage: "assemblies",
        }),
        1 => Ok(found[0]),
        _ => Err(DecodeError::Ambiguous {
            stage: "assemblies",
        }),
    }
}

/// A completed decode: the reconstructed standard metadata
/// plus the manifest of what was recovered, synthesized and
/// refused.
pub struct Decoded {
    pub bytes: Vec<u8>,
    pub manifest: Value,
}

fn heap_str_end(heap: &[u8], idx: i32) -> Option<usize> {
    if idx < 0 {
        return None;
    }
    let s = heap.get(idx as usize..)?;
    let nul = s.iter().position(|&b| b == 0)?;
    Some(idx as usize + nul + 1)
}

/// Decode a protected `global-metadata.dat` of the rung
/// family into the standard metadata it was repacked from.
/// Deterministic: the same input yields byte-identical
/// output. Any stage failure refuses the whole decode.
pub fn decode_bytes(data: &[u8]) -> Result<Decoded, DecodeError> {
    if data.len() < 4 {
        return Err(truncated("header"));
    }
    if raw_u32(data, 0) == Some(STD_MAGIC) {
        return Err(DecodeError::NotProtected);
    }

    // Stage 1: the literal chain fixes the head size, the
    // literal phase and the heap's start and phase.
    let lit = fit_literals(data)?;
    let lit_count = lit.entries.len();
    let lit_bytes = 8 * lit_count;
    let lit_start = lit.head;
    let lit_data_start = lit.head + lit_bytes;
    let lit_data_phase = fit_literal_data_phase(data, lit_data_start, &lit.entries)?;
    let shift = (lit.head - HEADER_SIZE) + 1;

    // Stage 2: the plaintext typedef table fixes every count.
    let typedefs = scan_typedefs(data, lit.heap_start)?;
    let type_total = typedefs.records.len();

    // Stage 3: the repacked method table.
    let (methods_start, methods_phase) =
        scan_methods(data, lit.heap_start, typedefs.start, typedefs.method_total)?;
    let methods_end = methods_start + METHOD_REPACK_SIZE * typedefs.method_total;

    // Stage 4: the property table ends 8 bytes into the
    // method table; its start follows from the method start.
    let prop_span = PROPERTY_DEF_SIZE * typedefs.property_total;
    if methods_start + 8 < prop_span {
        return Err(inconsistent(
            "properties",
            "property span overruns the method table start",
        ));
    }
    let prop_start = methods_start + 8 - prop_span;
    let prop_phase = fit_token_phase(
        data,
        prop_start,
        typedefs.property_total,
        PROPERTY_DEF_SIZE,
        16,
        TOKEN_PROPERTY,
        "properties",
    )?;

    // Stage 5: the heap size, by layout consistency. In
    // standard layout the property table starts at
    // 256 + literalBytes + literalDataBytes + heapSize
    // + 24 * eventTotal; the protected file shifts every body
    // offset by `shift` (the inserted head block plus the
    // inserted heap byte). The methods anchor cross-checks
    // the derivation independently.
    let head_body = HEADER_SIZE + lit_bytes + lit.data_size;
    let heap_size_i = prop_start as i64
        - shift as i64
        - head_body as i64
        - (EVENT_DEF_SIZE * typedefs.event_total) as i64;
    if heap_size_i <= 0 {
        return Err(inconsistent(
            "string heap",
            "layout accounting gives a non-positive heap size",
        ));
    }
    let heap_size = heap_size_i as usize;
    let methods_std = head_body + heap_size + EVENT_DEF_SIZE * typedefs.event_total + prop_span - 8;
    if methods_std + shift != methods_start {
        return Err(inconsistent(
            "string heap",
            format!(
                "methods anchor disagrees: layout puts the method table at {} (+{shift} shift), measured {}",
                methods_std, methods_start
            ),
        ));
    }
    let heap = dec_span(
        data,
        lit.heap_start + 1,
        heap_size,
        lit.heap_phase,
        "string heap",
    )?;

    // Stage 6: the encrypted/plaintext body sections.
    let string_literal = dec_span(data, lit_start, lit_bytes, lit.phase, "string literals")?;
    let string_literal_data = dec_span(
        data,
        lit_data_start,
        lit.data_size,
        lit_data_phase,
        "string literal data",
    )?;
    let properties = dec_span(data, prop_start, prop_span, prop_phase, "properties")?;
    let method_cols = decode_method_columns(data, methods_start, methods_phase, &typedefs)?;
    let (fields_start, fields_phase) =
        scan_fields(data, methods_end, typedefs.start, typedefs.field_total)?;
    let last_consumer_start = method_cols
        .iter()
        .filter(|c| c[6] >= 0)
        .map(|c| c[6] as usize)
        .last()
        .ok_or_else(|| inconsistent("methods", "no parameter-consuming method"))?;
    let (params_start, param_total) =
        scan_params(data, methods_end, fields_start, last_consumer_start)?;
    let methods = assemble_methods(&method_cols, param_total)?;
    let parameters = raw_span(
        data,
        params_start,
        PARAM_DEF_SIZE * param_total,
        "parameters",
    )?;
    let fields = dec_span(
        data,
        fields_start,
        FIELD_DEF_SIZE * typedefs.field_total,
        fields_phase,
        "fields",
    )?;
    let mut prev: Option<u32> = None;
    for f in 0..typedefs.field_total {
        let tok = raw_u32(&fields, f * FIELD_DEF_SIZE + 8).unwrap_or(0);
        let ok = tok >> 24 == 0x04
            && match prev {
                None => tok == TOKEN_FIELD + 1,
                Some(p) => tok == p + 1 || tok == TOKEN_FIELD + 1,
            };
        if !ok {
            return Err(inconsistent(
                "fields",
                format!("field {f} carries token {tok:#010x}"),
            ));
        }
        prev = Some(tok);
    }

    // Stage 7: the verbatim tail sections, located by
    // back-chaining the typedef counts from the typedef table,
    // with the generic partition fitted in the gap the chain
    // leaves between the field table and the nested types.
    let fields_end = fields_start + FIELD_DEF_SIZE * typedefs.field_total;
    let io_start = typedefs
        .start
        .checked_sub(8 * typedefs.interface_offset_total)
        .ok_or_else(|| inconsistent("interface offsets", "back-chain underflows"))?;
    let vt_start = io_start
        .checked_sub(4 * typedefs.vtable_total)
        .ok_or_else(|| inconsistent("vtable methods", "back-chain underflows"))?;
    let if_start = vt_start
        .checked_sub(4 * typedefs.interface_total)
        .ok_or_else(|| inconsistent("interfaces", "back-chain underflows"))?;
    let nt_start = if_start
        .checked_sub(4 * typedefs.nested_total)
        .ok_or_else(|| inconsistent("nested types", "back-chain underflows"))?;
    if nt_start < fields_end {
        return Err(inconsistent(
            "generic containers",
            "back-chain overruns the field table",
        ));
    }
    let generics = fit_generics(data, fields_end, nt_start, &typedefs, &method_cols)?;
    let generic_params = raw_span(
        data,
        generics.gp_start,
        GENERIC_PARAM_SIZE * generics.gp_count,
        "generic parameters",
    )?;
    let generic_constraints = raw_span(
        data,
        generics.constraints_start,
        4 * generics.constraint_count,
        "generic parameter constraints",
    )?;
    let generic_containers = raw_span(
        data,
        generics.containers_start,
        GENERIC_CONTAINER_SIZE * generics.container_count,
        "generic containers",
    )?;
    let nested_types = raw_span(data, nt_start, 4 * typedefs.nested_total, "nested types")?;
    let interfaces = raw_span(data, if_start, 4 * typedefs.interface_total, "interfaces")?;
    let vtable_methods = raw_span(data, vt_start, 4 * typedefs.vtable_total, "vtable methods")?;
    let interface_offsets = raw_span(
        data,
        io_start,
        8 * typedefs.interface_offset_total,
        "interface offsets",
    )?;
    let type_definitions = raw_span(
        data,
        typedefs.start,
        TYPE_DEF_SIZE * type_total,
        "type definitions",
    )?;

    // Stage 8: images and assemblies.
    let images_start = typedefs.start + TYPE_DEF_SIZE * type_total;
    let images = walk_images(data, images_start, type_total)?;
    let images_bytes = raw_span(data, images_start, IMAGE_DEF_SIZE * images.count, "images")?;
    let asm_start = images_start + IMAGE_DEF_SIZE * images.count;
    let asm_phase = fit_assemblies_phase(data, asm_start, images.count, &heap)?;
    let assemblies = dec_span(
        data,
        asm_start,
        ASSEMBLY_DEF_SIZE * images.count,
        asm_phase,
        "assemblies",
    )?;

    // Stage 9: the derived heap size must cover every string
    // index the decoded sections reference, with bounded
    // slack (the family's accounting allowance: the events
    // span plus a small margin).
    let mut max_ref_end = 0usize;
    let mut note_index = |idx: i32| -> Result<(), DecodeError> {
        let end = heap_str_end(&heap, idx).ok_or_else(|| {
            inconsistent(
                "string heap",
                format!("string index {idx} does not resolve inside the derived heap"),
            )
        })?;
        max_ref_end = max_ref_end.max(end);
        Ok(())
    };
    for i in 0..type_total {
        note_index(raw_i32(&type_definitions, i * TYPE_DEF_SIZE).unwrap_or(-1))?;
        note_index(raw_i32(&type_definitions, i * TYPE_DEF_SIZE + 4).unwrap_or(-1))?;
    }
    for c in &method_cols {
        note_index(c[2])?;
    }
    for p in 0..param_total {
        note_index(raw_i32(&parameters, p * PARAM_DEF_SIZE).unwrap_or(-1))?;
    }
    for f in 0..typedefs.field_total {
        note_index(raw_i32(&fields, f * FIELD_DEF_SIZE).unwrap_or(-1))?;
    }
    for p in 0..typedefs.property_total {
        note_index(raw_i32(&properties, p * PROPERTY_DEF_SIZE).unwrap_or(-1))?;
    }
    for g in 0..generics.gp_count {
        note_index(raw_i32(&generic_params, g * GENERIC_PARAM_SIZE + 4).unwrap_or(-1))?;
    }
    for im in 0..images.count {
        note_index(raw_i32(&images_bytes, im * IMAGE_DEF_SIZE).unwrap_or(-1))?;
    }
    for a in 0..images.count {
        note_index(raw_i32(&assemblies, a * ASSEMBLY_DEF_SIZE + 16).unwrap_or(-1))?;
    }
    let slack = heap_size - max_ref_end;
    if slack > EVENT_DEF_SIZE * typedefs.event_total + 4096 {
        return Err(inconsistent(
            "string heap",
            format!(
                "derived heap size {heap_size} leaves {slack} unreferenced bytes past the last referenced string"
            ),
        ));
    }

    // Stage 10: the synthesized sections. Events carry the
    // typedefs' counts and the standard token series but
    // placeholder linkage (the payloads are not in the
    // protected file); the attribute ranges are graceful-miss
    // entries sized to cover every image's true
    // custom-attribute window (the rung record's §5 rule).
    let mut events = Vec::with_capacity(EVENT_DEF_SIZE * typedefs.event_total);
    for i in 0..typedefs.event_total {
        put_i32(&mut events, 0);
        put_i32(&mut events, 0);
        put_i32(&mut events, -1);
        put_i32(&mut events, -1);
        put_i32(&mut events, -1);
        put_u32(&mut events, TOKEN_EVENT + 1 + i as u32);
    }
    if images.max_ca_end < 0 {
        return Err(inconsistent("images", "negative custom-attribute window"));
    }
    let range_count = (images.max_ca_end + 2) as usize;
    let mut attr_ranges = Vec::with_capacity(ATTR_RANGE_SIZE * range_count);
    for _ in 0..range_count {
        put_u32(&mut attr_ranges, 0xFFFF_FFFF);
        put_u32(&mut attr_ranges, 0);
    }

    // Stage 11: assemble the standard file. Section order is
    // the v29 header order; empty sections carry the pair
    // (header size, 0), the reference implementation's
    // convention.
    let empty: Vec<u8> = Vec::new();
    let named: [(&str, &Vec<u8>, Option<(usize, usize)>); SECTION_COUNT] = [
        (
            "stringLiteral",
            &string_literal,
            Some((lit_start, lit_bytes)),
        ),
        (
            "stringLiteralData",
            &string_literal_data,
            Some((lit_data_start, lit.data_size)),
        ),
        ("string", &heap, Some((lit.heap_start + 1, heap_size))),
        ("events", &events, None),
        ("properties", &properties, Some((prop_start, prop_span))),
        (
            "methods",
            &methods,
            Some((methods_start, methods_end - methods_start)),
        ),
        ("parameterDefaultValues", &empty, None),
        ("fieldDefaultValues", &empty, None),
        ("fieldAndParameterDefaultValueData", &empty, None),
        ("fieldMarshaledSizes", &empty, None),
        (
            "parameters",
            &parameters,
            Some((params_start, PARAM_DEF_SIZE * param_total)),
        ),
        (
            "fields",
            &fields,
            Some((fields_start, FIELD_DEF_SIZE * typedefs.field_total)),
        ),
        (
            "genericParameters",
            &generic_params,
            Some((generics.gp_start, GENERIC_PARAM_SIZE * generics.gp_count)),
        ),
        (
            "genericParameterConstraints",
            &generic_constraints,
            Some((generics.constraints_start, 4 * generics.constraint_count)),
        ),
        (
            "genericContainers",
            &generic_containers,
            Some((
                generics.containers_start,
                GENERIC_CONTAINER_SIZE * generics.container_count,
            )),
        ),
        (
            "nestedTypes",
            &nested_types,
            Some((nt_start, 4 * typedefs.nested_total)),
        ),
        (
            "interfaces",
            &interfaces,
            Some((if_start, 4 * typedefs.interface_total)),
        ),
        (
            "vtableMethods",
            &vtable_methods,
            Some((vt_start, 4 * typedefs.vtable_total)),
        ),
        (
            "interfaceOffsets",
            &interface_offsets,
            Some((io_start, 8 * typedefs.interface_offset_total)),
        ),
        (
            "typeDefinitions",
            &type_definitions,
            Some((typedefs.start, TYPE_DEF_SIZE * type_total)),
        ),
        (
            "images",
            &images_bytes,
            Some((images_start, IMAGE_DEF_SIZE * images.count)),
        ),
        (
            "assemblies",
            &assemblies,
            Some((asm_start, ASSEMBLY_DEF_SIZE * images.count)),
        ),
        ("fieldRefs", &empty, None),
        ("referencedAssemblies", &empty, None),
        ("attributeData", &empty, None),
        ("attributeDataRange", &attr_ranges, None),
        ("unresolvedVirtualCallParameterTypes", &empty, None),
        ("unresolvedVirtualCallParameterRanges", &empty, None),
        ("windowsRuntimeTypeNames", &empty, None),
        ("windowsRuntimeStrings", &empty, None),
        ("exportedTypeDefinitions", &empty, None),
    ];
    let mut out: Vec<u8> = Vec::with_capacity(HEADER_SIZE + data.len());
    put_u32(&mut out, STD_MAGIC);
    put_u32(&mut out, 29);
    let mut body: Vec<u8> = Vec::new();
    let mut pairs: Vec<(i32, i32)> = Vec::with_capacity(SECTION_COUNT);
    let mut layout: Vec<Value> = Vec::with_capacity(SECTION_COUNT);
    let mut off = HEADER_SIZE;
    for (name, bytes, span) in &named {
        if bytes.is_empty() {
            pairs.push((HEADER_SIZE as i32, 0));
        } else {
            pairs.push((off as i32, bytes.len() as i32));
            body.extend_from_slice(bytes);
        }
        layout.push(json!({
            "section": name,
            "protected_span": span.map(|(s, l)| json!([s, s + l])),
            "output_offset": if bytes.is_empty() { Value::Null } else { json!(off) },
            "output_size": bytes.len(),
        }));
        off += bytes.len();
    }
    for (o, s) in &pairs {
        put_i32(&mut out, *o);
        put_i32(&mut out, *s);
    }
    debug_assert_eq!(out.len(), HEADER_SIZE);
    out.extend_from_slice(&body);

    // Stage 12: parse-verify with the estate IL2CPP reader
    // and reconcile the headline counts.
    let md = crate::il2cpp_layout::parse_metadata(&out).map_err(|e| {
        inconsistent(
            "verification",
            format!("estate reader refused the reconstruction: {e}"),
        )
    })?;
    let (r_types, r_methods, r_fields, r_images, r_gps) = md.section_counts();
    let counts_ok = r_types == type_total
        && r_methods == typedefs.method_total
        && r_fields == typedefs.field_total
        && r_images == images.count
        && r_gps == generics.gp_count;
    if !counts_ok {
        return Err(inconsistent(
            "verification",
            format!(
                "reader counts (typedefs {r_types}, methods {r_methods}, fields {r_fields}, images {r_images}, generic params {r_gps}) disagree with the fitted counts ({type_total}, {}, {}, {}, {})",
                typedefs.method_total, typedefs.field_total, images.count, generics.gp_count
            ),
        ));
    }

    let recovered: Vec<Value> = [
        ("stringLiteral", lit_count),
        ("stringLiteralData", lit_count),
        ("string", max_ref_end),
        ("properties", typedefs.property_total),
        ("methods", typedefs.method_total),
        ("parameters", param_total),
        ("fields", typedefs.field_total),
        ("genericParameters", generics.gp_count),
        ("genericParameterConstraints", generics.constraint_count),
        ("genericContainers", generics.container_count),
        ("nestedTypes", typedefs.nested_total),
        ("interfaces", typedefs.interface_total),
        ("vtableMethods", typedefs.vtable_total),
        ("interfaceOffsets", typedefs.interface_offset_total),
        ("typeDefinitions", type_total),
        ("images", images.count),
        ("assemblies", images.count),
    ]
    .iter()
    .map(|(name, n)| json!({"section": name, "entries": n}))
    .collect();
    let manifest = json!({
        "tool": "decode_protected_metadata",
        "family": "vendor metadata repack characterised by the Hypnosis2 metadata rung (record hypnosis2-metadata-rung-20261215 §8)",
        "input": {"bytes": data.len(), "sha256": sha256_hex(data)},
        "fitted": {
            "head_size": lit.head,
            "inserted_head_block_bytes": lit.head - HEADER_SIZE,
            "literal_phase": format!("{:#04x}", lit.phase),
            "literal_count": lit_count,
            "literal_data_phase": format!("{:#04x}", lit_data_phase),
            "heap_phase": format!("{:#04x}", lit.heap_phase),
            "heap_inserted_bytes": 1,
            "heap_size_derived": heap_size,
            "heap_last_referenced_string_end": max_ref_end,
            "properties_phase": format!("{:#04x}", prop_phase),
            "methods_phase": format!("{:#04x}", methods_phase),
            "fields_phase": format!("{:#04x}", fields_phase),
            "assemblies_phase": format!("{:#04x}", asm_phase),
        },
        "layout": layout,
        "recovered": recovered,
        "synthesized": [
            {"section": "header", "basis": "synthesized from the measured body layout; the protected head's own values are pair-permuted and sparsely deviated (rung record §3)"},
            {"section": "events", "entries": typedefs.event_total, "basis": "placeholder entries: correct counts and token series, add/remove method linkage -1 (rung record §6.1)"},
            {"section": "attributeDataRange", "entries": range_count, "basis": "graceful-miss entries (start -1 as u32, count 0) sized to cover the images' true custom-attribute windows (rung record §5)"},
            {"item": "method 0 flags/iflags/slot", "basis": "synthesized (0x0093 / 0 / 0xFFFF); the true values share the property table's final-entry overlap and are unrecoverable (rung record §6.3)"},
        ],
        "refused": [
            {"item": "events payloads", "reason": "not located in the protected file (rung record §6.1); placeholder entries synthesized instead"},
            {"item": "parameterDefaultValues / fieldDefaultValues / fieldAndParameterDefaultValueData / fieldMarshaledSizes", "reason": "the default-value quartet was not located in the protected file (rung record §6.2); emitted empty — default values read as type defaults"},
            {"item": "attributeData", "reason": "the custom-attribute data blob was not segmented in the protected file (rung record §6.4); emitted empty, attribute lookups miss gracefully"},
            {"item": "referencedAssemblies / fieldRefs", "reason": "not located in the protected file (rung record §6.4); emitted empty"},
            {"item": "method repack c5 column", "reason": format!("{} values dropped: the column's identity is unpinned and the v29 reader does not read it (rung record §5)", typedefs.method_total)},
            {"item": "protected head block", "reason": "the inserted block after the 256-byte header region is uncharacterised (rung record §6.5); the standard header is synthesized from the measured layout"},
        ],
        "verification": {
            "reader": "fathom-native il2cpp_layout::parse_metadata",
            "type_definitions": type_total,
            "methods": typedefs.method_total,
            "parameters": param_total,
            "fields": typedefs.field_total,
            "properties": typedefs.property_total,
            "events": typedefs.event_total,
            "images": images.count,
            "generic_parameters": generics.gp_count,
            "generic_containers": generics.container_count,
            "counts_reconciled": true,
        },
        "output": {"bytes": out.len(), "sha256": sha256_hex(&out)},
    });
    Ok(Decoded {
        bytes: out,
        manifest,
    })
}

/// `decode_protected_metadata` handler: read the protected
/// metadata under `target`, write the reconstruction and its
/// manifest under `output_dir`, and return the manifest as
/// evidence. A refusal writes nothing.
pub fn decode_protected_metadata(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let out_dir = paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let data = std::fs::read(&target).map_err(|e| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot read {}: {e}", target.display()),
        )
        .with_target(target.display().to_string())
    })?;
    let decoded = decode_bytes(&data)
        .map_err(|e| FathomError::new(ErrorCode::InvalidRequest, e.to_string()))?;
    let out_path = out_dir.join("global-metadata.plain.dat");
    std::fs::write(&out_path, &decoded.bytes).map_err(|e| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot write {}: {e}", out_path.display()),
        )
    })?;
    let manifest_path = out_dir.join("decode-manifest.json");
    std::fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&decoded.manifest).unwrap_or_default(),
    )
    .map_err(|e| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot write {}: {e}", manifest_path.display()),
        )
    })?;
    let mut evidence = Evidence::new("decode_protected_metadata", "fathom-native");
    evidence.add_finding(Finding::new(
        "protected_metadata_decode",
        Confidence::Observed,
        decoded.manifest.clone(),
    ));
    if let Some(refused) = decoded.manifest.get("refused").and_then(|r| r.as_array()) {
        for item in refused {
            let name = item
                .get("item")
                .and_then(|v| v.as_str())
                .unwrap_or("residual");
            let reason = item.get("reason").and_then(|v| v.as_str()).unwrap_or("");
            evidence.add_unknown(name, reason);
        }
    }
    evidence.coverage.examined = 17;
    evidence.coverage.total = SECTION_COUNT as u64;
    evidence.coverage.exhaustive = false;
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PHI_L: u8 = 0x21;
    const PHI_D: u8 = 0x37;
    const PHI_H: u8 = 0x99;
    const PHI_P: u8 = 0xBB;
    const PHI_M: u8 = 0xCD;
    const PHI_F: u8 = 0x55;
    const PHI_A: u8 = 0x21;

    fn wi(v: &mut Vec<u8>, x: i32) {
        v.extend_from_slice(&x.to_le_bytes());
    }
    fn wu(v: &mut Vec<u8>, x: u32) {
        v.extend_from_slice(&x.to_le_bytes());
    }
    fn wh(v: &mut Vec<u8>, x: u16) {
        v.extend_from_slice(&x.to_le_bytes());
    }

    fn enc_into(out: &mut Vec<u8>, plain: &[u8], phase: u8) {
        let base = out.len();
        for (j, &b) in plain.iter().enumerate() {
            out.push(b ^ ks(base + j, phase));
        }
    }

    /// Assemble a standard file from 31 section bodies in
    /// header order, using the (256, 0) empty-pair convention.
    fn assemble_std(sections: &[Vec<u8>; SECTION_COUNT]) -> Vec<u8> {
        let mut out = Vec::new();
        put_u32(&mut out, STD_MAGIC);
        put_u32(&mut out, 29);
        let mut body = Vec::new();
        let mut pairs = Vec::new();
        let mut off = HEADER_SIZE;
        for s in sections {
            if s.is_empty() {
                pairs.push((HEADER_SIZE as i32, 0));
            } else {
                pairs.push((off as i32, s.len() as i32));
                body.extend_from_slice(s);
                off += s.len();
            }
        }
        for (o, s) in pairs {
            put_i32(&mut out, o);
            put_i32(&mut out, s);
        }
        out.extend_from_slice(&body);
        out
    }

    /// Build the fixture pair: a small standard v29 metadata
    /// file (3 typedefs, 5 methods, 4 parameters, 3 fields,
    /// 2 properties, 2 events, 3 generic parameters in 2
    /// containers, 1 image/assembly) and its protected form
    /// under the rung family's transform.
    fn fixture() -> (Vec<u8>, Vec<u8>) {
        // -- heap (256 bytes; anchors at 0/29/42) --
        let mut heap = vec![0u8; 256];
        let put = |heap: &mut Vec<u8>, off: usize, s: &str| -> i32 {
            heap[off..off + s.len()].copy_from_slice(s.as_bytes());
            heap[off + s.len()] = 0;
            off as i32
        };
        put(&mut heap, 0, "mscorlib");
        put(&mut heap, 29, "mscorlib.dll");
        put(&mut heap, 42, "<Module>");
        let ns_game = put(&mut heap, 51, "Game");
        let n_player = put(&mut heap, 56, "Player");
        let n_enemy = put(&mut heap, 63, "Enemy");
        let n_nested = put(&mut heap, 69, "Nested");
        let n_image = put(&mut heap, 76, "Game.dll");
        let f_a = put(&mut heap, 85, "fieldA");
        let f_b = put(&mut heap, 92, "fieldB");
        let f_c = put(&mut heap, 99, "fieldC");
        let p_a = put(&mut heap, 106, "propA");
        let p_b = put(&mut heap, 112, "propB");
        let pa_a = put(&mut heap, 118, "paramA");
        let pa_b = put(&mut heap, 125, "paramB");
        let pa_c = put(&mut heap, 132, "paramC");
        let pa_d = put(&mut heap, 139, "paramD");
        let g_t = put(&mut heap, 146, "T");
        let g_u = put(&mut heap, 148, "U");
        let g_v = put(&mut heap, 150, "V");
        let m_0 = put(&mut heap, 152, "mZero");
        let m_1 = put(&mut heap, 158, "mOne");
        let m_2 = put(&mut heap, 163, "mTwo");
        let m_3 = put(&mut heap, 168, "mThree");
        let m_4 = put(&mut heap, 175, "mFour");

        // -- literals --
        let lit_texts: [&[u8]; 6] = [
            b"hello world, this is a literal",
            "wörld — ünïcode text here".as_bytes(),
            b"",
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            b"The quick brown fox jumps",
            b"0123456789",
        ];
        let mut lit = Vec::new();
        let mut lit_data = Vec::new();
        for t in lit_texts {
            wi(&mut lit, t.len() as i32);
            wi(&mut lit, lit_data.len() as i32);
            lit_data.extend_from_slice(t);
        }

        // -- events (placeholder form, as synthesized) --
        let mut events = Vec::new();
        for i in 0..2u32 {
            wi(&mut events, 0);
            wi(&mut events, 0);
            wi(&mut events, -1);
            wi(&mut events, -1);
            wi(&mut events, -1);
            wu(&mut events, TOKEN_EVENT + 1 + i);
        }

        // -- methods (standard 32-byte entries) --
        // (name, decl, ret, paramStart, gc, token, flags, iflags, slot, pcount)
        let method_rows: [(i32, i32, i32, i32, i32, u32, u16, u16, u16, u16); 5] = [
            (m_0, 0, 0, 0, -1, TOKEN_METHOD + 1, 0x0093, 0, 0xFFFF, 2),
            (m_1, 0, 1, 2, -1, TOKEN_METHOD + 2, 0x0006, 0, 0, 0),
            (m_2, 1, 0, 2, -1, TOKEN_METHOD + 1, 0x0001, 2, 1, 1),
            (m_3, 1, 2, 3, -1, TOKEN_METHOD + 2, 0x0010, 0, 2, 0),
            (m_4, 2, 0, 3, 1, TOKEN_METHOD + 3, 0x0006, 1, 3, 1),
        ];
        let mut methods = Vec::new();
        for (name, decl, ret, ps, gc, tok, fl, ifl, slot, pc) in method_rows {
            wi(&mut methods, name);
            wi(&mut methods, decl);
            wi(&mut methods, ret);
            wi(&mut methods, ps);
            wi(&mut methods, gc);
            wu(&mut methods, tok);
            wh(&mut methods, fl);
            wh(&mut methods, ifl);
            wh(&mut methods, slot);
            wh(&mut methods, pc);
        }

        // -- parameters / fields --
        let mut params = Vec::new();
        for (i, n) in [pa_a, pa_b, pa_c, pa_d].iter().enumerate() {
            wi(&mut params, *n);
            // Segmented series, as the subject measures.
            wu(&mut params, TOKEN_PARAM + [1, 2, 1, 2][i]);
            wi(&mut params, (i % 3) as i32);
        }
        let mut fields = Vec::new();
        for (i, n) in [f_a, f_b, f_c].iter().enumerate() {
            wi(&mut fields, *n);
            wi(&mut fields, i as i32);
            // Segmented series, as the subject measures.
            wu(&mut fields, TOKEN_FIELD + [1, 2, 1][i]);
        }

        // -- generics: 3 params (owners 0,0,1), 1 constraint,
        //    2 containers (type: owner 0 argc 2; method: owner 4 argc 1) --
        let mut gps = Vec::new();
        for (owner, name, cs, cc, num) in [
            (0, g_t, 0i32, 1i32, 0u16),
            (0, g_u, 1, 0, 1),
            (1, g_v, 1, 0, 0),
        ] {
            wi(&mut gps, owner);
            wi(&mut gps, name);
            wh(&mut gps, cs as u16);
            wh(&mut gps, cc as u16);
            wh(&mut gps, num);
            wh(&mut gps, 0);
        }
        let mut constraints = Vec::new();
        wi(&mut constraints, 7);
        let mut containers = Vec::new();
        for (owner, argc, is_method, start) in [(0, 2, 0, 0), (4, 1, 1, 2)] {
            wi(&mut containers, owner);
            wi(&mut containers, argc);
            wi(&mut containers, is_method);
            wi(&mut containers, start);
        }

        // -- tail verbatim sections --
        let mut nested = Vec::new();
        wi(&mut nested, 2);
        let mut interfaces = Vec::new();
        wi(&mut interfaces, 1);
        let mut vtable = Vec::new();
        for m in [0u32, 1, 2, 4] {
            wu(&mut vtable, m);
        }
        let mut ioffsets = Vec::new();
        wi(&mut ioffsets, 1);
        wi(&mut ioffsets, 0);

        // -- typedefs --
        // (name, ns, byval, decl, parent, elem, gc, flags, fieldStart,
        //  methodStart, eventStart, propStart, nestedStart, ifStart,
        //  vtableStart, ioStart, [m,p,f,e,nt,v,i,io] counts, bitfield)
        let td_rows: [(
            i32,
            i32,
            i32,
            i32,
            i32,
            i32,
            i32,
            u32,
            i32,
            i32,
            i32,
            i32,
            i32,
            i32,
            i32,
            i32,
            [u16; 8],
        ); 3] = [
            (
                n_player,
                ns_game,
                0,
                -1,
                -1,
                0,
                0,
                0x100001,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                [2, 1, 2, 1, 1, 2, 1, 1],
            ),
            (
                n_enemy,
                ns_game,
                1,
                -1,
                0,
                0,
                -1,
                0,
                2,
                2,
                1,
                1,
                1,
                1,
                2,
                1,
                [2, 1, 1, 1, 0, 1, 0, 0],
            ),
            (
                n_nested,
                ns_game,
                2,
                0,
                0,
                0,
                -1,
                0,
                3,
                4,
                2,
                2,
                1,
                1,
                3,
                1,
                [1, 0, 0, 0, 0, 1, 0, 0],
            ),
        ];
        let mut typedefs = Vec::new();
        for (i, r) in td_rows.iter().enumerate() {
            wi(&mut typedefs, r.0);
            wi(&mut typedefs, r.1);
            wi(&mut typedefs, r.2);
            wi(&mut typedefs, r.3);
            wi(&mut typedefs, r.4);
            wi(&mut typedefs, r.5);
            wi(&mut typedefs, r.6);
            wu(&mut typedefs, r.7);
            for v in [r.8, r.9, r.10, r.11, r.12, r.13, r.14, r.15] {
                wi(&mut typedefs, v);
            }
            for c in r.16 {
                wh(&mut typedefs, c);
            }
            wu(&mut typedefs, 0); // bitfield
            // Permuted token order, as the family stores it
            // (the decoder copies the table verbatim).
            wu(&mut typedefs, TOKEN_TYPE_DEF + [1, 3, 2][i]);
        }

        // -- images / assemblies --
        let mut images = Vec::new();
        wi(&mut images, n_image);
        wi(&mut images, 0);
        wi(&mut images, 0);
        wu(&mut images, 3);
        wi(&mut images, 0);
        wu(&mut images, 0);
        wi(&mut images, 0);
        wu(&mut images, 0);
        wi(&mut images, 0); // customAttributeStart
        wu(&mut images, 3); // customAttributeCount -> max_ca_end 3
        let mut assemblies = Vec::new();
        wi(&mut assemblies, 0); // record index
        wu(&mut assemblies, 0x2000_0001); // token
        wi(&mut assemblies, 0);
        wi(&mut assemblies, 0);
        wi(&mut assemblies, 0); // nameIndex -> "mscorlib"
        assemblies.extend_from_slice(&[0u8; 44]);

        // -- attribute ranges (synthesized form) --
        let mut attr_ranges = Vec::new();
        for _ in 0..5 {
            wu(&mut attr_ranges, 0xFFFF_FFFF);
            wu(&mut attr_ranges, 0);
        }

        // -- properties: entry 1's attrs/token are whatever the
        //    overlap bytes decrypt to; compute them from the
        //    layout before assembling either file. --
        let head = 384usize;
        let prop_start = head + lit.len() + lit_data.len() + (1 + heap.len()) + events.len();
        let methods_start = prop_start + 2 * PROPERTY_DEF_SIZE - 8;
        // Method 0 repack head: c0 = flags | iflags<<16, c1 = slot | junk<<16.
        let c0 = 0x0000_0093u32;
        let c1 = 0x1234_FFFFu32;
        let mut plain8 = Vec::new();
        wu(&mut plain8, c0);
        wu(&mut plain8, c1);
        let mut tail = [0u8; 8];
        for k in 0..8 {
            let stored = plain8[k] ^ ks(methods_start + k, PHI_M);
            tail[k] = stored ^ ks(prop_start + 2 * PROPERTY_DEF_SIZE - 8 + k, PHI_P);
        }
        let attrs1 = i32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]);
        let token1 = u32::from_le_bytes([tail[4], tail[5], tail[6], tail[7]]);
        let mut props = Vec::new();
        wi(&mut props, p_a);
        wi(&mut props, 0);
        wi(&mut props, -1);
        wi(&mut props, 0x0006);
        wu(&mut props, TOKEN_PROPERTY + 1);
        wi(&mut props, p_b);
        wi(&mut props, 2);
        wi(&mut props, -1);
        wi(&mut props, attrs1);
        wu(&mut props, token1);

        // -- assemble the standard file --
        let empty: Vec<u8> = Vec::new();
        let mut sections: [Vec<u8>; SECTION_COUNT] = Default::default();
        sections[0] = lit.clone();
        sections[1] = lit_data.clone();
        sections[2] = heap.clone();
        sections[3] = events.clone();
        sections[4] = props.clone();
        sections[5] = methods.clone();
        sections[10] = params.clone();
        sections[11] = fields.clone();
        sections[12] = gps.clone();
        sections[13] = constraints.clone();
        sections[14] = containers.clone();
        sections[15] = nested.clone();
        sections[16] = interfaces.clone();
        sections[17] = vtable.clone();
        sections[18] = ioffsets.clone();
        sections[19] = typedefs.clone();
        sections[20] = images.clone();
        sections[21] = assemblies.clone();
        sections[25] = attr_ranges.clone();
        let _ = empty;
        let std_file = assemble_std(&sections);

        // -- repack the methods (36-byte entries) --
        let mut repacked = Vec::new();
        for e in 0..5 {
            let b = &methods[e * 32..(e + 1) * 32];
            let gi = |o: usize| i32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
            let gh = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
            let (name, decl, ret, ps, gc) = (gi(0), gi(4), gi(8), gi(12), gi(16));
            let tok = gi(20) as u32;
            let (fl, ifl, slot, pc) = (gh(24), gh(26), gh(28), gh(30));
            let junk: u32 = if e == 0 { 0x1234 } else { 0xAAAA };
            wi(&mut repacked, (fl as i32) | ((ifl as i32) << 16)); // c0
            wi(&mut repacked, (slot as i32) | ((junk as i32) << 16)); // c1
            wi(&mut repacked, name); // c2
            wi(&mut repacked, decl); // c3
            wi(&mut repacked, ret); // c4
            wi(&mut repacked, 0x0800_0000 + e as i32); // c5
            wi(&mut repacked, if pc > 0 { ps } else { -1 }); // c6
            wi(&mut repacked, gc); // c7
            wu(&mut repacked, tok); // c8
        }

        // -- assemble the protected file --
        let mut prot = vec![0xDDu8; 256];
        prot.extend_from_slice(&[0xCCu8; 128]);
        enc_into(&mut prot, &lit, PHI_L);
        enc_into(&mut prot, &lit_data, PHI_D);
        prot.push(0x42);
        enc_into(&mut prot, &heap, PHI_H);
        prot.extend_from_slice(&[0x55u8; 48]); // events region (payloads not carried)
        debug_assert_eq!(prot.len(), prop_start);
        enc_into(&mut prot, &props[..2 * PROPERTY_DEF_SIZE - 8], PHI_P);
        debug_assert_eq!(prot.len(), methods_start);
        enc_into(&mut prot, &repacked, PHI_M);
        prot.extend_from_slice(&[0x77u8; 37]); // the uncharacterised gap
        prot.extend_from_slice(&params);
        enc_into(&mut prot, &fields, PHI_F);
        prot.extend_from_slice(&gps);
        prot.extend_from_slice(&constraints);
        prot.extend_from_slice(&containers);
        prot.extend_from_slice(&nested);
        prot.extend_from_slice(&interfaces);
        prot.extend_from_slice(&vtable);
        prot.extend_from_slice(&ioffsets);
        prot.extend_from_slice(&typedefs);
        prot.extend_from_slice(&images);
        enc_into(&mut prot, &assemblies, PHI_A);
        prot.extend_from_slice(&[0x99u8; 23]); // tail

        (std_file, prot)
    }

    #[test]
    fn round_trip_recovers_the_standard_file_byte_exact() {
        let (std_file, prot) = fixture();
        let decoded = decode_bytes(&prot).expect("protected fixture must decode");
        assert_eq!(decoded.bytes, std_file, "decode(protect(x)) must be x");
        let v = &decoded.manifest["verification"];
        assert_eq!(v["type_definitions"], 3);
        assert_eq!(v["methods"], 5);
        assert_eq!(v["parameters"], 4);
        assert_eq!(v["fields"], 3);
        assert_eq!(v["properties"], 2);
        assert_eq!(v["counts_reconciled"], true);
    }

    #[test]
    fn decode_is_deterministic() {
        let (_, prot) = fixture();
        let a = decode_bytes(&prot).expect("first decode");
        let b = decode_bytes(&prot).expect("second decode");
        assert_eq!(a.bytes, b.bytes);
        assert_eq!(a.manifest, b.manifest);
    }

    #[test]
    fn standard_file_is_refused_as_not_protected() {
        let (std_file, _) = fixture();
        match decode_bytes(&std_file) {
            Err(DecodeError::NotProtected) => {}
            other => panic!(
                "expected NotProtected refusal, got {:?}",
                other.map(|d| d.bytes.len())
            ),
        }
    }

    #[test]
    fn truncated_protected_file_is_refused() {
        let (_, prot) = fixture();
        let cut = &prot[..prot.len() / 2];
        match decode_bytes(cut) {
            Err(DecodeError::NoFit { .. }) | Err(DecodeError::Truncated { .. }) => {}
            other => panic!(
                "expected a named refusal on the truncated file, got {:?}",
                other.map(|d| d.bytes.len())
            ),
        }
    }
}
