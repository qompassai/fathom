//! Skipdata disassembly census: the R1/R2B static-RE
//! pattern for protected PEs whose `.pdata` is void,
//! codified (R1 §9 GAP-1, carried by R2B §9).
//!
//! The pattern, as proven by the programme probes
//! (R1 probe 6; R2B probes 3/4/9):
//!
//! - Disassembly is SKIPDATA with an invalid-instruction
//!   guard throughout: bytes that do not decode are
//!   skipped one at a time and counted as data, never
//!   silently absorbed into a neighbouring instruction.
//!   A decoder without skipdata desynchronises on the
//!   first data byte and every count after it is void —
//!   the FC-4 instrument-void lesson. This tool therefore
//!   reports, per range, both the skipdata instruction
//!   count and the data-byte count, plus the address at
//!   which a strict (non-skipdata) decode would have
//!   stopped, so the dependence on skipdata semantics is
//!   always visible in the output.
//! - Function boundaries come from int3 segmentation —
//!   segments between runs of >= 2 0xCC bytes — because
//!   this build class's `.pdata` does not decode as a
//!   plain runtime-function table.
//! - Caller censuses are VERIFIED: a raw E8 rel32 scan
//!   proposes candidates, and a candidate counts only
//!   when a skipdata decode of its containing segment
//!   confirms a direct call at that exact address to
//!   that exact target. Raw E8 bytes inside immediates
//!   or data are never counted.
//! - Lane accounting: per range, the memory operands
//!   whose displacement is a named object lane
//!   ({0, 4, 8, 0x10, 0x18, 0x20, 0x28, 0x30}) with a
//!   non-stack base register, and the indexed-operand
//!   count — the reads a lane analysis must account for.
//!
//! The decoder is iced-x86 (the estate's existing
//! disassembly dependency, fathom-observe's watchpoint
//! seam), driven in skipdata mode by this module. The
//! target is read, never executed.

use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::ARCHIVE_TARGET_BYTES_MAX;
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

use crate::resources::{PeSection, parse_pe};

/// Default image base: the standard x86-64 DLL load
/// address the probes' virtual addresses assume.
const DEFAULT_IMAGE_BASE: u64 = 0x1800_0000_0;
/// Caller-census target bound (the R2B census used 5).
const CALL_TARGETS_MAX: usize = 16;
/// Range bound (the R2B cluster census used 20).
const RANGES_MAX: usize = 64;
/// The object-lane displacements the lane accounting
/// names (R2B probe 3's set).
const LANES: [u64; 8] = [0, 4, 8, 0x10, 0x18, 0x20, 0x28, 0x30];

fn unsupported(message: String) -> FathomError {
    FathomError::new(ErrorCode::UnsupportedTarget, message)
}

fn integrity(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

/// The raw bytes of one section that are present in
/// the file.
fn section_bytes<'a>(bytes: &'a [u8], section: &PeSection) -> &'a [u8] {
    let start = section.raw_pointer as usize;
    if start >= bytes.len() {
        return &[];
    }
    let end = (start + section.raw_size as usize).min(bytes.len());
    &bytes[start..end]
}

/// Int3 segmentation (R2B probe 2/9): segments of
/// `blob` (whose first byte lives at `base`) split by
/// runs of >= 2 0xCC bytes. Returns (start, end) VA
/// pairs, end exclusive.
pub fn int3_segments(blob: &[u8], base: u64) -> Vec<(u64, u64)> {
    let mut segments = Vec::new();
    let mut i = 0usize;
    let mut start: Option<usize> = None;
    while i < blob.len() {
        if blob[i] == 0xCC && i + 1 < blob.len() && blob[i + 1] == 0xCC {
            if let Some(s) = start.take() {
                segments.push((base + s as u64, base + i as u64));
            }
            while i < blob.len() && blob[i] == 0xCC {
                i += 1;
            }
        } else {
            if start.is_none() {
                start = Some(i);
            }
            i += 1;
        }
    }
    if let Some(s) = start {
        segments.push((base + s as u64, base + blob.len() as u64));
    }
    segments
}

/// One range's skipdata decode, fully accounted.
#[derive(Default)]
pub struct RangeDecode {
    /// Instructions decoded (data bytes excluded).
    pub instructions: u64,
    /// Bytes skipped as undecodable (the skipdata
    /// `.byte` units).
    pub data_bytes: u64,
    /// Direct-call target -> site count.
    pub direct_calls: BTreeMap<u64, u64>,
    /// Verified direct-call sites: (site, target).
    pub direct_call_sites: Vec<(u64, u64)>,
    /// Calls through a register, memory operand or
    /// import slot — never resolvable to a static
    /// target, counted so they cannot hide.
    pub indirect_calls: u64,
    /// RIP-relative memory target -> reference count.
    pub rip_refs: BTreeMap<u64, u64>,
    /// (base register, lane displacement) -> count.
    pub lane_hits: BTreeMap<(String, u64), u64>,
    /// Memory operands carrying an index register.
    pub indexed_operands: u64,
    /// Address of the first undecodable byte — where
    /// a strict (non-skipdata) decode stops. None when
    /// the range decodes clean end to end.
    pub strict_stop: Option<u64>,
}

/// Skipdata-decode `bytes` (first byte at `base`) and
/// account every instruction. Undecodable bytes are
/// skipped singly and counted; decoding always
/// resynchronises at the next byte, which is exactly
/// the property the census numbers rest on.
pub fn decode_range(bytes: &[u8], base: u64) -> RangeDecode {
    let mut out = RangeDecode::default();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let ip = base + offset as u64;
        let mut decoder =
            iced_x86::Decoder::with_ip(64, &bytes[offset..], ip, iced_x86::DecoderOptions::NONE);
        if !decoder.can_decode() {
            break;
        }
        let mut instruction = iced_x86::Instruction::default();
        decoder.decode_out(&mut instruction);
        if instruction.is_invalid() || instruction.len() == 0 {
            out.data_bytes += 1;
            if out.strict_stop.is_none() {
                out.strict_stop = Some(ip);
            }
            offset += 1;
            continue;
        }
        out.instructions += 1;
        let length = instruction.len();
        if instruction.mnemonic() == iced_x86::Mnemonic::Call {
            match instruction.op0_kind() {
                iced_x86::OpKind::NearBranch16
                | iced_x86::OpKind::NearBranch32
                | iced_x86::OpKind::NearBranch64 => {
                    let target = instruction.near_branch_target();
                    *out.direct_calls.entry(target).or_default() += 1;
                    out.direct_call_sites.push((ip, target));
                }
                _ => {
                    out.indirect_calls += 1;
                }
            }
        }
        for op in 0..instruction.op_count() {
            if instruction.op_kind(op) != iced_x86::OpKind::Memory {
                continue;
            }
            let base_reg = instruction.memory_base();
            if base_reg == iced_x86::Register::RIP {
                *out.rip_refs
                    .entry(instruction.ip_rel_memory_address())
                    .or_default() += 1;
                continue;
            }
            if instruction.memory_index() != iced_x86::Register::None {
                out.indexed_operands += 1;
            }
            let displacement = instruction.memory_displacement64();
            if LANES.contains(&displacement)
                && !matches!(
                    base_reg,
                    iced_x86::Register::None
                        | iced_x86::Register::RSP
                        | iced_x86::Register::RBP
                        | iced_x86::Register::ESP
                        | iced_x86::Register::EBP
                )
            {
                let name = format!("{base_reg:?}").to_lowercase();
                *out.lane_hits.entry((name, displacement)).or_default() += 1;
            }
        }
        offset += length;
    }
    out
}

/// The verified caller census (R2B probe 9): raw E8
/// rel32 candidates over `text`, each confirmed by a
/// skipdata decode of its containing int3 segment.
/// Returns target -> sorted verified call sites, and
/// the raw candidate count per target (the difference
/// is the false-positive load the verification step
/// exists to reject).
pub fn caller_census(
    text: &[u8],
    text_va: u64,
    targets: &BTreeSet<u64>,
) -> (BTreeMap<u64, Vec<u64>>, BTreeMap<u64, u64>) {
    let mut candidates: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    if text.len() >= 5 {
        for i in 0..text.len() - 4 {
            if text[i] != 0xE8 {
                continue;
            }
            let rel = i32::from_le_bytes(text[i + 1..i + 5].try_into().expect("4 bytes"));
            let site = text_va + i as u64;
            let target = (site as i64 + 5 + i64::from(rel)) as u64;
            if targets.contains(&target) {
                candidates.entry(target).or_default().push(site);
            }
        }
    }
    let raw_counts: BTreeMap<u64, u64> = candidates
        .iter()
        .map(|(target, sites)| (*target, sites.len() as u64))
        .collect();
    let segments = int3_segments(text, text_va);
    let starts: Vec<u64> = segments.iter().map(|segment| segment.0).collect();
    let mut decoded: HashMap<u64, RangeDecode> = HashMap::new();
    let mut verified: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for (target, sites) in &candidates {
        for site in sites {
            let index = match starts.partition_point(|start| start <= site) {
                0 => continue,
                n => n - 1,
            };
            let (seg_start, seg_end) = segments[index];
            if *site >= seg_end {
                continue;
            }
            let decode = decoded.entry(seg_start).or_insert_with(|| {
                let from = (seg_start - text_va) as usize;
                let to = (seg_end - text_va) as usize;
                decode_range(&text[from..to], seg_start)
            });
            if decode
                .direct_call_sites
                .contains(&(*site, *target))
            {
                verified.entry(*target).or_default().push(*site);
            }
        }
    }
    (verified, raw_counts)
}

fn hex_map_json(map: &BTreeMap<u64, u64>) -> Value {
    let object: serde_json::Map<String, Value> = map
        .iter()
        .map(|(key, count)| (format!("0x{key:x}"), json!(count)))
        .collect();
    Value::Object(object)
}

fn range_json(start: u64, end: u64, decode: &RangeDecode) -> Value {
    let lanes: serde_json::Map<String, Value> = decode
        .lane_hits
        .iter()
        .map(|((base, disp), count)| (format!("{base}+0x{disp:x}"), json!(count)))
        .collect();
    json!({
        "start": format!("0x{start:x}"),
        "end": format!("0x{end:x}"),
        "instructions": decode.instructions,
        "data_bytes": decode.data_bytes,
        "direct_calls": hex_map_json(&decode.direct_calls),
        "indirect_calls": decode.indirect_calls,
        "rip_refs": hex_map_json(&decode.rip_refs),
        "lane_hits": Value::Object(lanes),
        "indexed_operands": decode.indexed_operands,
        "strict_stop": decode.strict_stop.map(|at| format!("0x{at:x}")),
    })
}

fn parse_hex_u64(text: &str, what: &str) -> Result<u64, FathomError> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    u64::from_str_radix(digits, 16).map_err(|_| {
        unsupported(format!(
            "skipdata_census: {what} value {text:?} is not a hexadecimal address"
        ))
    })
}

/// `census_skipdata_disassembly`: the R1/R2B skipdata
/// census over one PE's `.text`.
pub fn census_skipdata_disassembly(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, ARCHIVE_TARGET_BYTES_MAX)?;
    let bytes = std::fs::read(&path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot read target: {error}"),
        )
    })?;
    let head = parse_pe(&bytes)?;
    if !head.is_64 {
        return Err(unsupported(
            "skipdata_census: target is not a 64-bit PE; the census pattern is x86-64 only"
                .to_string(),
        ));
    }
    let image_base = match args.get("image_base") {
        Some(Value::String(text)) => parse_hex_u64(text, "image_base")?,
        Some(_) => {
            return Err(unsupported(
                "skipdata_census: image_base must be a hexadecimal string".to_string(),
            ));
        }
        None => DEFAULT_IMAGE_BASE,
    };
    let mut targets: BTreeSet<u64> = BTreeSet::new();
    if let Some(list) = args.get("call_targets") {
        let list = list.as_array().ok_or_else(|| {
            unsupported("skipdata_census: call_targets must be an array".to_string())
        })?;
        if list.len() > CALL_TARGETS_MAX {
            return Err(unsupported(format!(
                "skipdata_census: call_targets is bounded at {CALL_TARGETS_MAX} targets"
            )));
        }
        for entry in list {
            let text = entry.as_str().ok_or_else(|| {
                unsupported(
                    "skipdata_census: call_targets entries must be hexadecimal strings"
                        .to_string(),
                )
            })?;
            targets.insert(parse_hex_u64(text, "call_targets")?);
        }
    }
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    if let Some(list) = args.get("ranges") {
        let list = list.as_array().ok_or_else(|| {
            unsupported("skipdata_census: ranges must be an array".to_string())
        })?;
        if list.len() > RANGES_MAX {
            return Err(unsupported(format!(
                "skipdata_census: ranges is bounded at {RANGES_MAX} ranges"
            )));
        }
        for entry in list {
            let start = entry
                .get("start")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    unsupported(
                        "skipdata_census: each range needs a hexadecimal start".to_string(),
                    )
                })?;
            let end = entry
                .get("end")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    unsupported("skipdata_census: each range needs a hexadecimal end".to_string())
                })?;
            ranges.push((
                parse_hex_u64(start, "ranges.start")?,
                parse_hex_u64(end, "ranges.end")?,
            ));
        }
    }
    let text_section = head
        .sections
        .iter()
        .find(|section| section.name == ".text")
        .ok_or_else(|| {
            unsupported("skipdata_census: target has no .text section".to_string())
        })?;
    let text = section_bytes(&bytes, text_section);
    let text_va = image_base + u64::from(text_section.virtual_address);
    let text_end = text_va + text.len() as u64;

    let segments = int3_segments(text, text_va);
    let mut evidence = Evidence::new("census_skipdata_disassembly", "pe");
    evidence.subject = Some(subject);
    evidence.add_finding(Finding::new(
        "segmentation",
        Confidence::Observed,
        json!({
            "segments": segments.len(),
            "method": "int3 runs of >= 2 0xCC bytes split .text; the build class's .pdata is not a plain runtime-function table, so boundaries come from segmentation, not the exception directory",
            "text_start": format!("0x{text_va:x}"),
            "text_bytes": text.len(),
        }),
    ));

    let mut total_instructions: u64 = 0;
    let mut total_data_bytes: u64 = 0;
    let mut range_values: Vec<Value> = Vec::new();
    for (start, end) in &ranges {
        if *start < text_va || *end > text_end || *end <= *start {
            return Err(integrity(format!(
                "skipdata_census: range 0x{start:x}..0x{end:x} lies outside .text 0x{text_va:x}..0x{text_end:x}"
            )));
        }
        let from = (*start - text_va) as usize;
        let to = (*end - text_va) as usize;
        let decode = decode_range(&text[from..to], *start);
        total_instructions += decode.instructions;
        total_data_bytes += decode.data_bytes;
        range_values.push(range_json(*start, *end, &decode));
    }
    if !range_values.is_empty() {
        let mut finding = Finding::new(
            "ranges",
            Confidence::Derived,
            json!({
                "ranges": range_values,
                "total_instructions": total_instructions,
                "total_data_bytes": total_data_bytes,
            }),
        );
        if total_data_bytes > 0 {
            finding = finding.with_limitation(
                "the ranges contain undecodable bytes: their counts rest on skipdata \
                 semantics (skip and resynchronise); a non-skipdata decode stops at \
                 each range's strict_stop and its counts after that point are void \
                 (the FC-4 instrument-void lesson)",
            );
        }
        evidence.add_finding(finding);
    }

    if !targets.is_empty() {
        let (verified, raw_counts) = caller_census(text, text_va, &targets);
        let census: Vec<Value> = targets
            .iter()
            .map(|target| {
                let sites = verified.get(target).cloned().unwrap_or_default();
                json!({
                    "target": format!("0x{target:x}"),
                    "raw_e8_candidates": raw_counts.get(target).copied().unwrap_or(0),
                    "verified_sites": sites
                        .iter()
                        .map(|site| format!("0x{site:x}"))
                        .collect::<Vec<_>>(),
                    "verified_count": sites.len(),
                })
            })
            .collect();
        evidence.add_finding(Finding::new(
            "caller_census",
            Confidence::Derived,
            json!({ "targets": census }),
        ));
    }
    evidence.coverage.examined = 1;
    evidence.coverage.total = 1;
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x1800_0000_0;

    /// A minimal PE carrying one `.text` section with
    /// the supplied bytes at RVA 0x1000.
    fn fixture_pe(text: &[u8]) -> Vec<u8> {
        let mut dll = vec![0u8; 0x200 + text.len()];
        dll[0..2].copy_from_slice(b"MZ");
        dll[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        dll[0x80..0x84].copy_from_slice(b"PE\0\0");
        dll[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        dll[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        dll[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
        // Optional header magic: PE32+ at pe+24.
        dll[0x98..0x9A].copy_from_slice(&0x20Bu16.to_le_bytes());
        let secoff = 0x80 + 24 + 0xF0;
        dll[secoff..secoff + 8].copy_from_slice(b".text\0\0\0");
        dll[secoff + 8..secoff + 12].copy_from_slice(&(text.len() as u32).to_le_bytes());
        dll[secoff + 12..secoff + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        dll[secoff + 16..secoff + 20].copy_from_slice(&(text.len() as u32).to_le_bytes());
        dll[secoff + 20..secoff + 24].copy_from_slice(&0x200u32.to_le_bytes());
        dll[0x200..0x200 + text.len()].copy_from_slice(text);
        dll
    }

    #[test]
    fn int3_segmentation_splits_on_double_cc_runs_only() {
        // push rbp; mov rbp,rsp / int3 x3 / nop / int3 x1
        // (single 0xCC is an instruction, not a boundary)
        // / ret — two segments.
        let blob = [
            0x55, 0x48, 0x89, 0xE5, 0xCC, 0xCC, 0xCC, 0x90, 0xCC, 0xC3,
        ];
        let segments = int3_segments(&blob, BASE);
        assert_eq!(
            segments,
            [(BASE, BASE + 4), (BASE + 7, BASE + 10)]
        );
    }

    #[test]
    fn skipdata_decode_counts_instructions_and_data_bytes() {
        // push rbp; 0x82 0x82 (opcode 0x82 has no
        // encoding in 64-bit mode: two data bytes);
        // mov rbp,rsp; ret — skipdata counts 3
        // instructions + 2 data bytes, strict decode
        // stops at the first 0x82.
        let blob = [0x55, 0x82, 0x82, 0x48, 0x89, 0xE5, 0xC3];
        let decode = decode_range(&blob, BASE);
        assert_eq!(decode.instructions, 3);
        assert_eq!(decode.data_bytes, 2);
        assert_eq!(decode.strict_stop, Some(BASE + 1));
    }

    #[test]
    fn caller_census_verifies_and_rejects_immediate_e8() {
        // Segment 1: call +0 (to BASE+5+rel)... build
        // precisely: at BASE: E8 00 00 00 00 (call BASE+5);
        // at BASE+5: B8 E8 00 00 00 (mov eax, 0xE8 — the
        // E8 byte is an immediate, its rel32 does NOT
        // reach the target); CC CC; segment 2: C3.
        // Target = BASE+5. Raw scan finds the real call
        // and one candidate inside the immediate whose
        // bytes happen to point at the target? Choose
        // the immediate bytes so the raw scan DOES
        // propose it: at BASE+6 the byte is 0xE8 with
        // rel32 = target - (BASE+6+5). target=BASE+5 →
        // rel = -6 = 0xFFFFFFFA. So segment 1 bytes:
        // E8 00000000 B8 E8 FAFFFFFF CC CC, then C3.
        let mut blob = vec![
            0xE8, 0x00, 0x00, 0x00, 0x00, // call BASE+5
            0xB8, 0xE8, 0xFA, 0xFF, 0xFF, 0xFF, // mov eax, 0xFFFFFFFAE8 (imm contains E8 FAFFFFFF)
            0xCC, 0xCC, 0xC3, // ret in segment 2
        ];
        blob.truncate(14);
        let targets: BTreeSet<u64> = [BASE + 5].into_iter().collect();
        let (verified, raw) = caller_census(&blob, BASE, &targets);
        assert_eq!(raw[&(BASE + 5)], 2, "raw scan proposes both E8 bytes");
        assert_eq!(
            verified[&(BASE + 5)],
            [BASE],
            "only the decoded call site verifies"
        );
    }

    #[test]
    fn lane_accounting_names_object_lanes() {
        // mov rax, [rcx+0x10]; mov rax, [rsp+0x10]
        // (stack base excluded); mov rax, [rdx+rax*8]
        // (indexed operand).
        let blob = [
            0x48, 0x8B, 0x41, 0x10, // mov rax,[rcx+0x10]
            0x48, 0x8B, 0x44, 0x24, 0x10, // mov rax,[rsp+0x10]
            0x48, 0x8B, 0x04, 0xC2, // mov rax,[rdx+rax*8]
        ];
        let decode = decode_range(&blob, BASE);
        assert_eq!(decode.instructions, 3);
        assert_eq!(decode.lane_hits.get(&("rcx".to_string(), 0x10)), Some(&1));
        // The indexed operand's displacement is 0 --
        // itself a named lane, on rdx.
        assert_eq!(decode.lane_hits.get(&("rdx".to_string(), 0)), Some(&1));
        assert_eq!(decode.lane_hits.len(), 2);
        assert_eq!(decode.indexed_operands, 1);
    }

    #[test]
    fn fixture_pe_parses_and_census_runs() {
        let blob = [0x55, 0x48, 0x89, 0xE5, 0xCC, 0xCC, 0xC3];
        let dll = fixture_pe(&blob);
        let head = parse_pe(&dll).expect("fixture PE parses");
        let section = head
            .sections
            .iter()
            .find(|section| section.name == ".text")
            .expect(".text present");
        let text = section_bytes(&dll, section);
        let segments = int3_segments(text, BASE + 0x1000);
        assert_eq!(segments.len(), 2);
    }
}
