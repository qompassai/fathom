//! Dissect family (Cheat Engine programme design §2,
//! lane L3): structure dissection over the seat spine
//! (`fathom_core::seat`, design §5) — a seat-session
//! handle, never a bare PID.
//!
//! - `dissect_structure` reads one window of target
//!   memory (plus a second instance when `compare_address`
//!   is given) and returns a field layout: offsets,
//!   widths, guessed types, and the evidence behind each
//!   call, as a typed `fathom_core::session_table::
//!   DissectedStructure` ready to record through the
//!   `session_table` tool.
//! - `dissect_compare` reads two or more instances and
//!   returns the shared layout plus the comparison: which
//!   fields are stable across instances, which vary, and
//!   the exact byte ranges that differ — the planted-
//!   difference isolation the lane's gates exercise.
//!
//! The guessing engine is a pure function over byte
//! buffers, unit-tested without a process. It works from
//! the design's two evidence sources, clean-room:
//! value-pattern heuristics over the bytes themselves,
//! and multi-instance comparison (bytes that agree across
//! instances are structure; bytes that move are data).
//! The rules, in the order they fire at each offset:
//!
//! 1. a caller `guess` hint at the offset outranks
//!    everything (`caller_hint`);
//! 2. a pointer-aligned slot whose value lands inside a
//!    mapped region in every instance is a pointer
//!    (`points_into_mapped_region`) — before the zero
//!    rule, because a pointer's low bytes are often zero;
//! 3. a run of at least four printable-ASCII bytes in
//!    every instance is text (`ascii_pattern`), with up
//!    to three trailing NULs folded in as string padding;
//! 4. the widest aligned numeric width whose top byte
//!    is significant in some instance, typed by decode:
//!    a float wins when it decodes plausibly in every
//!    instance and the integer reading is extreme in
//!    every instance; signedness follows a set top bit
//!    with a small signed magnitude (`value_pattern`).
//!    An 8-byte candidate is vetoed when its whole-width
//!    float decode is not confident but a 4-byte half of
//!    it is a confident float — that is two fields, not
//!    one (a small integer packed against a float
//!    otherwise impersonates a double);
//! 5. a byte zero in every instance, which no rule above
//!    claims, is a zero-filled byte run (`zero_filled`).
//!    A run never crosses the next pointer-aligned
//!    offset after its start — an aligned slot is a
//!    field boundary even when the field there starts
//!    with zero bytes — and adjacent zero runs coalesce.
//!
//! Every field also carries the comparison verdict when
//! more than one instance was read:
//! `cross_instance_stable` or `cross_instance_varies`.
//!
//! The known misses are named, not hidden: a zero-valued
//! numeric field reads as zero-filled bytes; a wide
//! integer whose high bytes are zero in every instance
//! narrows to its significant width plus a byte run (the
//! byte segmentation is unchanged; only the type label
//! narrows); a moderate float whose integer reading is
//! not extreme reads as that integer. The lane's fixture
//! gates measure the autoguess rate instead of claiming
//! it (design §6-L3).

use serde_json::{Value, json};
use std::sync::Arc;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Finding};
use fathom_core::limits::{DISSECT_FIELDS_MAX, DISSECT_INSTANCES_MAX, DISSECT_SIZE_MAX};
use fathom_core::policy::ToolClass;
use fathom_core::registry::{Registry, descriptor, optional_str, require_str};
use fathom_core::seat::{SeatTarget, validate_seat_target};
use fathom_core::session_table::{DissectedField, DissectedStructure, FieldType};

use super::memscan::{ProcMemory, read_maps};
use super::pointers::{AddressRange, evidence_for, parse_address, target_pointer_size};

// ---------------------------------------------------------------------------
// The guessing engine (pure)
// ---------------------------------------------------------------------------

/// One caller-supplied field hint (one `guess` entry):
/// an offset whose type the operator asserts.
#[derive(Clone, Debug)]
pub struct FieldHint {
    pub offset: u64,
    pub field_type: FieldType,
    pub size: Option<u64>,
    pub name: Option<String>,
}

fn invalid(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::InvalidRequest, message)
}

/// Little-endian unsigned read of `width` (1..=8) bytes.
fn read_uint(bytes: &[u8], offset: usize, width: usize) -> u64 {
    let mut value = 0u64;
    for i in 0..width {
        value |= (bytes[offset + i] as u64) << (8 * i);
    }
    value
}

/// The float a slot's bytes decode to at `width` (4 or 8).
fn read_float(bytes: &[u8], offset: usize, width: usize) -> f64 {
    if width == 4 {
        f32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as f64
    } else {
        f64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
    }
}

/// Whether every instance's byte at `offset` is zero.
fn all_zero(instances: &[&[u8]], offset: usize) -> bool {
    instances.iter().all(|b| b[offset] == 0)
}

/// The comparison tag for one field's span, when more
/// than one instance was read.
fn variance_tag(instances: &[&[u8]], offset: u64, size: u64) -> Option<&'static str> {
    if instances.len() < 2 {
        return None;
    }
    let (start, end) = (offset as usize, (offset + size) as usize);
    let first = &instances[0][start..end];
    if instances[1..].iter().all(|b| &b[start..end] == first) {
        Some("cross_instance_stable")
    } else {
        Some("cross_instance_varies")
    }
}

fn field(
    instances: &[&[u8]],
    offset: u64,
    size: u64,
    field_type: FieldType,
    name: Option<String>,
    evidence: &[&str],
) -> DissectedField {
    let mut tags: Vec<String> = evidence.iter().map(|t| t.to_string()).collect();
    if let Some(tag) = variance_tag(instances, offset, size) {
        tags.push(tag.to_string());
    }
    tags.sort();
    tags.dedup();
    DissectedField {
        offset,
        size,
        field_type,
        name,
        evidence: tags,
    }
}

/// The length of the printable-ASCII run at `offset`:
/// positions where every instance's byte is printable.
fn ascii_run(instances: &[&[u8]], offset: usize, size: usize) -> usize {
    let mut run = 0;
    while offset + run < size
        && instances
            .iter()
            .all(|b| (0x20..=0x7E).contains(&b[offset + run]))
    {
        run += 1;
    }
    run
}

/// Whether `value` lands inside any mapped range.
fn points_into(mapped: &[AddressRange], value: u64) -> bool {
    value != 0 && mapped.iter().any(|r| value >= r.start && value < r.end)
}

/// Whether the float reading of a slot is plausible in
/// every instance: finite, and either zero or of a
/// moderate magnitude — the range structure fields
/// actually hold (ratios, angles, coordinates).
fn float_plausible(instances: &[&[u8]], offset: usize, width: usize) -> bool {
    instances.iter().all(|b| {
        let v = read_float(b, offset, width);
        v.is_finite() && (v == 0.0 || (1e-3..=1e6).contains(&v.abs()))
    })
}

/// Whether the integer reading of a slot is extreme in
/// every instance — so large (in either direction) that
/// a moderate float is the better explanation of the
/// same bytes.
fn int_extreme(instances: &[&[u8]], offset: usize, width: usize) -> bool {
    let threshold: u64 = if width == 4 { 1 << 29 } else { 1 << 60 };
    instances.iter().all(|b| {
        let raw = read_uint(b, offset, width);
        if width == 4 {
            raw >= threshold || (raw as u32 as i32) <= -(threshold as i32)
        } else {
            raw >= threshold || (raw as i64) <= -(threshold as i64)
        }
    })
}

/// Whether a slot's float reading is the confident
/// explanation of its bytes: plausible in every
/// instance and the integer reading extreme in every
/// instance.
fn float_confident(instances: &[&[u8]], offset: usize, width: usize) -> bool {
    float_plausible(instances, offset, width) && int_extreme(instances, offset, width)
}

/// Signed or unsigned integer type at `width`: signed
/// when some instance sets the top bit and that
/// instance's signed magnitude is small — the shape of
/// a counter that went negative, not of a large
/// unsigned value.
fn int_type(instances: &[&[u8]], offset: usize, width: usize) -> FieldType {
    let threshold: i128 = 1i128 << (width * 4);
    let signed = instances.iter().any(|b| {
        let raw = read_uint(b, offset, width) as i128;
        let sign_bit = 1i128 << (width * 8 - 1);
        let signed = if raw & sign_bit != 0 {
            raw - (1i128 << (width * 8))
        } else {
            raw
        };
        signed < 0 && signed.abs() < threshold
    });
    match (width, signed) {
        (1, true) => FieldType::I8,
        (1, false) => FieldType::U8,
        (2, true) => FieldType::I16,
        (2, false) => FieldType::U16,
        (4, true) => FieldType::I32,
        (4, false) => FieldType::U32,
        (_, true) => FieldType::I64,
        (_, false) => FieldType::U64,
    }
}

/// The numeric call at `offset`: the widest aligned
/// width whose top byte is significant in some
/// instance, typed by decode. `None` when no width
/// qualifies — the byte at `offset` is zero in every
/// instance, and the zero rule owns the offset.
fn numeric_field(instances: &[&[u8]], offset: usize, size: usize) -> Option<DissectedField> {
    for width in [8usize, 4, 2, 1] {
        if width > size - offset || !offset.is_multiple_of(width) {
            continue;
        }
        let top = offset + width - 1;
        if instances.iter().all(|b| b[top] == 0) {
            continue;
        }
        if width == 8 && !float_confident(instances, offset, 8) {
            // The two-fields veto: a confident float in
            // either half means this window is a pair.
            if float_confident(instances, offset, 4) || float_confident(instances, offset + 4, 4) {
                continue;
            }
        }
        let field_type = if (width == 4 || width == 8) && float_confident(instances, offset, width)
        {
            if width == 4 {
                FieldType::F32
            } else {
                FieldType::F64
            }
        } else {
            int_type(instances, offset, width)
        };
        return Some(field(
            instances,
            offset as u64,
            width as u64,
            field_type,
            None,
            &["value_pattern"],
        ));
    }
    None
}

/// The size a hint consumes at its offset.
fn hint_size(
    hint: &FieldHint,
    size: u64,
    pointer_size: u8,
    next_hint_offset: Option<u64>,
) -> Result<u64, FathomError> {
    if let Some(fixed) = hint.field_type.fixed_size() {
        if let Some(given) = hint.size
            && given != fixed
        {
            return Err(invalid(format!(
                "guess at offset {} gives size {given} for type {}, which is {fixed} bytes",
                hint.offset,
                hint.field_type.name()
            )));
        }
        return Ok(fixed);
    }
    if hint.field_type == FieldType::Pointer {
        if let Some(given) = hint.size
            && given != u64::from(pointer_size)
        {
            return Err(invalid(format!(
                "guess at offset {} gives size {given} for a pointer on a {pointer_size}-byte-pointer target",
                hint.offset
            )));
        }
        return Ok(u64::from(pointer_size));
    }
    if let Some(given) = hint.size {
        if given == 0 {
            return Err(invalid(format!(
                "guess at offset {} gives size 0",
                hint.offset
            )));
        }
        return Ok(given);
    }
    // A variable-width hint without a size runs to the
    // next hint or to the end of the window.
    Ok(next_hint_offset.unwrap_or(size) - hint.offset)
}

/// Dissect one structure window from one or more
/// instance buffers (all the same length): the field
/// layout the evidence supports. Pure and
/// deterministic — identical buffers reproduce the
/// identical layout.
pub fn dissect_layout(
    instances: &[&[u8]],
    mapped: &[AddressRange],
    pointer_size: u8,
    hints: &[FieldHint],
) -> Result<Vec<DissectedField>, FathomError> {
    if instances.is_empty() {
        return Err(invalid("dissection needs at least one instance"));
    }
    let size = instances[0].len();
    if size == 0 || size as u64 > DISSECT_SIZE_MAX {
        return Err(invalid(format!(
            "a dissection window spans 1..={DISSECT_SIZE_MAX} bytes, not {size}"
        )));
    }
    if instances.iter().any(|b| b.len() != size) {
        return Err(invalid(
            "every instance buffer must span the same window size",
        ));
    }
    let mut sorted_hints: Vec<&FieldHint> = hints.iter().collect();
    sorted_hints.sort_by_key(|h| h.offset);
    for hint in &sorted_hints {
        if hint.offset >= size as u64 {
            return Err(invalid(format!(
                "guess at offset {} is outside the {}-byte window",
                hint.offset, size
            )));
        }
    }

    let mut fields: Vec<DissectedField> = Vec::new();
    let mut offset = 0usize;
    let mut hint_idx = 0usize;
    while offset < size {
        // A hint the walk has passed without landing on
        // fell inside an earlier field: refuse, never
        // silently drop the operator's assertion.
        if hint_idx < sorted_hints.len() && sorted_hints[hint_idx].offset < offset as u64 {
            return Err(invalid(format!(
                "guess at offset {} falls inside the field at offset {} — the hints and the layout disagree",
                sorted_hints[hint_idx].offset,
                fields.last().map(|f| f.offset).unwrap_or(0)
            )));
        }
        if hint_idx < sorted_hints.len() && sorted_hints[hint_idx].offset == offset as u64 {
            let hint = sorted_hints[hint_idx];
            let next = sorted_hints.get(hint_idx + 1).map(|h| h.offset);
            let width = hint_size(hint, size as u64, pointer_size, next)?;
            if offset as u64 + width > size as u64 {
                return Err(invalid(format!(
                    "guess at offset {} spans {width} bytes, past the {size}-byte window",
                    hint.offset
                )));
            }
            fields.push(field(
                instances,
                offset as u64,
                width,
                hint.field_type,
                hint.name.clone(),
                &["caller_hint"],
            ));
            offset += width as usize;
            hint_idx += 1;
            continue;
        }
        // Pointer slot (before the zero rule: a
        // pointer's low bytes are often zero).
        let width = pointer_size as usize;
        let is_pointer = offset.is_multiple_of(width)
            && offset + width <= size
            && instances
                .iter()
                .all(|b| points_into(mapped, read_uint(b, offset, width)));
        if is_pointer {
            fields.push(field(
                instances,
                offset as u64,
                width as u64,
                FieldType::Pointer,
                None,
                &["points_into_mapped_region"],
            ));
            offset += width;
            continue;
        }
        // Text run.
        let run = ascii_run(instances, offset, size);
        if run >= 4 {
            let mut end = offset + run;
            let mut nul = 0;
            while nul < 3 && end < size && all_zero(instances, end) {
                end += 1;
                nul += 1;
            }
            fields.push(field(
                instances,
                offset as u64,
                (end - offset) as u64,
                FieldType::Bytes,
                None,
                &["ascii_pattern"],
            ));
            offset = end;
            continue;
        }
        // Numeric.
        if let Some(numeric) = numeric_field(instances, offset, size) {
            offset += numeric.size as usize;
            fields.push(numeric);
            if fields.len() > DISSECT_FIELDS_MAX {
                return Err(invalid(format!(
                    "the dissection produced more than {DISSECT_FIELDS_MAX} fields"
                )));
            }
            continue;
        }
        // Zero run: no rule above claimed this offset.
        // The run stops at the next pointer-aligned
        // offset after its start, nonzero or not — an
        // aligned slot is a field boundary even when the
        // field there starts with zero bytes.
        let boundary = (offset / width + 1) * width;
        let mut end = offset + 1;
        while end < size && end < boundary && all_zero(instances, end) {
            end += 1;
        }
        fields.push(field(
            instances,
            offset as u64,
            (end - offset) as u64,
            FieldType::Bytes,
            None,
            &["zero_filled"],
        ));
        offset = end;
    }
    if hint_idx < sorted_hints.len() {
        return Err(invalid(format!(
            "guess at offset {} was never reached by the layout walk",
            sorted_hints[hint_idx].offset
        )));
    }
    // Adjacent zero-filled byte runs are one run (the
    // alignment cap above may have split a long gap).
    let mut merged: Vec<DissectedField> = Vec::with_capacity(fields.len());
    for f in fields {
        match merged.last_mut() {
            Some(last)
                if last.field_type == FieldType::Bytes
                    && f.field_type == FieldType::Bytes
                    && last.name.is_none()
                    && f.name.is_none()
                    && last.evidence == f.evidence
                    && last.offset + last.size == f.offset =>
            {
                last.size += f.size;
            }
            _ => merged.push(f),
        }
    }
    Ok(merged)
}

/// The byte ranges of a window where the instances do
/// not all agree, coalesced: the comparison's raw
/// difference, before field interpretation.
pub fn differing_ranges(instances: &[&[u8]]) -> Vec<(u64, u64)> {
    if instances.len() < 2 {
        return Vec::new();
    }
    let size = instances[0].len();
    let mut ranges = Vec::new();
    let mut start: Option<usize> = None;
    for i in 0..size {
        let differs = instances[1..].iter().any(|b| b[i] != instances[0][i]);
        match (differs, start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                ranges.push((s as u64, i as u64));
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        ranges.push((s as u64, size as u64));
    }
    ranges
}

// ---------------------------------------------------------------------------
// Argument helpers
// ---------------------------------------------------------------------------

/// Parse the `size` argument (required, bounded).
fn parse_size(args: &Value) -> Result<u64, FathomError> {
    let raw = args.get("size").filter(|v| !v.is_null()).ok_or_else(|| {
        FathomError::new(
            ErrorCode::InvalidRequest,
            "argument 'size' is required".to_string(),
        )
    })?;
    let size = parse_address(raw)?;
    if size == 0 || size > DISSECT_SIZE_MAX {
        return Err(invalid(format!(
            "size {size} is outside 1..={DISSECT_SIZE_MAX}"
        )));
    }
    Ok(size)
}

/// Parse the `guess` argument into field hints.
fn parse_hints(args: &Value) -> Result<Vec<FieldHint>, FathomError> {
    let Some(raw) = args.get("guess") else {
        return Ok(Vec::new());
    };
    let entries = raw.as_array().ok_or_else(|| {
        invalid("argument 'guess' must be an array of {offset, type, size?, name?}")
    })?;
    let mut hints = Vec::with_capacity(entries.len());
    for entry in entries {
        let offset_raw = entry
            .get("offset")
            .ok_or_else(|| invalid("every 'guess' entry needs an 'offset'"))?;
        let offset = parse_address(offset_raw)?;
        let type_text = entry
            .get("type")
            .and_then(|v| v.as_str())
            .ok_or_else(|| invalid("every 'guess' entry needs a 'type'"))?;
        let field_type = FieldType::parse(type_text)?;
        let size = match entry.get("size") {
            None => None,
            Some(v) => Some(parse_address(v)?),
        };
        let name = entry
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        hints.push(FieldHint {
            offset,
            field_type,
            size,
            name,
        });
    }
    Ok(hints)
}

/// Read one window of target memory, failing closed
/// with the address named when the read refuses.
fn read_window(memory: &ProcMemory, address: u64, size: u64) -> Result<Vec<u8>, FathomError> {
    let mut buf = vec![0u8; size as usize];
    memory.read_exact(address, &mut buf).map_err(|e| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!(
                "cannot read {size} bytes at {address:#x} from the seat target ({e}); the window must be mapped and readable"
            ),
        )
    })?;
    Ok(buf)
}

/// The target's mapped ranges, for pointer evidence.
fn mapped_ranges(target: &SeatTarget) -> Result<Vec<AddressRange>, FathomError> {
    Ok(read_maps(target.record.pid)?
        .iter()
        .map(|r| AddressRange {
            start: r.start,
            end: r.end,
        })
        .collect())
}

/// Shared dissection path: read the instance windows,
/// run the engine, and name the resulting structure.
fn dissect_at(
    target: &SeatTarget,
    addresses: &[u64],
    size: u64,
    name_arg: Option<&str>,
    hints: &[FieldHint],
) -> Result<(DissectedStructure, Vec<Vec<u8>>), FathomError> {
    let pointer_size = target_pointer_size(target)?;
    let memory = ProcMemory::open(target.record.pid)?;
    let mut buffers: Vec<Vec<u8>> = Vec::with_capacity(addresses.len());
    for address in addresses {
        buffers.push(read_window(&memory, *address, size)?);
    }
    let refs: Vec<&[u8]> = buffers.iter().map(|b| b.as_slice()).collect();
    let mapped = mapped_ranges(target)?;
    let fields = dissect_layout(&refs, &mapped, pointer_size, hints)?;
    let mut structure = DissectedStructure {
        name: String::new(),
        size,
        fields,
    };
    structure.name = match name_arg {
        Some(name) if !name.trim().is_empty() => name.to_string(),
        Some(_) => {
            return Err(invalid("structure 'name' must not be empty"));
        }
        None => structure.content_id(),
    };
    structure.validate(pointer_size)?;
    Ok((structure, buffers))
}

fn target_facts(target: &SeatTarget) -> Value {
    json!({
        "seat_session": target.record.session_id,
        "pid": target.record.pid,
        "exe_sha256": target.record.exe_sha256,
        "purpose": target.record.purpose,
    })
}

// ---------------------------------------------------------------------------
// Tool handlers
// ---------------------------------------------------------------------------

/// `dissect_structure`: dissect one structure window,
/// with a second instance's evidence when
/// `compare_address` is given.
fn dissect_structure(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let seat_session = require_str(args, "target")?;
    let target = validate_seat_target(config, seat_session)?;
    let address = parse_address(
        args.get("address")
            .filter(|v| !v.is_null())
            .ok_or_else(|| invalid("argument 'address' is required"))?,
    )?;
    let size = parse_size(args)?;
    let mut addresses = vec![address];
    if let Some(second) = args.get("compare_address").filter(|v| !v.is_null()) {
        addresses.push(parse_address(second)?);
    }
    let hints = parse_hints(args)?;
    let (structure, _) = dissect_at(
        &target,
        &addresses,
        size,
        optional_str(args, "name"),
        &hints,
    )?;
    let mut evidence = evidence_for("dissect_structure", &target);
    evidence.coverage.examined = size;
    evidence.coverage.total = size;
    evidence.coverage.exhaustive = true;
    evidence.add_finding(Finding::new(
        "dissect_structure",
        Confidence::Observed,
        json!({
            "target": target_facts(&target),
            "address": address,
            "size": size,
            "instances": addresses.len(),
            "field_count": structure.fields.len(),
            "structure": serde_json::to_value(&structure).expect("structure serializes"),
        }),
    ));
    Ok(evidence.to_value())
}

/// `dissect_compare`: dissect several instances of one
/// structure and report the comparison — the shared
/// layout, the fields that vary, and the exact byte
/// ranges that differ.
fn dissect_compare(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let seat_session = require_str(args, "target")?;
    let target = validate_seat_target(config, seat_session)?;
    let raw = args
        .get("addresses")
        .and_then(|v| v.as_array())
        .ok_or_else(|| invalid("argument 'addresses' must be an array of addresses"))?;
    if raw.len() < 2 || raw.len() > DISSECT_INSTANCES_MAX {
        return Err(invalid(format!(
            "dissect_compare reads 2..={DISSECT_INSTANCES_MAX} instances, not {}",
            raw.len()
        )));
    }
    let mut addresses = Vec::with_capacity(raw.len());
    for entry in raw {
        addresses.push(parse_address(entry)?);
    }
    let size = parse_size(args)?;
    let hints = parse_hints(args)?;
    let (structure, buffers) = dissect_at(
        &target,
        &addresses,
        size,
        optional_str(args, "name"),
        &hints,
    )?;
    let refs: Vec<&[u8]> = buffers.iter().map(|b| b.as_slice()).collect();
    let ranges = differing_ranges(&refs);
    let differing_fields: Vec<u64> = structure
        .fields
        .iter()
        .filter(|f| f.evidence.iter().any(|t| t == "cross_instance_varies"))
        .map(|f| f.offset)
        .collect();
    let mut evidence = evidence_for("dissect_compare", &target);
    evidence.coverage.examined = size * addresses.len() as u64;
    evidence.coverage.total = size * addresses.len() as u64;
    evidence.coverage.exhaustive = true;
    evidence.add_finding(Finding::new(
        "dissect_compare",
        Confidence::Observed,
        json!({
            "target": target_facts(&target),
            "addresses": addresses,
            "size": size,
            "instances": addresses.len(),
            "identical": ranges.is_empty(),
            "differing_fields": differing_fields,
            "differing_ranges": ranges
                .iter()
                .map(|(start, end)| json!({"start": start, "end": end}))
                .collect::<Vec<_>>(),
            "field_count": structure.fields.len(),
            "structure": serde_json::to_value(&structure).expect("structure serializes"),
        }),
    ));
    Ok(evidence.to_value())
}

// ---------------------------------------------------------------------------
// Registration
// ---------------------------------------------------------------------------

const SEAT_ARG: &str =
    "Seat-session handle issued for the target (seat-<16 hex>); a bare PID is never accepted";

const ADDRESS_ARG: &str = "An address in the target: a number, or a 0x… / decimal string";

const GUESS_ARG: &str = "Caller field hints that outrank the heuristics: [{offset, type, size?, name?}] with type one of u8, i8, u16, i16, u32, i32, u64, i64, f32, f64, pointer, bytes, unknown";

/// Register the dissect family (provider `process`,
/// observe pack). Also called directly by the family's
/// integration tests.
pub fn register_dissect(registry: &mut Registry) {
    registry.register(
        descriptor(
            "dissect_structure",
            ToolClass::Observe,
            "process",
            "Dissect one structure window in a seat target into a typed field layout (offset, width, guessed type, evidence) from value-pattern heuristics, sharpened by a second instance when compare_address is given; returns a session-table-ready dissected structure whose default name is its content id",
            json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": SEAT_ARG},
                    "address": {"description": ADDRESS_ARG},
                    "size": {"type": "integer", "minimum": 1, "maximum": 1048576, "description": "Window size in bytes"},
                    "name": {"type": "string", "description": "Name for the structure; default is its content-derived struct-<16 hex> id"},
                    "compare_address": {"description": "A second instance of the same structure; its evidence sharpens the guesses (multi-instance comparison)"},
                    "guess": {"type": "array", "items": {"type": "object"}, "description": GUESS_ARG},
                },
                "required": ["target", "address", "size"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(dissect_structure),
    );
    registry.register(
        descriptor(
            "dissect_compare",
            ToolClass::Observe,
            "process",
            "Dissect two or more instances of one structure in a seat target: the shared typed layout, the fields whose bytes vary across instances, and the exact differing byte ranges — the comparison that isolates the one field that changed",
            json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": SEAT_ARG},
                    "addresses": {"type": "array", "minItems": 2, "maxItems": 16, "description": "The instance addresses, each a number or a 0x… / decimal string"},
                    "size": {"type": "integer", "minimum": 1, "maximum": 1048576, "description": "Window size in bytes"},
                    "name": {"type": "string", "description": "Name for the structure; default is its content-derived struct-<16 hex> id"},
                    "guess": {"type": "array", "items": {"type": "object"}, "description": GUESS_ARG},
                },
                "required": ["target", "addresses", "size"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(dissect_compare),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The planted layout the fixture bin plants, as
    /// (offset, size, type) — the unit mirror of
    /// fathom_dissect_fixture's arena contract.
    const PLANTED: &[(u64, u64, FieldType)] = &[
        (0x00, 4, FieldType::U32),
        (0x04, 2, FieldType::U16),
        (0x06, 2, FieldType::Bytes),
        (0x08, 8, FieldType::U64),
        (0x10, 8, FieldType::Pointer),
        (0x18, 8, FieldType::F64),
        (0x20, 4, FieldType::F32),
        (0x24, 4, FieldType::I32),
        (0x28, 8, FieldType::Bytes),
        (0x30, 4, FieldType::U32),
        (0x34, 4, FieldType::Bytes),
        (0x38, 8, FieldType::F64),
    ];

    const ARENA: u64 = 0x1_0000;

    fn planted(counter: i32) -> Vec<u8> {
        let mut buf = vec![0u8; 64];
        buf[0x00..0x04].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());
        buf[0x04..0x06].copy_from_slice(&0x1234u16.to_le_bytes());
        buf[0x08..0x10].copy_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        buf[0x10..0x18].copy_from_slice(&ARENA.to_le_bytes());
        buf[0x18..0x20].copy_from_slice(&std::f64::consts::PI.to_le_bytes());
        buf[0x20..0x24].copy_from_slice(&1.5f32.to_le_bytes());
        buf[0x24..0x28].copy_from_slice(&counter.to_le_bytes());
        buf[0x28..0x30].copy_from_slice(b"SeatL3!\0");
        buf[0x30..0x34].copy_from_slice(&0xCAFEBABEu32.to_le_bytes());
        // 0x34..0x38 stay zero: the nested struct's own
        // alignment padding before its f64.
        buf[0x38..0x40].copy_from_slice(&2.5f64.to_le_bytes());
        buf
    }

    fn mapped() -> Vec<AddressRange> {
        vec![AddressRange {
            start: ARENA,
            end: ARENA + 0x1000,
        }]
    }

    fn shape(fields: &[DissectedField]) -> Vec<(u64, u64, FieldType)> {
        fields
            .iter()
            .map(|f| (f.offset, f.size, f.field_type))
            .collect()
    }

    #[test]
    fn validation_compare_layout_recovers_the_plant_field_for_field() {
        let a = planted(100);
        let b = planted(250);
        let c = planted(-7);
        let fields = dissect_layout(&[&a, &b, &c], &mapped(), 8, &[]).unwrap();
        assert_eq!(shape(&fields), PLANTED);
        // The counter is the one varying field; everything
        // else is stable, and the evidence says so.
        for f in &fields {
            let expect = if f.offset == 0x24 {
                "cross_instance_varies"
            } else {
                "cross_instance_stable"
            };
            assert!(
                f.evidence.iter().any(|t| t == expect),
                "field {:#x} evidence {:?} lacks {expect}",
                f.offset,
                f.evidence
            );
        }
        assert_eq!(differing_ranges(&[&a, &b, &c]), vec![(36, 40)]);
    }

    #[test]
    fn validation_two_instances_recover_the_plant() {
        let a = planted(100);
        let c = planted(-7);
        let fields = dissect_layout(&[&a, &c], &mapped(), 8, &[]).unwrap();
        assert_eq!(shape(&fields), PLANTED);
    }

    #[test]
    fn measured_single_instance_accuracy() {
        // One instance, no comparison: the counter at
        // value 100 has no significant high byte in any
        // width, so it narrows to u8 + a zero run — the
        // one measured miss. 11 of 12 planted fields come
        // back exact; the rate is asserted, not assumed.
        let a = planted(100);
        let fields = dissect_layout(&[&a], &mapped(), 8, &[]).unwrap();
        let recovered = shape(&fields);
        let matched = PLANTED.iter().filter(|p| recovered.contains(p)).count();
        assert_eq!(matched, 11, "recovered: {recovered:?}");
        assert!(recovered.contains(&(0x24, 1, FieldType::U8)));
        assert!(recovered.contains(&(0x25, 3, FieldType::Bytes)));
    }

    #[test]
    fn validation_hint_outranks_heuristics() {
        let a = planted(100);
        let hints = vec![FieldHint {
            offset: 0x24,
            field_type: FieldType::I32,
            size: None,
            name: Some("counter".to_string()),
        }];
        let fields = dissect_layout(&[&a], &mapped(), 8, &hints).unwrap();
        assert_eq!(shape(&fields), PLANTED);
        let counter = &fields[7];
        assert_eq!(counter.name.as_deref(), Some("counter"));
        assert!(counter.evidence.iter().any(|t| t == "caller_hint"));
    }

    #[test]
    fn adversarial_hint_inside_a_field_refuses() {
        let a = planted(100);
        // Offset 0x26 lands inside whatever the walk lays
        // over the counter's bytes.
        let hints = vec![FieldHint {
            offset: 0x26,
            field_type: FieldType::U16,
            size: None,
            name: None,
        }];
        assert!(dissect_layout(&[&a], &mapped(), 8, &hints).is_err());
        // A hint outside the window refuses.
        let hints = vec![FieldHint {
            offset: 0x40,
            field_type: FieldType::U8,
            size: None,
            name: None,
        }];
        assert!(dissect_layout(&[&a], &mapped(), 8, &hints).is_err());
        // Mismatched instance lengths refuse.
        let short = vec![0u8; 32];
        assert!(dissect_layout(&[&a, &short], &mapped(), 8, &[]).is_err());
    }

    #[test]
    fn validation_differing_ranges_coalesce() {
        let a = planted(100);
        let b = planted(100);
        assert!(differing_ranges(&[&a, &b]).is_empty());
        let mut c = planted(100);
        c[0x00] = 0xFF;
        c[0x3F] = 0xFF;
        assert_eq!(differing_ranges(&[&a, &c]), vec![(0, 1), (63, 64)]);
    }
}
