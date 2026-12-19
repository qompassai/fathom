//! Zen schema recovery (zen-schema-recovery/1): rebuild
//! the `.usmap` schema of one Unreal Engine Windows
//! shipping executable from the binary's own static
//! reflection registration data — the `Z_Construct_*`
//! registration records, the lazy-getter descriptor
//! entries, the struct layout descriptors and the enum
//! descriptors the engine embeds in `.rdata` / `.data`.
//!
//! Static analysis only: the target is read as bytes and
//! never executed. Every recovered fact is validated by
//! the shape that carries it (section checks, the 0x45
//! property-params flag word, exact entry counts); an
//! owner whose super struct or property types cannot be
//! resolved from the binary is excluded from the emitted
//! schema and reported by name — never guessed. The
//! emitted schema is a version-4 `.usmap` (see
//! [`crate::usmap::serialize_usmap`] for why v4), and the
//! tool re-parses its own output through
//! [`crate::usmap::parse_usmap`] before claiming it.
//!
//! The recovery route, calibrated against this corpus's
//! binaries (seat record `fathom-zen-schema-recovery`):
//!
//! - Class records (`.rdata`, 0x28 bytes): constructor
//!   and no-register function pointers, a wide name, and
//!   a dependency base in `.data`. A class's property
//!   array and super constructor hang off the `.rdata`
//!   occurrence of its no-register function: the
//!   dependency array at +0x18 (its first element is the
//!   super constructor, or the package getter for a root
//!   class) and the property-pointer array at +0x28.
//! - Struct descriptors (`.data`, 0x38 bytes, two layout
//!   families): name, property-pointer array, packed
//!   count/flags word (low flags byte 0x45), package
//!   constructor.
//! - Enum descriptors (`.data`, 0x30 bytes): name,
//!   (member, value) pairs in `.rdata`, count in the high
//!   half of the packed word.
//! - Lazy getters: functions that call the engine's
//!   lazy-construction helper with a descriptor entry in
//!   RDX. The entry (`.data`, 0x38 bytes) carries the
//!   package getter (+0x00), the SUPER struct's getter
//!   (+0x08 — this is the struct super link), the
//!   no-register function (+0x10), the name (+0x18), the
//!   property-pointer array (+0x20) and the 0x45 flag
//!   word (+0x30). The helper is discovered, never
//!   hardcoded: it is the call target shared by the
//!   overwhelming majority of entry-valid getter
//!   candidates, and the census refuses when no target
//!   dominates.
//! - Property types decode backwards over a property
//!   array: each property's params block carries its
//!   name (+0x00), a type code (+0x18, with a 0x40
//!   variant bit), the 0x45 flag word (+0x1C), an array
//!   dimension (+0x30 low half) and, for struct/enum
//!   types, a derived-type constructor (+0x38) whose
//!   identity is resolved through every naming route the
//!   binary offers (records, enum records, descriptors,
//!   getters, thunk following, and the lea window at the
//!   constructor's head), kind-filtered per candidate —
//!   a single-route answer is never trusted, because the
//!   record map carries false positives (one Slate
//!   getter's constructor is recorded under an unrelated
//!   enum name).
//! - Class supers that resolve to neither a record nor
//!   a package getter (in this corpus: the constructors
//!   of `UScriptStruct` and `UInterface`, which carry no
//!   records and are statically unnameable) exclude
//!   their owners, and the exclusion cascades to any
//!   owner whose super chain then dangles.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

use serde_json::{Value, json};
use sha2::Digest;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, Subject, subject_for_file_with_bound};
use fathom_core::limits::ARCHIVE_TARGET_BYTES_MAX;
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};

use crate::iostore::{hex_lower, write_atomic};
use crate::usmap::{PropDef, PropType, StructDef, UsmapSchema, parse_usmap, serialize_usmap};

type Result<T> = std::result::Result<T, FathomError>;

/// The lazy-construction helper must be called by at
/// least this many distinct getter candidates, and by
/// more than twice the runner-up target's count, before
/// the census trusts it.
const HELPER_VOTES_MIN: u64 = 64;
/// Cap on one property-pointer array's entries.
const PROP_ARRAY_MAX: usize = 8192;
/// Cap on one descriptor's declared property count.
const DESC_PROP_COUNT_MAX: u32 = 4096;
/// Cap on one enum descriptor's member count.
const ENUM_MEMBER_MAX: u32 = 100_000;
/// Cap on recursive property-type nesting in one
/// property array decode.
const TYPE_NESTING_MAX: u32 = 32;
/// Cap on the derived-name candidate walk (thunk hops).
const CANDIDATE_DEPTH_MAX: u32 = 2;

// ---------------------------------------------------------------------
// PE image access. Unmapped reads yield 0 / None — every
// consumer validates the shape it expected, so a zero is
// a failed check, never a silent value.
// ---------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Section {
    name: String,
    rva: u32,
    vsize: u32,
    raw_ptr: u32,
    raw_size: u32,
}

struct PeImage {
    bytes: Vec<u8>,
    image_base: u64,
    sections: Vec<Section>,
}

impl PeImage {
    fn parse(bytes: Vec<u8>) -> std::result::Result<PeImage, String> {
        let u16_at = |at: usize| -> Option<u16> {
            bytes
                .get(at..at + 2)
                .map(|s| u16::from_le_bytes(s.try_into().expect("2-byte slice")))
        };
        let u32_at = |at: usize| -> Option<u32> {
            bytes
                .get(at..at + 4)
                .map(|s| u32::from_le_bytes(s.try_into().expect("4-byte slice")))
        };
        let u64_at = |at: usize| -> Option<u64> {
            bytes
                .get(at..at + 8)
                .map(|s| u64::from_le_bytes(s.try_into().expect("8-byte slice")))
        };
        if bytes.get(0..2) != Some(b"MZ") {
            return Err("not a PE image (no MZ signature)".to_string());
        }
        let e_lfanew = u32_at(0x3C).ok_or("truncated DOS header")? as usize;
        if bytes.get(e_lfanew..e_lfanew + 4) != Some(b"PE\0\0") {
            return Err("not a PE image (no PE signature)".to_string());
        }
        let coff = e_lfanew + 4;
        let section_count = u16_at(coff + 2).ok_or("truncated COFF header")? as usize;
        let opt_size = u16_at(coff + 16).ok_or("truncated COFF header")? as usize;
        let opt = coff + 20;
        if u16_at(opt).ok_or("truncated optional header")? != 0x20B {
            return Err("not a PE32+ image".to_string());
        }
        let image_base = u64_at(opt + 24).ok_or("truncated optional header")?;
        let mut sections = Vec::with_capacity(section_count);
        for index in 0..section_count {
            let at = opt + opt_size + index * 40;
            let raw_name = bytes.get(at..at + 8).ok_or("truncated section table")?;
            let name_end = raw_name.iter().position(|b| *b == 0).unwrap_or(8);
            let name = String::from_utf8_lossy(&raw_name[..name_end]).into_owned();
            sections.push(Section {
                name,
                vsize: u32_at(at + 8).ok_or("truncated section table")?,
                rva: u32_at(at + 12).ok_or("truncated section table")?,
                raw_size: u32_at(at + 16).ok_or("truncated section table")?,
                raw_ptr: u32_at(at + 20).ok_or("truncated section table")?,
            });
        }
        Ok(PeImage {
            bytes,
            image_base,
            sections,
        })
    }

    fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }

    /// The section whose span holds `va`, if any. Spans
    /// use max(virtual, raw) size, matching the corpus
    /// binaries' layout.
    fn sec_of(&self, va: u64) -> Option<&str> {
        let rva = va.checked_sub(self.image_base)?;
        for section in &self.sections {
            let span = u64::from(section.vsize.max(section.raw_size));
            if u64::from(section.rva) <= rva && rva < u64::from(section.rva) + span {
                return Some(section.name.as_str());
            }
        }
        None
    }

    fn va_to_off(&self, va: u64) -> Option<usize> {
        let rva = va.checked_sub(self.image_base)?;
        for section in &self.sections {
            let span = u64::from(section.vsize.max(section.raw_size));
            if u64::from(section.rva) <= rva && rva < u64::from(section.rva) + span {
                return Some(
                    (u64::from(section.raw_ptr) + (rva - u64::from(section.rva))) as usize,
                );
            }
        }
        None
    }

    fn q_at(&self, va: u64) -> u64 {
        match self.va_to_off(va) {
            Some(off) => self
                .bytes
                .get(off..off + 8)
                .map(|s| u64::from_le_bytes(s.try_into().expect("8-byte slice")))
                .unwrap_or(0),
            None => 0,
        }
    }

    fn u32_at(&self, va: u64) -> u32 {
        match self.va_to_off(va) {
            Some(off) => self
                .bytes
                .get(off..off + 4)
                .map(|s| u32::from_le_bytes(s.try_into().expect("4-byte slice")))
                .unwrap_or(0),
            None => 0,
        }
    }

    /// Raw file bytes of one section.
    fn section_raw(&self, name: &str) -> Option<(&[u8], u64)> {
        let section = self.section(name)?;
        let start = section.raw_ptr as usize;
        let slice = self.bytes.get(start..start + section.raw_size as usize)?;
        Some((slice, self.image_base + u64::from(section.rva)))
    }

    /// A short printable-ASCII C string (the corpus caps
    /// reflection names at 120 bytes).
    fn read_asciiz(&self, va: u64) -> Option<String> {
        let off = self.va_to_off(va)?;
        let window = self.bytes.get(off..off + 121)?;
        let end = window.iter().position(|b| *b == 0)?;
        if end == 0 {
            return None;
        }
        let raw = &window[..end];
        if raw.iter().all(|b| (32..127).contains(b)) {
            Some(String::from_utf8_lossy(raw).into_owned())
        } else {
            None
        }
    }

    /// A short printable UTF-16LE C string (record names).
    fn read_wstr(&self, va: u64) -> Option<String> {
        let mut off = self.va_to_off(va)?;
        let mut out = String::new();
        loop {
            let unit = self
                .bytes
                .get(off..off + 2)
                .map(|s| u16::from_le_bytes(s.try_into().expect("2-byte slice")))?;
            if unit == 0 {
                break;
            }
            if !(0x20..0x7F).contains(&unit) || out.len() >= 120 {
                return None;
            }
            out.push(char::from_u32(u32::from(unit))?);
            off += 2;
        }
        if out.is_empty() { None } else { Some(out) }
    }
}

/// Strip the class prefix (`U`/`A`) the way the schema
/// names classes: `UObject` -> `Object`, `AActor` ->
/// `Actor`; anything else is unchanged.
fn strip_class(name: &str) -> String {
    let mut chars = name.chars();
    match (chars.next(), chars.next()) {
        (Some(first), Some(second))
            if (first == 'A' || first == 'U') && second.is_ascii_uppercase() =>
        {
            name[1..].to_string()
        }
        _ => name.to_string(),
    }
}

/// Strip the struct `F` prefix: `FVector` -> `Vector`.
fn strip_f(name: &str) -> String {
    let mut chars = name.chars();
    match (chars.next(), chars.next()) {
        (Some('F'), Some(second)) if second.is_ascii_uppercase() => name[1..].to_string(),
        _ => name.to_string(),
    }
}

/// Whether `params` (a property-params block pointer)
/// has the proven shape: in `.rdata`, a readable name
/// pointer, and the 0x45 flag word at +0x1C.
fn is_params(image: &PeImage, params: u64) -> bool {
    image.sec_of(params) == Some(".rdata")
        && image.read_asciiz(image.q_at(params)).is_some()
        && image.u32_at(params + 0x1C) == 0x45
}

/// Read one property-pointer array: consecutive params
/// pointers until the first that fails the shape check.
fn read_entries(image: &PeImage, array: u64, cap: usize) -> Vec<u64> {
    let mut out = Vec::new();
    if array == 0 {
        return out;
    }
    for index in 0..cap {
        let params = image.q_at(array + (index as u64) * 8);
        if !is_params(image, params) {
            break;
        }
        out.push(params);
    }
    out
}

// ---------------------------------------------------------------------
// Census scans.
// ---------------------------------------------------------------------

/// Everything the scans recover from the image, before
/// property decoding.
struct Census {
    /// Class records by wide name: (constructor, no-register).
    records: BTreeMap<String, (u64, u64)>,
    /// Any record function (either role) -> record name.
    func2rec: HashMap<u64, String>,
    /// Enum constructor -> enum name.
    func2enum: HashMap<u64, String>,
    /// Enum names known from records (no member tables).
    enum_records: BTreeSet<String>,
    /// Struct descriptors by name: params pointers.
    structs_bin: BTreeMap<String, Vec<u64>>,
    /// Descriptor no-register function -> struct name.
    desc_func2name: HashMap<u64, String>,
    /// Enum descriptors by name: (member full name, value).
    enums_bin: BTreeMap<String, Vec<(String, i64)>>,
    /// Lazy-getter entries by stripped name.
    getter_entries: BTreeMap<String, GetterEntry>,
    /// Getter function -> stripped entry name.
    getter2name: HashMap<u64, String>,
    /// Package constructor functions (root-class test).
    pkg_getters: HashSet<u64>,
    /// The discovered lazy-construction helper.
    helper: u64,
    /// `.pdata` function ranges, sorted by start.
    funcs: Vec<(u64, u64)>,
}

/// One lazy-getter descriptor entry (TableB shape).
#[derive(Clone, Debug)]
struct GetterEntry {
    /// The super struct's getter (0 = no super).
    super_getter: u64,
    /// The property-pointer array (0 = none).
    props: u64,
}

/// Scan `.rdata` for the class-record and enum-record
/// tables.
fn scan_records(image: &PeImage, census: &mut Census) {
    let Some((raw, _)) = image.section_raw(".rdata") else {
        return;
    };
    let raw_len = raw.len();
    let mut off = 0usize;
    while off + 0x28 <= raw_len {
        let q = |i: usize| -> u64 {
            u64::from_le_bytes(
                raw[off + i * 8..off + i * 8 + 8]
                    .try_into()
                    .expect("8-byte slice"),
            )
        };
        let (q0, q1, q2, q3, q4) = (q(0), q(1), q(2), q(3), q(4));
        if image.sec_of(q0) == Some(".text")
            && image.sec_of(q1) == Some(".text")
            && image.sec_of(q3) == Some(".data")
            && q4 == 0
            && let Some(name) = image.read_wstr(q2)
        {
            census.records.insert(name.clone(), (q0, q1));
            census.func2rec.insert(q0, name.clone());
            census.func2rec.insert(q1, name);
            off += 0x28;
            continue;
        }
        off += 8;
    }
    let mut off = 0usize;
    while off + 0x20 <= raw_len {
        let q = |i: usize| -> u64 {
            u64::from_le_bytes(
                raw[off + i * 8..off + i * 8 + 8]
                    .try_into()
                    .expect("8-byte slice"),
            )
        };
        let (q0, q1, q2, q3) = (q(0), q(1), q(2), q(3));
        if image.sec_of(q0) == Some(".text")
            && image.sec_of(q2) == Some(".data")
            && q3 == 0
            && let Some(name) = image.read_wstr(q1)
            && name.starts_with('E')
        {
            census.enum_records.insert(name.clone());
            census.func2enum.insert(q0, name);
            off += 0x20;
            continue;
        }
        off += 8;
    }
}

/// Scan `.data` for the two struct-descriptor families
/// and the enum descriptors.
fn scan_descriptors(image: &PeImage, census: &mut Census) {
    let Some((raw, _base)) = image.section_raw(".data") else {
        return;
    };
    let raw = raw.to_vec();
    let raw_len = raw.len();
    let q = |off: usize, i: usize| -> u64 {
        u64::from_le_bytes(
            raw[off + i * 8..off + i * 8 + 8]
                .try_into()
                .expect("8-byte slice"),
        )
    };
    let mut off = 0usize;
    while off + 0x38 <= raw_len {
        let (q0, q1, q2, q3, q4, q5, q6) = (
            q(off, 0),
            q(off, 1),
            q(off, 2),
            q(off, 3),
            q(off, 4),
            q(off, 5),
            q(off, 6),
        );
        // Strict family: no getter slot, exact count.
        if (image.sec_of(q0) == Some(".text") || q0 == 0)
            && image.sec_of(q5) == Some(".text")
            && q6 == 0
            && (q4 & 0xFFFF_FFFF) == 0x45
            && let Some(name) = image.read_asciiz(q1)
        {
            let count = q3 & 0xFFFF;
            if (1..=u64::from(DESC_PROP_COUNT_MAX)).contains(&count) {
                let entries = read_entries(image, q2, count as usize);
                if entries.len() as u64 == count {
                    census.structs_bin.entry(name.clone()).or_insert(entries);
                    if q0 != 0 {
                        census.desc_func2name.insert(q0, name);
                    }
                    census.pkg_getters.insert(q5);
                    off += 0x38;
                    continue;
                }
            }
        }
        // Layout family: getter-or-zero in the last slot,
        // zero properties allowed.
        if (image.sec_of(q0) == Some(".text") || q0 == 0)
            && image.sec_of(q5) == Some(".text")
            && (q6 == 0 || image.sec_of(q6) == Some(".text"))
            && (q4 & 0xFFFF_FFFF) == 0x45
            && let Some(name) = image.read_asciiz(q1)
        {
            let count = q3 & 0xFFFF;
            if count <= u64::from(DESC_PROP_COUNT_MAX)
                && (q2 == 0 || image.sec_of(q2) == Some(".rdata"))
            {
                let entries = if q2 == 0 {
                    Vec::new()
                } else {
                    read_entries(image, q2, count as usize)
                };
                if entries.len() as u64 == count {
                    census.structs_bin.entry(name.clone()).or_insert(entries);
                    if q0 != 0 {
                        census.desc_func2name.entry(q0).or_insert(name);
                    }
                    census.pkg_getters.insert(q5);
                    off += 0x38;
                    continue;
                }
            }
        }
        off += 8;
    }
    // Enum descriptors.
    let mut off = 0usize;
    while off + 0x30 <= raw_len {
        let (q0, q1, q2, q3, q4, q5) = (
            q(off, 0),
            q(off, 1),
            q(off, 2),
            q(off, 3),
            q(off, 4),
            q(off, 5),
        );
        if q0 == q1
            && q0 != 0
            && (q3 & 0xFFFF_FFFF) == 0x45
            && image.sec_of(q4) == Some(".text")
            && q5 == 0
            && let Some(name) = image.read_asciiz(q0)
        {
            let count = (q3 >> 32) & 0xFFFF;
            if (1..=u64::from(ENUM_MEMBER_MAX)).contains(&count)
                && image.sec_of(q2) == Some(".rdata")
            {
                let mut members: Vec<(String, i64)> = Vec::with_capacity(count as usize);
                let mut valid = true;
                for index in 0..count {
                    let entry = q2 + index * 0x10;
                    let member_ptr = image.q_at(entry);
                    let value = image.q_at(entry + 8) as i64;
                    match image.read_asciiz(member_ptr) {
                        Some(member) if member.contains("::") => {
                            members.push((member, value));
                        }
                        _ => {
                            valid = false;
                            break;
                        }
                    }
                }
                if valid {
                    census.enums_bin.insert(name, members);
                    off += 0x30;
                    continue;
                }
            }
        }
        off += 8;
    }
}

/// Parse `.pdata` function ranges.
fn scan_funcs(image: &PeImage) -> Vec<(u64, u64)> {
    let mut funcs = Vec::new();
    if let Some((raw, _)) = image.section_raw(".pdata") {
        for chunk in raw.as_chunks::<12>().0 {
            let begin = u32::from_le_bytes(chunk[0..4].try_into().expect("4-byte slice"));
            let end = u32::from_le_bytes(chunk[4..8].try_into().expect("4-byte slice"));
            if begin != 0 && end > begin {
                funcs.push((
                    image.image_base + u64::from(begin),
                    image.image_base + u64::from(end),
                ));
            }
        }
    }
    funcs.sort_unstable();
    funcs
}

/// The first `lea rdx, [rip+disp]` target in a function
/// that lands in `.data` — the lazy getter's descriptor
/// entry pointer.
fn lea_rdx_entry(image: &PeImage, start: u64, end: u64) -> Option<u64> {
    let off = image.va_to_off(start)?;
    let len = (end - start) as usize;
    let code = image.bytes.get(off..off + len)?;
    for i in 0..code.len().saturating_sub(7) {
        if code[i] == 0x48 && code[i + 1] == 0x8D && code[i + 2] == 0x15 {
            let disp = i32::from_le_bytes(code[i + 3..i + 7].try_into().expect("4-byte slice"));
            let target = (start + i as u64 + 7).wrapping_add(i64::from(disp) as u64);
            if image.sec_of(target) == Some(".data") {
                return Some(target);
            }
        }
    }
    None
}

/// Validate one getter descriptor entry; returns its
/// fields when the shape holds.
fn entry_fields(image: &PeImage, entry: u64) -> Option<(u64, u64, u64, String)> {
    let pkg = image.q_at(entry);
    let super_getter = image.q_at(entry + 0x08);
    let name_ptr = image.q_at(entry + 0x18);
    let props = image.q_at(entry + 0x20);
    let flags = image.q_at(entry + 0x30);
    let name = image.read_asciiz(name_ptr)?;
    if name.len() < 2 || name.contains("::") {
        return None;
    }
    if (flags & 0xFFFF_FFFF) != 0x45 {
        return None;
    }
    if props != 0 && image.sec_of(props) != Some(".rdata") {
        return None;
    }
    if image.sec_of(pkg) != Some(".text") {
        return None;
    }
    Some((pkg, super_getter, props, name))
}

/// All E8 call targets of one function that land in
/// `.text`.
fn call_targets(image: &PeImage, start: u64, end: u64) -> Vec<u64> {
    let mut out = Vec::new();
    let Some(off) = image.va_to_off(start) else {
        return out;
    };
    let len = (end - start) as usize;
    let Some(code) = image.bytes.get(off..off + len) else {
        return out;
    };
    for i in 0..code.len().saturating_sub(5) {
        if code[i] == 0xE8 {
            let rel = i32::from_le_bytes(code[i + 1..i + 5].try_into().expect("4-byte slice"));
            let target = (start + i as u64 + 5).wrapping_add(i64::from(rel) as u64);
            if image.sec_of(target) == Some(".text") {
                out.push(target);
            }
        }
    }
    out
}

/// Discover the lazy-construction helper and census the
/// getters that call it. Refuses when no call target
/// dominates the entry-valid candidates.
/// One entry-valid getter candidate: (function start,
/// entry address, entry fields, call targets).
type GetterCandidate = (u64, u64, (u64, u64, u64, String), Vec<u64>);

fn scan_getters(
    image: &PeImage,
    census: &mut Census,
    helper_votes_min: u64,
) -> std::result::Result<(), String> {
    let mut candidates: Vec<GetterCandidate> = Vec::new();
    for &(start, end) in &census.funcs {
        let Some(entry) = lea_rdx_entry(image, start, end) else {
            continue;
        };
        let Some(fields) = entry_fields(image, entry) else {
            continue;
        };
        let targets = call_targets(image, start, end);
        candidates.push((start, entry, fields, targets));
    }
    let mut votes: HashMap<u64, u64> = HashMap::new();
    for (_, _, _, targets) in &candidates {
        let distinct: HashSet<u64> = targets.iter().copied().collect();
        for target in distinct {
            *votes.entry(target).or_insert(0) += 1;
        }
    }
    let mut ranked: Vec<(u64, u64)> = votes.into_iter().map(|(t, c)| (c, t)).collect();
    ranked.sort_unstable_by(|a, b| b.cmp(a));
    let (top_count, helper) = ranked
        .first()
        .copied()
        .ok_or("no call targets among getter candidates")?;
    let runner_up = ranked.get(1).map(|(count, _)| *count).unwrap_or(0);
    if top_count < helper_votes_min || top_count <= runner_up * 2 {
        return Err(format!(
            "no dominant lazy-construction helper (top target {top_count} votes, runner-up {runner_up})"
        ));
    }
    census.helper = helper;
    for (getter, _entry, (pkg, super_getter, props, name), targets) in candidates {
        if !targets.contains(&helper) {
            continue;
        }
        census.pkg_getters.insert(pkg);
        let key = strip_f(&name);
        if census.getter_entries.contains_key(&key) {
            continue;
        }
        census.getter_entries.insert(
            key.clone(),
            GetterEntry {
                super_getter,
                props,
            },
        );
        census.getter2name.insert(getter, key);
    }
    Ok(())
}

/// The `.rdata` pointer index: value -> occurrence VAs,
/// for locating a no-register function's dependency
/// arrays.
fn build_rdata_index(image: &PeImage) -> HashMap<u64, Vec<u64>> {
    let mut index: HashMap<u64, Vec<u64>> = HashMap::new();
    if let Some((raw, base)) = image.section_raw(".rdata") {
        for (i, chunk) in raw.as_chunks::<8>().0.iter().enumerate() {
            let value = u64::from_le_bytes(*chunk);
            if (image.image_base..image.image_base + 0x1000_0000).contains(&value) {
                index.entry(value).or_default().push(base + (i as u64) * 8);
            }
        }
    }
    index
}

// ---------------------------------------------------------------------
// Owner assembly and property decoding.
// ---------------------------------------------------------------------

/// One schema owner (class or struct) before decoding.
struct Owner {
    entries: Vec<u64>,
    /// Resolved super name; `None` = no super.
    super_name: Option<String>,
    /// Super could not be resolved from the binary.
    super_unresolved: bool,
    /// Struct with no getter entry: its super is taken
    /// as none (the descriptor carries no super link).
    super_unproven: bool,
    kind: &'static str,
}

/// Assemble class owners from the records and their
/// dependency arrays.
fn assemble_classes(
    image: &PeImage,
    census: &Census,
    ridx: &HashMap<u64, Vec<u64>>,
    owners: &mut BTreeMap<String, Owner>,
    unresolved_raw: &mut BTreeMap<String, u64>,
) {
    for (name, (_, noreg)) in &census.records {
        let key = strip_class(name);
        if owners.contains_key(&key) {
            continue;
        }
        let Some(occurrences) = ridx.get(noreg) else {
            continue;
        };
        for occ in occurrences {
            let dep = image.q_at(occ + 0x18);
            let props_ptr = image.q_at(occ + 0x28);
            if image.sec_of(dep) != Some(".rdata") {
                continue;
            }
            if image.sec_of(image.q_at(dep)) != Some(".text") {
                continue;
            }
            let entries = if props_ptr != 0 {
                read_entries(image, props_ptr, PROP_ARRAY_MAX)
            } else {
                Vec::new()
            };
            if props_ptr != 0 && entries.is_empty() {
                continue;
            }
            let super_raw = image.q_at(dep);
            let (super_name, super_unresolved) =
                if let Some(super_rec) = census.func2rec.get(&super_raw) {
                    (Some(strip_class(super_rec)), false)
                } else if super_raw == 0 || census.pkg_getters.contains(&super_raw) {
                    (None, false)
                } else {
                    unresolved_raw.insert(key.clone(), super_raw);
                    (None, true)
                };
            owners.insert(
                key,
                Owner {
                    entries,
                    super_name,
                    super_unresolved,
                    super_unproven: false,
                    kind: "class",
                },
            );
            break;
        }
    }
}

/// Assemble struct owners from descriptors and getter
/// entries; supers come from the getter entries.
fn assemble_structs(
    image: &PeImage,
    census: &Census,
    owners: &mut BTreeMap<String, Owner>,
    unresolved_raw: &mut BTreeMap<String, u64>,
) {
    let mut names: BTreeSet<String> = census.structs_bin.keys().cloned().collect();
    names.extend(census.getter_entries.keys().cloned());
    for name in names {
        if owners.contains_key(&name) {
            continue;
        }
        let entries = if let Some(entries) = census.structs_bin.get(&name) {
            entries.clone()
        } else if let Some(getter) = census.getter_entries.get(&name) {
            if getter.props != 0 {
                read_entries(image, getter.props, PROP_ARRAY_MAX)
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        let (super_name, super_unresolved, super_unproven) =
            if let Some(getter) = census.getter_entries.get(&name) {
                if getter.super_getter == 0 {
                    (None, false, false)
                } else if let Some(super_name) = census.getter2name.get(&getter.super_getter) {
                    (Some(super_name.clone()), false, false)
                } else {
                    unresolved_raw.insert(name.clone(), getter.super_getter);
                    (None, true, false)
                }
            } else {
                (None, false, true)
            };
        owners.insert(
            name,
            Owner {
                entries,
                super_name,
                super_unresolved,
                super_unproven,
                kind: "struct",
            },
        );
    }
}

/// Follow up to two E9 (jmp rel32) thunks.
fn thunk_follow(image: &PeImage, mut current: u64) -> u64 {
    for _ in 0..2 {
        let Some(off) = image.va_to_off(current) else {
            break;
        };
        if image.bytes.get(off) != Some(&0xE9) {
            break;
        }
        let Some(rel_bytes) = image.bytes.get(off + 1..off + 5) else {
            break;
        };
        let rel = i32::from_le_bytes(rel_bytes.try_into().expect("4-byte slice"));
        current = (current + 5).wrapping_add(i64::from(rel) as u64);
    }
    current
}

/// Lea targets in a function's first 0x80 bytes: any
/// REX.W `lea reg, [rip+disp]`.
fn lea_targets(image: &PeImage, func: u64) -> Vec<u64> {
    let mut out = Vec::new();
    let Some(off) = image.va_to_off(func) else {
        return out;
    };
    let Some(code) = image.bytes.get(off..off + 0x80) else {
        return out;
    };
    for i in 0..code.len().saturating_sub(7) {
        if matches!(code[i], 0x48 | 0x49 | 0x4C | 0x4D)
            && code[i + 1] == 0x8D
            && (code[i + 2] & 0xC7) == 0x05
        {
            let disp = i32::from_le_bytes(code[i + 3..i + 7].try_into().expect("4-byte slice"));
            out.push((func + i as u64 + 7).wrapping_add(i64::from(disp) as u64));
        }
    }
    out
}

/// Every name a derived-type constructor can be known
/// by, in route order: records, enum records,
/// descriptors, getters, thunk-followed retries, and
/// the lea window at the constructor's head (getter
/// entries first, then the descriptor name slots).
fn resolve_candidates(image: &PeImage, census: &Census, derived: u64, depth: u32) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let add = |out: &mut Vec<String>, name: &str| {
        if !name.is_empty() && !out.iter().any(|n| n == name) {
            out.push(name.to_string());
        }
    };
    if let Some(name) = census.func2rec.get(&derived) {
        add(&mut out, name);
    }
    if let Some(name) = census.func2enum.get(&derived) {
        add(&mut out, name);
    }
    if let Some(name) = census.desc_func2name.get(&derived) {
        add(&mut out, name);
    }
    if let Some(name) = census.getter2name.get(&derived) {
        add(&mut out, name);
    }
    if depth < CANDIDATE_DEPTH_MAX {
        let target = thunk_follow(image, derived);
        if target != derived {
            for name in resolve_candidates(image, census, target, depth + 1) {
                add(&mut out, &name);
            }
        }
    }
    if image.sec_of(derived) == Some(".text") {
        for target in lea_targets(image, derived) {
            if image.sec_of(target) != Some(".data") {
                continue;
            }
            let entry_name = image.q_at(target + 0x18);
            if let Some(name) = image.read_asciiz(entry_name)
                && (image.q_at(target + 0x30) & 0xFFFF_FFFF) == 0x45
                && !name.contains("::")
            {
                let stripped = strip_f(&name);
                add(&mut out, &stripped);
            }
            for slot in [0x08u64, 0x00, 0x10] {
                let ptr = image.q_at(target + slot);
                if let Some(name) = image.read_asciiz(ptr)
                    && name.len() >= 2
                {
                    add(&mut out, &name);
                }
            }
        }
    }
    out
}

/// Resolve a derived constructor to a struct name: the
/// first candidate that names a known struct and does
/// not name a known enum.
fn resolve_struct_ref(
    image: &PeImage,
    census: &Census,
    struct_census: &BTreeSet<String>,
    enum_census: &BTreeSet<String>,
    derived: u64,
) -> Option<String> {
    for candidate in resolve_candidates(image, census, derived, 0) {
        let stripped = strip_f(&candidate);
        if struct_census.contains(&stripped) && !enum_census.contains(&stripped) {
            return Some(stripped);
        }
    }
    None
}

/// Resolve a derived constructor to an enum name.
fn resolve_enum_ref(
    image: &PeImage,
    census: &Census,
    enum_census: &BTreeSet<String>,
    derived: u64,
) -> Option<String> {
    resolve_candidates(image, census, derived, 0)
        .into_iter()
        .find(|candidate| enum_census.contains(candidate))
}

/// The leaf type for a property type code, before the
/// derived-type cases. The 0x40 variant bit is masked
/// by the caller.
fn leaf_type(code: u32) -> Option<PropType> {
    Some(match code {
        0x00 => PropType::Byte,
        0x01 => PropType::Int8,
        0x02 => PropType::Int16,
        0x03 => PropType::Int,
        0x04 => PropType::Int64,
        0x05 => PropType::UInt16,
        0x06 => PropType::UInt32,
        0x07 => PropType::UInt64,
        0x0A => PropType::Float,
        0x0B => PropType::Double,
        0x0C => PropType::Bool,
        0x0D => PropType::SoftClass,
        0x0E => PropType::WeakObject,
        0x0F => PropType::LazyObject,
        0x10 => PropType::SoftObject,
        0x11 => PropType::Class,
        0x12 => PropType::Object,
        0x13 => PropType::Interface,
        0x14 => PropType::Name,
        0x15 => PropType::Str,
        0x1A => PropType::Delegate,
        0x1B => PropType::MulticastInlineDelegate,
        0x1C => PropType::MulticastDelegate,
        0x1D => PropType::Text,
        0x1F => PropType::FieldPath,
        // Proven on the intrinsic family (Vector /
        // Vector2D / Plane / Rotator params): the wide
        // component code is a second Double encoding.
        0x20 => PropType::Double,
        _ => return None,
    })
}

/// Decode the property group ending at `end` (exclusive)
/// in one owner's params array, backwards: the group's
/// own params block is the last entry; inner types
/// precede it. Returns the type and the index where the
/// group starts.
#[allow(clippy::too_many_arguments)]
fn parse_at(
    image: &PeImage,
    census: &Census,
    struct_census: &BTreeSet<String>,
    enum_census: &BTreeSet<String>,
    entries: &[u64],
    end: usize,
    depth: u32,
) -> std::result::Result<(PropType, usize), String> {
    if depth > TYPE_NESTING_MAX {
        return Err("property type nesting exceeds the cap".to_string());
    }
    if end == 0 {
        return Err("property group underflow".to_string());
    }
    let params = entries[end - 1];
    let raw = image.u32_at(params + 0x18);
    let code = raw & !0x40;
    if let Some(leaf) = leaf_type(code) {
        if code == 0x00
            && let Some(enum_name) =
                resolve_enum_ref(image, census, enum_census, image.q_at(params + 0x38))
        {
            return Ok((
                PropType::Enum {
                    inner: Box::new(PropType::Byte),
                    enum_name: Some(enum_name),
                },
                end - 1,
            ));
        }
        return Ok((leaf, end - 1));
    }
    match code {
        0x16 | 0x18 | 0x21 => {
            let (inner, start) = parse_at(
                image,
                census,
                struct_census,
                enum_census,
                entries,
                end - 1,
                depth + 1,
            )?;
            let ty = match code {
                0x16 => PropType::Array(Box::new(inner)),
                0x18 => PropType::Set(Box::new(inner)),
                _ => PropType::Optional(Box::new(inner)),
            };
            Ok((ty, start))
        }
        0x17 => {
            let (key, start1) = parse_at(
                image,
                census,
                struct_census,
                enum_census,
                entries,
                end - 1,
                depth + 1,
            )?;
            let (value, start2) = parse_at(
                image,
                census,
                struct_census,
                enum_census,
                entries,
                start1,
                depth + 1,
            )?;
            Ok((PropType::Map(Box::new(key), Box::new(value)), start2))
        }
        0x19 => {
            let name = resolve_struct_ref(
                image,
                census,
                struct_census,
                enum_census,
                image.q_at(params + 0x38),
            )
            .ok_or("struct derived unresolved")?;
            Ok((PropType::Struct(name), end - 1))
        }
        0x1E => {
            let (inner, start) = parse_at(
                image,
                census,
                struct_census,
                enum_census,
                entries,
                end - 1,
                depth + 1,
            )?;
            let enum_name = resolve_enum_ref(image, census, enum_census, image.q_at(params + 0x38))
                .ok_or("enum derived unresolved")?;
            Ok((
                PropType::Enum {
                    inner: Box::new(inner),
                    enum_name: Some(enum_name),
                },
                start,
            ))
        }
        _ => Err(format!("unknown type code {raw:#x}")),
    }
}

/// Decode one owner's full property list, in array
/// order: (name, array dimension, type) per property.
#[allow(clippy::too_many_arguments)]
fn decode_owner(
    image: &PeImage,
    census: &Census,
    struct_census: &BTreeSet<String>,
    enum_census: &BTreeSet<String>,
    entries: &[u64],
) -> std::result::Result<Vec<(String, u16, PropType)>, String> {
    let mut groups: Vec<(String, u16, PropType)> = Vec::new();
    let mut end = entries.len();
    while end > 0 {
        let (ty, start) = parse_at(image, census, struct_census, enum_census, entries, end, 0)?;
        let outer = entries[end - 1];
        let name = image
            .read_asciiz(image.q_at(outer))
            .ok_or("property name unreadable")?;
        let dim = (image.u32_at(outer + 0x30) & 0xFFFF) as u16;
        groups.push((name, dim.max(1), ty));
        end = start;
    }
    groups.reverse();
    Ok(groups)
}

// ---------------------------------------------------------------------
// Recovery orchestration.
// ---------------------------------------------------------------------

/// The recovery outcome: the schema plus the census
/// accounting the tool reports.
struct Recovery {
    schema: UsmapSchema,
    counts: BTreeMap<String, u64>,
    /// Owners excluded for an unresolvable super, by name.
    super_unresolved: Vec<String>,
    /// Owners excluded for a property decode failure:
    /// (name, reason).
    decode_failed: Vec<(String, String)>,
    /// Owners pruned because their super chain dangled
    /// after exclusions, by name.
    super_pruned: Vec<String>,
    /// Structs emitted with an unproven (absent) super
    /// link, by name.
    super_unproven: Vec<String>,
    helper: u64,
}

/// Owners that decoded: name -> (properties, super
/// name, owner kind).
type DecodedOwners = BTreeMap<String, (Vec<(String, u16, PropType)>, Option<String>, &'static str)>;

/// Run the full recovery over one PE image.
fn recover(image: &PeImage, helper_votes_min: u64) -> std::result::Result<Recovery, String> {
    let mut census = Census {
        records: BTreeMap::new(),
        func2rec: HashMap::new(),
        func2enum: HashMap::new(),
        enum_records: BTreeSet::new(),
        structs_bin: BTreeMap::new(),
        desc_func2name: HashMap::new(),
        enums_bin: BTreeMap::new(),
        getter_entries: BTreeMap::new(),
        getter2name: HashMap::new(),
        pkg_getters: HashSet::new(),
        helper: 0,
        funcs: scan_funcs(image),
    };
    scan_records(image, &mut census);
    if census.records.is_empty() {
        return Err("no class records found (not an Unreal shipping image?)".to_string());
    }
    scan_descriptors(image, &mut census);
    scan_getters(image, &mut census, helper_votes_min)?;
    let ridx = build_rdata_index(image);

    let mut owners: BTreeMap<String, Owner> = BTreeMap::new();
    let mut unresolved_raw: BTreeMap<String, u64> = BTreeMap::new();
    assemble_classes(image, &census, &ridx, &mut owners, &mut unresolved_raw);
    assemble_structs(image, &census, &mut owners, &mut unresolved_raw);

    let struct_census: BTreeSet<String> = owners.keys().cloned().collect();
    let mut enum_census: BTreeSet<String> = census.enums_bin.keys().cloned().collect();
    enum_census.extend(census.enum_records.iter().cloned());

    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    let bump = |counts: &mut BTreeMap<String, u64>, key: &str| {
        *counts.entry(key.to_string()).or_insert(0) += 1;
    };
    let mut decoded: DecodedOwners = BTreeMap::new();
    let mut super_unresolved: Vec<String> = Vec::new();
    let mut decode_failed: Vec<(String, String)> = Vec::new();
    let mut super_unproven: Vec<String> = Vec::new();
    for (name, owner) in &owners {
        if owner.super_unresolved {
            super_unresolved.push(name.clone());
            continue;
        }
        if owner.super_unproven {
            super_unproven.push(name.clone());
        }
        match decode_owner(image, &census, &struct_census, &enum_census, &owner.entries) {
            Ok(props) => {
                decoded.insert(name.clone(), (props, owner.super_name.clone(), owner.kind));
            }
            Err(reason) => decode_failed.push((name.clone(), reason)),
        }
    }
    // Prune owners whose super chain dangles, cascading.
    let mut super_pruned: Vec<String> = Vec::new();
    loop {
        let dangling: Vec<String> = decoded
            .iter()
            .filter(|(_, (_, super_name, _))| {
                super_name
                    .as_ref()
                    .is_some_and(|super_name| !decoded.contains_key(super_name))
            })
            .map(|(name, _)| name.clone())
            .collect();
        if dangling.is_empty() {
            break;
        }
        for name in dangling {
            decoded.remove(&name);
            super_pruned.push(name);
        }
    }
    super_unproven.retain(|name| decoded.contains_key(name));

    // Build the schema tables.
    let mut structs: BTreeMap<String, StructDef> = BTreeMap::new();
    for (name, (props, super_name, kind)) in &decoded {
        bump(&mut counts, &format!("owners_{kind}"));
        let mut slots: BTreeMap<u16, PropDef> = BTreeMap::new();
        let mut slot: u32 = 0;
        for (prop_name, dim, ty) in props {
            for element in 0..u32::from(*dim) {
                let at = u16::try_from(slot + element)
                    .map_err(|_| format!("struct {name} exceeds the u16 slot bound"))?;
                slots.insert(
                    at,
                    PropDef {
                        name: prop_name.clone(),
                        ty: ty.clone(),
                    },
                );
            }
            slot += u32::from(*dim);
        }
        let prop_count =
            u16::try_from(slot).map_err(|_| format!("struct {name} exceeds the u16 slot bound"))?;
        structs.insert(
            name.clone(),
            StructDef {
                super_name: super_name.clone(),
                prop_count,
                props: slots,
            },
        );
    }
    let mut enums: BTreeMap<String, BTreeMap<u64, String>> = BTreeMap::new();
    for (name, members) in &census.enums_bin {
        let mut table: BTreeMap<u64, String> = BTreeMap::new();
        for (full, value) in members {
            let short = full
                .split_once("::")
                .map(|(_, member)| member)
                .unwrap_or(full)
                .to_string();
            table.insert(*value as u64, short);
        }
        enums.insert(name.clone(), table);
    }
    counts.insert("records".to_string(), census.records.len() as u64);
    counts.insert("enum_records".to_string(), census.enum_records.len() as u64);
    counts.insert("descriptors".to_string(), census.structs_bin.len() as u64);
    counts.insert(
        "getter_entries".to_string(),
        census.getter_entries.len() as u64,
    );
    counts.insert(
        "package_getters".to_string(),
        census.pkg_getters.len() as u64,
    );
    counts.insert("classes".to_string(), {
        owners.values().filter(|o| o.kind == "class").count() as u64
    });
    counts.insert("owners".to_string(), owners.len() as u64);
    counts.insert("enums".to_string(), enums.len() as u64);
    counts.insert("structs_emitted".to_string(), structs.len() as u64);
    counts.insert(
        "super_unresolved".to_string(),
        super_unresolved.len() as u64,
    );
    counts.insert("decode_failed".to_string(), decode_failed.len() as u64);
    counts.insert("super_pruned".to_string(), super_pruned.len() as u64);
    counts.insert("super_unproven".to_string(), super_unproven.len() as u64);
    let schema = UsmapSchema {
        version: 4,
        engine_version: None,
        names: Vec::new(),
        enums,
        structs,
    };
    Ok(Recovery {
        schema,
        counts,
        super_unresolved,
        decode_failed,
        super_pruned,
        super_unproven,
        helper: census.helper,
    })
}

// ---------------------------------------------------------------------
// The tool.
// ---------------------------------------------------------------------

/// Recover the Zen unversioned-property schema of one
/// Unreal Engine Windows shipping executable from its
/// own static reflection registration data, and write
/// it as `schema.usmap` under an output directory. The
/// target is read as bytes and never executed.
pub fn recover_zen_schema(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject: Subject = subject_for_file_with_bound(&path, ARCHIVE_TARGET_BYTES_MAX)?;
    let subject_sha256 = subject.sha256.clone();
    let output_dir =
        paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    let bytes = std::fs::read(&path).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("cannot read target image: {error}"),
        )
    })?;
    let image = PeImage::parse(bytes).map_err(|reason| {
        FathomError::new(
            ErrorCode::UnsupportedTarget,
            format!("target is not recoverable: {reason}"),
        )
    })?;
    let recovery = recover(&image, HELPER_VOTES_MIN).map_err(|reason| {
        FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("schema recovery refused: {reason}"),
        )
    })?;
    let serialized = serialize_usmap(&recovery.schema).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("recovered schema does not serialize: {error}"),
        )
    })?;
    // Self-check: the emitted schema must re-parse whole
    // and keep its table counts before anything is
    // claimed or written.
    let reparsed = parse_usmap(&serialized).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("emitted schema does not re-parse: {error}"),
        )
    })?;
    if reparsed.structs.len() != recovery.schema.structs.len()
        || reparsed.enums.len() != recovery.schema.enums.len()
    {
        return Err(FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            "emitted schema re-parse changed the table counts",
        ));
    }
    std::fs::create_dir_all(&output_dir).map_err(|error| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("cannot create output directory: {error}"),
        )
    })?;
    let schema_path = output_dir.join("schema.usmap");
    write_atomic(&schema_path, &serialized)?;
    let schema_sha256 = hex_lower(&sha2::Sha256::digest(&serialized));

    let counts_value = json!(recovery.counts);
    let document = json!({
        "counts": counts_value.clone(),
        "decode_failed": recovery.decode_failed.iter().map(|(name, reason)| {
            json!({"name": name, "reason": reason})
        }).collect::<Vec<_>>(),
        "format": "Zen schema recovery census",
        "helper": format!("{:#x}", recovery.helper),
        "schema_bytes": serialized.len(),
        "schema_sha256": schema_sha256,
        "super_pruned": recovery.super_pruned,
        "super_unproven": recovery.super_unproven,
        "super_unresolved": recovery.super_unresolved,
        "target_sha256": subject_sha256,
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &subject_sha256, "zen_schema_recovery", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    let mut evidence = Evidence::new("recover_zen_schema", "unreal_pe_schema");
    evidence.subject = Some(subject);
    evidence.add_finding(Finding::new(
        "zen_schema_recovery",
        Confidence::Observed,
        json!({
            "counts": counts_value,
            "export_digest": digest,
            "helper": format!("{:#x}", recovery.helper),
            "output_dir": output_dir.display().to_string(),
            "schema_bytes": serialized.len(),
            "schema_file": "schema.usmap",
            "schema_sha256": schema_sha256,
            "target_sha256": subject_sha256,
        }),
    ));
    if !recovery.super_unresolved.is_empty() {
        evidence.add_unknown(
            "super_unresolved",
            format!(
                "{} owners were excluded because their super constructor is statically \
                 unnameable from this binary (no record, not a package getter); they are \
                 named in the retained census, never guessed",
                recovery.super_unresolved.len()
            ),
        );
    }
    if !recovery.decode_failed.is_empty() {
        evidence.add_unknown(
            "decode_failed",
            format!(
                "{} owners were excluded because a property type did not resolve from \
                 the binary's registration data; they are named with reasons in the \
                 retained census, never guessed",
                recovery.decode_failed.len()
            ),
        );
    }
    if !recovery.super_pruned.is_empty() {
        evidence.add_unknown(
            "super_pruned",
            format!(
                "{} owners were excluded because their super chain reaches an excluded \
                 owner; the emitted schema's super links all resolve",
                recovery.super_pruned.len()
            ),
        );
    }
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "schema census retention failed ({note}); the schema stands on disk, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

// ---------------------------------------------------------------------
// Tests: a hand-built synthetic PE image. The fixture
// carries one class record (Widget, root via a package
// getter), one descriptor struct (Vector), one
// getter-only struct (Child, super Vector through its
// getter entry), and one enum (EMode) reached both by
// descriptor and by record. Every mechanism the census
// relies on is exercised; the counts are exact.
// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x1400_0000;
    const TEXT: u64 = 0x1000;
    const RDATA: u64 = 0x2000;
    const DATA: u64 = 0x3000;
    const PDATA: u64 = 0x4000;

    fn va(rva: u64) -> u64 {
        BASE + rva
    }

    fn put_q(buf: &mut [u8], off: usize, value: u64) {
        buf[off..off + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(buf: &mut [u8], off: usize, value: u32) {
        buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_asciiz(buf: &mut [u8], off: usize, text: &str) {
        buf[off..off + text.len()].copy_from_slice(text.as_bytes());
        buf[off + text.len()] = 0;
    }

    fn put_wstr(buf: &mut [u8], off: usize, text: &str) {
        for (i, ch) in text.chars().enumerate() {
            buf[off + i * 2..off + i * 2 + 2].copy_from_slice(&(ch as u16).to_le_bytes());
        }
    }

    /// One property-params block (0x40 bytes).
    fn put_params(buf: &mut [u8], off: usize, name: u64, code: u32, derived: u64) {
        put_q(buf, off, name);
        put_u32(buf, off + 0x18, code);
        put_u32(buf, off + 0x1C, 0x45);
        put_u32(buf, off + 0x30, 1);
        put_q(buf, off + 0x38, derived);
    }

    /// A lazy getter: lea rdx -> entry, call helper.
    fn put_getter(buf: &mut [u8], off: usize, entry: u64, helper: u64) {
        let start = va(TEXT + off as u64);
        buf[off] = 0x48;
        buf[off + 1] = 0x8D;
        buf[off + 2] = 0x15;
        let disp = (entry as i64 - (start + 7) as i64) as i32;
        buf[off + 3..off + 7].copy_from_slice(&disp.to_le_bytes());
        buf[off + 7] = 0xE8;
        let rel = (helper as i64 - (start + 12) as i64) as i32;
        buf[off + 8..off + 12].copy_from_slice(&rel.to_le_bytes());
        buf[off + 12] = 0xC3;
    }

    fn fixture_image() -> PeImage {
        let mut text = vec![0u8; 0x100];
        let mut rdata = vec![0u8; 0x800];
        let mut data = vec![0u8; 0x100];
        let mut pdata = vec![0u8; 0x18];
        // .text actors.
        let pkg = va(TEXT); // package getter (ret only)
        let helper = va(TEXT + 0x10);
        let g_vector = va(TEXT + 0x20);
        let _g_child = va(TEXT + 0x40);
        let vec_noreg = va(TEXT + 0x60);
        let widget_ctor = va(TEXT + 0x70);
        let widget_noreg = va(TEXT + 0x80);
        let enum_ctor = va(TEXT + 0x90);
        text[0] = 0xC3;
        text[0x10] = 0xC3;
        text[0x60] = 0xC3;
        text[0x70] = 0xC3;
        text[0x80] = 0xC3;
        text[0x90] = 0xC3;
        put_getter(&mut text, 0x20, va(DATA + 0x40), helper);
        put_getter(&mut text, 0x40, va(DATA + 0x80), helper);
        // .pdata ranges for the two getters.
        put_u32(&mut pdata, 0, (TEXT + 0x20) as u32);
        put_u32(&mut pdata, 4, (TEXT + 0x30) as u32);
        put_u32(&mut pdata, 12, (TEXT + 0x40) as u32);
        put_u32(&mut pdata, 16, (TEXT + 0x50) as u32);

        // Strings in .rdata.
        put_wstr(&mut rdata, 0x400, "UWidget");
        put_wstr(&mut rdata, 0x440, "EMode");
        put_asciiz(&mut rdata, 0x500, "Count");
        put_asciiz(&mut rdata, 0x520, "Mode");
        put_asciiz(&mut rdata, 0x540, "X");
        put_asciiz(&mut rdata, 0x560, "Y");
        put_asciiz(&mut rdata, 0x580, "Z");
        put_asciiz(&mut rdata, 0x5A0, "Weight");
        put_asciiz(&mut rdata, 0x5C0, "EMode::On");
        put_asciiz(&mut rdata, 0x5E0, "EMode::Off");
        put_asciiz(&mut rdata, 0x600, "Vector");
        put_asciiz(&mut rdata, 0x620, "Child");
        put_asciiz(&mut rdata, 0x640, "EMode");

        // Class record for UWidget at .rdata+0x000.
        put_q(&mut rdata, 0x00, widget_ctor);
        put_q(&mut rdata, 0x08, widget_noreg);
        put_q(&mut rdata, 0x10, va(RDATA + 0x400));
        put_q(&mut rdata, 0x18, va(DATA));
        put_q(&mut rdata, 0x20, 0);
        // Enum record for EMode at .rdata+0x040.
        put_q(&mut rdata, 0x40, enum_ctor);
        put_q(&mut rdata, 0x48, va(RDATA + 0x440));
        put_q(&mut rdata, 0x50, va(DATA));
        put_q(&mut rdata, 0x58, 0);
        // Dependency occurrence for the Widget no-register
        // function at .rdata+0x100: dep array at +0x18,
        // property array at +0x28.
        put_q(&mut rdata, 0x100, widget_noreg);
        put_q(&mut rdata, 0x118, va(RDATA + 0x180));
        put_q(&mut rdata, 0x128, va(RDATA + 0x1C0));
        // Dependency array: first element is the package
        // getter -> Widget is a root class.
        put_q(&mut rdata, 0x180, pkg);
        // Widget property array: [Count, Mode].
        put_q(&mut rdata, 0x1C0, va(RDATA + 0x200));
        put_q(&mut rdata, 0x1C8, va(RDATA + 0x240));
        put_params(&mut rdata, 0x200, va(RDATA + 0x500), 0x03, 0);
        put_params(&mut rdata, 0x240, va(RDATA + 0x520), 0x00, enum_ctor);
        // Vector property array: [X (wide double), Y, Z].
        put_q(&mut rdata, 0x340, va(RDATA + 0x280));
        put_q(&mut rdata, 0x348, va(RDATA + 0x2C0));
        put_q(&mut rdata, 0x350, va(RDATA + 0x300));
        put_params(&mut rdata, 0x280, va(RDATA + 0x540), 0x20, 0);
        put_params(&mut rdata, 0x2C0, va(RDATA + 0x560), 0x0B, 0);
        put_params(&mut rdata, 0x300, va(RDATA + 0x580), 0x0B, 0);
        // Child property array: [Weight].
        put_q(&mut rdata, 0x3C0, va(RDATA + 0x380));
        put_params(&mut rdata, 0x380, va(RDATA + 0x5A0), 0x0A, 0);
        // EMode member pairs at .rdata+0x3E0.
        put_q(&mut rdata, 0x3E0, va(RDATA + 0x5C0));
        put_q(&mut rdata, 0x3E8, 0);
        put_q(&mut rdata, 0x3F0, va(RDATA + 0x5E0));
        put_q(&mut rdata, 0x3F8, 5);

        // Vector descriptor (strict family) at .data+0x00.
        put_q(&mut data, 0x00, vec_noreg);
        put_q(&mut data, 0x08, va(RDATA + 0x600));
        put_q(&mut data, 0x10, va(RDATA + 0x340));
        put_q(&mut data, 0x18, 3);
        put_q(&mut data, 0x20, 0x45);
        put_q(&mut data, 0x28, pkg);
        put_q(&mut data, 0x30, 0);
        // Getter entry for Vector at .data+0x40.
        put_q(&mut data, 0x40, pkg);
        put_q(&mut data, 0x48, 0);
        put_q(&mut data, 0x50, 0);
        put_q(&mut data, 0x58, va(RDATA + 0x600));
        put_q(&mut data, 0x60, va(RDATA + 0x340));
        put_q(&mut data, 0x68, 0);
        put_q(&mut data, 0x70, 0x45);
        // Getter entry for Child at .data+0x80: super is
        // Vector's getter.
        put_q(&mut data, 0x80, pkg);
        put_q(&mut data, 0x88, g_vector);
        put_q(&mut data, 0x90, 0);
        put_q(&mut data, 0x98, va(RDATA + 0x620));
        put_q(&mut data, 0xA0, va(RDATA + 0x3C0));
        put_q(&mut data, 0xA8, 0);
        put_q(&mut data, 0xB0, 0x45);
        // EMode descriptor at .data+0xC0.
        put_q(&mut data, 0xC0, va(RDATA + 0x640));
        put_q(&mut data, 0xC8, va(RDATA + 0x640));
        put_q(&mut data, 0xD0, va(RDATA + 0x3E0));
        put_q(&mut data, 0xD8, 0x45 | (2u64 << 32));
        put_q(&mut data, 0xE0, widget_ctor);
        put_q(&mut data, 0xE8, 0);

        let mut bytes = vec![0u8; 0x4200];
        bytes[TEXT as usize..TEXT as usize + text.len()].copy_from_slice(&text);
        bytes[RDATA as usize..RDATA as usize + rdata.len()].copy_from_slice(&rdata);
        bytes[DATA as usize..DATA as usize + data.len()].copy_from_slice(&data);
        bytes[PDATA as usize..PDATA as usize + pdata.len()].copy_from_slice(&pdata);
        let section = |name: &str, rva: u64, size: usize| Section {
            name: name.to_string(),
            rva: rva as u32,
            vsize: size as u32,
            raw_ptr: rva as u32,
            raw_size: size as u32,
        };
        PeImage {
            bytes,
            image_base: BASE,
            sections: vec![
                section(".text", TEXT, 0x100),
                section(".rdata", RDATA, 0x800),
                section(".data", DATA, 0x100),
                section(".pdata", PDATA, 0x18),
            ],
        }
    }

    #[test]
    fn pe_parse_rejects_garbage() {
        assert!(PeImage::parse(vec![0u8; 64]).is_err());
        assert!(PeImage::parse(b"MZ".to_vec()).is_err());
    }

    #[test]
    fn recovery_rebuilds_the_fixture_schema() {
        let image = fixture_image();
        let recovery = recover(&image, 1).expect("fixture recovers");
        assert_eq!(recovery.helper, va(TEXT + 0x10));
        assert_eq!(recovery.counts["records"], 1);
        assert_eq!(recovery.counts["getter_entries"], 2);
        let schema = &recovery.schema;
        let widget = schema.structs.get("Widget").expect("Widget class");
        assert_eq!(widget.super_name, None);
        assert_eq!(widget.prop_count, 2);
        assert_eq!(widget.props[&0].name, "Count");
        assert_eq!(widget.props[&0].ty, PropType::Int);
        assert_eq!(
            widget.props[&1].ty,
            PropType::Enum {
                inner: Box::new(PropType::Byte),
                enum_name: Some("EMode".to_string()),
            }
        );
        let vector = schema.structs.get("Vector").expect("Vector struct");
        assert_eq!(vector.prop_count, 3);
        assert!(
            vector
                .props
                .values()
                .all(|prop| prop.ty == PropType::Double)
        );
        let child = schema.structs.get("Child").expect("Child struct");
        assert_eq!(child.super_name.as_deref(), Some("Vector"));
        assert_eq!(child.props[&0].ty, PropType::Float);
        assert_eq!(
            schema.enums["EMode"],
            BTreeMap::from([(0u64, "On".to_string()), (5u64, "Off".to_string())])
        );
        assert!(recovery.super_unresolved.is_empty());
        assert!(recovery.decode_failed.is_empty());
    }

    #[test]
    fn recovered_schema_decodes_a_fixture_payload() {
        let image = fixture_image();
        let recovery = recover(&image, 1).expect("fixture recovers");
        let bytes = serialize_usmap(&recovery.schema).expect("serialize");
        let parsed = parse_usmap(&bytes).expect("parse back");
        // Child flattens to [Weight, X, Y, Z]: an all-zero
        // payload is one fragment (4 values, has-zero,
        // last), mask 0x0F, and the 4-byte trailer.
        let mut payload: Vec<u8> = Vec::new();
        payload.extend_from_slice(&0x0980u16.to_le_bytes());
        payload.push(0x0F);
        payload.extend_from_slice(&[0; 4]);
        let names = parsed.names.clone();
        let mut walker = crate::usmap::ZenWalker::new(&parsed, &names);
        let decoded = walker.decode(&payload, "Child").expect("decode");
        assert_eq!(decoded.trailing_bytes, 4);
        let rows = decoded.properties.as_array().expect("rows");
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0]["name"], json!("Weight"));
        assert_eq!(rows[3]["name"], json!("Z"));
    }

    #[test]
    fn recovery_refuses_an_image_without_a_dominant_helper() {
        // Adversarial control: retarget the Child
        // getter's call at the package getter, so the
        // two candidates split their votes 1-1 and no
        // helper dominates.
        let mut image = fixture_image();
        let off = image.va_to_off(va(TEXT + 0x40)).expect("offset");
        let rel = (va(TEXT) as i64 - (va(TEXT + 0x40) + 12) as i64) as i32;
        image.bytes[off + 8..off + 12].copy_from_slice(&rel.to_le_bytes());
        let refused = recover(&image, 1);
        assert!(refused.is_err());
    }
}
