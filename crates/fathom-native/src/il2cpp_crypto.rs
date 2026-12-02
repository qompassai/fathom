//! IL2CPP crypto-construction census: locate a title's
//! cipher construction in its IL2CPP artefacts and emit it
//! as a versioned construction spec
//! (`crypto_construction.rs`, schema
//! `fathom-crypto-construction/1`).
//!
//! BLOCH: origin_lane=ntranch (proving-ground harvest),
//! content_label=sfw for the mechanism — a generic
//! IL2CPP metadata/native-structure census; the mechanism
//! carries type/field names, RVAs, offsets and construction
//! parameters only. No title's name, paths, key material or
//! constants appear in this module: the census reads
//! whatever artefacts the operator points it at, and any
//! values it evidences come from those artefacts at call
//! time. It decrypts nothing.
//!
//! Inputs: `{target}` is an il2cpp-index JSON (the estate
//! slice's `il2cpp-index 1` format — types, methods with
//! RVAs, fields with const literals) or a directory holding
//! one as `index.json`. Three optional artefacts complete
//! the evidence chain, each validated like a target:
//! - `binary`: the GameAssembly PE. A bounded native scan
//!   of the crypto type's own method bodies resolves the
//!   direct calls (cipher constructor, `Encoding.get_UTF8`,
//!   `String.Concat`, `Resources.Load`) and the virtual
//!   parameter-setter calls (immediate + vtable slot byte
//!   offset).
//! - `metadata`: the global-metadata.dat. Method
//!   definitions carry each virtual method's vtable SLOT;
//!   the setter name for a native slot byte offset is
//!   proven by solving for the single vtable base that maps
//!   EVERY observed offset onto a distinct property setter
//!   of the cipher type's inheritance chain, with every
//!   immediate legal for its setter. No base or several
//!   bases: the attribution is reported UNEVIDENCED, never
//!   guessed.
//! - `assets`: a loose Unity serialized file carrying the
//!   Resources payloads. Serialized MonoBehaviour string
//!   fields are length-prefixed and 4-aligned in field
//!   order after `m_Name`; the census scans for those
//!   string triples and accepts a pair as the key/IV parts
//!   only when it is the UNIQUE pair that closes the
//!   length arithmetic against the evidenced consts and
//!   required sizes AND is charset-consistent with the
//!   consts it joins.
//!
//! FAIL-CLOSED: every element of the emitted spec carries
//! its evidence (type/field names, offsets, RVAs, the
//! length arithmetic). Any element the chain cannot fully
//! evidence is named in the spec's `missing` list and the
//! spec is emitted with `"complete": false` — a shape the
//! decrypt verb refuses by name. The census never fills an
//! element from plausibility: setter immediates it cannot
//! attribute, assembly values it cannot uniquely close,
//! and patterns it cannot find are reported as found and
//! marked missing, in the open.

use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding};
use fathom_core::paths;
use fathom_core::registry::{Registry, optional_str, require_str};

/// Index files are tens of megabytes; this bound is a
/// refusal line, not a target size.
const INDEX_BYTES_MAX: u64 = 268_435_456;
/// Serialized asset files scanned for string triples.
const ASSETS_BYTES_MAX: u64 = 536_870_912;
/// Native bodies are scanned in this bounded window from
/// the method RVA; the constructions this census serves
/// configure their cipher in small accessor bodies.
const BODY_SCAN_BYTES: usize = 1024;
/// Static-field storage offsets live below the instance
/// header: a string field whose index offset is below
/// this bound is a static (its offset indexes the type's
/// static block from 0); at or above it, an instance
/// field (offsets include the 0x10 object header).
const STATIC_OFFSET_BOUND: u32 = 0x10;

/// Cipher implementation type names (last segment) whose
/// presence as a field marks a type as a crypto holder.
const CIPHER_TYPE_NAMES: [&str; 9] = [
    "RijndaelManaged",
    "Rijndael",
    "AesManaged",
    "AesCryptoServiceProvider",
    "Aes",
    "SymmetricAlgorithm",
    "DESCryptoServiceProvider",
    "TripleDESCryptoServiceProvider",
    "RC2CryptoServiceProvider",
];

/// Assembly-name prefixes that mark framework/library
/// assemblies; crypto holders are searched in the game's
/// own assemblies only.
const FRAMEWORK_PREFIXES: [&str; 8] = [
    "System",
    "mscorlib",
    "UnityEngine",
    "Unity.",
    "Mono.",
    "netstandard",
    "Microsoft.",
    "Newtonsoft.",
];

/// CipherMode values (probed against the runtime enum):
/// the int setter immediate names the mode.
fn mode_name(value: u32) -> Option<&'static str> {
    match value {
        1 => Some("CBC"),
        2 => Some("ECB"),
        3 => Some("OFB"),
        4 => Some("CFB"),
        5 => Some("CTS"),
        _ => None,
    }
}

/// PaddingMode values (probed against the runtime enum).
fn padding_name(value: u32) -> Option<&'static str> {
    match value {
        1 => Some("None"),
        2 => Some("PKCS7"),
        3 => Some("Zeros"),
        4 => Some("ANSIX923"),
        5 => Some("ISO10126"),
        _ => None,
    }
}

/// Legal immediates for an int property setter, used by
/// the vtable-base solver: a base under which an immediate
/// is illegal for its resolved setter does not qualify.
fn legal_int_immediate(setter: &str, imm: u32) -> bool {
    match setter {
        "set_KeySize" | "set_BlockSize" => [128, 192, 256].contains(&imm),
        "set_Mode" | "set_Padding" => (1..=5).contains(&imm),
        "set_FeedbackSize" => imm.is_multiple_of(8) && (8..=512).contains(&imm),
        _ => false,
    }
}

const INT_SETTERS: [&str; 5] = [
    "set_KeySize",
    "set_BlockSize",
    "set_Mode",
    "set_Padding",
    "set_FeedbackSize",
];

// ----------------------------------------------------------------
// Index (the estate slice's format)

#[derive(Deserialize)]
struct Index {
    format: String,
    #[serde(default)]
    types: Vec<IndexType>,
    #[serde(default)]
    methods: Vec<IndexMethod>,
    #[serde(default)]
    fields: Vec<IndexField>,
}

#[derive(Deserialize)]
struct IndexType {
    #[serde(rename = "fullName")]
    full_name: String,
    // Carried for schema fidelity with the slice's index
    // format; the census keys types by full name.
    #[allow(dead_code)]
    name: String,
    #[allow(dead_code)]
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    assembly: String,
    #[serde(rename = "baseType", default)]
    base_type: Option<String>,
}

#[derive(Deserialize)]
struct IndexMethod {
    name: String,
    #[serde(rename = "declaringType")]
    declaring_type: String,
    #[serde(default)]
    rva: Option<String>,
}

#[derive(Deserialize)]
struct IndexField {
    name: String,
    #[serde(rename = "type")]
    ty: String,
    #[serde(rename = "declaringType")]
    declaring_type: String,
    #[serde(default)]
    detail: String,
}

impl IndexField {
    /// The const literal, when the index detail carries one.
    fn literal(&self) -> Option<&str> {
        self.detail.strip_prefix("literal: ")
    }

    /// The field offset, when the index detail carries one.
    fn offset(&self) -> Option<u32> {
        let text = self.detail.strip_prefix("offset: ")?;
        u32::from_str_radix(text.trim().trim_start_matches("0x"), 16).ok()
    }
}

fn is_framework(assembly: &str) -> bool {
    FRAMEWORK_PREFIXES.iter().any(|p| assembly.starts_with(p))
}

fn last_segment(name: &str) -> &str {
    name.rsplit(['.', '+']).next().unwrap_or(name)
}

fn parse_rva(text: &str) -> Option<u64> {
    let text = text.trim();
    if text == "-" || text.is_empty() {
        return None;
    }
    u64::from_str_radix(text.trim_start_matches("0x"), 16).ok()
}

// ----------------------------------------------------------------
// PE (GameAssembly) — section table only

struct Section {
    raw_ptr: u32,
    raw_size: u32,
    vaddr: u32,
    vsize: u32,
}

fn parse_pe(bytes: &[u8]) -> Result<Vec<Section>, String> {
    let u16at = |o: usize| -> Option<u16> {
        bytes
            .get(o..o + 2)
            .map(|b| u16::from_le_bytes(b.try_into().unwrap()))
    };
    let u32at = |o: usize| -> Option<u32> {
        bytes
            .get(o..o + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    };
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return Err("binary is not a PE (no MZ header)".to_string());
    }
    let pe_off = u32at(0x3C).ok_or("binary truncated at e_lfanew")? as usize;
    if bytes.get(pe_off..pe_off + 4) != Some(b"PE\0\0".as_slice()) {
        return Err("binary is not a PE (no PE signature)".to_string());
    }
    let coff = pe_off + 4;
    let sections_count = u16at(coff + 2).ok_or("binary truncated in COFF header")? as usize;
    let opt_size = u16at(coff + 16).ok_or("binary truncated in COFF header")? as usize;
    let table = coff + 20 + opt_size;
    let mut sections = Vec::new();
    for i in 0..sections_count {
        let at = table + i * 40;
        let get = |o: usize| u32at(at + o).ok_or("binary truncated in section table");
        sections.push(Section {
            vsize: get(8)?,
            vaddr: get(12)?,
            raw_size: get(16)?,
            raw_ptr: get(20)?,
        });
    }
    Ok(sections)
}

fn rva_to_offset(sections: &[Section], rva: u64) -> Option<usize> {
    for section in sections {
        let start = section.vaddr as u64;
        let span = section.vsize.max(section.raw_size) as u64;
        if rva >= start && rva < start + span {
            return Some((section.raw_ptr as u64 + (rva - start)) as usize);
        }
    }
    None
}

// ----------------------------------------------------------------
// global-metadata.dat — the bounded slice the setter proof
// needs: string heap, method definitions (name + vtable
// slot), type definitions (name + method range).

struct Metadata {
    /// (namespace.name or name) -> (method_start, method_count)
    types: HashMap<String, (i32, u16)>,
    /// Global method index -> (name, vtable slot or None)
    methods: Vec<(String, Option<u16>)>,
}

fn parse_metadata(bytes: &[u8]) -> Result<Metadata, String> {
    let u32at = |o: usize| -> Option<u32> {
        bytes
            .get(o..o + 4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    };
    if u32at(0) != Some(0xFAB1_1BAF) {
        return Err("metadata magic is not the IL2CPP metadata magic".to_string());
    }
    let version = u32at(4).ok_or("metadata truncated in header")?;
    let string_off = u32at(0x18).ok_or("metadata truncated in header")? as usize;
    let methods_off = u32at(0x30).ok_or("metadata truncated in header")? as usize;
    let methods_size = u32at(0x34).ok_or("metadata truncated in header")? as usize;
    let typedefs_off = u32at(0xA0).ok_or("metadata truncated in header")? as usize;
    let typedefs_size = u32at(0xA4).ok_or("metadata truncated in header")? as usize;
    if !methods_size.is_multiple_of(36) || !typedefs_size.is_multiple_of(88) {
        return Err(format!(
            "metadata version {version} layout is not the bounded layout this census reads (method definitions of 36 bytes, type definitions of 88 bytes)"
        ));
    }
    let string_at = |index: u32| -> String {
        let start = string_off + index as usize;
        if start >= bytes.len() {
            return String::new();
        }
        let end = bytes[start..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| start + p)
            .unwrap_or(bytes.len());
        String::from_utf8_lossy(&bytes[start..end]).into_owned()
    };
    let mut methods = Vec::with_capacity(methods_size / 36);
    for i in 0..methods_size / 36 {
        let at = methods_off + i * 36;
        let name = string_at(u32at(at).ok_or("metadata truncated in method definitions")?);
        let slot_raw = bytes
            .get(at + 32..at + 34)
            .map(|b| u16::from_le_bytes(b.try_into().unwrap()))
            .ok_or("metadata truncated in method definitions")?;
        methods.push((
            name,
            if slot_raw == 0xFFFF {
                None
            } else {
                Some(slot_raw)
            },
        ));
    }
    let mut types = HashMap::new();
    for i in 0..typedefs_size / 88 {
        let at = typedefs_off + i * 88;
        let name = string_at(u32at(at).ok_or("metadata truncated in type definitions")?);
        let namespace = string_at(u32at(at + 4).ok_or("metadata truncated in type definitions")?);
        let method_start = bytes
            .get(at + 36..at + 40)
            .map(|b| i32::from_le_bytes(b.try_into().unwrap()))
            .ok_or("metadata truncated in type definitions")?;
        let method_count = bytes
            .get(at + 64..at + 66)
            .map(|b| u16::from_le_bytes(b.try_into().unwrap()))
            .ok_or("metadata truncated in type definitions")?;
        let key = if namespace.is_empty() {
            name
        } else {
            format!("{namespace}.{name}")
        };
        types.insert(key, (method_start, method_count));
    }
    Ok(Metadata { types, methods })
}

/// The vtable slot -> setter name map for a cipher type's
/// inheritance chain, from the metadata method definitions:
/// every virtual `set_*` method on the type or its bases,
/// keyed by its metadata vtable slot.
fn setter_slot_map(metadata: &Metadata, index: &Index, cipher_type: &str) -> BTreeMap<u16, String> {
    let types_by_name: HashMap<&str, &IndexType> = index
        .types
        .iter()
        .map(|t| (t.full_name.as_str(), t))
        .collect();
    let mut map = BTreeMap::new();
    let mut current = cipher_type;
    let mut guard = 0;
    while guard < 32 {
        guard += 1;
        if let Some((start, count)) = metadata.types.get(current) {
            for i in 0..*count as i32 {
                if let Some((name, slot)) = metadata
                    .methods
                    .get((*start + i) as usize)
                    .and_then(|(n, s)| s.map(|slot| (n, slot)))
                    && name.starts_with("set_")
                {
                    map.entry(slot).or_insert_with(|| name.clone());
                }
            }
        }
        match types_by_name
            .get(current)
            .and_then(|t| t.base_type.as_deref())
        {
            Some(base) if base != current => current = base,
            _ => break,
        }
    }
    map
}

// ----------------------------------------------------------------
// Bounded native body scan

#[derive(Default)]
struct BodyScan {
    /// Resolved direct calls: (call RVA, declaring type, name).
    direct_calls: Vec<(u64, String, String)>,
    /// Virtual calls: (call RVA, vtable slot byte offset,
    /// last immediate loaded into edx before the call).
    virtual_calls: Vec<(u64, u32, Option<u32>)>,
}

/// Scan one method body: direct `call rel32` instructions
/// resolved against the index's RVA map, and the IL2CPP
/// virtual-call idiom (a vtable slot load `mov r64,
/// [r8 + slot]` followed within a few bytes by an indirect
/// `call *reg`), tracking `mov edx, imm32` argument loads.
fn scan_body(
    body: &[u8],
    base_rva: u64,
    rva_map: &HashMap<u64, Vec<(String, String)>>,
) -> BodyScan {
    let mut scan = BodyScan::default();
    let mut last_imm: Option<(usize, u32)> = None;
    let mut i = 0_usize;
    while i < body.len() {
        // mov edx, imm32
        if body[i] == 0xBA && i + 5 <= body.len() {
            last_imm = Some((
                i,
                u32::from_le_bytes(body[i + 1..i + 5].try_into().unwrap()),
            ));
            i += 5;
            continue;
        }
        // Direct call rel32.
        if body[i] == 0xE8 && i + 5 <= body.len() {
            let rel = i32::from_le_bytes(body[i + 1..i + 5].try_into().unwrap());
            let target = (base_rva as i64 + i as i64 + 5 + rel as i64) as u64;
            if let Some(methods) = rva_map.get(&target) {
                for (declaring, name) in methods {
                    scan.direct_calls
                        .push((base_rva + i as u64, declaring.clone(), name.clone()));
                }
            }
            i += 5;
            continue;
        }
        // Vtable slot load: 49/4D 8B <modrm in 0x80..=0xB8,
        // (modrm & 0xC0) == 0x80> <u32 slot>. A virtual call
        // site is a load PAIR: the method pointer (destination
        // = the register the indirect call invokes) and, 8
        // bytes higher in the same vtable entry, the hidden
        // MethodInfo pointer (destination r8). Only the
        // method-pointer load is a call event; matching the
        // call to the load's own destination register is what
        // keeps the MethodInfo load from doubling every event
        // at slot+8.
        if (body[i] == 0x49 || body[i] == 0x4D)
            && i + 7 <= body.len()
            && body[i + 1] == 0x8B
            && (0x80..=0xB8).contains(&body[i + 2])
            && body[i + 2].is_multiple_of(8)
        {
            let slot = u32::from_le_bytes(body[i + 3..i + 7].try_into().unwrap());
            let dest = ((body[i + 2] >> 3) & 0x7) + if body[i] & 0x04 != 0 { 8 } else { 0 };
            // An indirect call through exactly that register
            // must follow within 16 bytes.
            let window_end = (i + 24).min(body.len());
            let mut called = false;
            for j in i + 7..window_end.saturating_sub(1) {
                if dest < 8 && body[j] == 0xFF && body[j + 1] == 0xD0 + dest {
                    called = true;
                    break;
                }
                if dest >= 8
                    && body[j] == 0x41
                    && j + 2 < body.len()
                    && body[j + 1] == 0xFF
                    && body[j + 2] == 0xD0 + (dest - 8)
                {
                    called = true;
                    break;
                }
            }
            if called {
                let imm = last_imm
                    .filter(|(at, _)| i.saturating_sub(*at) <= 32)
                    .map(|(_, value)| value);
                scan.virtual_calls.push((base_rva + i as u64, slot, imm));
            }
            i += 7;
            continue;
        }
        i += 1;
    }
    scan
}

/// One `Encoding.GetBytes` use inside a config body: the
/// static-field offset its string argument was loaded from,
/// and the vtable slot byte offset of the virtual setter
/// call that consumes the bytes (the second virtual call
/// after the `get_UTF8` call; the first is GetBytes itself
/// on the Encoding object).
struct GetBytesUse {
    field_offset: Option<u32>,
    setter_slot: Option<u32>,
}

fn getbytes_uses(body: &[u8], scan: &BodyScan, base_rva: u64) -> Vec<GetBytesUse> {
    let mut uses = Vec::new();
    for (at, declaring, name) in &scan.direct_calls {
        if declaring == "System.Text.Encoding" && name == "get_UTF8" {
            let start = (*at - base_rva) as usize;
            let window = &body[start..(start + 160).min(body.len())];
            // The string argument load: mov rdx, [rdx] (offset
            // 0) or mov rdx, [rdx + imm8] (and rcx variants).
            let mut field_offset = None;
            for j in 0..window.len().saturating_sub(2) {
                if window[j] == 0x48
                    && window[j + 1] == 0x8B
                    && [0x12, 0x10, 0x11].contains(&window[j + 2])
                {
                    field_offset = Some(0);
                    break;
                }
                if window[j] == 0x48
                    && window[j + 1] == 0x8B
                    && [0x52, 0x51, 0x50].contains(&window[j + 2])
                    && j + 3 < window.len()
                {
                    field_offset = Some(window[j + 3] as u32);
                    break;
                }
            }
            let following: Vec<&(u64, u32, Option<u32>)> = scan
                .virtual_calls
                .iter()
                .filter(|(vat, _, _)| *vat > *at && *vat < *at + 160)
                .collect();
            let setter_slot = if following.len() >= 2 {
                Some(following[1].1)
            } else {
                None
            };
            uses.push(GetBytesUse {
                field_offset,
                setter_slot,
            });
        }
    }
    uses
}

/// One `String.Concat` use inside an assembly body: the
/// instance-field offset loaded into rcx (Concat's first
/// argument) shortly before the call, and the static-field
/// offset the result is stored to shortly after it.
struct ConcatUse {
    asset_field_offset: Option<u32>,
    holder_offset: Option<u32>,
}

fn concat_uses(body: &[u8], scan: &BodyScan, base_rva: u64) -> Vec<ConcatUse> {
    let mut uses = Vec::new();
    for (at, declaring, name) in &scan.direct_calls {
        if declaring == "System.String" && name == "Concat" {
            let at = (*at - base_rva) as usize;
            // Backwards: mov rcx, [reg + imm8] / [reg].
            let mut asset_field_offset = None;
            let back_start = at.saturating_sub(56);
            for j in (back_start..at.saturating_sub(2)).rev() {
                if body[j] == 0x48 && body[j + 1] == 0x8B {
                    if [0x48, 0x49, 0x4A, 0x4B].contains(&body[j + 2]) && j + 3 < at {
                        asset_field_offset = Some(body[j + 3] as u32);
                        break;
                    }
                    if [0x08, 0x09, 0x0A, 0x0B].contains(&body[j + 2]) {
                        asset_field_offset = Some(0);
                        break;
                    }
                }
            }
            // Forwards: mov [rdx], rax (offset 0) or
            // mov [rdx + imm8], rax — the holder store.
            let mut holder_offset = None;
            let fwd_end = (at + 64).min(body.len());
            for j in at..fwd_end.saturating_sub(2) {
                if body[j] == 0x48 && body[j + 1] == 0x89 {
                    if body[j + 2] == 0x02 {
                        holder_offset = Some(0);
                        break;
                    }
                    if body[j + 2] == 0x42 && j + 3 < fwd_end {
                        holder_offset = Some(body[j + 3] as u32);
                        break;
                    }
                }
            }
            uses.push(ConcatUse {
                asset_field_offset,
                holder_offset,
            });
        }
    }
    uses
}

/// Solve for the vtable base: the single base under which
/// EVERY parameter event's slot byte offset lands on a
/// distinct property setter of the cipher chain, with
/// every immediate legal for its setter. Returns the base
/// and the resolved (slot offset -> setter) attribution.
fn solve_vtable_base(
    int_events: &[(u32, u32)], // (slot byte offset, immediate)
    byte_events: &[u32],       // slot byte offsets
    slot_map: &BTreeMap<u16, String>,
) -> Option<(u32, BTreeMap<u32, String>)> {
    let mut candidates: BTreeSet<i64> = BTreeSet::new();
    for (offset, _) in int_events {
        for slot in slot_map.keys() {
            candidates.insert(*offset as i64 - 16 * *slot as i64);
        }
    }
    for offset in byte_events {
        for slot in slot_map.keys() {
            candidates.insert(*offset as i64 - 16 * *slot as i64);
        }
    }
    let mut solutions = Vec::new();
    for base in candidates {
        if base < 0 || base % 8 != 0 {
            continue;
        }
        let base = base as u32;
        let mut resolved: BTreeMap<u32, String> = BTreeMap::new();
        let mut ok = true;
        for (offset, imm) in int_events {
            let delta = offset.wrapping_sub(base);
            if delta % 16 != 0 {
                ok = false;
                break;
            }
            match slot_map.get(&((delta / 16) as u16)) {
                Some(setter)
                    if INT_SETTERS.contains(&setter.as_str())
                        && legal_int_immediate(setter, *imm) =>
                {
                    resolved.insert(*offset, setter.clone());
                }
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        for offset in byte_events {
            let delta = offset.wrapping_sub(base);
            if delta % 16 != 0 {
                ok = false;
                break;
            }
            match slot_map.get(&((delta / 16) as u16)) {
                Some(setter) if setter == "set_Key" || setter == "set_IV" => {
                    resolved.insert(*offset, setter.clone());
                }
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            solutions.push((base, resolved));
        }
    }
    if solutions.len() == 1 {
        solutions.into_iter().next()
    } else {
        None
    }
}

// ----------------------------------------------------------------
// Serialized-asset string triples

/// Read one length-prefixed, 4-aligned serialized string
/// at `off`: (value, next offset). Printable ASCII only.
fn read_serialized_string(bytes: &[u8], off: usize) -> Option<(String, usize)> {
    if off + 4 > bytes.len() {
        return None;
    }
    let len = i32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
    if !(0..=64).contains(&len) {
        return None;
    }
    let start = off + 4;
    let end = start + len as usize;
    let raw = bytes.get(start..end)?;
    if raw.iter().any(|&b| !(0x20..=0x7E).contains(&b)) {
        return None;
    }
    let next = end + (4 - (end % 4)) % 4;
    Some((String::from_utf8_lossy(raw).into_owned(), next))
}

/// Scan a serialized asset for MonoBehaviour string
/// triples: `m_Name` followed by two string fields in
/// declaration order, each length-prefixed and 4-aligned.
/// Returns (offset, first, second) rows — the name is the
/// layout witness, the pair is the candidate part source.
fn scan_asset_triples(bytes: &[u8]) -> Vec<(u64, String, String)> {
    let mut triples = Vec::new();
    let mut off = 0_usize;
    while off + 12 <= bytes.len() {
        if let Some((_name, e0)) = read_serialized_string(bytes, off)
            && let Some((first, e1)) = read_serialized_string(bytes, e0)
            && first.len() >= 4
            && let Some((second, _e2)) = read_serialized_string(bytes, e1)
            && second.len() >= 4
        {
            triples.push((off as u64, first, second));
        }
        off += 4;
    }
    triples
}

// ----------------------------------------------------------------
// SerializedFile object table (format version 22+)
//
// The raw triple scan finds candidate string pairs anywhere
// in an assets file; attributing a pair to a TYPE needs the
// SerializedFile structure: the object table locates each
// MonoBehaviour, its m_Script PPtr names the MonoScript
// object (in this file, or in an external file the metadata
// names), and the MonoScript's m_Name is the class name.
// Every read is bounds-checked; any inconsistency refuses
// the parse (None) and the census falls back to naming the
// attribution gap rather than guessing.

/// One object-table entry: file offset is absolute.
struct AssetObject {
    path_id: i64,
    offset: usize,
    size: usize,
    class_id: i32,
}

struct SerializedAssets {
    objects: Vec<AssetObject>,
    /// External file names, by PPtr file id - 1.
    externals: Vec<String>,
}

fn be_u32(bytes: &[u8], at: usize) -> Option<u32> {
    bytes
        .get(at..at + 4)
        .map(|w| u32::from_be_bytes(w.try_into().unwrap()))
}

fn le_i32(bytes: &[u8], at: usize) -> Option<i32> {
    bytes
        .get(at..at + 4)
        .map(|w| i32::from_le_bytes(w.try_into().unwrap()))
}

fn le_u32(bytes: &[u8], at: usize) -> Option<u32> {
    bytes
        .get(at..at + 4)
        .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
}

fn le_i64(bytes: &[u8], at: usize) -> Option<i64> {
    bytes
        .get(at..at + 8)
        .map(|w| i64::from_le_bytes(w.try_into().unwrap()))
}

fn le_u64(bytes: &[u8], at: usize) -> Option<u64> {
    bytes
        .get(at..at + 8)
        .map(|w| u64::from_le_bytes(w.try_into().unwrap()))
}

/// Parse a SerializedFile (format version 22+) object
/// table and externals list. The header's extended fields
/// are big-endian (file size at 28, data offset at 36);
/// the metadata and object data are little-endian, and
/// object entries are 4-aligned.
fn parse_serialized_assets(bytes: &[u8]) -> Option<SerializedAssets> {
    if be_u32(bytes, 8)? < 22 {
        return None;
    }
    let data_offset = be_u32(bytes, 36)? as usize;
    if data_offset >= bytes.len() {
        return None;
    }
    let mut p = 48_usize;
    // Unity version string.
    let end = bytes.get(p..)?.iter().position(|b| *b == 0)? + p;
    if !bytes[p..end].iter().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    p = end + 1;
    p += 4; // target platform
    let type_tree = *bytes.get(p)?;
    p += 1;
    let type_count = le_i32(bytes, p)?;
    p += 4;
    if !(1..=100_000).contains(&type_count) {
        return None;
    }
    let mut class_ids: Vec<i32> = Vec::new();
    for _ in 0..type_count {
        let class_id = le_i32(bytes, p)?;
        p += 4;
        p += 3; // isStrippedType + scriptTypeIndex
        if class_id == 114 {
            p += 16; // scriptID
        }
        p += 16; // old type hash
        class_ids.push(class_id);
        if type_tree != 0 {
            let nodes = le_i32(bytes, p)?;
            p += 4;
            let buffer = le_i32(bytes, p)?;
            p += 4;
            if !(0..=1_000_000).contains(&nodes) || !(0..=100_000_000).contains(&buffer) {
                return None;
            }
            p += nodes as usize * 32 + buffer as usize;
        }
        if p > bytes.len() {
            return None;
        }
    }
    let object_count = le_i32(bytes, p)?;
    p += 4;
    if !(0..=10_000_000).contains(&object_count) {
        return None;
    }
    let mut objects = Vec::new();
    for _ in 0..object_count {
        p = (p + 3) & !3;
        let path_id = le_i64(bytes, p)?;
        p += 8;
        let stored = le_u64(bytes, p)?;
        p += 8;
        let size = le_u32(bytes, p)?;
        p += 4;
        let type_id = le_i32(bytes, p)?;
        p += 4;
        let class_id = *class_ids.get(usize::try_from(type_id).ok()?)?;
        let offset = data_offset.checked_add(usize::try_from(stored).ok()?)?;
        if offset.checked_add(size as usize)? > bytes.len() {
            return None;
        }
        objects.push(AssetObject {
            path_id,
            offset,
            size: size as usize,
            class_id,
        });
    }
    // Script types (12 bytes each), then externals. Each
    // external entry is a 21-byte prefix (a flag byte, the
    // 16-byte guid, and a 4-byte type) followed by the
    // NUL-terminated path; the segmentation is witnessed by
    // the guid counter byte landing at the same position in
    // consecutive entries of real files.
    let script_types = le_i32(bytes, p)?;
    p += 4;
    if !(0..=1_000_000).contains(&script_types) {
        return None;
    }
    p += script_types as usize * 12;
    let external_count = le_i32(bytes, p)?;
    p += 4;
    if !(0..=10_000).contains(&external_count) {
        return None;
    }
    let mut externals = Vec::new();
    for _ in 0..external_count {
        p += 1 + 16 + 4;
        let end = bytes.get(p..)?.iter().position(|b| *b == 0)? + p;
        if !bytes[p..end]
            .iter()
            .all(|b| b.is_ascii_graphic() || *b == b' ')
        {
            return None;
        }
        externals.push(String::from_utf8_lossy(&bytes[p..end]).into_owned());
        p = end + 1;
    }
    Some(SerializedAssets { objects, externals })
}

/// The m_Name of a MonoScript object (class 115) — the
/// class name the script defines.
fn script_class_name(bytes: &[u8], sf: &SerializedAssets, path_id: i64) -> Option<String> {
    let object = sf
        .objects
        .iter()
        .find(|o| o.path_id == path_id && o.class_id == 115)?;
    let (name, _) = read_serialized_string(bytes, object.offset)?;
    Some(name)
}

/// Serialized string pairs of every MonoBehaviour (class
/// 114) in the file, with the object's script pointer left
/// unresolved: (object path id, script file id, script
/// path id, first string, second string). The layout is
/// the serialized MonoBehaviour prefix: m_GameObject PPtr
/// (12), m_Enabled + padding (4), m_Script PPtr (12),
/// m_Name, then the script's own fields in order.
fn mb_script_pairs(bytes: &[u8], sf: &SerializedAssets) -> Vec<(i64, i32, i64, String, String)> {
    let mut out = Vec::new();
    for object in &sf.objects {
        if object.class_id != 114 || object.size < 32 {
            continue;
        }
        let base = object.offset;
        let Some(script_file) = le_i32(bytes, base + 16) else {
            continue;
        };
        let Some(script_path) = le_i64(bytes, base + 20) else {
            continue;
        };
        let Some((_name, e0)) = read_serialized_string(bytes, base + 28) else {
            continue;
        };
        if e0 > base + object.size {
            continue;
        }
        let Some((first, e1)) = read_serialized_string(bytes, e0) else {
            continue;
        };
        let Some((second, _)) = read_serialized_string(bytes, e1) else {
            continue;
        };
        out.push((object.path_id, script_file, script_path, first, second));
    }
    out
}

/// A MonoBehaviour string pair with its source class
/// attributed through the object's m_Script pointer.
struct MbPair {
    class_name: String,
    first: String,
    second: String,
    mb_path_id: i64,
    script_file: i32,
    script_path_id: i64,
}

/// Attribute every MonoBehaviour pair in the assets file
/// to its script class, following external file references
/// to sibling files (named by the metadata externals
/// table, confined by the caller's target roots). Returns
/// None when the assets file itself does not parse.
fn build_mb_pairs(config: &Config, assets_path: &Path, bytes: &[u8]) -> Option<Vec<MbPair>> {
    let sf = parse_serialized_assets(bytes)?;
    let raw = mb_script_pairs(bytes, &sf);
    let mut cache: std::collections::HashMap<i32, Option<(Vec<u8>, SerializedAssets)>> =
        std::collections::HashMap::new();
    let mut out = Vec::new();
    for (mb_path, file_id, script_path, first, second) in raw {
        let class_name = if file_id == 0 {
            script_class_name(bytes, &sf, script_path)
        } else {
            let entry = cache.entry(file_id).or_insert_with(|| {
                let name = sf.externals.get(usize::try_from(file_id - 1).ok()?)?;
                let file_name = name.rsplit(['/', '\\']).next()?;
                if file_name.is_empty() {
                    return None;
                }
                let sibling = assets_path.parent()?.join(file_name);
                let resolved = paths::validate_target(config, &sibling).ok()?;
                let meta = std::fs::metadata(&resolved).ok()?;
                if meta.len() > ASSETS_BYTES_MAX {
                    return None;
                }
                let sibling_bytes = std::fs::read(&resolved).ok()?;
                let parsed = parse_serialized_assets(&sibling_bytes)?;
                Some((sibling_bytes, parsed))
            });
            entry
                .as_ref()
                .and_then(|(b, esf)| script_class_name(b, esf, script_path))
        };
        if let Some(class_name) = class_name {
            out.push(MbPair {
                class_name,
                first,
                second,
                mb_path_id: mb_path,
                script_file: file_id,
                script_path_id: script_path,
            });
        }
    }
    Some(out)
}

fn charset(text: &str) -> BTreeSet<char> {
    text.chars().collect()
}

/// The character family the two const fragments jointly
/// witness: the smallest standard class containing both.
/// A serialized value joining such a construction must
/// belong to the same family (two hex fragments are
/// joined by hex strings, not by shader keywords that
/// happen to have the right lengths). The ladder is a
/// chain of supersets per case family; the first class
/// containing both consts wins, and if none does, the
/// consts' own union is the family (the strictest rule).
fn char_family(a: &str, b: &str) -> BTreeSet<char> {
    let digits: BTreeSet<char> = ('0'..='9').collect();
    let upper_hex: BTreeSet<char> = digits.iter().copied().chain('A'..='F').collect();
    let lower_hex: BTreeSet<char> = digits.iter().copied().chain('a'..='f').collect();
    let alnum_upper: BTreeSet<char> = digits.iter().copied().chain('A'..='Z').collect();
    let alnum_lower: BTreeSet<char> = digits.iter().copied().chain('a'..='z').collect();
    let alnum: BTreeSet<char> = digits
        .iter()
        .copied()
        .chain('A'..='Z')
        .chain('a'..='z')
        .collect();
    let printable: BTreeSet<char> = (0x20_u8..=0x7E).map(char::from).collect();
    let need: BTreeSet<char> = a.chars().chain(b.chars()).collect();
    for class in [
        digits,
        upper_hex,
        lower_hex,
        alnum_upper,
        alnum_lower,
        alnum,
        printable,
    ] {
        if need.is_subset(&class) {
            return class;
        }
    }
    need
}

// ----------------------------------------------------------------
// The census

struct CandidateWork {
    spec: Value,
    complete: bool,
    missing: Vec<String>,
    evidence: Value,
    type_name: String,
}

/// Run the construction census over one candidate type.
/// Every step either evidences its element or names it in
/// `missing`; nothing is filled from plausibility.
#[allow(clippy::too_many_arguments)]
fn census_candidate(
    index: &Index,
    ty: &IndexType,
    fields: &[&IndexField],
    methods: &[&IndexMethod],
    pe: Option<(&[u8], &[Section])>,
    metadata: Option<&Metadata>,
    rva_map: &HashMap<u64, Vec<(String, String)>>,
    triples: Option<&[(u64, String, String)]>,
    mb_pairs: Option<&[MbPair]>,
) -> CandidateWork {
    let mut missing: Vec<String> = Vec::new();
    let cipher_fields: Vec<&&IndexField> = fields
        .iter()
        .filter(|f| CIPHER_TYPE_NAMES.contains(&last_segment(&f.ty)))
        .collect();
    let cipher_type = cipher_fields[0].ty.clone();
    let algorithm = match last_segment(&cipher_type) {
        "RijndaelManaged" | "Rijndael" => Some("Rijndael"),
        _ => None,
    };
    if algorithm.is_none() {
        missing.push(format!(
            "cipher.algorithm (field type {} is outside the decryptable subset: Rijndael)",
            cipher_type
        ));
    }
    let consts: Vec<(&str, &str)> = fields
        .iter()
        .filter_map(|f| f.literal().map(|v| (f.name.as_str(), v)))
        .collect();
    let string_fields: Vec<(&IndexField, Option<u32>)> = fields
        .iter()
        .filter(|f| f.ty == "System.String")
        .map(|f| (*f, f.offset()))
        .collect();
    let statics: Vec<(&IndexField, u32)> = string_fields
        .iter()
        .filter_map(|(f, off)| off.filter(|o| *o < STATIC_OFFSET_BOUND).map(|o| (*f, o)))
        .collect();

    let mut evidence = json!({
        "assembly": ty.assembly,
        "cipher_field": {"name": cipher_fields[0].name, "type": cipher_type},
        "const_fields": consts.iter().map(|(n, v)| json!({"field": n, "length": v.len(), "value": v})).collect::<Vec<_>>(),
        "static_string_fields": statics.iter().map(|(f, o)| json!({"field": f.name, "offset": o})).collect::<Vec<_>>(),
        "type": ty.full_name,
    });

    // --- Cipher parameters from the config method body.
    let mut key_size: Option<u32> = None;
    let mut block_size: Option<u32> = None;
    let mut mode: Option<String> = None;
    let mut padding: Option<String> = None;
    let mut key_holder: Option<String> = None;
    let mut iv_holder: Option<String> = None;
    let mut config_method_name: Option<String> = None;

    // Method bodies are bounded by the next method's RVA:
    // IL2CPP packs methods of a type contiguously, and a
    // flat window bleeds the NEXT method's setter events
    // into this one (the failure this bound cures: four
    // methods appeared to construct the cipher because
    // their windows all contained the factory's body).
    let all_rvas: std::collections::BTreeSet<u64> = index
        .methods
        .iter()
        .filter_map(|m| m.rva.as_deref().and_then(parse_rva))
        .collect();
    let body_of = |method: &IndexMethod| -> Option<(u64, Vec<u8>)> {
        let (bytes, sections) = pe?;
        let rva = parse_rva(method.rva.as_deref()?)?;
        let off = rva_to_offset(sections, rva)?;
        let mut end = (off + BODY_SCAN_BYTES).min(bytes.len());
        if let Some(next) = all_rvas.range(rva + 1..).next()
            && let Some(next_off) = rva_to_offset(sections, *next)
        {
            end = end.min(next_off);
        }
        if end <= off {
            return None;
        }
        Some((rva, bytes[off..end].to_vec()))
    };

    if pe.is_none() {
        missing.push("cipher parameters (no binary supplied for the native-body scan)".to_string());
    } else {
        // The config method: a method of this type whose
        // body directly calls the cipher type's constructor.
        // Several methods may construct the cipher (a factory
        // plus per-call helpers); the config method is the
        // one whose vtable setter attribution SOLVES. Exactly
        // one solving attribution (or several that agree) is
        // required; conflicting solutions fail closed.
        type ConfigWork<'m> = (
            &'m IndexMethod,
            u64,
            Vec<u8>,
            BodyScan,
            Option<(u32, BTreeMap<u32, String>)>,
        );
        let slot_map = metadata.map(|md| setter_slot_map(md, index, &cipher_type));
        let mut ctor_callers: Vec<ConfigWork> = Vec::new();
        for method in methods {
            if let Some((rva, body)) = body_of(method) {
                let scan = scan_body(&body, rva, rva_map);
                if scan
                    .direct_calls
                    .iter()
                    .any(|(_, d, n)| *d == cipher_type && n == ".ctor")
                {
                    let solved = slot_map.as_ref().and_then(|sm| {
                        let int_events: Vec<(u32, u32)> = scan
                            .virtual_calls
                            .iter()
                            .filter_map(|(_, slot, imm)| imm.map(|v| (*slot, v)))
                            .collect();
                        let byte_events: Vec<u32> = getbytes_uses(&body, &scan, rva)
                            .iter()
                            .filter_map(|u| u.setter_slot)
                            .collect();
                        solve_vtable_base(&int_events, &byte_events, sm)
                    });
                    ctor_callers.push((method, rva, body, scan, solved));
                }
            }
        }
        let ctor_names: Vec<String> = ctor_callers.iter().map(|c| c.0.name.clone()).collect();
        // Agreement among solving candidates: one vtable
        // base, and merged setter attributions that never
        // disagree on a shared offset (a subset attribution
        // from a helper that sets fewer parameters AGREES
        // with the factory's fuller one; a contradiction on
        // any shared offset, or a different base, fails
        // closed). The config method is then the RICHEST
        // attribution — the factory that sets the most
        // parameters — not the first caller found.
        let winners: Vec<usize> = ctor_callers
            .iter()
            .enumerate()
            .filter(|(_, c)| c.4.is_some())
            .map(|(i, _)| i)
            .collect();
        let mut config_ambiguous = false;
        let mut winner_idx: Option<usize> = None;
        if !winners.is_empty() {
            let base0 = ctor_callers[winners[0]].4.as_ref().unwrap().0;
            let mut merged: BTreeMap<u32, (String, Option<u32>)> = BTreeMap::new();
            for &wi in &winners {
                let (_, _, _, scan, solved) = &ctor_callers[wi];
                let (base, resolved) = solved.as_ref().unwrap();
                if *base != base0 {
                    config_ambiguous = true;
                    break;
                }
                let imms: BTreeMap<u32, u32> = scan
                    .virtual_calls
                    .iter()
                    .filter_map(|(_, slot, imm)| imm.map(|v| (*slot, v)))
                    .collect();
                for (off, name) in resolved {
                    let entry = (name.clone(), imms.get(off).copied());
                    if let Some(prev) = merged.get(off) {
                        if *prev != entry {
                            config_ambiguous = true;
                            break;
                        }
                    } else {
                        merged.insert(*off, entry);
                    }
                }
                if config_ambiguous {
                    break;
                }
            }
            if !config_ambiguous {
                winner_idx = winners
                    .iter()
                    .copied()
                    .max_by_key(|&wi| ctor_callers[wi].4.as_ref().unwrap().1.len());
            }
        }
        let config: Option<ConfigWork> = if config_ambiguous {
            None
        } else if let Some(idx) = winner_idx {
            Some(ctor_callers.swap_remove(idx))
        } else {
            // No solving candidate: keep the setter-richest
            // constructor caller so the fallback attribution
            // and the named gaps run against the best body.
            let richest = ctor_callers
                .iter()
                .enumerate()
                .max_by_key(|(_, c)| {
                    c.3.virtual_calls
                        .iter()
                        .filter(|(_, _, imm)| imm.is_some())
                        .count()
                })
                .map(|(i, _)| i);
            richest.map(|i| ctor_callers.swap_remove(i))
        };
        match config {
            None => missing.push(if config_ambiguous {
                "cipher parameters (multiple cipher-constructing methods attribute conflicting parameters; refusing to choose)".to_string()
            } else {
                "cipher.config_method (no method of the type constructs the cipher object)"
                    .to_string()
            }),
            Some((method, rva, body, scan, pre_solved)) => {
                config_method_name = Some(method.name.clone());
                let getbytes = getbytes_uses(&body, &scan, rva);
                let int_events: Vec<(u32, u32)> = scan
                    .virtual_calls
                    .iter()
                    .filter_map(|(_, slot, imm)| imm.map(|v| (*slot, v)))
                    .collect();
                let byte_events: Vec<u32> = getbytes.iter().filter_map(|u| u.setter_slot).collect();
                evidence["config_method"] = json!({
                    "constructing_methods": ctor_names,
                    "method": method.name,
                    "rva": format!("{rva:#x}"),
                    "virtual_calls": scan.virtual_calls.iter().map(|(at, slot, imm)| {
                        json!({"at_rva": format!("{at:#x}"), "immediate": imm, "slot_byte_offset": format!("{slot:#x}")})
                    }).collect::<Vec<_>>(),
                });
                let _ = &byte_events;
                match pre_solved {
                    Some((base, resolved)) => {
                        evidence["config_method"]["vtable_base"] = json!(format!("{base:#x}"));
                        evidence["config_method"]["setter_attribution"] = json!(
                            resolved
                                .iter()
                                .map(|(off, name)| (format!("{off:#x}"), json!(name)))
                                .collect::<serde_json::Map<String, Value>>()
                        );
                        for (offset, imm) in &int_events {
                            match resolved.get(offset).map(String::as_str) {
                                Some("set_KeySize") => key_size = Some(*imm),
                                Some("set_BlockSize") => block_size = Some(*imm),
                                Some("set_Mode") => mode = mode_name(*imm).map(str::to_string),
                                Some("set_Padding") => {
                                    padding = padding_name(*imm).map(str::to_string)
                                }
                                _ => {}
                            }
                        }
                        for use_ in &getbytes {
                            if let (Some(field_off), Some(slot)) =
                                (use_.field_offset, use_.setter_slot)
                                && let Some(setter) = resolved.get(&slot)
                            {
                                let holder = statics
                                    .iter()
                                    .find(|(_, o)| *o == field_off)
                                    .map(|(f, _)| f.name.clone());
                                match setter.as_str() {
                                    "set_Key" => key_holder = holder,
                                    "set_IV" => iv_holder = holder,
                                    _ => {}
                                }
                            }
                        }
                        if key_size.is_none() {
                            missing.push("cipher.key_size_bits".to_string());
                        }
                        if block_size.is_none() {
                            missing.push("cipher.block_size_bits".to_string());
                        }
                        if mode.is_none() {
                            missing.push("cipher.mode".to_string());
                        }
                        if padding.is_none() {
                            missing.push("cipher.padding".to_string());
                        }
                        if key_holder.is_none() || iv_holder.is_none() {
                            missing.push(
                                "key/iv string sources (Encoding.GetBytes over the static string fields not attributed)"
                                    .to_string(),
                            );
                        }
                    }
                    None => {
                        // Fallback, sizes only, by value
                        // elimination: exactly two int events
                        // with equal immediates in the legal
                        // key/block size set can only be
                        // KeySize and BlockSize.
                        let sizes: Vec<u32> = int_events
                            .iter()
                            .map(|(_, imm)| *imm)
                            .filter(|v| [128, 192, 256].contains(v))
                            .collect();
                        if sizes.len() == 2 && sizes[0] == sizes[1] {
                            key_size = Some(sizes[0]);
                            block_size = Some(sizes[0]);
                            evidence["config_method"]["size_attribution"] = json!(
                                "value elimination: two int setter immediates of 256-class size; the only cipher properties accepting them are KeySize and BlockSize"
                            );
                        } else {
                            missing.push("cipher.key_size_bits".to_string());
                            missing.push("cipher.block_size_bits".to_string());
                        }
                        missing.push(
                            "cipher.mode (vtable setter attribution not uniquely solvable)"
                                .to_string(),
                        );
                        missing.push(
                            "cipher.padding (vtable setter attribution not uniquely solvable)"
                                .to_string(),
                        );
                        missing.push(
                            "key/iv string sources (vtable setter attribution not uniquely solvable)"
                                .to_string(),
                        );
                    }
                }
            }
        }
    }

    // --- Assembly pattern + parts.
    let mut key_parts: Vec<Value> = Vec::new();
    let mut iv_parts: Vec<Value> = Vec::new();
    let mut assembly_evidenced = false;
    if pe.is_none() {
        missing.push("key/iv assembly (no binary supplied)".to_string());
    } else if key_holder.is_some() && iv_holder.is_some() {
        // The assembly method: another method of this type
        // whose body calls Resources.Load and String.Concat
        // at least twice.
        let mut assembly: Option<ConcatUse2> = None;
        for method in methods {
            if Some(&method.name) == config_method_name.as_ref() {
                continue;
            }
            if let Some((rva, body)) = body_of(method) {
                let scan = scan_body(&body, rva, rva_map);
                let loads = scan
                    .direct_calls
                    .iter()
                    .filter(|(_, d, n)| d == "UnityEngine.Resources" && n == "Load")
                    .count();
                let concats = concat_uses(&body, &scan, rva);
                if loads >= 1 && concats.len() >= 2 {
                    assembly = Some(ConcatUse2 {
                        concats,
                        method: method.name.clone(),
                        rva,
                    });
                    break;
                }
            }
        }
        match assembly {
            None => missing.push(
                "key/iv assembly pattern (no method calls Resources.Load and String.Concat twice)"
                    .to_string(),
            ),
            Some(found) => {
                evidence["assembly_method"] = json!({
                    "method": found.method,
                    "rva": format!("{:#x}", found.rva),
                });
                let holder_offset_of = |name: &str| -> Option<u32> {
                    statics
                        .iter()
                        .find(|(f, _)| f.name == name)
                        .map(|(_, o)| *o)
                };
                let key_use = holder_offset_of(key_holder.as_deref().unwrap())
                    .and_then(|off| found.concats.iter().find(|c| c.holder_offset == Some(off)));
                let iv_use = holder_offset_of(iv_holder.as_deref().unwrap())
                    .and_then(|off| found.concats.iter().find(|c| c.holder_offset == Some(off)));
                // Const pairing by normalized name.
                let normalize = |s: &str| -> String { s.trim_start_matches('_').to_lowercase() };
                let const_for = |holder: &str| -> Option<(&str, &str)> {
                    consts
                        .iter()
                        .find(|(name, _)| normalize(name) == normalize(holder))
                        .copied()
                };
                match (key_use, iv_use, const_for(key_holder.as_deref().unwrap()), const_for(iv_holder.as_deref().unwrap())) {
                    (Some(ku), Some(iu), Some(kc), Some(ic))
                        if ku.asset_field_offset.is_some() && iu.asset_field_offset.is_some() =>
                    {
                        let key_field_off = ku.asset_field_offset.unwrap();
                        let iv_field_off = iu.asset_field_offset.unwrap();
                        // Source types: MonoBehaviour types
                        // holding string fields at BOTH
                        // observed offsets.
                        let sources: Vec<&IndexType> = index
                            .types
                            .iter()
                            .filter(|t| {
                                !is_framework(&t.assembly)
                                    && t.base_type.as_deref() == Some("UnityEngine.MonoBehaviour")
                            })
                            .filter(|t| {
                                let offs: Vec<u32> = index
                                    .fields
                                    .iter()
                                    .filter(|f| {
                                        f.declaring_type == t.full_name && f.ty == "System.String"
                                    })
                                    .filter_map(|f| f.offset())
                                    .collect();
                                offs.contains(&key_field_off) && offs.contains(&iv_field_off)
                            })
                            .collect();
                        // Source-type attribution. With
                        // serialized-object evidence, the
                        // source is the candidate whose class
                        // name the pair's MonoBehaviour
                        // actually references through its
                        // m_Script pointer (resolved through
                        // the SerializedFile object table,
                        // across external files when the
                        // pointer carries a file id). Without
                        // it, only a unique candidate by
                        // field offsets attributes the source.
                        let attributed: Option<&IndexType> = match mb_pairs {
                            Some(pairs) => {
                                let matching: Vec<&IndexType> = sources
                                    .iter()
                                    .filter(|t| {
                                        pairs.iter().any(|pair| {
                                            pair.class_name == last_segment(&t.full_name)
                                        })
                                    })
                                    .copied()
                                    .collect();
                                if matching.len() == 1 {
                                    Some(matching[0])
                                } else {
                                    None
                                }
                            }
                            None => {
                                if sources.len() == 1 {
                                    Some(sources[0])
                                } else {
                                    None
                                }
                            }
                        };
                        if attributed.is_none() {
                            missing.push(match mb_pairs {
                                Some(pairs) => format!(
                                    "resources part source type ({} candidate MonoBehaviour types hold string fields at both assembly offsets; serialized-object script attribution matched {} of them)",
                                    sources.len(),
                                    sources
                                        .iter()
                                        .filter(|t| pairs.iter().any(|pair| {
                                            pair.class_name == last_segment(&t.full_name)
                                        }))
                                        .count()
                                ),
                                None => format!(
                                    "resources part source type ({} candidate MonoBehaviour types hold string fields at both assembly offsets)",
                                    sources.len()
                                ),
                            });
                        } else if let Some(source) = attributed {
                            let field_name = |off: u32| -> Option<String> {
                                index
                                    .fields
                                    .iter()
                                    .find(|f| {
                                        f.declaring_type == source.full_name
                                            && f.offset() == Some(off)
                                    })
                                    .map(|f| f.name.clone())
                            };
                            let key_field = field_name(key_field_off);
                            let iv_field = field_name(iv_field_off);
                            // Field order in the serialized
                            // pair: by offset.
                            let key_is_first = key_field_off < iv_field_off;
                            match (key_field, iv_field, triples) {
                                (Some(kf), Some(ivf), Some(triples)) => {
                                    let key_const = kc.1;
                                    let iv_const = ic.1;
                                    let family = char_family(key_const, iv_const);
                                    let mut solutions: Vec<(u64, String, String)> = Vec::new();
                                    if let (Some(kb), Some(bb)) = (key_size, block_size) {
                                        for (off, first, second) in triples {
                                            let (kv, ivv) = if key_is_first {
                                                (first, second)
                                            } else {
                                                (second, first)
                                            };
                                            if kv.len() + key_const.len() == (kb / 8) as usize
                                                && ivv.len() + iv_const.len() == (bb / 8) as usize
                                                && charset(kv).is_subset(&family)
                                                && charset(ivv).is_subset(&family)
                                            {
                                                solutions.push((
                                                    *off,
                                                    kv.clone(),
                                                    ivv.clone(),
                                                ));
                                            }
                                        }
                                    }
                                    // Cross-check: with
                                    // object-table evidence,
                                    // the closing pair must be
                                    // the attributed object's
                                    // OWN serialized pair —
                                    // two independent reads of
                                    // the asset must agree.
                                    let mut attribution_disagrees = false;
                                    if solutions.len() == 1 && let Some(pairs) = mb_pairs {
                                            let attributed_pair = pairs.iter().find(|pair| {
                                                pair.class_name == last_segment(&source.full_name)
                                            });
                                            match attributed_pair {
                                                Some(pair) => {
                                                    let (_, k, v) = &solutions[0];
                                                    let closing = if key_is_first {
                                                        (k.clone(), v.clone())
                                                    } else {
                                                        (v.clone(), k.clone())
                                                    };
                                                    if closing
                                                        != (pair.first.clone(), pair.second.clone())
                                                    {
                                                        attribution_disagrees = true;
                                                    } else {
                                                        evidence["assembly_values"] = json!({
                                                            "source_object": {
                                                                "mb_path_id": pair.mb_path_id,
                                                                "script_class": pair.class_name,
                                                                "script_file_id": pair.script_file,
                                                                "script_path_id": pair.script_path_id,
                                                            },
                                                        });
                                                    }
                                                }
                                                None => attribution_disagrees = true,
                                            }
                                    }
                                    if attribution_disagrees {
                                        missing.push(format!(
                                            "resources asset values (the arithmetic-closing pair is not the serialized pair of the attributed {} object; the raw scan and the object table disagree)",
                                            last_segment(&source.full_name)
                                        ));
                                        key_parts = vec![
                                            json!({"kind": "resources_asset_string", "source_field": kf, "source_type": source.full_name}),
                                            json!({"kind": "const_field", "declaring_type": ty.full_name, "field": kc.0, "value": key_const}),
                                        ];
                                        iv_parts = vec![
                                            json!({"kind": "resources_asset_string", "source_field": ivf, "source_type": source.full_name}),
                                            json!({"kind": "const_field", "declaring_type": ty.full_name, "field": ic.0, "value": iv_const}),
                                        ];
                                    } else if solutions.len() == 1 {
                                        let (off, kv, ivv) = solutions.into_iter().next().unwrap();
                                        let prior = evidence["assembly_values"].take();
                                        evidence["assembly_values"] = json!({
                                            "asset_offset": off,
                                            "basis": "unique serialized string pair closing the length arithmetic against the evidenced consts and required sizes, in the character family the consts jointly witness, and identical to the attributed source object's own serialized pair",
                                        });
                                        if let Some(obj) = prior.get("source_object") {
                                            evidence["assembly_values"]["source_object"] = obj.clone();
                                        }
                                        key_parts = vec![
                                            json!({"kind": "resources_asset_string", "source_field": kf, "source_type": source.full_name, "value": kv}),
                                            json!({"kind": "const_field", "declaring_type": ty.full_name, "field": kc.0, "value": key_const}),
                                        ];
                                        iv_parts = vec![
                                            json!({"kind": "resources_asset_string", "source_field": ivf, "source_type": source.full_name, "value": ivv}),
                                            json!({"kind": "const_field", "declaring_type": ty.full_name, "field": ic.0, "value": iv_const}),
                                        ];
                                        assembly_evidenced = true;
                                    } else {
                                        missing.push(format!(
                                            "resources asset values ({} candidate pair(s) close the length arithmetic; a unique closure is required)",
                                            solutions.len()
                                        ));
                                        key_parts = vec![
                                            json!({"kind": "resources_asset_string", "source_field": kf, "source_type": source.full_name}),
                                            json!({"kind": "const_field", "declaring_type": ty.full_name, "field": kc.0, "value": key_const}),
                                        ];
                                        iv_parts = vec![
                                            json!({"kind": "resources_asset_string", "source_field": ivf, "source_type": source.full_name}),
                                            json!({"kind": "const_field", "declaring_type": ty.full_name, "field": ic.0, "value": iv_const}),
                                        ];
                                    }
                                }
                                (Some(kf), Some(ivf), None) => {
                                    missing.push(
                                        "resources asset values (no assets supplied to read the serialized strings)"
                                            .to_string(),
                                    );
                                    key_parts = vec![
                                        json!({"kind": "resources_asset_string", "source_field": kf, "source_type": source.full_name}),
                                        json!({"kind": "const_field", "declaring_type": ty.full_name, "field": kc.0, "value": kc.1}),
                                    ];
                                    iv_parts = vec![
                                        json!({"kind": "resources_asset_string", "source_field": ivf, "source_type": source.full_name}),
                                        json!({"kind": "const_field", "declaring_type": ty.full_name, "field": ic.0, "value": ic.1}),
                                    ];
                                }
                                _ => missing.push(
                                    "resources part source fields (assembly offsets do not resolve to named string fields)"
                                        .to_string(),
                                ),
                            }
                        }
                    }
                    _ => missing.push(
                        "key/iv assembly (Concat uses for both holders, or const pairing by name, not evidenced)"
                            .to_string(),
                    ),
                }
            }
        }
    } else {
        missing.push("key/iv assembly (key/iv holder fields not attributed)".to_string());
    }
    let _ = assembly_evidenced;

    // An evidenced mode or padding outside the decryptable
    // subset is named as such, not silently narrowed.
    if let Some(m) = &mode
        && m != "CBC"
    {
        missing.push(format!(
            "cipher.mode (evidenced {m}; the decryptable subset is CBC)"
        ));
    }
    if let Some(p) = &padding
        && p != "PKCS7"
    {
        missing.push(format!(
            "cipher.padding (evidenced {p}; the decryptable subset is PKCS7)"
        ));
    }

    let complete = missing.is_empty();
    let spec = json!({
        "cipher": {
            "algorithm": algorithm.unwrap_or("Rijndael"),
            "block_size_bits": block_size,
            "key_size_bits": key_size,
            "mode": mode,
            "padding": padding,
        },
        "complete": complete,
        "evidence": {
            "config_method": config_method_name,
            "key_holder": key_holder,
            "iv_holder": iv_holder,
        },
        "iv": {"encoding": "utf8", "parts": iv_parts},
        "key": {"encoding": "utf8", "parts": key_parts},
        "missing": missing,
        "schema": crate::crypto_construction::SPEC_SCHEMA,
    });
    CandidateWork {
        spec,
        complete,
        missing,
        evidence,
        type_name: ty.full_name.clone(),
    }
}

struct ConcatUse2 {
    concats: Vec<ConcatUse>,
    method: String,
    rva: u64,
}

/// IL2CPP crypto-construction census over a title's
/// indexed IL2CPP artefacts.
pub fn census_il2cpp_crypto(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let index_path: PathBuf = if target.is_dir() {
        let candidate = target.join("index.json");
        if !candidate.exists() {
            return Err(FathomError::new(
                ErrorCode::TargetUnavailable,
                format!(
                    "no il2cpp index at {} (a directory target must hold the estate slice's index.json; a file target must be the index itself)",
                    candidate.display()
                ),
            ));
        }
        candidate
    } else {
        target.clone()
    };
    let index_meta = std::fs::metadata(&index_path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot stat il2cpp index {}: {error}", index_path.display()),
        )
    })?;
    if index_meta.len() > INDEX_BYTES_MAX {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "il2cpp index {} is {} bytes, over the {INDEX_BYTES_MAX}-byte bound",
                index_path.display(),
                index_meta.len()
            ),
        ));
    }
    let index_bytes = std::fs::read(&index_path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot read il2cpp index {}: {error}", index_path.display()),
        )
    })?;
    let index: Index = serde_json::from_slice(&index_bytes).map_err(|error| {
        FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "il2cpp index {} does not parse: {error}",
                index_path.display()
            ),
        )
    })?;
    if !index.format.starts_with("il2cpp-index") {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "il2cpp index format {:?} is not an il2cpp-index document",
                index.format
            ),
        ));
    }

    let binary_bytes: Option<Vec<u8>> = match optional_str(args, "binary") {
        Some(path) => {
            let resolved = paths::validate_target(config, Path::new(path))?;
            Some(std::fs::read(&resolved).map_err(|error| {
                FathomError::new(
                    ErrorCode::TargetUnavailable,
                    format!("cannot read binary {}: {error}", resolved.display()),
                )
            })?)
        }
        None => None,
    };
    let sections: Option<Vec<Section>> = match &binary_bytes {
        Some(bytes) => Some(
            parse_pe(bytes)
                .map_err(|message| FathomError::new(ErrorCode::InvalidRequest, message))?,
        ),
        None => None,
    };
    let metadata: Option<Metadata> = match optional_str(args, "metadata") {
        Some(path) => {
            let resolved = paths::validate_target(config, Path::new(path))?;
            let bytes = std::fs::read(&resolved).map_err(|error| {
                FathomError::new(
                    ErrorCode::TargetUnavailable,
                    format!("cannot read metadata {}: {error}", resolved.display()),
                )
            })?;
            Some(
                parse_metadata(&bytes)
                    .map_err(|message| FathomError::new(ErrorCode::InvalidRequest, message))?,
            )
        }
        None => None,
    };
    let mut mb_pairs: Option<Vec<MbPair>> = None;
    let triples: Option<Vec<(u64, String, String)>> = match optional_str(args, "assets") {
        Some(path) => {
            let resolved = paths::validate_target(config, Path::new(path))?;
            let meta = std::fs::metadata(&resolved).map_err(|error| {
                FathomError::new(
                    ErrorCode::TargetUnavailable,
                    format!("cannot stat assets {}: {error}", resolved.display()),
                )
            })?;
            if meta.len() > ASSETS_BYTES_MAX {
                return Err(FathomError::new(
                    ErrorCode::InvalidRequest,
                    format!(
                        "assets file {} is {} bytes, over the {ASSETS_BYTES_MAX}-byte bound",
                        resolved.display(),
                        meta.len()
                    ),
                ));
            }
            let bytes = std::fs::read(&resolved).map_err(|error| {
                FathomError::new(
                    ErrorCode::TargetUnavailable,
                    format!("cannot read assets {}: {error}", resolved.display()),
                )
            })?;
            mb_pairs = build_mb_pairs(config, &resolved, &bytes);
            Some(scan_asset_triples(&bytes))
        }
        None => None,
    };

    // RVA -> methods, for direct-call resolution.
    let mut rva_map: HashMap<u64, Vec<(String, String)>> = HashMap::new();
    for method in &index.methods {
        if let Some(rva) = method.rva.as_deref().and_then(parse_rva) {
            rva_map
                .entry(rva)
                .or_default()
                .push((method.declaring_type.clone(), method.name.clone()));
        }
    }

    let mut candidates: Vec<CandidateWork> = Vec::new();
    for ty in &index.types {
        if is_framework(&ty.assembly) {
            continue;
        }
        let fields: Vec<&IndexField> = index
            .fields
            .iter()
            .filter(|f| f.declaring_type == ty.full_name)
            .collect();
        let has_cipher = fields
            .iter()
            .any(|f| CIPHER_TYPE_NAMES.contains(&last_segment(&f.ty)));
        let has_consts = fields.iter().any(|f| f.literal().is_some());
        if !has_cipher || !has_consts {
            continue;
        }
        let methods: Vec<&IndexMethod> = index
            .methods
            .iter()
            .filter(|m| m.declaring_type == ty.full_name)
            .collect();
        candidates.push(census_candidate(
            &index,
            ty,
            &fields,
            &methods,
            binary_bytes.as_deref().zip(sections.as_deref()),
            metadata.as_ref(),
            &rva_map,
            triples.as_deref(),
            mb_pairs.as_deref(),
        ));
    }
    candidates.sort_by(|a, b| a.type_name.cmp(&b.type_name));

    let candidate_rows: Vec<Value> = candidates
        .iter()
        .map(|c| {
            json!({
                "complete": c.complete,
                "evidence": c.evidence,
                "missing": c.missing,
                "spec": c.spec,
                "type": c.type_name,
            })
        })
        .collect();

    let mut evidence_record = Evidence::new("census_il2cpp_crypto", "game");
    if candidates.is_empty() {
        evidence_record.add_unknown(
            "crypto construction",
            "no non-framework type in the index holds both a cipher-object field and const string fields; no construction is claimed".to_string(),
        );
    }
    for candidate in &candidates {
        if !candidate.complete {
            evidence_record.add_unknown(
                "construction completeness",
                format!(
                    "{}: spec is INCOMPLETE by name (missing: {})",
                    candidate.type_name,
                    candidate.missing.join(", ")
                ),
            );
        }
    }
    evidence_record.coverage.examined = index.types.len() as u64;
    evidence_record.coverage.total = index.types.len() as u64;
    evidence_record.coverage.exhaustive = true;
    evidence_record.add_finding(Finding::new(
        "il2cpp_crypto_construction",
        Confidence::Observed,
        json!({
            "candidates": candidate_rows,
            "index": {
                "fields": index.fields.len(),
                "methods": index.methods.len(),
                "types": index.types.len(),
            },
            "inputs": {
                "assets_supplied": triples.is_some(),
                "binary_supplied": binary_bytes.is_some(),
                "metadata_supplied": metadata.is_some(),
            },
        }),
    ));
    Ok(evidence_record.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fathom_core::config::Config;
    use fathom_core::registry::Registry;
    use std::fs;

    #[test]
    fn validation_solve_vtable_base_unique_solution() {
        // The shape the solver exists for: six events whose
        // offsets land on distinct setters under exactly
        // one base.
        let mut slot_map = BTreeMap::new();
        slot_map.insert(7_u16, "set_BlockSize".to_string());
        slot_map.insert(10_u16, "set_IV".to_string());
        slot_map.insert(12_u16, "set_Key".to_string());
        slot_map.insert(15_u16, "set_KeySize".to_string());
        slot_map.insert(17_u16, "set_Mode".to_string());
        slot_map.insert(19_u16, "set_Padding".to_string());
        let int_events = vec![(0x228, 256), (0x1a8, 256), (0x248, 1), (0x268, 2)];
        let byte_events = vec![0x1d8, 0x1f8];
        let (base, resolved) = solve_vtable_base(&int_events, &byte_events, &slot_map).unwrap();
        assert_eq!(base, 0x138);
        assert_eq!(resolved[&0x228], "set_KeySize");
        assert_eq!(resolved[&0x1a8], "set_BlockSize");
        assert_eq!(resolved[&0x248], "set_Mode");
        assert_eq!(resolved[&0x268], "set_Padding");
        assert_eq!(resolved[&0x1d8], "set_IV");
        assert_eq!(resolved[&0x1f8], "set_Key");
    }

    #[test]
    fn adversarial_solve_vtable_base_rejects_illegal_immediate() {
        let mut slot_map = BTreeMap::new();
        slot_map.insert(7_u16, "set_BlockSize".to_string());
        slot_map.insert(15_u16, "set_KeySize".to_string());
        // 999 is legal for neither setter: no base qualifies.
        let int_events = vec![(0x1a8, 999)];
        assert!(solve_vtable_base(&int_events, &[], &slot_map).is_none());
    }

    #[test]
    fn validation_scan_body_pairs_method_and_methodinfo_loads() {
        // The IL2CPP virtual-call idiom is a load pair: the
        // method pointer (destination = the register the
        // indirect call invokes) and the hidden MethodInfo
        // pointer 8 bytes higher (destination r8). Only the
        // method-pointer load may be recorded.
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(&[0xBA, 0x00, 0x01, 0x00, 0x00]); // mov edx, 256
        body.extend_from_slice(&[0x49, 0x8B, 0x80]); // mov rax, [r8+0x228]
        body.extend_from_slice(&0x228_u32.to_le_bytes());
        body.extend_from_slice(&[0x4D, 0x8B, 0x80]); // mov r8, [r8+0x230]
        body.extend_from_slice(&0x230_u32.to_le_bytes());
        body.extend_from_slice(&[0xFF, 0xD0]); // call rax
        body.extend_from_slice(&[0x4D, 0x8B, 0x88]); // mov r9, [r8+0x1d8]
        body.extend_from_slice(&0x1D8_u32.to_le_bytes());
        body.extend_from_slice(&[0x4D, 0x8B, 0x80]); // mov r8, [r8+0x1e0]
        body.extend_from_slice(&0x1E0_u32.to_le_bytes());
        body.extend_from_slice(&[0x41, 0xFF, 0xD1]); // call r9
        let scan = scan_body(&body, 0x1000, &HashMap::new());
        assert_eq!(scan.virtual_calls.len(), 2);
        assert_eq!(scan.virtual_calls[0].1, 0x228);
        assert_eq!(scan.virtual_calls[0].2, Some(256));
        assert_eq!(scan.virtual_calls[1].1, 0x1D8);
    }

    #[test]
    fn validation_scan_asset_triples_finds_planted_pair() {
        let mut bytes: Vec<u8> = Vec::new();
        bytes.extend_from_slice(&[0xEE; 64]);
        let plant = bytes.len();
        // m_Name (empty), then two length-prefixed strings,
        // each 4-aligned.
        bytes.extend_from_slice(&0_i32.to_le_bytes());
        let s1 = "0123456789ABCDEF";
        bytes.extend_from_slice(&(s1.len() as i32).to_le_bytes());
        bytes.extend_from_slice(s1.as_bytes());
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
        let s2 = "0123456789ABCDEFG";
        bytes.extend_from_slice(&(s2.len() as i32).to_le_bytes());
        bytes.extend_from_slice(s2.as_bytes());
        let triples = scan_asset_triples(&bytes);
        assert_eq!(triples.len(), 1);
        assert_eq!(triples[0].0, plant as u64);
        assert_eq!(triples[0].1, s1);
        assert_eq!(triples[0].2, s2);
    }

    #[test]
    fn validation_metadata_parser_reads_slots() {
        // A synthetic metadata blob: header + string heap +
        // one type with two method definitions, one virtual
        // setter with slot 7, one non-virtual.
        let mut heap: Vec<u8> = vec![0];
        let name_index = |text: &str, heap: &mut Vec<u8>| -> u32 {
            let at = heap.len() as u32;
            heap.extend_from_slice(text.as_bytes());
            heap.push(0);
            at
        };
        let type_name = name_index("Widget", &mut heap);
        let type_ns = name_index("Game", &mut heap);
        let setter_name = name_index("set_BlockSize", &mut heap);
        let plain_name = name_index("Helper", &mut heap);
        let header_len = 0xA8_usize;
        let string_off = header_len;
        let methods_off = string_off + heap.len();
        let typedefs_off = methods_off + 72;
        let mut bytes = vec![0_u8; typedefs_off + 88];
        let put32 = |bytes: &mut Vec<u8>, at: usize, v: u32| {
            bytes[at..at + 4].copy_from_slice(&v.to_le_bytes());
        };
        put32(&mut bytes, 0, 0xFAB1_1BAF);
        put32(&mut bytes, 4, 31);
        put32(&mut bytes, 0x18, string_off as u32);
        put32(&mut bytes, 0x30, methods_off as u32);
        put32(&mut bytes, 0x34, 72);
        put32(&mut bytes, 0xA0, typedefs_off as u32);
        put32(&mut bytes, 0xA4, 88);
        bytes[string_off..string_off + heap.len()].copy_from_slice(&heap);
        // Method def 0: the setter, slot 7.
        put32(&mut bytes, methods_off, setter_name);
        bytes[methods_off + 32..methods_off + 34].copy_from_slice(&7_u16.to_le_bytes());
        // Method def 1: non-virtual (slot 0xFFFF).
        put32(&mut bytes, methods_off + 36, plain_name);
        bytes[methods_off + 36 + 32..methods_off + 36 + 34]
            .copy_from_slice(&0xFFFF_u16.to_le_bytes());
        // Type def: Game.Widget, method_start 0, count 2.
        put32(&mut bytes, typedefs_off, type_name);
        put32(&mut bytes, typedefs_off + 4, type_ns);
        put32(&mut bytes, typedefs_off + 36, 0);
        bytes[typedefs_off + 64..typedefs_off + 66].copy_from_slice(&2_u16.to_le_bytes());

        let metadata = parse_metadata(&bytes).unwrap();
        assert_eq!(metadata.methods[0], ("set_BlockSize".to_string(), Some(7)));
        assert_eq!(metadata.methods[1], ("Helper".to_string(), None));
        assert_eq!(metadata.types["Game.Widget"], (0, 2));
    }

    fn synthetic_index() -> Value {
        json!({
            "format": "il2cpp-index 1",
            "types": [
                {"fullName": "Game.CryptoHolder", "name": "CryptoHolder", "namespace": "Game", "assembly": "Game", "baseType": "System.Object", "kind": "class"},
                {"fullName": "Game.Parts", "name": "Parts", "namespace": "Game", "assembly": "Game", "baseType": "UnityEngine.MonoBehaviour", "kind": "class"}
            ],
            "methods": [
                {"name": "get_Config", "declaringType": "Game.CryptoHolder", "rva": "0x1000"},
                {"name": "Refresh", "declaringType": "Game.CryptoHolder", "rva": "0x1100"}
            ],
            "fields": [
                {"name": "IV", "type": "System.String", "declaringType": "Game.CryptoHolder", "detail": "offset: 0x0"},
                {"name": "K", "type": "System.String", "declaringType": "Game.CryptoHolder", "detail": "offset: 0x8"},
                {"name": "_IV", "type": "System.String", "declaringType": "Game.CryptoHolder", "detail": "literal: AAAAAAAAAAAAAAAA"},
                {"name": "_K", "type": "System.String", "declaringType": "Game.CryptoHolder", "detail": "literal: BBBBBBBBBBBBBBB"},
                {"name": "aes", "type": "System.Security.Cryptography.RijndaelManaged", "declaringType": "Game.CryptoHolder", "detail": "offset: 0x10"},
                {"name": "x", "type": "System.String", "declaringType": "Game.Parts", "detail": "offset: 0x20"},
                {"name": "y", "type": "System.String", "declaringType": "Game.Parts", "detail": "offset: 0x28"}
            ]
        })
    }

    #[test]
    fn validation_serialized_assets_object_table_attributes_pair() {
        // A synthetic SerializedFile (format 22): one
        // MonoScript named Widget and one MonoBehaviour
        // whose m_Script pointer references it, carrying
        // two serialized strings. The object table must
        // attribute the pair to the Widget class.
        let s1 = "0123456789ABCDEF";
        let s2 = "0123456789ABCDEFG";
        let mut script_data: Vec<u8> = Vec::new();
        script_data.extend_from_slice(&(s1.len() as i32).to_le_bytes());
        // (script m_Name is "Widget", not s1 — fixed below)
        script_data.clear();
        script_data.extend_from_slice(&6_i32.to_le_bytes());
        script_data.extend_from_slice(b"Widget");
        let mut mb_data: Vec<u8> = Vec::new();
        mb_data.extend_from_slice(&0_i32.to_le_bytes()); // m_GameObject file
        mb_data.extend_from_slice(&0_i64.to_le_bytes()); // m_GameObject path
        mb_data.push(1); // m_Enabled
        mb_data.extend_from_slice(&[0, 0, 0]);
        mb_data.extend_from_slice(&0_i32.to_le_bytes()); // m_Script file
        mb_data.extend_from_slice(&7_i64.to_le_bytes()); // m_Script path
        mb_data.extend_from_slice(&0_i32.to_le_bytes()); // m_Name ""
        mb_data.extend_from_slice(&(s1.len() as i32).to_le_bytes());
        mb_data.extend_from_slice(s1.as_bytes());
        mb_data.extend_from_slice(&(s2.len() as i32).to_le_bytes());
        mb_data.extend_from_slice(s2.as_bytes());

        let mut meta: Vec<u8> = Vec::new();
        meta.extend_from_slice(b"2022.3.0f1\0");
        meta.extend_from_slice(&19_u32.to_le_bytes());
        meta.push(0); // type tree disabled
        meta.extend_from_slice(&2_i32.to_le_bytes());
        meta.extend_from_slice(&115_i32.to_le_bytes());
        meta.extend_from_slice(&[0, 0, 0]);
        meta.extend_from_slice(&[0; 16]);
        meta.extend_from_slice(&114_i32.to_le_bytes());
        meta.extend_from_slice(&[0, 0, 0]);
        meta.extend_from_slice(&[0; 16]); // scriptID
        meta.extend_from_slice(&[0; 16]); // old type hash
        meta.extend_from_slice(&2_i32.to_le_bytes());
        let script_off = 0_u64;
        let mb_off = 16_u64;
        for (path_id, off, size, type_id) in [
            (7_i64, script_off, script_data.len() as u32, 0_i32),
            (9_i64, mb_off, mb_data.len() as u32, 1_i32),
        ] {
            while !(48 + meta.len()).is_multiple_of(4) {
                meta.push(0);
            }
            meta.extend_from_slice(&path_id.to_le_bytes());
            meta.extend_from_slice(&off.to_le_bytes());
            meta.extend_from_slice(&size.to_le_bytes());
            meta.extend_from_slice(&type_id.to_le_bytes());
        }
        meta.extend_from_slice(&0_i32.to_le_bytes()); // script types
        meta.extend_from_slice(&1_i32.to_le_bytes()); // externals: 1
        meta.extend_from_slice(&[0; 21]); // flag + guid + type
        meta.extend_from_slice(b"other.assets\0");
        // Object data is 4-aligned in real files (the
        // string reader aligns absolute positions).
        while !(48 + meta.len()).is_multiple_of(4) {
            meta.push(0);
        }
        let data_offset = 48 + meta.len();
        let mut bytes: Vec<u8> = vec![0; 48];
        bytes[8..12].copy_from_slice(&22_u32.to_be_bytes());
        bytes[36..40].copy_from_slice(&(data_offset as u32).to_be_bytes());
        bytes.extend_from_slice(&meta);
        assert_eq!(bytes.len(), data_offset);
        bytes.extend_from_slice(&script_data);
        bytes.resize(data_offset + mb_off as usize, 0);
        bytes.extend_from_slice(&mb_data);

        let sf = parse_serialized_assets(&bytes).expect("synthetic file parses");
        assert_eq!(sf.objects.len(), 2);
        assert_eq!(sf.externals, vec!["other.assets".to_string()]);
        assert_eq!(script_class_name(&bytes, &sf, 7).as_deref(), Some("Widget"));
        let raw = mb_script_pairs(&bytes, &sf);
        assert_eq!(raw.len(), 1);
        assert_eq!(raw[0].0, 9);
        assert_eq!(raw[0].1, 0);
        assert_eq!(raw[0].2, 7);
        assert_eq!(raw[0].3, s1);
        assert_eq!(raw[0].4, s2);
        let config =
            Config::from_toml_str("state_dir = \"/tmp\"\ntarget_roots = [\"/tmp\"]\n").unwrap();
        let pairs =
            build_mb_pairs(&config, Path::new("/tmp/assets.assets"), &bytes).expect("pairs build");
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].class_name, "Widget");
        assert_eq!(pairs[0].mb_path_id, 9);
    }

    #[test]
    fn handler_index_only_candidate_is_incomplete_by_name() {
        let root = std::env::temp_dir().join(format!(
            "fathom-il2cpp-crypto-test-{}-index-only",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let index_path = root.join("index.json");
        fs::write(&index_path, serde_json::to_vec(&synthetic_index()).unwrap()).unwrap();
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let args = json!({"target": index_path.to_string_lossy()});
        let value = census_il2cpp_crypto(&Registry::new(), &config, &args).unwrap();
        let text = value.to_string();
        assert!(text.contains("Game.CryptoHolder"), "{text}");
        assert!(text.contains("\"complete\":false"), "{text}");
        // The incompleteness is named, element by element.
        assert!(text.contains("cipher parameters"), "{text}");
        assert!(text.contains("key/iv assembly"), "{text}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn handler_malformed_index_is_a_typed_error() {
        let root = std::env::temp_dir().join(format!(
            "fathom-il2cpp-crypto-test-{}-malformed",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let index_path = root.join("index.json");
        fs::write(&index_path, b"{\"format\": 7}").unwrap();
        let config = Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap();
        let args = json!({"target": index_path.to_string_lossy()});
        assert!(census_il2cpp_crypto(&Registry::new(), &config, &args).is_err());
        let _ = fs::remove_dir_all(&root);
    }
}
