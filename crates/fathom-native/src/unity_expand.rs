//! Unity MonoBehaviour field expansion (BQ-2): reconstruct
//! each MonoScript class's serialized field layout from the
//! title's Managed DLLs (ECMA-335 metadata, read by
//! `fathom_managed::schema`) and decode every MonoBehaviour
//! payload against its class layout into named field values.
//!
//! The census rung counts MonoBehaviours without reading
//! their script data (shipped builds carry no type trees);
//! this module is the reader that replaces the missing trees.
//! The serialization rules are corpus-derived and were proven
//! by exact byte consumption against an independent prototype
//! decoder before this port existed:
//!
//! - a field is serialized iff it is not static / literal /
//!   NotSerialized, carries no [NonSerialized], and is public
//!   or [SerializeField] or [SerializeReference]; fields of
//!   structs in `UnityEngine.*` assemblies serialize
//!   regardless of access (native-backed value types);
//! - base-class fields come first, root first, stopping
//!   below UnityEngine.MonoBehaviour (the fixed header the
//!   census already consumes); generic bases carry a VAR
//!   substitution into the base definition's fields;
//! - bool is a 4-byte 0/1 value as a class field, but a
//!   1-byte 0/1 value as an array element (refined
//!   2026-12-05, GoblinMaster corpus: the blanket 4-byte
//!   reading refused 147 of 176 PlayMakerFSM objects at
//!   packed bool arrays — ActionData's per-action enabled
//!   flags read as 0x01010101 — while a blanket 1-byte
//!   reading collapsed exact consumption across the corpus
//!   (5,276 -> 2,908 decoded), proving class-field bools
//!   really do occupy the 4-byte slot); a byte field of a
//!   reference type occupies a 4-byte slot; inside value
//!   types bytes pack; an enum field of a reference type
//!   occupies the 4-byte int slot whatever its managed
//!   underlying width (corpus-proven 2026-12-05,
//!   GoblinMaster: PlayMaker's FsmTransition link enums
//!   are `: byte` in the shipped DLL, but the stream
//!   carries them as int32 — the 1-byte reading drifted
//!   every transition-carrying PlayMakerFSM into a bool
//!   refusal downstream, 140 of 176 objects; inside
//!   value types an enum keeps its underlying width,
//!   like a byte); a PPtr is 12 bytes (i32 file, i64 path, the i64
//!   not 8-aligned); strings and arrays align the stream to
//!   4 after their variable-length data; alignment is
//!   min(natural, 4) throughout;
//! - a value type's serialized size is its packed field
//!   size rounded up to a multiple of 4: the stream pads
//!   after a struct's fields out to that size, as a field
//!   and as an array element alike (corpus-proven
//!   2026-12-05, BDSM Oasis: MagicaCloth2's
//!   VertexAttribute, a struct carrying a single byte
//!   flag, occupies a 4-byte slot per element in
//!   SelectionData.attributes; read packed it
//!   desynchronised the stream into the bool that follows
//!   it, and the byte-consumption mismatches under-read
//!   by exactly 3 bytes per attribute element);
//! - [SerializeReference] fields carry only i64 reference
//!   ids in the field stream, except on a primitive-typed
//!   field (corpus-proven: EnemyConfig.Level and
//!   SideQuestConfiguration.Relationship are int32), where
//!   the attribute is inert and the field serializes
//!   inline as an ordinary field; the referenced objects live in
//!   a block at the end of the root object (i32 marker 2,
//!   i32 count, then per entry an i64 id, three aligned
//!   type-name strings, and the object's field data against
//!   the named concrete class);
//! - a field whose declared type is an abstract class
//!   (or an array/List of one) carries no bytes at all:
//!   Unity cannot instantiate the declared type, so it
//!   writes nothing for the field (corpus-proven:
//!   EnemyConfig.Conditions, an abstract
//!   BaseBattleConditionData[], is absent from all 45
//!   EnemyConfig streams, which consume exactly without
//!   it and refuse with it);
//! - types whose serialized form is written by Unity's
//!   native side (their managed class carries only an m_Ptr)
//!   are refused by name unless a corpus-derived layout
//!   below reconstructs them; a native-backed type with a
//!   corpus-proven fixed size but no derivable decomposition
//!   (Gradient) decodes as a named opaque blob whose size
//!   follows the file's own Unity version (its tail was
//!   repacked by the 2023.1 Gradient rework), so an
//!   instance of the other era's size refuses by mismatch;
//! - a class whose stream follows a different layout
//!   vintage than its shipped DLL declares decodes under
//!   a named layout variant, selected explicitly per
//!   class by the rung's `layout_variants` argument —
//!   never inferred from the stream or the file version,
//!   never a fallback: an unselected class decodes under
//!   the DLL layout or refuses. The one measured variant
//!   (Bell Master, Unity 2018.3; decomposition verified
//!   on 83/83 streams with exact consumption): TMPro
//!   TextMeshProUGUI streams whose TMP_TextInfo arrays
//!   carry their element counts but zero element bytes,
//!   with 72 zero bytes after the last field; the variant
//!   is gated by exact consumption and the tail's zeros
//!   are verified, so a stream that does not follow it
//!   refuses by name.
//!
//! Exact consumption is the law: a decoder that does not
//! consume exactly the payload byte count refuses the
//! object by naming the construct — never a partial decode,
//! never a silent drop. Canonical value encoding (shared
//! with the prototype so per-object digests compare
//! exactly): bool is a JSON bool; char is its code point;
//! floats are `{"@r4": hex}` / `{"@r8": hex}` IEEE-bit
//! strings; a PPtr is `{"@pptr": [file, path]}`; a managed
//! reference is `{"@ref": {assembly, data, type}}`; a raw
//! field is `{"@raw": hex}`; an opaque blob is
//! `{"@opaque": type, "len": n, "hex": hex}`; an array
//! decoded count-only under a layout variant is
//! `{"@countonly": n}` — the stream carries the count
//! and no elements, so no element values are invented.
//!
//! The `@r4` / `@r8` hex is the float's IEEE bit pattern
//! rendered as an unsigned-integer hex string (most
//! significant nibble first: 1.0f is `"3f800000"`), NOT
//! the payload bytes in stream order. A consumer recovers
//! the value by parsing the hex as an integer and
//! reinterpreting those bits (`f32::from_bits` /
//! `f64::from_bits`; in Python,
//! `struct.unpack("<f", struct.pack("<I", int(hex, 16)))`).
//! Decoding the hex as a byte string and unpacking it
//! little-endian byte-swaps every float: ordinary values
//! (1.0, 0.5, volumes in (0, 1]) come out as denormals
//! near 1e-41 or as huge magnitudes. That byte swap, in a
//! seat-side converter script and not in this decoder,
//! was the JinkakuHaisetsu "nested-struct float" defect
//! re-derived 2026-12-08: this decoder's raw output for
//! that title is correct at every nesting depth (positive
//! controls of record: a nested Vignette centre of
//! (0.5, 0.5); DynamicBone damping 0.45 / elasticity 0.09;
//! a stage profile crossFadeSeconds of 0.5).

use serde_json::{Map, Value, json};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, sha256_hex};
use fathom_core::limits::{UNITY_MB_FILES_MAX, UNITY_MB_OBJECTS_MAX};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};
use fathom_managed::schema::{
    AssemblySchema, SigKind, SigType, TypeToken, parse_field_signature, parse_schema, parse_type,
};

use crate::unity::{
    CLASS_MONO_BEHAVIOUR, CLASS_MONO_SCRIPT, MbSource, MbSourceLoad, ScriptIdentity, SfSource,
    bundle_serialized_sources, mb_source_sf, parse_mb_header, parse_mono_script,
    walk_mb_candidates,
};

/// Decoded objects whose full values are retained in the
/// expansion record (digests are computed for every decoded
/// object regardless). Unfiltered, the cap bounds the whole
/// run (a decode-order prefix); under a
/// `value_sample_classes` filter it applies per named
/// class. Values the caps leave unretained are counted in
/// the record's `value_samples_omitted` (per class under a
/// filter), never silently dropped.
const DECODED_VALUES_RETAINED_MAX: usize = 4096;
/// The largest per-class sample limit a caller may set
/// with `value_sample_class_limit` on a filtered run.
/// The default per-class cap is
/// DECODED_VALUES_RETAINED_MAX; a recovery run that names
/// its classes may raise the per-class count cap up to
/// this ceiling — Delilah's sharedassets2 carries 10,247
/// PlayMakerFSM payloads in one file, past any per-class
/// default — but never past it, and the per-class byte
/// budget (DECODED_VALUES_BYTES_MAX) applies regardless,
/// with whatever it leaves unretained counted per class.
const VALUE_SAMPLE_CLASS_LIMIT_MAX: usize = 65_536;
/// The largest per-class byte budget a caller may set
/// with `value_sample_class_bytes_limit` on a filtered
/// run. The default per-class byte budget is
/// DECODED_VALUES_BYTES_MAX; Delilah's FSM classes run
/// ~15 KB per decoded sample, so the sharedassets2 class
/// needs ~161 MB — a count limit alone cannot recover
/// it. The ceiling stays a hard bound: the byte budget
/// exists because an unbounded retention once climbed
/// past 46 GB (game #398, see DECODED_VALUES_BYTES_MAX).
const VALUE_SAMPLE_CLASS_BYTES_LIMIT_MAX: usize = 268_435_456;
/// Raw-payload retention (matrix-3 pass, 2026-12-08): a
/// decoded MonoBehaviour whose values carry a byte array
/// opening with a known container magic, and any refused
/// MonoBehaviour's raw payload, are retained verbatim (hex)
/// in the expansion record under `raw_payloads`, outside
/// the value-sample cap. Before this pass the expansion
/// hashed a CubismMoc's moc3 bytes into the object digest
/// and dropped them: on Cibelle, 36 of 38 moc3 payloads
/// (4,267,608 payload bytes across 38 objects) never
/// reached any retained artefact, so no moc3 parser could
/// ever run over them. Retention is bounded by count and
/// by total bytes; what does not fit is counted under
/// `raw_payloads_omitted`, never silently dropped.
const RAW_PAYLOADS_RETAINED_MAX: usize = 512;
const RAW_PAYLOAD_BYTES_MAX: usize = 33_554_432;
const RAW_PAYLOAD_REFUSED_BYTES_MAX: usize = 65_536;
/// Container magics whose carrying byte arrays are
/// retained: moc3 (Live2D Cubism model binaries).
const RAW_PAYLOAD_MAGICS: [&[u8]; 1] = [b"MOC3"];
/// Canonical-byte budget for those retained samples,
/// beside the count cap. The count cap alone does not
/// bound the samples' size: game #398's npcoutfititems
/// CAB carries MonoBehaviours whose decoded values run
/// to megabytes each, and retaining them by count alone
/// climbed past 46 GB (measured 2026-12-07). Retention
/// is a prefix in decode order — samples are kept until
/// the next one would cross the budget, and none after —
/// the same shape as the count cap. A title whose
/// samples fit the budget (every landed gate title) is
/// byte-unaffected.
const DECODED_VALUES_BYTES_MAX: usize = 67_108_864;
/// Per-object rows retained in the expansion record; counts
/// stay exact past the cap, the omission is named.
const OBJECT_ROWS_RETAINED_MAX: usize = 100_000;
/// Tree rows flatten to this depth at most, and to this
/// many rows per class tree. Flattening is a report aid —
/// decoding never reads it — and a recursive class graph
/// (a class whose fields reach back into itself, directly
/// or through other classes) would otherwise enumerate
/// exponentially many paths within the depth bound; a
/// class node already present among its own ancestors is
/// emitted but not descended, and a tree that still
/// exceeds the row bound is marked truncated in the
/// class record.
const TREE_FLATTEN_DEPTH_MAX: usize = 32;
const TREE_ROWS_MAX: usize = 100_000;
/// VALUES the decoder bounds (mirroring the prototype):
/// nesting depth, array element count, string byte count,
/// and managed-reference entry count.
const DECODE_DEPTH_MAX: usize = 64;
const ARRAY_COUNT_MAX: i32 = 1_000_000;
/// Total decoded values one root object may produce.
/// The per-array and per-depth bounds do not bound their
/// product: nested arrays of near-zero-width elements
/// multiply (measured 2026-12-07 on game #398's
/// npcoutfititems CAB, whose unbounded expansion climbed
/// past 46 GB before the run was stopped). This budget
/// bounds one object's decoded value count, so a single
/// object's decode stays proportional to it; an object
/// over the budget refuses by name. The value is set
/// from the measured corpus maxima (same day, diagnostic
/// build): 190,930 elements for the largest object of
/// game #273, 53,065 for game #261, 1,870,233 for game
/// #398's non-npc files — the budget is twice the
/// largest of those.
const DECODE_ELEMENTS_MAX: u64 = 4_000_000;
const REF_ENTRY_COUNT_MAX: i32 = 100_000;
const STRING_BYTES_MAX: i32 = 16 * 1024 * 1024;
/// Layout-builder recursion bound (generic chains and
/// nested class expansion).
const TYPE_DEPTH_MAX: i32 = 24;

/// ECMA-335 table ids this module addresses directly.
const TABLE_FIELD: usize = 4;
const TABLE_TYPE_DEF: usize = 2;
const TABLE_TYPE_REF: usize = 1;
const TABLE_TYPE_SPEC: usize = 27;

/// Field attribute flags (ECMA-335 II.23.1.5).
const FIELD_ACCESS_MASK: u16 = 0x0007;
const FIELD_PUBLIC: u16 = 0x0006;
const FIELD_LITERAL: u16 = 0x0040;
const FIELD_NOT_SERIALIZED: u16 = 0x0080;
const FIELD_STATIC: u16 = 0x0010;
/// TypeDef flags (ECMA-335 II.23.1.15).
const TYPE_ABSTRACT: u32 = 0x80;
const TYPE_EXPLICIT_LAYOUT: u32 = 0x10;
const TYPE_INTERFACE: u32 = 0x20;
const TYPE_LAYOUT_MASK: u32 = 0x18;

/// Chain levels whose fields are the fixed MonoBehaviour
/// header, already consumed before expansion starts.
const HEADER_TYPES: [&str; 4] = ["Behaviour", "Component", "MonoBehaviour", "Object"];
/// Assemblies whose types Unity never serializes from
/// managed declarations.
const FRAMEWORK_PREFIXES: [&str; 4] = ["Microsoft", "System", "mscorlib", "netstandard"];

/// One named refusal: the construct that could not be
/// decoded, with a detail string. Layout construction and
/// payload decoding share the type; a refusal is a counted
/// fact in the expansion record, never a silent drop.
#[derive(Clone, Debug)]
struct ExpandError {
    construct: &'static str,
    detail: String,
}

type XResult<T> = Result<T, ExpandError>;

fn refusal(construct: &'static str, detail: impl Into<String>) -> ExpandError {
    ExpandError {
        construct,
        detail: detail.into(),
    }
}

impl ExpandError {
    /// The prototype's rendering: `construct: detail`,
    /// truncated by the caller where the prototype truncated.
    fn render(&self) -> String {
        format!("{}: {}", self.construct, self.detail)
    }
}

fn truncate_chars(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

fn align_up(offset: i64, align: i64) -> i64 {
    if align <= 1 {
        return offset;
    }
    (offset + align - 1) / align * align
}

fn type_display(namespace: &str, name: &str) -> String {
    if namespace.is_empty() {
        name.to_string()
    } else {
        format!("{namespace}.{name}")
    }
}

/// Find a retained-magic byte array inside a decoded
/// MonoBehaviour value: a JSON array of byte values whose
/// first bytes match one of RAW_PAYLOAD_MAGICS, or an
/// `@raw` hex string decoding to one. Returns the bytes.
fn find_magic_payload(value: &Value) -> Option<Vec<u8>> {
    match value {
        Value::Array(items) => {
            if items.len() >= 4
                && items
                    .iter()
                    .all(|item| item.as_u64().is_some_and(|byte| byte <= 255))
            {
                let bytes: Vec<u8> = items
                    .iter()
                    .map(|item| item.as_u64().unwrap_or(0) as u8)
                    .collect();
                if RAW_PAYLOAD_MAGICS
                    .iter()
                    .any(|magic| bytes.starts_with(magic))
                {
                    return Some(bytes);
                }
            }
            items.iter().find_map(find_magic_payload)
        }
        Value::Object(map) => {
            if let Some(Value::String(hex)) = map.get("@raw") {
                let bytes = (0..hex.len() / 2)
                    .filter_map(|i| u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok())
                    .collect::<Vec<u8>>();
                if bytes.len() * 2 == hex.len()
                    && RAW_PAYLOAD_MAGICS
                        .iter()
                        .any(|magic| bytes.starts_with(magic))
                {
                    return Some(bytes);
                }
            }
            map.values().find_map(find_magic_payload)
        }
        _ => None,
    }
}

/// Recover an `f32` from its `@r4` canonical encoding:
/// the hex string is the IEEE bit pattern as an unsigned
/// integer (see the module header), so parse it as an
/// integer and reinterpret the bits. Anything else —
/// wrong length, non-hex digits — refuses by name; a
/// byte-wise decode of the hex would byte-swap the value
/// and is never what a consumer wants.
#[cfg(test)]
fn float_from_r4_hex(hex: &str) -> XResult<f32> {
    if hex.len() != 8 {
        return Err(refusal("r4 hex length", hex.to_string()));
    }
    let bits =
        u32::from_str_radix(hex, 16).map_err(|_| refusal("r4 hex digits", hex.to_string()))?;
    Ok(f32::from_bits(bits))
}

/// Recover an `f64` from its `@r8` canonical encoding;
/// the same bit-pattern rule as `float_from_r4_hex`.
#[cfg(test)]
fn float_from_r8_hex(hex: &str) -> XResult<f64> {
    if hex.len() != 16 {
        return Err(refusal("r8 hex length", hex.to_string()));
    }
    let bits =
        u64::from_str_radix(hex, 16).map_err(|_| refusal("r8 hex digits", hex.to_string()))?;
    Ok(f64::from_bits(bits))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0xF) as usize] as char);
    }
    out
}

/// Primitive leaf facts by ECMA signature name: (tree type
/// name, byte size, alignment). bool is a 4-byte 0/1 value
/// as a class field and a 1-byte 0/1 value as an array
/// element (corpus-refined 2026-12-05; see the module doc).
fn prim_info(name: &str) -> Option<(&'static str, i64, i64)> {
    Some(match name {
        "bool" => ("bool", 4, 4),
        "char" => ("UInt16", 2, 2),
        "i1" => ("SInt8", 1, 1),
        "i2" => ("SInt16", 2, 2),
        "i4" => ("int", 4, 4),
        "i8" => ("SInt64", 8, 4),
        "r4" => ("float", 4, 4),
        "r8" => ("double", 8, 4),
        "u1" => ("UInt8", 1, 1),
        "u2" => ("UInt16", 2, 2),
        "u4" => ("unsigned int", 4, 4),
        "u8" => ("UInt64", 8, 4),
        _ => return None,
    })
}

/// A generic substitution: (is method-var, index) -> type.
/// Signature tokens stay assembly-relative through
/// substitution, exactly as parsed.
type Subst = BTreeMap<(bool, u32), SigType>;

fn substitute(sig: &SigType, subst: &Subst) -> SigType {
    match &sig.kind {
        SigKind::Array { elem, rank } => SigType {
            assembly: sig.assembly,
            kind: SigKind::Array {
                elem: Box::new(substitute(elem, subst)),
                rank: *rank,
            },
        },
        SigKind::ByRef(elem) => SigType {
            assembly: sig.assembly,
            kind: SigKind::ByRef(Box::new(substitute(elem, subst))),
        },
        SigKind::GenericInst { args, base } => SigType {
            assembly: sig.assembly,
            kind: SigKind::GenericInst {
                args: args.iter().map(|arg| substitute(arg, subst)).collect(),
                base: base.clone(),
            },
        },
        SigKind::MVar(index) => subst
            .get(&(true, *index))
            .cloned()
            .unwrap_or_else(|| sig.clone()),
        SigKind::Ptr(elem) => SigType {
            assembly: sig.assembly,
            kind: SigKind::Ptr(Box::new(substitute(elem, subst))),
        },
        SigKind::SzArray(elem) => SigType {
            assembly: sig.assembly,
            kind: SigKind::SzArray(Box::new(substitute(elem, subst))),
        },
        SigKind::Var(index) => subst
            .get(&(false, *index))
            .cloned()
            .unwrap_or_else(|| sig.clone()),
        _ => sig.clone(),
    }
}

/// The class a class node expands: assembly index, TypeDef
/// index (row id - 1), and the generic substitution the
/// node was reached with, if any.
#[derive(Clone)]
struct ClassRef {
    assembly: usize,
    subst: Option<Subst>,
    typedef: usize,
}

#[derive(Clone, Copy, PartialEq)]
enum NodeKind {
    Array,
    Class,
    Enum,
    Explicit,
    Opaque,
    PPtr,
    Prim,
    Raw,
    Ref,
    RefArray,
    String,
}

impl NodeKind {
    fn as_str(self) -> &'static str {
        match self {
            NodeKind::Array => "array",
            NodeKind::Class => "class",
            NodeKind::Enum => "enum",
            NodeKind::Explicit => "explicit",
            NodeKind::Opaque => "opaque",
            NodeKind::PPtr => "pptr",
            NodeKind::Prim => "prim",
            NodeKind::Raw => "raw",
            NodeKind::Ref => "ref",
            NodeKind::RefArray => "refarray",
            NodeKind::String => "string",
        }
    }
}

/// One node of a reconstructed type tree. Class fields
/// resolve lazily (memoized through `resolved`) so
/// recursive types terminate in the layout, and the
/// decoder's payload depth bounds their expansion.
struct Node {
    align: Cell<i64>,
    class_ref: Option<ClassRef>,
    elem: Option<Rc<Node>>,
    kind: NodeKind,
    members: Vec<(u32, FieldLayout)>,
    prim: Option<&'static str>,
    resolved: RefCell<Option<Rc<Vec<FieldLayout>>>>,
    size: Cell<i64>,
    type_name: String,
    underlying: Option<&'static str>,
    value_type: bool,
}

impl Node {
    fn new(type_name: String, kind: NodeKind, size: i64, align: i64) -> Node {
        Node {
            align: Cell::new(align),
            class_ref: None,
            elem: None,
            kind,
            members: Vec::new(),
            prim: None,
            resolved: RefCell::new(None),
            size: Cell::new(size),
            type_name,
            underlying: None,
            value_type: false,
        }
    }

    fn prim(type_name: &'static str, prim: &'static str, size: i64, align: i64) -> Node {
        let mut node = Node::new(type_name.to_string(), NodeKind::Prim, size, align);
        node.prim = Some(prim);
        node
    }
}

#[derive(Clone)]
struct FieldLayout {
    name: String,
    node: Rc<Node>,
}

/// The fixed byte size of a field list: each field aligned
/// then sized, in order; -1 when any member is variable.
fn fixed_size(fields: &[FieldLayout]) -> i64 {
    let mut offset: i64 = 0;
    for field in fields {
        let size = field.node.size.get();
        if size < 0 {
            return -1;
        }
        offset = align_up(offset, field.node.align.get()) + size;
    }
    offset
}

/// A TypeDefOrRef token resolved against the whole Managed
/// set: a definition, an unresolved reference (named, with
/// its scope assembly), or a TypeSpec row.
enum Resolved {
    Def(usize, usize),
    Ref { name: String, namespace: String },
    TypeSpec(usize, usize),
}

/// All assemblies of one title's Managed set, cross-indexed.
/// Name lookup follows the prototype: a same-name assembly
/// later in file order wins `by_name`; a (namespace, name)
/// pair's first definition wins `global_types`.
struct TypeIndex {
    assemblies: Vec<AssemblySchema>,
    by_name: HashMap<String, usize>,
    global_types: HashMap<(String, String), (usize, usize)>,
}

impl TypeIndex {
    fn new(assemblies: Vec<AssemblySchema>) -> TypeIndex {
        let mut by_name = HashMap::new();
        let mut global_types = HashMap::new();
        for (asm_index, assembly) in assemblies.iter().enumerate() {
            if !assembly.name.is_empty() {
                by_name.insert(assembly.name.clone(), asm_index);
            }
            for (td_index, type_def) in assembly.type_defs.iter().enumerate() {
                if type_def.name == "<Module>" {
                    continue;
                }
                global_types
                    .entry((type_def.namespace.clone(), type_def.name.clone()))
                    .or_insert((asm_index, td_index));
            }
        }
        TypeIndex {
            assemblies,
            by_name,
            global_types,
        }
    }

    fn resolve_token(&self, asm_index: usize, token: TypeToken) -> Option<Resolved> {
        if token.row == 0 {
            return None;
        }
        let assembly = &self.assemblies[asm_index];
        match token.table {
            TABLE_TYPE_DEF => {
                if (1..=assembly.type_defs.len()).contains(&token.row) {
                    Some(Resolved::Def(asm_index, token.row - 1))
                } else {
                    None
                }
            }
            TABLE_TYPE_REF => {
                let type_ref = assembly.type_refs.get(token.row - 1)?;
                if let Some(hit) = self
                    .global_types
                    .get(&(type_ref.namespace.clone(), type_ref.name.clone()))
                {
                    return Some(Resolved::Def(hit.0, hit.1));
                }
                Some(Resolved::Ref {
                    name: type_ref.name.clone(),
                    namespace: type_ref.namespace.clone(),
                })
            }
            TABLE_TYPE_SPEC => Some(Resolved::TypeSpec(asm_index, token.row)),
            _ => None,
        }
    }

    fn extends_of(&self, asm_index: usize, td_index: usize) -> Option<Resolved> {
        let (table, row) = self.assemblies[asm_index].type_defs[td_index].extends?;
        self.resolve_token(asm_index, TypeToken { row, table })
    }

    fn reaches_type(&self, asm_index: usize, td_index: usize, namespace: &str, name: &str) -> bool {
        // Identity walk over the base chain. A generic
        // instantiation base (a TypeSpec) resolves through
        // to its generic definition and the walk continues:
        // derivation does not stop being derivation because
        // the base is generic (a class under
        // `SomeBase<T> : UnityEngine.Object` is still
        // Object-derived, and its fields serialize as
        // references, not inline data).
        let mut seen: HashSet<(usize, usize)> = HashSet::new();
        let (mut cur_asm, mut cur_td) = (asm_index, td_index);
        loop {
            if !seen.insert((cur_asm, cur_td)) {
                return false;
            }
            let type_def = &self.assemblies[cur_asm].type_defs[cur_td];
            if type_def.namespace == namespace && type_def.name == name {
                return true;
            }
            let Some(base) = self.extends_of(cur_asm, cur_td) else {
                return false;
            };
            match base {
                Resolved::Def(base_asm, base_td) => {
                    cur_asm = base_asm;
                    cur_td = base_td;
                }
                Resolved::Ref {
                    name: ref_name,
                    namespace: ref_namespace,
                    ..
                } => return ref_namespace == namespace && ref_name == name,
                Resolved::TypeSpec(spec_asm, spec_row) => {
                    let blob = self.assemblies[spec_asm]
                        .type_specs
                        .get(spec_row - 1)
                        .cloned()
                        .unwrap_or_default();
                    let Ok((gsig, _)) = parse_type(&blob, 0, spec_asm) else {
                        return false;
                    };
                    let SigKind::GenericInst { base, .. } = &gsig.kind else {
                        return false;
                    };
                    let (base_asm_tok, base_token) = match &base.kind {
                        SigKind::Class(token) | SigKind::ValueType(token) => {
                            (base.assembly, *token)
                        }
                        _ => return false,
                    };
                    match self.resolve_token(base_asm_tok, base_token) {
                        Some(Resolved::Def(next_asm, next_td)) => {
                            cur_asm = next_asm;
                            cur_td = next_td;
                        }
                        Some(Resolved::Ref {
                            name: ref_name,
                            namespace: ref_namespace,
                            ..
                        }) => return ref_namespace == namespace && ref_name == name,
                        _ => return false,
                    }
                }
            }
        }
    }

    fn base_is_named(
        &self,
        asm_index: usize,
        td_index: usize,
        namespace: &str,
        name: &str,
    ) -> bool {
        match self.extends_of(asm_index, td_index) {
            Some(Resolved::Def(base_asm, base_td)) => {
                let base_def = &self.assemblies[base_asm].type_defs[base_td];
                base_def.namespace == namespace && base_def.name == name
            }
            Some(Resolved::Ref {
                name: ref_name,
                namespace: ref_namespace,
                ..
            }) => ref_namespace == namespace && ref_name == name,
            _ => false,
        }
    }

    fn is_delegate(&self, asm_index: usize, td_index: usize) -> bool {
        self.reaches_type(asm_index, td_index, "System", "MulticastDelegate")
    }

    fn is_enum(&self, asm_index: usize, td_index: usize) -> bool {
        self.base_is_named(asm_index, td_index, "System", "Enum")
    }

    fn is_object_derived(&self, asm_index: usize, td_index: usize) -> bool {
        self.reaches_type(asm_index, td_index, "UnityEngine", "Object")
    }

    fn is_struct(&self, asm_index: usize, td_index: usize) -> bool {
        self.base_is_named(asm_index, td_index, "System", "ValueType")
    }
}

/// One native-layout field spec: the serialized shape of a
/// type whose stream layout is Unity's own, corpus-derived.
enum NativeSpec {
    Array(&'static NativeSpec),
    Prim(&'static str),
    Raw(i64),
    Str,
    Type(&'static str, &'static str),
}

static KEYFRAME_SPEC: NativeSpec = NativeSpec::Type("UnityEngine", "Keyframe");
static ANIMATION_CURVE_FIELDS: &[(&str, NativeSpec)] = &[
    ("m_Curve", NativeSpec::Array(&KEYFRAME_SPEC)),
    ("m_PreInfinity", NativeSpec::Prim("i4")),
    ("m_PostInfinity", NativeSpec::Prim("i4")),
    ("m_RotationOrder", NativeSpec::Prim("i4")),
];
static GUI_SETTINGS_FIELDS: &[(&str, NativeSpec)] = &[
    ("m_DoubleClickSelectsWord", NativeSpec::Prim("bool")),
    ("m_TripleClickSelectsLine", NativeSpec::Prim("bool")),
    ("m_CursorColor", NativeSpec::Type("UnityEngine", "Color")),
    ("m_CursorFlashSpeed", NativeSpec::Prim("r4")),
    ("m_SelectionColor", NativeSpec::Type("UnityEngine", "Color")),
];
static GUI_STYLE_FIELDS: &[(&str, NativeSpec)] = &[
    ("m_Name", NativeSpec::Str),
    ("m_Normal", NativeSpec::Type("UnityEngine", "GUIStyleState")),
    ("m_Hover", NativeSpec::Type("UnityEngine", "GUIStyleState")),
    ("m_Active", NativeSpec::Type("UnityEngine", "GUIStyleState")),
    (
        "m_Focused",
        NativeSpec::Type("UnityEngine", "GUIStyleState"),
    ),
    (
        "m_OnNormal",
        NativeSpec::Type("UnityEngine", "GUIStyleState"),
    ),
    (
        "m_OnHover",
        NativeSpec::Type("UnityEngine", "GUIStyleState"),
    ),
    (
        "m_OnActive",
        NativeSpec::Type("UnityEngine", "GUIStyleState"),
    ),
    (
        "m_OnFocused",
        NativeSpec::Type("UnityEngine", "GUIStyleState"),
    ),
    ("m_Border", NativeSpec::Type("UnityEngine", "RectOffset")),
    ("m_Padding", NativeSpec::Type("UnityEngine", "RectOffset")),
    ("m_Margin", NativeSpec::Type("UnityEngine", "RectOffset")),
    ("m_Overflow", NativeSpec::Type("UnityEngine", "RectOffset")),
    ("m_Font", NativeSpec::Type("UnityEngine", "Font")),
    // The remaining 44 bytes (image position, alignment,
    // wrap/clipping flags, content offset, fixed size, font
    // size/style, rich text, stretch flags) are size-proven
    // but their per-field attribution resisted derivation
    // from the default skin's near-uniform values; they are
    // carried as a named raw field rather than guessed names.
    ("m_NativeTail", NativeSpec::Raw(44)),
];
static GUI_STYLE_STATE_FIELDS: &[(&str, NativeSpec)] = &[
    ("m_Background", NativeSpec::Type("UnityEngine", "Texture2D")),
    ("m_TextColor", NativeSpec::Type("UnityEngine", "Color")),
];
static RECT_OFFSET_FIELDS: &[(&str, NativeSpec)] = &[
    ("m_Left", NativeSpec::Prim("i4")),
    ("m_Right", NativeSpec::Prim("i4")),
    ("m_Top", NativeSpec::Prim("i4")),
    ("m_Bottom", NativeSpec::Prim("i4")),
];

/// Types whose serialized form is written by Unity's native
/// side and does not match their managed field declarations
/// (the managed class only carries an IntPtr). Layouts here
/// are corpus-observed: field names follow the managed
/// property surface; order and sizes are proven by exact
/// consumption.
fn native_layout(namespace: &str, name: &str) -> Option<&'static [(&'static str, NativeSpec)]> {
    match (namespace, name) {
        ("UnityEngine", "AnimationCurve") => Some(ANIMATION_CURVE_FIELDS),
        ("UnityEngine", "GUISettings") => Some(GUI_SETTINGS_FIELDS),
        ("UnityEngine", "GUIStyle") => Some(GUI_STYLE_FIELDS),
        ("UnityEngine", "GUIStyleState") => Some(GUI_STYLE_STATE_FIELDS),
        ("UnityEngine", "RectOffset") => Some(RECT_OFFSET_FIELDS),
        _ => None,
    }
}

/// A Unity editor version as (major, minor), parsed from
/// a SerializedFile's version string ("2021.3.45f1" ->
/// (2021, 3); "6000.0.26f1" -> (6000, 0)). None when the
/// string is absent or carries no numeric major/minor.
fn parse_unity_version(text: Option<&str>) -> Option<(u32, u32)> {
    let text = text?;
    let mut parts = text.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    Some((major, minor))
}

/// Which generation of Unity's native serialization
/// layouts a file's streams follow. The only
/// version-sensitive layout today is Gradient's opaque
/// size (see `opaque_layout`); the era exists so a
/// mixed-version holding expands each file under its own
/// generation instead of one global constant.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum LayoutEra {
    /// Before the Unity 2023.1 Gradient rework.
    Classic,
    /// Unity 2023.1 and later.
    Repacked,
}

fn layout_era(unity_version: Option<(u32, u32)>) -> LayoutEra {
    match unity_version {
        Some(version) if version >= (2023, 1) => LayoutEra::Repacked,
        _ => LayoutEra::Classic,
    }
}

/// Native-backed types whose serialized size is fixed and
/// corpus-proven across every observed instance, but whose
/// internal field decomposition resisted derivation. They
/// decode as opaque blobs of exactly this size; any
/// instance of a different size refuses by consumption
/// mismatch, so the claim stays falsifiable.
fn opaque_layout(namespace: &str, name: &str, unity_version: Option<(u32, u32)>) -> Option<i64> {
    match (namespace, name) {
        // Gradient: a 160-byte body (eight RGBA f32 colour
        // keys, eight u16 colour times, eight u16 alpha
        // times) plus a tail the 2023.1 Gradient rework
        // (colour-space support) repacked. The classic
        // tail is 8 bytes -- mode i32, the two key counts
        // as single bytes, two pad bytes -- for a 168-byte
        // blob; the repacked tail is 4 bytes -- mode byte,
        // colour-space byte, the two count bytes -- for
        // 164. Both decompositions are corpus-proven by
        // exact consumption: 168 at Unity 2021.3
        // (GoblinMaster, Annika) and 164 at Unity 6000.0
        // (BDSM Oasis; all 18 sampled blobs decompose
        // exactly, their tail counts matching the key
        // arrays). The 2023.1 boundary is where the
        // reworked format lands (the colour-space property
        // surface first appears in the 2023.1 API); a
        // corpus on either side of it that disagrees
        // refuses by consumption mismatch, never decodes
        // silently. An unknown version takes the classic
        // size -- the behaviour this reader shipped
        // before the cure.
        ("UnityEngine", "Gradient") => Some(match unity_version {
            Some(version) if version >= (2023, 1) => 164,
            _ => 168,
        }),
        _ => None,
    }
}

/// One array-field group that a layout variant decodes
/// count-only: the stream carries each named array's i32
/// element count and zero element bytes.
#[derive(Clone, Copy)]
struct CountOnlyArrays {
    /// Namespace of the class carrying the arrays.
    namespace: &'static str,
    /// Name of the class carrying the arrays.
    class: &'static str,
    /// The array field names, as the class declares them.
    fields: &'static [&'static str],
}

/// A named per-class layout variant: a measured way one
/// class's serialized stream departs from the layout its
/// shipped DLL declares. Variants are selected explicitly
/// per class through the rung's `layout_variants`
/// argument; nothing is inferred from the stream or the
/// file's Unity version, and a class with no selected
/// variant decodes under the DLL layout exactly as
/// before.
#[derive(Clone, Copy)]
struct LayoutVariant {
    /// The variant's name, as the argument spells it.
    name: &'static str,
    /// Array groups decoded count-only under the variant.
    count_only: Option<CountOnlyArrays>,
    /// Zero bytes the root object's stream carries after
    /// its last field; consumed and verified zero, so a
    /// stream without them refuses.
    tail_zero_bytes: usize,
}

/// The measured layout variants, by (namespace, class,
/// variant). One entry exists, from the Bell Master
/// corpus (Unity 2018.3.0f2 holding; the shipped
/// Unity.TextMeshPro.dll declares the modern TMP_TextInfo
/// layout — elements inline — while every one of the 83
/// TextMeshProUGUI streams in the holding carries the six
/// TMP_TextInfo arrays as counts with zero element bytes
/// and 72 zero bytes after the last field, verified with
/// exact consumption on 83/83; the shipped DLL's own
/// layout decodes the Unity 2021 corpus exactly, so the
/// divergence is the stream's authoring vintage, not the
/// reader). A second corpus confirming or refuting that
/// the variant generalizes is named future evidence; the
/// mechanism does not presume it.
const LAYOUT_VARIANTS: &[(&str, &str, LayoutVariant)] = &[(
    "TMPro",
    "TextMeshProUGUI",
    LayoutVariant {
        name: "2018-count-only-text-info",
        count_only: Some(CountOnlyArrays {
            namespace: "TMPro",
            class: "TMP_TextInfo",
            fields: &[
                "characterInfo",
                "wordInfo",
                "linkInfo",
                "lineInfo",
                "pageInfo",
                "meshInfo",
            ],
        }),
        tail_zero_bytes: 72,
    },
)];

/// The registered variant for one (namespace, class,
/// variant name) triple, when one exists.
fn layout_variant(namespace: &str, name: &str, variant: &str) -> Option<LayoutVariant> {
    LAYOUT_VARIANTS
        .iter()
        .find(|(ns, class, entry)| *ns == namespace && *class == name && entry.name == variant)
        .map(|(_, _, entry)| *entry)
}

/// One `layout_variants` argument entry, parsed and
/// resolved against the registry: the class it applies
/// to and the measured variant to decode it under.
#[derive(Clone)]
struct SelectedVariant {
    namespace: String,
    class: String,
    variant: LayoutVariant,
}

impl SelectedVariant {
    /// The entry in the argument's spelling, normalized:
    /// `Namespace.Class=variant` (no leading dot when the
    /// class carries no namespace).
    fn describe(&self) -> String {
        if self.namespace.is_empty() {
            format!("{}={}", self.class, self.variant.name)
        } else {
            format!("{}.{}={}", self.namespace, self.class, self.variant.name)
        }
    }
}

/// Parse the rung's optional `layout_variants` argument:
/// an array of `Namespace.Class=variant-name` strings.
/// Every entry must name a registered variant for its
/// class; anything else is an invalid request naming the
/// entry — a variant is never guessed, substituted, or
/// silently ignored.
fn parse_layout_variants(args: &Value) -> Result<Vec<SelectedVariant>, FathomError> {
    let Some(raw) = args.get("layout_variants") else {
        return Ok(Vec::new());
    };
    let invalid = |message: String| FathomError::new(ErrorCode::InvalidRequest, message);
    let Some(entries) = raw.as_array() else {
        return Err(invalid(
            "layout_variants must be an array of \"Namespace.Class=variant\" strings".to_string(),
        ));
    };
    let registered = LAYOUT_VARIANTS
        .iter()
        .map(|(ns, class, entry)| format!("{ns}.{class}={}", entry.name))
        .collect::<Vec<_>>()
        .join(", ");
    let mut out = Vec::new();
    for entry in entries {
        let Some(text) = entry.as_str() else {
            return Err(invalid(format!(
                "layout_variants entry {entry} is not a string; registered variants: {registered}"
            )));
        };
        let Some((class_key, variant_name)) = text.split_once('=') else {
            return Err(invalid(format!(
                "layout_variants entry \"{text}\" is not of the form Namespace.Class=variant; registered variants: {registered}"
            )));
        };
        let (namespace, class) = match class_key.rsplit_once('.') {
            Some((ns, cls)) => (ns.to_string(), cls.to_string()),
            None => (String::new(), class_key.to_string()),
        };
        let Some(variant) = layout_variant(&namespace, &class, variant_name) else {
            return Err(invalid(format!(
                "unknown layout variant \"{text}\": no variant named \"{variant_name}\" is registered for {class_key}; registered variants: {registered}"
            )));
        };
        out.push(SelectedVariant {
            namespace,
            class,
            variant,
        });
    }
    Ok(out)
}

/// Parse the `value_sample_classes` argument: the classes
/// whose decoded values the expansion retains, each named
/// as "Assembly:Namespace.Class", "Namespace.Class", or a
/// bare class name. Absent argument: the historical
/// run-wide retention (a decode-order prefix under the
/// caps). Named here, the caps apply per class instead,
/// and the report carries per-class retained/omitted
/// counts and any selector that matched no class —
/// selection is explicit and never inferred, so an
/// unfiltered run retains exactly as before.
fn parse_value_sample_classes(args: &Value) -> Result<Option<ValueSampleFilter>, FathomError> {
    let Some(raw) = args.get("value_sample_classes") else {
        return Ok(None);
    };
    let invalid = |message: String| FathomError::new(ErrorCode::InvalidRequest, message);
    let Some(entries) = raw.as_array() else {
        return Err(invalid(
            "value_sample_classes must be an array of class-name strings".to_string(),
        ));
    };
    if entries.is_empty() {
        return Err(invalid(
            "value_sample_classes names no class; omit the argument for the unfiltered run"
                .to_string(),
        ));
    }
    let mut selectors = Vec::new();
    for entry in entries {
        let Some(text) = entry.as_str() else {
            return Err(invalid(format!(
                "value_sample_classes entry {entry} is not a string"
            )));
        };
        if text.is_empty() {
            return Err(invalid(
                "value_sample_classes entry is an empty string".to_string(),
            ));
        }
        selectors.push(text.to_string());
    }
    let matched = vec![false; selectors.len()];
    Ok(Some(ValueSampleFilter { selectors, matched }))
}

/// Parse the `value_sample_class_limit` argument: the
/// per-class retained-sample cap for a filtered run.
/// Absent: DECODED_VALUES_RETAINED_MAX per class. The
/// limit is refused by name without a filter (it would
/// otherwise be silently ignored), when it is not a
/// positive integer, and past
/// VALUE_SAMPLE_CLASS_LIMIT_MAX — a caller's bound is
/// explicit or it is refused, never clamped.
fn parse_value_sample_class_limit(args: &Value, filtered: bool) -> Result<usize, FathomError> {
    let Some(raw) = args.get("value_sample_class_limit") else {
        return Ok(DECODED_VALUES_RETAINED_MAX);
    };
    let invalid = |message: String| FathomError::new(ErrorCode::InvalidRequest, message);
    if !filtered {
        return Err(invalid(
            "value_sample_class_limit bounds a filtered run; name value_sample_classes with it"
                .to_string(),
        ));
    }
    let Some(limit) = raw.as_u64() else {
        return Err(invalid(
            "value_sample_class_limit must be a positive integer".to_string(),
        ));
    };
    if limit == 0 || limit > VALUE_SAMPLE_CLASS_LIMIT_MAX as u64 {
        return Err(invalid(format!(
            "value_sample_class_limit {limit} is outside 1..={VALUE_SAMPLE_CLASS_LIMIT_MAX}"
        )));
    }
    Ok(limit as usize)
}

/// Parse the `value_sample_class_bytes_limit`
/// argument: the per-class retained-bytes budget for a
/// filtered run. Absent: DECODED_VALUES_BYTES_MAX per
/// class. Refused by name under the same rules as
/// `value_sample_class_limit` — without a filter, when
/// not a positive integer, and past
/// VALUE_SAMPLE_CLASS_BYTES_LIMIT_MAX.
fn parse_value_sample_class_bytes_limit(
    args: &Value,
    filtered: bool,
) -> Result<usize, FathomError> {
    let Some(raw) = args.get("value_sample_class_bytes_limit") else {
        return Ok(DECODED_VALUES_BYTES_MAX);
    };
    let invalid = |message: String| FathomError::new(ErrorCode::InvalidRequest, message);
    if !filtered {
        return Err(invalid(
            "value_sample_class_bytes_limit bounds a filtered run; name value_sample_classes with it"
                .to_string(),
        ));
    }
    let Some(limit) = raw.as_u64() else {
        return Err(invalid(
            "value_sample_class_bytes_limit must be a positive integer".to_string(),
        ));
    };
    if limit == 0 || limit > VALUE_SAMPLE_CLASS_BYTES_LIMIT_MAX as u64 {
        return Err(invalid(format!(
            "value_sample_class_bytes_limit {limit} is outside 1..={VALUE_SAMPLE_CLASS_BYTES_LIMIT_MAX}"
        )));
    }
    Ok(limit as usize)
}

/// The caller's class filter for value retention: the
/// selectors as named, and which of them any decoded
/// object has matched so far.
struct ValueSampleFilter {
    selectors: Vec<String>,
    matched: Vec<bool>,
}

impl ValueSampleFilter {
    /// The class string the expansion record carries for
    /// an identity ("Assembly:Namespace.Class").
    fn class_key(identity: &ScriptIdentity) -> String {
        format!(
            "{}:{}.{}",
            identity.assembly, identity.namespace, identity.class
        )
    }

    /// Whether a decoded object's class is selected, in
    /// any of the three namings; matching a selector marks
    /// it, so a selector no class matched is reportable by
    /// name instead of reading as an empty success.
    fn matches(&mut self, identity: &ScriptIdentity) -> bool {
        let full = Self::class_key(identity);
        let dotted = if identity.namespace.is_empty() {
            identity.class.clone()
        } else {
            format!("{}.{}", identity.namespace, identity.class)
        };
        let mut hit = false;
        for (index, selector) in self.selectors.iter().enumerate() {
            if selector == &full || selector == &dotted || selector == &identity.class {
                self.matched[index] = true;
                hit = true;
            }
        }
        hit
    }

    /// Selectors no decoded object matched.
    fn unmatched(&self) -> Vec<String> {
        self.selectors
            .iter()
            .zip(&self.matched)
            .filter(|(_, matched)| !**matched)
            .map(|(selector, _)| selector.clone())
            .collect()
    }
}

/// One filtered class's retention state: the run-wide
/// caps applied to this class alone.
struct ClassSampleState {
    decoded: u64,
    retained: usize,
    omitted: u64,
    bytes: usize,
    open: bool,
}

/// One class's serialized fields plus its skipped fields
/// with reasons.
type ClassFields = (Rc<Vec<FieldLayout>>, Rc<Vec<(String, String)>>);

/// Builds per-class serialized layouts over a `TypeIndex`.
/// Field lists are cached per definition (failures too, so
/// a refused class refuses identically everywhere).
struct LayoutBuilder<'a> {
    class_cache: RefCell<HashMap<(usize, usize), XResult<ClassFields>>>,
    depth: Cell<i32>,
    index: &'a TypeIndex,
    /// The Unity version of the files this builder lays
    /// out, when known: native-written sizes can differ
    /// across Unity generations (see `opaque_layout`), so
    /// a builder is pinned to one version's layouts.
    unity_version: Option<(u32, u32)>,
    /// Caller-selected per-class layout variants (the
    /// rung's `layout_variants` argument, resolved against
    /// the registry). Empty unless the caller selected
    /// some; selection is explicit and never inferred, so
    /// an unselected run lays out exactly as before.
    variants: Vec<SelectedVariant>,
}

impl<'a> LayoutBuilder<'a> {
    fn new(index: &'a TypeIndex, unity_version: Option<(u32, u32)>) -> LayoutBuilder<'a> {
        LayoutBuilder {
            class_cache: RefCell::new(HashMap::new()),
            depth: Cell::new(0),
            index,
            unity_version,
            variants: Vec::new(),
        }
    }

    /// Install the caller-selected layout variants (see
    /// the `variants` field). Replaces any prior selection.
    fn set_layout_variants(&mut self, variants: Vec<SelectedVariant>) {
        self.variants = variants;
    }

    /// The selected variant for one class, when the caller
    /// selected one for it.
    fn layout_variant_for(&self, namespace: &str, name: &str) -> Option<LayoutVariant> {
        self.variants
            .iter()
            .find(|selected| selected.namespace == namespace && selected.class == name)
            .map(|selected| selected.variant)
    }

    /// The (namespace, name) a class node expands, when
    /// the node carries a class reference.
    fn class_key(&self, node: &Node) -> Option<(String, String)> {
        let class_ref = node.class_ref.as_ref()?;
        let type_def = &self.index.assemblies[class_ref.assembly].type_defs[class_ref.typedef];
        Some((type_def.namespace.clone(), type_def.name.clone()))
    }

    fn assembly(&self, asm_index: usize) -> &'a AssemblySchema {
        &self.index.assemblies[asm_index]
    }

    fn has_attr(&self, asm_index: usize, table: usize, row: usize, full_name: &str) -> bool {
        self.assembly(asm_index)
            .attributes
            .get(&(table, row))
            .is_some_and(|names| names.iter().any(|name| name == full_name))
    }

    /// The recorded basis on which one type expands
    /// inline: it carries [Serializable], it is a
    /// framework type (never expanded), or it expands
    /// under the corpus rule below. The status is a
    /// recorded fact per type in the class record, so a
    /// wrong inline is attributable to its basis by name.
    fn serializable_status(&self, asm_index: usize, td_index: usize) -> &'static str {
        if self.has_attr(
            asm_index,
            TABLE_TYPE_DEF,
            td_index + 1,
            "System.SerializableAttribute",
        ) {
            return "serializable-attribute";
        }
        let name = &self.assembly(asm_index).name;
        if FRAMEWORK_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
        {
            return "framework-assembly";
        }
        "corpus-rule"
    }

    /// Corpus rule: [Serializable] is nearly absent even on
    /// types Unity plainly serializes. What Unity does not
    /// serialize is framework runtime types, so everything
    /// outside framework assemblies expands.
    fn is_serializable_type(&self, asm_index: usize, td_index: usize) -> bool {
        self.serializable_status(asm_index, td_index) != "framework-assembly"
    }

    /// Whether one field is serialized, and if not, the
    /// recorded reason. Check order mirrors the prototype.
    fn field_serialized(
        &self,
        asm_index: usize,
        field_row: usize,
        flags: u16,
        in_struct: bool,
    ) -> Result<(), &'static str> {
        if flags & FIELD_STATIC != 0 {
            return Err("static field");
        }
        if flags & FIELD_LITERAL != 0 {
            return Err("literal field");
        }
        if flags & FIELD_NOT_SERIALIZED != 0 {
            return Err("NotSerialized field flag");
        }
        if self.has_attr(
            asm_index,
            TABLE_FIELD,
            field_row,
            "System.NonSerializedAttribute",
        ) {
            return Err("[NonSerialized]");
        }
        if in_struct && self.assembly(asm_index).name.starts_with("UnityEngine.") {
            // Corpus rule, engine assemblies only: fields of
            // a native-backed value type are written
            // regardless of access or [SerializeField]
            // (LayerMask.m_Mask is private, unmarked,
            // serialized). Managed structs in package/user
            // assemblies follow the ordinary rule.
            return Ok(());
        }
        if self.has_attr(
            asm_index,
            TABLE_FIELD,
            field_row,
            "UnityEngine.SerializeReference",
        ) {
            // Corpus rule: [SerializeReference] alone implies
            // the field is serialized, even private without
            // [SerializeField].
            return Ok(());
        }
        if flags & FIELD_ACCESS_MASK != FIELD_PUBLIC
            && !self.has_attr(
                asm_index,
                TABLE_FIELD,
                field_row,
                "UnityEngine.SerializeField",
            )
        {
            return Err("non-public without [SerializeField]");
        }
        Ok(())
    }

    /// The inheritance chain of one definition, root first,
    /// each level carrying the generic substitution it was
    /// reached with. Header types are included; the caller
    /// skips them.
    fn chain_with_subst(
        &self,
        asm_index: usize,
        td_index: usize,
        subst: Option<&Subst>,
    ) -> XResult<Vec<(usize, usize, Option<Subst>)>> {
        let mut levels: Vec<(usize, usize, Option<Subst>)> = Vec::new();
        let mut seen: HashSet<(usize, usize)> = HashSet::new();
        let (mut cur_asm, mut cur_td, mut cur_subst) = (asm_index, td_index, subst.cloned());
        loop {
            if !seen.insert((cur_asm, cur_td)) {
                break;
            }
            levels.push((cur_asm, cur_td, cur_subst.clone()));
            let Some(base) = self.index.extends_of(cur_asm, cur_td) else {
                break;
            };
            match base {
                Resolved::Def(base_asm, base_td) => {
                    cur_asm = base_asm;
                    cur_td = base_td;
                    cur_subst = None;
                }
                Resolved::Ref { .. } => break,
                Resolved::TypeSpec(spec_asm, spec_row) => {
                    let blob = self
                        .assembly(spec_asm)
                        .type_specs
                        .get(spec_row - 1)
                        .cloned()
                        .unwrap_or_default();
                    let (gsig, _) = parse_type(&blob, 0, spec_asm).map_err(|error| {
                        refusal("base typespec undecodable", error.message.clone())
                    })?;
                    let SigKind::GenericInst { args, base } = &gsig.kind else {
                        break;
                    };
                    let (base_asm_tok, base_token) = match &base.kind {
                        SigKind::Class(token) | SigKind::ValueType(token) => {
                            (base.assembly, *token)
                        }
                        _ => break,
                    };
                    let Some(Resolved::Def(next_asm, next_td)) =
                        self.index.resolve_token(base_asm_tok, base_token)
                    else {
                        return Err(refusal("generic base unresolved", ""));
                    };
                    let outer: Subst = cur_subst.clone().unwrap_or_default();
                    let mut new_subst: Subst = BTreeMap::new();
                    for (i, arg) in args.iter().enumerate() {
                        new_subst.insert(
                            (false, u32::try_from(i).unwrap_or(u32::MAX)),
                            substitute(arg, &outer),
                        );
                    }
                    cur_asm = next_asm;
                    cur_td = next_td;
                    cur_subst = Some(new_subst);
                }
            }
        }
        levels.reverse();
        Ok(levels)
    }

    fn native_node(&self, spec: &NativeSpec, field_name: &str) -> XResult<Node> {
        match spec {
            NativeSpec::Array(elem) => {
                let elem_node = self.native_node(elem, field_name)?;
                let mut node = Node::new("Array".to_string(), NodeKind::Array, -1, 4);
                node.elem = Some(Rc::new(elem_node));
                Ok(node)
            }
            NativeSpec::Prim(prim) => {
                let (type_name, size, align) = prim_info(prim)
                    .ok_or_else(|| refusal("native layout spec unhandled", *prim))?;
                Ok(Node::prim(type_name, prim, size, align))
            }
            NativeSpec::Raw(size) => Ok(Node::new("raw".to_string(), NodeKind::Raw, *size, 4)),
            NativeSpec::Str => Ok(Node::new("string".to_string(), NodeKind::String, -1, 4)),
            NativeSpec::Type(namespace, name) => {
                let display = type_display(namespace, name);
                let Some(&(hit_asm, hit_td)) = self
                    .index
                    .global_types
                    .get(&((*namespace).to_string(), (*name).to_string()))
                else {
                    return Err(refusal("native layout type unresolved", display));
                };
                self.node_for_class(hit_asm, hit_td, field_name, None, None)?
                    .ok_or_else(|| refusal("native layout type not serialized", display))
            }
        }
    }

    fn native_fields(
        &self,
        asm_index: usize,
        td_index: usize,
    ) -> XResult<Option<Vec<FieldLayout>>> {
        let type_def = &self.assembly(asm_index).type_defs[td_index];
        let Some(spec) = native_layout(&type_def.namespace, &type_def.name) else {
            return Ok(None);
        };
        let mut fields = Vec::new();
        for (field_name, field_spec) in spec {
            fields.push(FieldLayout {
                name: (*field_name).to_string(),
                node: Rc::new(self.native_node(field_spec, field_name)?),
            });
        }
        Ok(Some(fields))
    }

    /// The serialized fields of one class definition (with
    /// the generic substitution it was reached with), plus
    /// the skipped fields and their reasons.
    fn class_fields(
        &self,
        asm_index: usize,
        td_index: usize,
        subst: Option<&Subst>,
    ) -> XResult<ClassFields> {
        let cacheable = subst.is_none();
        if cacheable && let Some(cached) = self.class_cache.borrow().get(&(asm_index, td_index)) {
            return cached.clone();
        }
        self.depth.set(self.depth.get() + 1);
        if self.depth.get() > TYPE_DEPTH_MAX {
            self.depth.set(self.depth.get() - 1);
            return Err(refusal("type recursion over depth bound", ""));
        }
        let result = self.class_fields_inner(asm_index, td_index, subst);
        self.depth.set(self.depth.get() - 1);
        if cacheable {
            self.class_cache
                .borrow_mut()
                .insert((asm_index, td_index), result.clone());
        }
        result
    }

    fn class_fields_inner(
        &self,
        asm_index: usize,
        td_index: usize,
        subst: Option<&Subst>,
    ) -> XResult<ClassFields> {
        if let Some(native) = self.native_fields(asm_index, td_index)? {
            return Ok((Rc::new(native), Rc::new(Vec::new())));
        }
        let mut fields: Vec<FieldLayout> = Vec::new();
        let mut skipped: Vec<(String, String)> = Vec::new();
        let mut leaf_stat: Option<(usize, usize, bool)> = None;
        for (level_asm, level_td, level_subst) in
            self.chain_with_subst(asm_index, td_index, subst)?
        {
            let level_def = &self.assembly(level_asm).type_defs[level_td];
            if level_def.namespace == "UnityEngine"
                && HEADER_TYPES.contains(&level_def.name.as_str())
            {
                continue;
            }
            let in_struct = self.index.is_struct(level_asm, level_td);
            let level_start = fields.len();
            let mut level_own = 0usize;
            let mut level_ptr = false;
            for field_row in level_def.field_begin..level_def.field_end {
                let field = &self.assembly(level_asm).fields[field_row - 1];
                if field.flags & FIELD_STATIC != 0 {
                    continue;
                }
                level_own += 1;
                if field.name == "m_Ptr" {
                    level_ptr = true;
                }
            }
            for field_row in level_def.field_begin..level_def.field_end {
                let field = &self.assembly(level_asm).fields[field_row - 1];
                let mut sig =
                    parse_field_signature(&field.signature, level_asm).map_err(|error| {
                        refusal(
                            "field signature undecodable",
                            format!("{}: {}", field.name, error.message),
                        )
                    })?;
                if let Some(level_subst) = &level_subst {
                    sig = substitute(&sig, level_subst);
                }
                if let Err(reason) =
                    self.field_serialized(level_asm, field_row, field.flags, in_struct)
                {
                    skipped.push((field.name.clone(), reason.to_string()));
                    continue;
                }
                if self.has_attr(
                    level_asm,
                    TABLE_FIELD,
                    field_row,
                    "UnityEngine.SerializeReference",
                ) {
                    // [SerializeReference]: the field stream
                    // carries only i64 reference ids; the
                    // objects live in a block at the end of
                    // the root object. The static type may be
                    // an interface, so the node is built from
                    // the signature shape alone; the concrete
                    // class comes from the block entry.
                    match self.ref_node(&sig, &field.name) {
                        Ok(node) => {
                            fields.push(FieldLayout {
                                name: field.name.clone(),
                                node: Rc::new(node),
                            });
                            continue;
                        }
                        Err(error) => {
                            // Corpus rule (Aura2 EnemyConfig
                            // <Level>k__BackingField and
                            // SideQuestConfiguration
                            // <Relationship>k__BackingField,
                            // both int32): [SerializeReference]
                            // on a primitive-typed field is
                            // inert — Unity serializes the
                            // field inline as an ordinary
                            // field, proven by the hand-layout
                            // parse reading Level inline for
                            // all 45 EnemyConfigs. Only this
                            // shape falls through to ordinary
                            // node construction; any other
                            // non-reference shape still refuses
                            // by name, and exact consumption
                            // still governs the inline decode.
                            // A string is likewise never a
                            // managed reference: it is a
                            // sealed value in the stream
                            // (length-prefixed), so the
                            // attribute is inert on it too
                            // (game #15's PictureContent
                            // carries [SerializeReference]
                            // on its string field
                            // m_showFlagName, whose payloads
                            // carry the string inline).
                            let inert = matches!(
                                &sig.kind,
                                SigKind::Prim(name)
                                    if prim_info(name).is_some() || *name == "string"
                            );
                            if !inert {
                                return Err(error);
                            }
                        }
                    }
                }
                let Some(node) = self.node_for_type(level_asm, &sig, &field.name)? else {
                    skipped.push((
                        field.name.clone(),
                        "field type not serialized by Unity".to_string(),
                    ));
                    continue;
                };
                let inline_class_shape = match node.kind {
                    NodeKind::Class => true,
                    NodeKind::Array => node
                        .elem
                        .as_ref()
                        .is_some_and(|elem| elem.kind == NodeKind::Class),
                    _ => false,
                };
                if inline_class_shape && self.sig_declares_abstract_class(&sig) {
                    // Corpus rule (Aura2 EnemyConfig
                    // <Conditions>k__BackingField, an
                    // abstract BaseBattleConditionData[]):
                    // Unity writes no bytes for a field
                    // whose declared type is an abstract
                    // class, so the field is absent from
                    // the stream; all 45 EnemyConfig
                    // payloads consume exactly with the
                    // field skipped and refuse with it
                    // present. The skip is recorded by
                    // name, never silent.
                    skipped.push((
                        field.name.clone(),
                        "abstract class type not serialized by Unity".to_string(),
                    ));
                    continue;
                }
                if !in_struct
                    && node.kind == NodeKind::Prim
                    && matches!(node.prim, Some("u1" | "i1"))
                {
                    // Corpus rule (TMP_FontAsset.italicStyle /
                    // tabSize, two fonts agreeing): a byte
                    // field of a reference type occupies a
                    // 4-byte slot, like a bool class field.
                    // Inside value types bytes pack.
                    node.size.set(4);
                    node.align.set(4);
                }
                if !in_struct
                    && node.kind == NodeKind::Enum
                    && matches!(node.underlying, Some("u1" | "i1" | "u2" | "i2"))
                {
                    // Corpus rule (GoblinMaster PlayMaker
                    // FsmTransition.CustomLinkStyle /
                    // CustomLinkConstraint / CustomLinkTarget,
                    // all `: byte` in the shipped
                    // PlayMaker.dll): an enum field of a
                    // reference type occupies the 4-byte int
                    // slot in the stream, whatever its managed
                    // underlying width. The underlying-width
                    // reading desynchronised every
                    // transition-carrying PlayMakerFSM (140 of
                    // 176) into a downstream bool refusal;
                    // with the widening all 176 consume
                    // exactly. Inside value types an enum
                    // keeps its underlying width, like a
                    // byte. 8-byte-underlying enums are
                    // untouched (no corpus instance).
                    node.size.set(4);
                    node.align.set(4);
                }
                fields.push(FieldLayout {
                    name: field.name.clone(),
                    node: Rc::new(node),
                });
            }
            if level_asm == asm_index && level_td == td_index {
                leaf_stat = Some((level_own, fields.len() - level_start, level_ptr));
            }
        }
        if let Some((own, serialized, has_ptr)) = leaf_stat
            && own > 0
            && serialized == 0
            && has_ptr
        {
            // Native-backed type: the managed declaration
            // carries only the m_Ptr handle and
            // NotSerialized mirrors; the stream layout is
            // the engine's own and has not been
            // reconstructed. Refuse by name, do not guess.
            let leaf = &self.assembly(asm_index).type_defs[td_index];
            return Err(refusal(
                "native-serialized type without managed layout",
                type_display(&leaf.namespace, &leaf.name),
            ));
        }
        Ok((Rc::new(fields), Rc::new(skipped)))
    }

    /// Whether a field signature's declared type is an
    /// abstract class: directly, as an array element, or
    /// as a List element. Unity writes no bytes for such a
    /// field (it cannot instantiate the declared type);
    /// [SerializeReference] fields never reach this check
    /// (they carry reference ids and are handled first),
    /// and UnityEngine.Object-derived types decode as
    /// PPtrs, not inline class nodes, so they are not
    /// affected either.
    fn sig_declares_abstract_class(&self, sig: &SigType) -> bool {
        match &sig.kind {
            SigKind::Class(token) | SigKind::ValueType(token) => {
                match self.index.resolve_token(sig.assembly, *token) {
                    Some(Resolved::Def(def_asm, def_td)) => {
                        self.assembly(def_asm).type_defs[def_td].flags & TYPE_ABSTRACT != 0
                    }
                    _ => false,
                }
            }
            SigKind::GenericInst { args, base } => {
                let token = match &base.kind {
                    SigKind::Class(token) | SigKind::ValueType(token) => *token,
                    _ => return false,
                };
                match self.index.resolve_token(base.assembly, token) {
                    Some(Resolved::Def(def_asm, def_td)) => {
                        let def = &self.assembly(def_asm).type_defs[def_td];
                        if type_display(&def.namespace, &def.name)
                            == "System.Collections.Generic.List`1"
                        {
                            args.first()
                                .is_some_and(|arg| self.sig_declares_abstract_class(arg))
                        } else {
                            def.flags & TYPE_ABSTRACT != 0
                        }
                    }
                    Some(Resolved::Ref {
                        name, namespace, ..
                    }) => {
                        name == "List`1"
                            && namespace == "System.Collections.Generic"
                            && args
                                .first()
                                .is_some_and(|arg| self.sig_declares_abstract_class(arg))
                    }
                    _ => false,
                }
            }
            SigKind::SzArray(elem) => self.sig_declares_abstract_class(elem),
            _ => false,
        }
    }

    fn node_for_type(
        &self,
        asm_index: usize,
        sig: &SigType,
        field_name: &str,
    ) -> XResult<Option<Node>> {
        match &sig.kind {
            SigKind::Array { .. } | SigKind::ByRef(_) | SigKind::Ptr(_) => Ok(None),
            SigKind::Class(token) | SigKind::ValueType(token) => {
                match self.index.resolve_token(sig.assembly, *token) {
                    None => Err(refusal("unresolved type token", field_name)),
                    Some(Resolved::Def(def_asm, def_td)) => {
                        self.node_for_class(def_asm, def_td, field_name, None, None)
                    }
                    Some(Resolved::Ref {
                        name, namespace, ..
                    }) => Err(refusal(
                        "unresolved type reference",
                        format!("{} ({field_name})", type_display(&namespace, &name)),
                    )),
                    Some(Resolved::TypeSpec(..)) => Err(refusal("typespec type token", field_name)),
                }
            }
            SigKind::GenericInst { .. } => self.node_for_genericinst(asm_index, sig, field_name),
            SigKind::MVar(_) | SigKind::Var(_) => {
                Err(refusal("unsubstituted generic parameter", field_name))
            }
            SigKind::Prim(name) => match *name {
                "object" | "void" | "i" | "u" => Ok(None),
                "string" => Ok(Some(Node::new(
                    "string".to_string(),
                    NodeKind::String,
                    -1,
                    4,
                ))),
                _ => {
                    let (type_name, size, align) = prim_info(name)
                        .ok_or_else(|| refusal("signature kind unhandled", *name))?;
                    Ok(Some(Node::prim(type_name, name, size, align)))
                }
            },
            SigKind::SzArray(elem) => {
                let Some(elem_node) = self.node_for_type(asm_index, elem, field_name)? else {
                    return Ok(None);
                };
                let mut node = Node::new("Array".to_string(), NodeKind::Array, -1, 4);
                node.elem = Some(Rc::new(elem_node));
                Ok(Some(node))
            }
        }
    }

    fn node_for_genericinst(
        &self,
        asm_index: usize,
        sig: &SigType,
        field_name: &str,
    ) -> XResult<Option<Node>> {
        let SigKind::GenericInst { args, base } = &sig.kind else {
            return Err(refusal("signature kind unhandled", field_name));
        };
        let token = match &base.kind {
            SigKind::Class(token) | SigKind::ValueType(token) => *token,
            _ => return Err(refusal("genericinst over non-class base", field_name)),
        };
        match self.index.resolve_token(base.assembly, token) {
            None => Err(refusal("unresolved generic base", field_name)),
            Some(Resolved::Ref {
                name, namespace, ..
            }) => {
                if name == "List`1" && namespace == "System.Collections.Generic" {
                    self.list_node(asm_index, args, field_name)
                } else if matches!(name.as_str(), "Dictionary`2" | "HashSet`1")
                    && namespace == "System.Collections.Generic"
                {
                    Ok(None)
                } else {
                    Err(refusal(
                        "unresolved generic type reference",
                        format!("{} ({field_name})", type_display(&namespace, &name)),
                    ))
                }
            }
            Some(Resolved::TypeSpec(..)) => Err(refusal("generic base is a typespec", field_name)),
            Some(Resolved::Def(def_asm, def_td)) => {
                let def = &self.assembly(def_asm).type_defs[def_td];
                let full = type_display(&def.namespace, &def.name);
                if full == "System.Collections.Generic.List`1" {
                    return self.list_node(asm_index, args, field_name);
                }
                if matches!(
                    full.as_str(),
                    "System.Collections.Generic.Dictionary`2"
                        | "System.Collections.Generic.HashSet`1"
                ) {
                    return Ok(None);
                }
                let mut subst: Subst = BTreeMap::new();
                for (i, arg) in args.iter().enumerate() {
                    subst.insert((false, u32::try_from(i).unwrap_or(u32::MAX)), arg.clone());
                }
                let display = def.name.split('`').next().unwrap_or(&def.name).to_string();
                self.node_for_class(def_asm, def_td, field_name, Some(&subst), Some(display))
            }
        }
    }

    fn list_node(
        &self,
        asm_index: usize,
        args: &[SigType],
        field_name: &str,
    ) -> XResult<Option<Node>> {
        if args.len() != 1 {
            return Err(refusal("List arity", field_name));
        }
        let Some(elem_node) = self.node_for_type(asm_index, &args[0], field_name)? else {
            return Ok(None);
        };
        let mut node = Node::new("vector".to_string(), NodeKind::Array, -1, 4);
        node.elem = Some(Rc::new(elem_node));
        Ok(Some(node))
    }

    /// The node for a [SerializeReference] field, built from
    /// the signature shape alone: an array/list shape carries
    /// a list of ids, a class shape a single id.
    fn ref_node(&self, sig: &SigType, field_name: &str) -> XResult<Node> {
        let refarray = || Node::new("managedref[]".to_string(), NodeKind::RefArray, -1, 4);
        let single = || Node::new("managedref".to_string(), NodeKind::Ref, -1, 4);
        match &sig.kind {
            SigKind::SzArray(_) => Ok(refarray()),
            SigKind::Class(_) | SigKind::ValueType(_) => Ok(single()),
            SigKind::GenericInst { base, .. } => {
                let token = match &base.kind {
                    SigKind::Class(token) | SigKind::ValueType(token) => *token,
                    _ => return Ok(single()),
                };
                match self.index.resolve_token(base.assembly, token) {
                    Some(Resolved::Def(def_asm, def_td)) => {
                        let def = &self.assembly(def_asm).type_defs[def_td];
                        if type_display(&def.namespace, &def.name)
                            == "System.Collections.Generic.List`1"
                        {
                            return Ok(refarray());
                        }
                        Ok(single())
                    }
                    Some(Resolved::Ref {
                        name, namespace, ..
                    }) => {
                        if name == "List`1" && namespace == "System.Collections.Generic" {
                            return Ok(refarray());
                        }
                        Ok(single())
                    }
                    _ => Ok(single()),
                }
            }
            _ => Err(refusal(
                "[SerializeReference] on non-reference type",
                field_name,
            )),
        }
    }

    fn node_for_class(
        &self,
        asm_index: usize,
        td_index: usize,
        _field_name: &str,
        subst: Option<&Subst>,
        display: Option<String>,
    ) -> XResult<Option<Node>> {
        let type_def = &self.assembly(asm_index).type_defs[td_index];
        if self.index.is_enum(asm_index, td_index) {
            let underlying = self.enum_underlying(asm_index, td_index)?;
            let (_type_name, size, align) = prim_info(underlying)
                .ok_or_else(|| refusal("signature kind unhandled", underlying))?;
            let mut node = Node::new(
                type_display(&type_def.namespace, &type_def.name),
                NodeKind::Enum,
                size,
                align,
            );
            node.underlying = Some(underlying);
            return Ok(Some(node));
        }
        if self.index.is_object_derived(asm_index, td_index) {
            return Ok(Some(Node::new(
                format!("PPtr<{}>", type_def.name),
                NodeKind::PPtr,
                12,
                4,
            )));
        }
        if self.index.is_delegate(asm_index, td_index) {
            return Ok(None);
        }
        if type_def.flags & TYPE_INTERFACE != 0 {
            return Ok(None);
        }
        if !self.is_serializable_type(asm_index, td_index) {
            return Ok(None);
        }
        if subst.is_none() {
            if let Some(size) =
                opaque_layout(&type_def.namespace, &type_def.name, self.unity_version)
            {
                return Ok(Some(Node::new(
                    display.unwrap_or_else(|| type_def.name.clone()),
                    NodeKind::Opaque,
                    size,
                    4,
                )));
            }
            if let Some(node) = self.explicit_node(asm_index, td_index, display.clone())? {
                return Ok(Some(node));
            }
        }
        let mut node = Node::new(
            display.unwrap_or_else(|| type_def.name.clone()),
            NodeKind::Class,
            -1,
            4,
        );
        node.value_type = self.index.is_struct(asm_index, td_index);
        node.class_ref = Some(ClassRef {
            assembly: asm_index,
            subst: subst.cloned(),
            typedef: td_index,
        });
        Ok(Some(node))
    }

    /// A node for an explicit-layout struct (FieldLayout
    /// table): union members share storage, so the serialized
    /// form is the storage bytes read once. The emitted
    /// members are the finest-grained tiling of the storage
    /// (Color32 -> r, g, b, a, not the overlapping rgba word).
    fn explicit_node(
        &self,
        asm_index: usize,
        td_index: usize,
        display: Option<String>,
    ) -> XResult<Option<Node>> {
        let assembly = self.assembly(asm_index);
        let type_def = &assembly.type_defs[td_index];
        if type_def.flags & TYPE_LAYOUT_MASK != TYPE_EXPLICIT_LAYOUT {
            return Ok(None);
        }
        let mut raw: Vec<(u32, String, Node)> = Vec::new();
        for field_row in type_def.field_begin..type_def.field_end {
            let Some(&offset) = assembly.field_layouts.get(&field_row) else {
                continue;
            };
            let field = &assembly.fields[field_row - 1];
            if field.flags & (FIELD_STATIC | FIELD_LITERAL | FIELD_NOT_SERIALIZED) != 0 {
                continue;
            }
            let sig = parse_field_signature(&field.signature, asm_index).map_err(|error| {
                refusal(
                    "field signature undecodable",
                    format!("{}: {}", field.name, error.message),
                )
            })?;
            let Some(node) = self.node_for_type(asm_index, &sig, &field.name)? else {
                continue;
            };
            if node.size.get() < 0 {
                return Err(refusal(
                    "explicit layout member has variable size",
                    field.name.clone(),
                ));
            }
            raw.push((offset, field.name.clone(), node));
        }
        if raw.is_empty() {
            return Ok(None);
        }
        raw.sort_by_key(|(offset, _name, node)| (*offset, node.size.get()));
        let mut covered: Vec<(i64, i64)> = Vec::new();
        let mut members: Vec<(u32, FieldLayout)> = Vec::new();
        for (offset, name, node) in raw {
            let start = i64::from(offset);
            let end = start + node.size.get();
            if covered.iter().any(|(s, e)| start < *e && *s < end) {
                continue;
            }
            covered.push((start, end));
            members.push((
                offset,
                FieldLayout {
                    name,
                    node: Rc::new(node),
                },
            ));
        }
        let size = assembly
            .class_layouts
            .get(&(td_index + 1))
            .map(|size| i64::from(*size))
            .unwrap_or_else(|| covered.iter().map(|(_s, e)| *e).max().unwrap_or(0));
        let align = members
            .iter()
            .map(|(_off, field)| field.node.align.get())
            .max()
            .unwrap_or(1);
        let mut node = Node::new(
            display.unwrap_or_else(|| type_def.name.clone()),
            NodeKind::Explicit,
            size,
            align,
        );
        node.members = members;
        Ok(Some(node))
    }

    /// Resolve (and memoize on the node) a class node's
    /// fields, fixed size, and alignment.
    fn class_node_fields(&self, node: &Node) -> XResult<Rc<Vec<FieldLayout>>> {
        let Some(class_ref) = &node.class_ref else {
            return Ok(node
                .resolved
                .borrow()
                .clone()
                .unwrap_or_else(|| Rc::new(Vec::new())));
        };
        if let Some(fields) = node.resolved.borrow().clone() {
            return Ok(fields);
        }
        let (fields, _skipped) = self.class_fields(
            class_ref.assembly,
            class_ref.typedef,
            class_ref.subst.as_ref(),
        )?;
        let mut size = fixed_size(&fields);
        if node.value_type && size >= 0 {
            // A value type's serialized size is its packed
            // field size rounded up to a multiple of 4
            // (module doc): the packed size is the floor,
            // never the size.
            size = align_up(size, 4);
        }
        node.size.set(size);
        node.align.set(
            fields
                .iter()
                .map(|field| field.node.align.get())
                .max()
                .unwrap_or(1),
        );
        *node.resolved.borrow_mut() = Some(fields.clone());
        Ok(fields)
    }

    fn enum_underlying(&self, asm_index: usize, td_index: usize) -> XResult<&'static str> {
        let assembly = self.assembly(asm_index);
        let type_def = &assembly.type_defs[td_index];
        for field_row in type_def.field_begin..type_def.field_end {
            let field = &assembly.fields[field_row - 1];
            if field.name == "value__" {
                let sig = parse_field_signature(&field.signature, asm_index).map_err(|error| {
                    refusal(
                        "field signature undecodable",
                        format!("{}: {}", field.name, error.message),
                    )
                })?;
                if let SigKind::Prim(name) = sig.kind
                    && prim_info(name).is_some()
                {
                    return Ok(name);
                }
                return Ok("i4");
            }
        }
        Ok("i4")
    }
}

/// A payload cursor. Every read is bounds-checked; an
/// overrun is the named refusal `unexpected end of payload`.
struct Cursor<'a> {
    bytes: &'a [u8],
    little: bool,
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn need(&self, count: usize) -> XResult<()> {
        if self.pos + count > self.bytes.len() {
            return Err(refusal(
                "unexpected end of payload",
                format!("at {} need {count} of {}", self.pos, self.bytes.len()),
            ));
        }
        Ok(())
    }

    fn align(&mut self, align: i64) {
        self.pos = usize::try_from(align_up(i64::try_from(self.pos).unwrap_or(i64::MAX), align))
            .unwrap_or(self.pos);
    }

    fn read_bytes(&mut self, count: usize) -> XResult<&'a [u8]> {
        self.need(count)?;
        let out = &self.bytes[self.pos..self.pos + count];
        self.pos += count;
        Ok(out)
    }

    fn read_raw<const N: usize>(&mut self) -> XResult<[u8; N]> {
        let raw = self.read_bytes(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(raw);
        Ok(out)
    }

    fn read_i8(&mut self) -> XResult<i8> {
        Ok(i8::from_le_bytes(self.read_raw::<1>()?))
    }

    fn read_u8(&mut self) -> XResult<u8> {
        Ok(self.read_raw::<1>()?[0])
    }

    fn read_i16(&mut self) -> XResult<i16> {
        let raw = self.read_raw::<2>()?;
        Ok(if self.little {
            i16::from_le_bytes(raw)
        } else {
            i16::from_be_bytes(raw)
        })
    }

    fn read_u16(&mut self) -> XResult<u16> {
        let raw = self.read_raw::<2>()?;
        Ok(if self.little {
            u16::from_le_bytes(raw)
        } else {
            u16::from_be_bytes(raw)
        })
    }

    fn read_i32(&mut self) -> XResult<i32> {
        let raw = self.read_raw::<4>()?;
        Ok(if self.little {
            i32::from_le_bytes(raw)
        } else {
            i32::from_be_bytes(raw)
        })
    }

    fn read_u32(&mut self) -> XResult<u32> {
        let raw = self.read_raw::<4>()?;
        Ok(if self.little {
            u32::from_le_bytes(raw)
        } else {
            u32::from_be_bytes(raw)
        })
    }

    fn read_i64(&mut self) -> XResult<i64> {
        let raw = self.read_raw::<8>()?;
        Ok(if self.little {
            i64::from_le_bytes(raw)
        } else {
            i64::from_be_bytes(raw)
        })
    }

    fn read_u64(&mut self) -> XResult<u64> {
        let raw = self.read_raw::<8>()?;
        Ok(if self.little {
            u64::from_le_bytes(raw)
        } else {
            u64::from_be_bytes(raw)
        })
    }

    /// A length-prefixed UTF-8 string, stream aligned to 4
    /// after its bytes (the shape of every serialized string
    /// in this format).
    fn read_string(&mut self) -> XResult<String> {
        self.align(4);
        let len = self.read_i32()?;
        if !(0..=STRING_BYTES_MAX).contains(&len) {
            return Err(refusal("string length out of bounds", len.to_string()));
        }
        let raw = self.read_bytes(usize::try_from(len).unwrap_or(0))?;
        let text = String::from_utf8(raw.to_vec())
            .map_err(|error| refusal("string not valid UTF-8", error.to_string()))?;
        self.align(4);
        Ok(text)
    }
}

/// Whether a class tree statically contains a
/// [SerializeReference] field: only then does the root
/// object carry a managed-reference block.
fn tree_has_refs(builder: &LayoutBuilder, node: &Node, seen: &mut HashSet<usize>) -> bool {
    if !seen.insert(node as *const Node as usize) {
        return false;
    }
    match node.kind {
        NodeKind::Ref | NodeKind::RefArray => true,
        NodeKind::Array => node
            .elem
            .as_deref()
            .is_some_and(|elem| tree_has_refs(builder, elem, seen)),
        NodeKind::Explicit => node
            .members
            .iter()
            .any(|(_off, field)| tree_has_refs(builder, &field.node, seen)),
        NodeKind::Class => match builder.class_node_fields(node) {
            Ok(fields) => fields
                .iter()
                .any(|field| tree_has_refs(builder, &field.node, seen)),
            Err(_) => false,
        },
        _ => false,
    }
}

/// One managed-reference block entry: the concrete object's
/// decoded field data under its named type.
struct RefEntry {
    assembly: String,
    data: Value,
    type_name: String,
}

/// Walks class layouts over payload bytes. See the module
/// docs for the exact-consumption law.
struct Decoder<'a> {
    builder: &'a LayoutBuilder<'a>,
    entries: BTreeMap<i64, RefEntry>,
    /// Decoded values produced for the root object
    /// currently decoding; the budget of record is
    /// `DECODE_ELEMENTS_MAX`.
    elements: Cell<u64>,
    /// The layout variant selected for the root class of
    /// the object currently decoding, when one was
    /// selected; reset by every `decode_object`.
    active_variant: Option<LayoutVariant>,
}

impl<'a> Decoder<'a> {
    fn new(builder: &'a LayoutBuilder<'a>) -> Decoder<'a> {
        Decoder {
            builder,
            entries: BTreeMap::new(),
            elements: Cell::new(0),
            active_variant: None,
        }
    }

    /// Charge one produced value against the root
    /// object's element budget, refusing by name when
    /// the budget is spent. Decode and reference
    /// resolution both charge: resolution clones a
    /// referenced entry's data into every reference
    /// site, so an unbounded resolution multiplies a
    /// bounded decode exactly as nested arrays do.
    fn charge_element(&self) -> XResult<()> {
        let elements = self.elements.get() + 1;
        if elements > DECODE_ELEMENTS_MAX {
            return Err(refusal(
                "decoded element count out of bounds",
                elements.to_string(),
            ));
        }
        self.elements.set(elements);
        Ok(())
    }

    fn decode_object(&mut self, root: &Node, data: &[u8], little: bool) -> XResult<Value> {
        self.entries.clear();
        self.elements.set(0);
        self.active_variant = self
            .builder
            .class_key(root)
            .and_then(|(namespace, name)| self.builder.layout_variant_for(&namespace, &name));
        let mut cursor = Cursor {
            bytes: data,
            little,
            pos: 0,
        };
        let value = self.decode_class_fields(root, &mut cursor, 0)?;
        if let Some(variant) = self.active_variant
            && variant.tail_zero_bytes > 0
        {
            // The variant's measured tail: zero bytes
            // after the root object's last field (before
            // any managed-reference block; the registered
            // variant's class carries no reference fields
            // in the measured corpus). The bytes are
            // consumed and verified — a stream whose tail
            // is short or nonzero does not follow the
            // variant and refuses by name.
            let tail = cursor.read_bytes(variant.tail_zero_bytes)?;
            if let Some(offset) = tail.iter().position(|byte| *byte != 0) {
                return Err(refusal(
                    "layout variant tail not zero",
                    format!(
                        "byte {offset} of the {}-byte tail is {:#04x}",
                        variant.tail_zero_bytes, tail[offset]
                    ),
                ));
            }
        }
        if tree_has_refs(self.builder, root, &mut HashSet::new()) {
            self.decode_ref_block(&mut cursor)?;
        }
        if cursor.pos != data.len() {
            return Err(refusal(
                "byte consumption mismatch",
                format!("consumed {} of {}", cursor.pos, data.len()),
            ));
        }
        self.resolve_refs(value, &HashSet::new())
    }

    /// The managed-reference block at the end of a root
    /// object (corpus-derived format): i32 marker (2), i32
    /// entry count, then per entry an i64 id, three aligned
    /// strings (class, namespace, assembly), and the object's
    /// field data decoded against the named concrete class.
    fn decode_ref_block(&mut self, cursor: &mut Cursor) -> XResult<()> {
        let marker = cursor.read_i32()?;
        if marker != 2 {
            return Err(refusal(
                "managed-reference block marker mismatch",
                marker.to_string(),
            ));
        }
        let count = cursor.read_i32()?;
        if !(0..=REF_ENTRY_COUNT_MAX).contains(&count) {
            return Err(refusal(
                "managed-reference count out of bounds",
                count.to_string(),
            ));
        }
        for _ in 0..count {
            let rid = cursor.read_i64()?;
            let class = cursor.read_string()?;
            let namespace = cursor.read_string()?;
            let assembly_name = cursor.read_string()?;
            if class.is_empty() && namespace.is_empty() && assembly_name.is_empty() {
                // An entry whose type triple is empty is the
                // stream's null entry: no data bytes follow
                // it (measured on corpus payloads; the same
                // rule the typetree reader applies to an
                // empty ReferencedManagedType class string).
                // References to its rid resolve to null.
                self.entries.insert(
                    rid,
                    RefEntry {
                        assembly: assembly_name,
                        data: Value::Null,
                        type_name: String::new(),
                    },
                );
                continue;
            }
            let node = self.ref_class_node(&assembly_name, &namespace, &class)?;
            let data = self.decode_class_fields(&node, cursor, 1)?;
            self.entries.insert(
                rid,
                RefEntry {
                    assembly: assembly_name,
                    data,
                    type_name: type_display(&namespace, &class),
                },
            );
        }
        Ok(())
    }

    fn ref_class_node(&self, assembly_name: &str, namespace: &str, class: &str) -> XResult<Node> {
        let index = self.builder.index;
        let mut found: Option<(usize, usize)> = None;
        if let Some(&asm_index) = index.by_name.get(assembly_name) {
            let assembly = &index.assemblies[asm_index];
            for (td_index, type_def) in assembly.type_defs.iter().enumerate() {
                if type_def.namespace == namespace && type_def.name == class {
                    found = Some((asm_index, td_index));
                    break;
                }
            }
        }
        if found.is_none() {
            found = index
                .global_types
                .get(&(namespace.to_string(), class.to_string()))
                .copied();
        }
        let Some((asm_index, td_index)) = found else {
            return Err(refusal(
                "managed reference type not found",
                format!("{} ({assembly_name})", type_display(namespace, class)),
            ));
        };
        let mut node = Node::new(type_display(namespace, class), NodeKind::Class, -1, 1);
        node.class_ref = Some(ClassRef {
            assembly: asm_index,
            subst: None,
            typedef: td_index,
        });
        Ok(node)
    }

    /// Substitute decoded block entries for the
    /// `{"@managedref": rid}` placeholders. Id -1 is null; a
    /// cycle keeps the placeholder (the reference graph is
    /// data, not a decode failure).
    fn resolve_refs(&self, value: Value, busy: &HashSet<i64>) -> XResult<Value> {
        self.charge_element()?;
        match value {
            Value::Object(map) => {
                if map.len() == 1 && map.contains_key("@managedref") {
                    let rid = map
                        .get("@managedref")
                        .and_then(Value::as_i64)
                        .unwrap_or(i64::MIN);
                    if rid == -1 {
                        return Ok(Value::Null);
                    }
                    let Some(entry) = self.entries.get(&rid) else {
                        return Err(refusal("managed reference without entry", rid.to_string()));
                    };
                    if entry.assembly.is_empty() && entry.data.is_null() {
                        // The stream's null entry (empty type
                        // triple, no data): the reference is
                        // null, not a typed object.
                        return Ok(Value::Null);
                    }
                    if busy.contains(&rid) {
                        return Ok(json!({"@managedref": rid}));
                    }
                    let mut next_busy = busy.clone();
                    next_busy.insert(rid);
                    let entry_value = json!({
                        "assembly": entry.assembly,
                        "data": entry.data,
                        "type": entry.type_name,
                    });
                    let resolved = self.resolve_refs(entry_value, &next_busy)?;
                    return Ok(json!({"@ref": resolved}));
                }
                let mut out = Map::new();
                for (key, item) in map {
                    out.insert(key, self.resolve_refs(item, busy)?);
                }
                Ok(Value::Object(out))
            }
            Value::Array(items) => {
                let mut out = Vec::new();
                for item in items {
                    out.push(self.resolve_refs(item, busy)?);
                }
                Ok(Value::Array(out))
            }
            other => Ok(other),
        }
    }

    fn decode_class_fields(
        &self,
        node: &Node,
        cursor: &mut Cursor,
        depth: usize,
    ) -> XResult<Value> {
        if depth > DECODE_DEPTH_MAX {
            return Err(refusal("nesting depth over bound", ""));
        }
        let fields = self.builder.class_node_fields(node)?;
        // Under the root object's selected variant, the
        // registered count-only array group of this class
        // (when this class is that group) decodes by the
        // count-only rule; every other field decodes
        // normally.
        let count_only = self
            .active_variant
            .and_then(|variant| variant.count_only)
            .filter(|group| {
                self.builder
                    .class_key(node)
                    .is_some_and(|(namespace, name)| {
                        namespace == group.namespace && name == group.class
                    })
            });
        let mut out = Map::new();
        for field in fields.iter() {
            let value = if count_only.is_some_and(|group| {
                group.fields.contains(&field.name.as_str()) && field.node.kind == NodeKind::Array
            }) {
                self.decode_count_only_array(cursor)?
            } else {
                self.decode_node(&field.node, cursor, depth, false)?
            };
            out.insert(field.name.clone(), value);
        }
        // Odin hook: a Sirenix SerializationData class
        // whose format is Binary (0) and whose byte field
        // is non-empty gets its bytes replaced by the
        // decoded Odin tree. A stream that does not parse
        // refuses the whole object by name — never a
        // partial tree beside the raw bytes.
        if self
            .builder
            .class_key(node)
            .is_some_and(|(namespace, name)| {
                namespace == "Sirenix.Serialization" && name == "SerializationData"
            })
        {
            self.decode_odin_payload(&mut out)?;
        }
        Ok(Value::Object(out))
    }

    fn decode_odin_payload(&self, out: &mut Map<String, Value>) -> XResult<()> {
        if out.get("SerializedFormat").and_then(Value::as_i64) != Some(0) {
            // JSON and Nodes formats surface through
            // SerializedBytesString / SerializationNodes,
            // which the ordinary decode already produced.
            return Ok(());
        }
        let Some(bytes_value) = out.get("SerializedBytes") else {
            return Ok(());
        };
        let Some(items) = bytes_value.as_array() else {
            return Ok(());
        };
        if items.is_empty() {
            return Ok(());
        }
        let mut bytes = Vec::with_capacity(items.len());
        for item in items {
            let Some(byte) = item.as_u64().filter(|b| *b <= 255) else {
                return Err(refusal(
                    "odin serialized bytes",
                    "SerializedBytes holds a non-byte element",
                ));
            };
            bytes.push(byte as u8);
        }
        let tree = crate::unity_odin::parse_odin_stream(&bytes)
            .map_err(|error| refusal("odin serialized bytes", error))?;
        out.insert(
            "SerializedBytes".to_string(),
            json!({"@odin": tree, "byte_len": bytes.len()}),
        );
        Ok(())
    }

    /// Decode one array field under a layout variant's
    /// count-only rule: the stream carries the array's i32
    /// element count and zero element bytes. The value
    /// names the count and nothing else — no elements are
    /// invented. The stream alignment mirrors the ordinary
    /// array arm (align before the count, align after).
    fn decode_count_only_array(&self, cursor: &mut Cursor) -> XResult<Value> {
        cursor.align(4);
        let count = cursor.read_i32()?;
        if !(0..=ARRAY_COUNT_MAX).contains(&count) {
            return Err(refusal("array count out of bounds", count.to_string()));
        }
        cursor.align(4);
        Ok(json!({"@countonly": count}))
    }

    fn decode_node(
        &self,
        node: &Node,
        cursor: &mut Cursor,
        depth: usize,
        packed: bool,
    ) -> XResult<Value> {
        self.charge_element()?;
        match node.kind {
            NodeKind::Prim => {
                self.decode_prim(node.prim.unwrap_or(""), cursor, node.size.get(), packed)
            }
            NodeKind::Enum => {
                // The node size is the stream width the
                // layout assigned: a widened (or int-native)
                // enum occupies the 4-byte int slot, read
                // with the underlying type's signedness; a
                // packed enum (value-type field) keeps its
                // underlying width.
                let underlying = node.underlying.unwrap_or("i4");
                if node.size.get() == 4 {
                    match underlying {
                        "u1" | "u2" | "u4" => self.decode_prim("u4", cursor, -1, false),
                        _ => self.decode_prim("i4", cursor, -1, false),
                    }
                } else {
                    self.decode_prim(underlying, cursor, -1, false)
                }
            }
            NodeKind::PPtr => {
                cursor.align(4);
                let file_id = cursor.read_i32()?;
                let path_id = cursor.read_i64()?;
                Ok(json!({"@pptr": [file_id, path_id]}))
            }
            NodeKind::String => Ok(Value::String(cursor.read_string()?)),
            NodeKind::Array => {
                cursor.align(4);
                let count = cursor.read_i32()?;
                if !(0..=ARRAY_COUNT_MAX).contains(&count) {
                    return Err(refusal("array count out of bounds", count.to_string()));
                }
                if depth + 1 > DECODE_DEPTH_MAX {
                    return Err(refusal("nesting depth over bound", ""));
                }
                let elem = node
                    .elem
                    .as_ref()
                    .ok_or_else(|| refusal("node kind unhandled", "array without element"))?;
                let mut out = Vec::new();
                for _ in 0..count {
                    out.push(self.decode_node(elem, cursor, depth + 1, true)?);
                }
                cursor.align(4);
                Ok(Value::Array(out))
            }
            NodeKind::Ref => {
                cursor.align(4);
                let rid = cursor.read_i64()?;
                Ok(json!({"@managedref": rid}))
            }
            NodeKind::RefArray => {
                cursor.align(4);
                let count = cursor.read_i32()?;
                if !(0..=ARRAY_COUNT_MAX).contains(&count) {
                    return Err(refusal("array count out of bounds", count.to_string()));
                }
                let mut out = Vec::new();
                for _ in 0..count {
                    cursor.align(4);
                    let rid = cursor.read_i64()?;
                    out.push(json!({"@managedref": rid}));
                }
                cursor.align(4);
                Ok(Value::Array(out))
            }
            NodeKind::Class => {
                cursor.align(node.align.get());
                let start = cursor.pos;
                let value = self.decode_class_fields(node, cursor, depth + 1)?;
                if node.value_type && node.size.get() >= 0 {
                    // The stream pads a value type out to
                    // its serialized size (module doc); the
                    // fields alone may under-consume it.
                    let end = start + usize::try_from(node.size.get()).unwrap_or(0);
                    if cursor.pos < end {
                        cursor.pos = end;
                    }
                }
                Ok(value)
            }
            NodeKind::Raw => {
                cursor.align(node.align.get());
                let size = usize::try_from(node.size.get()).unwrap_or(0);
                let raw = cursor.read_bytes(size)?;
                Ok(json!({"@raw": hex_encode(raw)}))
            }
            NodeKind::Opaque => {
                cursor.align(node.align.get());
                let size = usize::try_from(node.size.get()).unwrap_or(0);
                let raw = cursor.read_bytes(size)?;
                Ok(json!({
                    "@opaque": node.type_name,
                    "hex": hex_encode(raw),
                    "len": node.size.get(),
                }))
            }
            NodeKind::Explicit => {
                cursor.align(node.align.get());
                let start = cursor.pos;
                let mut out = Map::new();
                for (offset, field) in &node.members {
                    cursor.pos = start + usize::try_from(*offset).unwrap_or(0);
                    let value = self.decode_node(&field.node, cursor, depth + 1, false)?;
                    out.insert(field.name.clone(), value);
                }
                cursor.pos = start + usize::try_from(node.size.get()).unwrap_or(0);
                Ok(Value::Object(out))
            }
        }
    }

    fn decode_prim(
        &self,
        prim: &str,
        cursor: &mut Cursor,
        width: i64,
        packed: bool,
    ) -> XResult<Value> {
        match prim {
            "bool" => {
                if packed {
                    // Array element: 1 byte, no alignment.
                    let value = cursor.read_u8()?;
                    if value > 1 {
                        return Err(refusal("bool value out of range", value.to_string()));
                    }
                    Ok(Value::Bool(value == 1))
                } else {
                    // Class field: the 4-byte slot.
                    cursor.align(4);
                    let value = cursor.read_i32()?;
                    if value != 0 && value != 1 {
                        return Err(refusal("bool value out of range", value.to_string()));
                    }
                    Ok(Value::Bool(value == 1))
                }
            }
            "char" => {
                cursor.align(2);
                Ok(json!(cursor.read_u16()?))
            }
            "i1" => {
                if width == 4 {
                    cursor.align(4);
                    Ok(json!(cursor.read_i32()?))
                } else {
                    Ok(json!(cursor.read_i8()?))
                }
            }
            "u1" => {
                if width == 4 {
                    cursor.align(4);
                    Ok(json!(cursor.read_u32()?))
                } else {
                    Ok(json!(cursor.read_u8()?))
                }
            }
            "i2" => {
                cursor.align(2);
                Ok(json!(cursor.read_i16()?))
            }
            "u2" => {
                cursor.align(2);
                Ok(json!(cursor.read_u16()?))
            }
            "i4" => {
                cursor.align(4);
                Ok(json!(cursor.read_i32()?))
            }
            "u4" => {
                cursor.align(4);
                Ok(json!(cursor.read_u32()?))
            }
            "i8" => {
                cursor.align(4);
                Ok(json!(cursor.read_i64()?))
            }
            "u8" => {
                cursor.align(4);
                Ok(json!(cursor.read_u64()?))
            }
            "r4" => {
                cursor.align(4);
                let bits = cursor.read_u32()?;
                Ok(json!({"@r4": format!("{bits:08x}")}))
            }
            "r8" => {
                cursor.align(4);
                let bits = cursor.read_u64()?;
                Ok(json!({"@r8": format!("{bits:016x}")}))
            }
            _ => Err(refusal("prim kind unhandled", prim)),
        }
    }
}

/// Canonical JSON for value digests: keys sorted, compact
/// separators, strings escaped the way Python's
/// `json.dumps(ensure_ascii=False)` escapes them, so a
/// digest here and a digest from the independent prototype
/// name the same bytes iff the values agree.
fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        Value::Number(number) => out.push_str(&number.to_string()),
        Value::String(text) => write_canonical_string(text, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical_string(key, out);
                out.push(':');
                if let Some(item) = map.get(*key) {
                    write_canonical(item, out);
                }
            }
            out.push('}');
        }
    }
}

fn write_canonical_string(text: &str, out: &mut String) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            ch if (ch as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", ch as u32));
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
}

fn value_digest(value: &Value) -> String {
    sha256_hex(canonical_json(value).as_bytes())
}

/// Flatten a class tree into report rows (level, type,
/// name, byte size, kind), depth-capped; a layout error
/// while flattening refuses the class, as in the prototype.
struct FlattenState {
    ancestors: Vec<(usize, usize)>,
    rows_left: usize,
    /// Every skipped-field decision of every class the
    /// flatten visits, as (owning type, field, reason):
    /// the root class record carries them all, so no
    /// nested type's decision is discarded.
    skipped: Vec<(String, String, String)>,
    truncated: bool,
    /// The serializable status of every class the flatten
    /// visits, as (type, status), for the root record's
    /// inlined-type status rows.
    type_status: Vec<(String, &'static str)>,
}

fn flatten_tree(
    builder: &LayoutBuilder,
    node: &Node,
    level: usize,
    name: &str,
    out: &mut Vec<Value>,
    state: &mut FlattenState,
) -> XResult<()> {
    if state.rows_left == 0 {
        state.truncated = true;
        return Ok(());
    }
    state.rows_left -= 1;
    let mut size = node.size.get();
    if node.kind == NodeKind::Class {
        builder.class_node_fields(node)?;
        size = node.size.get();
        if let Some(class_ref) = &node.class_ref
            && class_ref.assembly < builder.index.assemblies.len()
            && class_ref.typedef < builder.index.assemblies[class_ref.assembly].type_defs.len()
        {
            // Record this type's field decisions and its
            // serializable status for the root class
            // record: a nested type's skipped fields are
            // part of the root's manifest, never discarded
            // with the nested layout. A class reference
            // outside this builder's index (a hand-built
            // node) has no decisions here to record.
            let type_def = &builder.assembly(class_ref.assembly).type_defs[class_ref.typedef];
            let owner = type_display(&type_def.namespace, &type_def.name);
            let (_fields, skipped) = builder.class_fields(
                class_ref.assembly,
                class_ref.typedef,
                class_ref.subst.as_ref(),
            )?;
            for (name, reason) in skipped.iter() {
                state
                    .skipped
                    .push((owner.clone(), name.clone(), reason.clone()));
            }
            state.type_status.push((
                owner,
                builder.serializable_status(class_ref.assembly, class_ref.typedef),
            ));
        }
    }
    out.push(json!({
        "byte_size": size,
        "kind": node.kind.as_str(),
        "level": level,
        "name": name,
        "type": node.type_name,
    }));
    if level >= TREE_FLATTEN_DEPTH_MAX {
        return Ok(());
    }
    // A class already among its own ancestors is a
    // recursive reference: its subtree is the ancestor's,
    // so the row stands alone.
    let identity = node
        .class_ref
        .as_ref()
        .map(|class_ref| (class_ref.assembly, class_ref.typedef));
    if let Some(identity) = identity
        && state.ancestors.contains(&identity)
    {
        return Ok(());
    }
    match node.kind {
        NodeKind::Array => {
            if let Some(elem) = &node.elem {
                flatten_tree(builder, elem, level + 1, "data", out, state)?;
            }
        }
        NodeKind::Class => {
            if let Some(identity) = identity {
                state.ancestors.push(identity);
            }
            let fields = builder.class_node_fields(node)?;
            for field in fields.iter() {
                flatten_tree(builder, &field.node, level + 1, &field.name, out, state)?;
                if state.truncated {
                    break;
                }
            }
            if identity.is_some() {
                state.ancestors.pop();
            }
        }
        NodeKind::Explicit => {
            for (_offset, field) in &node.members {
                flatten_tree(builder, &field.node, level + 1, &field.name, out, state)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Resolve a MonoScript identity to a definition: the
/// named assembly first, then the global index, then a
/// nested-class name (`Outer/Inner`) by its inner half.
fn find_typedef(
    index: &TypeIndex,
    assembly_name: &str,
    namespace: &str,
    class_name: &str,
) -> Option<(usize, usize)> {
    if let Some(&asm_index) = index.by_name.get(assembly_name) {
        let assembly = &index.assemblies[asm_index];
        for (td_index, type_def) in assembly.type_defs.iter().enumerate() {
            if type_def.namespace == namespace && type_def.name == class_name {
                return Some((asm_index, td_index));
            }
        }
    }
    if let Some(hit) = index
        .global_types
        .get(&(namespace.to_string(), class_name.to_string()))
    {
        return Some(*hit);
    }
    if let Some((_outer, inner)) = class_name.split_once('/')
        && let Some(hit) = index
            .global_types
            .get(&(namespace.to_string(), inner.to_string()))
    {
        return Some(*hit);
    }
    None
}

/// Per-source parse retained between the expansion's two
/// passes (script registry first, behaviours second),
/// mirroring the census's source handling.
struct ExpandParsed {
    container: &'static str,
    display: String,
    externals: Vec<String>,
    key: String,
    /// The byte source pass 2 reads payloads from: a
    /// materialised buffer for a loose file, the
    /// streaming node handle for a bundle member.
    source: SfSource,
    summary: crate::unity::SfSummary,
}

/// One script class's expansion state: its record row and,
/// when reconstructed, the root node objects decode against.
struct ClassEntry {
    info: Value,
    node: Option<Node>,
}

fn build_class_entry(
    index: &TypeIndex,
    builder: &LayoutBuilder,
    identity: &ScriptIdentity,
) -> ClassEntry {
    let mut info = Map::new();
    info.insert("assembly".to_string(), json!(identity.assembly));
    info.insert("class".to_string(), json!(identity.class));
    info.insert("namespace".to_string(), json!(identity.namespace));
    let Some((asm_index, td_index)) = find_typedef(
        index,
        &identity.assembly,
        &identity.namespace,
        &identity.class,
    ) else {
        info.insert("status".to_string(), json!("refused"));
        info.insert(
            "construct".to_string(),
            json!("class not found in Managed metadata"),
        );
        return ClassEntry {
            info: Value::Object(info),
            node: None,
        };
    };
    let type_def = &index.assemblies[asm_index].type_defs[td_index];
    let display = type_display(&type_def.namespace, &type_def.name);
    let mut root = Node::new(display.clone(), NodeKind::Class, -1, 1);
    root.class_ref = Some(ClassRef {
        assembly: asm_index,
        subst: None,
        typedef: td_index,
    });
    match builder.class_fields(asm_index, td_index, None) {
        Ok((fields, skipped)) => {
            root.size.set(fixed_size(&fields));
            root.align.set(
                fields
                    .iter()
                    .map(|field| field.node.align.get())
                    .max()
                    .unwrap_or(1),
            );
            *root.resolved.borrow_mut() = Some(fields.clone());
            let mut tree: Vec<Value> = Vec::new();
            let mut flatten_state = FlattenState {
                ancestors: Vec::new(),
                rows_left: TREE_ROWS_MAX,
                skipped: Vec::new(),
                truncated: false,
                type_status: Vec::new(),
            };
            let flatten_result =
                flatten_tree(builder, &root, 0, &display, &mut tree, &mut flatten_state);
            if flatten_state.truncated {
                info.insert("tree_truncated".to_string(), json!(true));
            }
            if let Err(error) = flatten_result {
                info.insert("status".to_string(), json!("refused"));
                info.insert("construct".to_string(), json!(error.construct));
                info.insert(
                    "detail".to_string(),
                    json!(truncate_chars(&error.render(), 120)),
                );
                return ClassEntry {
                    info: Value::Object(info),
                    node: None,
                };
            }
            info.insert("status".to_string(), json!("reconstructed"));
            if let Some(variant) = builder.layout_variant_for(&type_def.namespace, &type_def.name) {
                info.insert("layout_variant".to_string(), json!(variant.name));
            }
            info.insert("field_count".to_string(), json!(fields.len()));
            info.insert(
                "serializable_status".to_string(),
                json!(builder.serializable_status(asm_index, td_index)),
            );
            // Every field decision is recorded: the root
            // class's own skipped fields plus the skipped
            // fields of every type inlined into its tree
            // (collected by the flatten), each qualified by
            // its owning type. No decision is filtered out.
            let mut all_skipped: Vec<(String, String, String)> = skipped
                .iter()
                .map(|(name, reason)| (display.clone(), name.clone(), reason.clone()))
                .collect();
            all_skipped.extend(flatten_state.skipped.iter().cloned());
            all_skipped.sort();
            all_skipped.dedup();
            let skipped_rows: Vec<Value> = all_skipped
                .iter()
                .map(
                    |(owner, name, reason)| json!({"name": name, "owner": owner, "reason": reason}),
                )
                .collect();
            info.insert("skipped_fields".to_string(), json!(skipped_rows));
            let mut type_status = flatten_state.type_status.clone();
            type_status.sort();
            type_status.dedup();
            let type_rows: Vec<Value> = type_status
                .iter()
                .map(|(type_name, status)| json!({"status": status, "type": type_name}))
                .collect();
            info.insert("inlined_type_status".to_string(), json!(type_rows));
            info.insert("tree".to_string(), json!(tree));
            ClassEntry {
                info: Value::Object(info),
                node: Some(root),
            }
        }
        Err(error) => {
            info.insert("status".to_string(), json!("refused"));
            info.insert("construct".to_string(), json!(error.construct));
            info.insert(
                "detail".to_string(),
                json!(truncate_chars(&error.render(), 120)),
            );
            ClassEntry {
                info: Value::Object(info),
                node: None,
            }
        }
    }
}

/// Load one title's Managed DLL schemas in file-name order.
/// Unparseable DLLs are named notes, never silent skips; a
/// PE without CLI metadata is a note too (it carries no
/// managed types). When no Managed assembly parses at all,
/// the IL2CPP layout source is consulted instead: an
/// IL2CPP title ships no managed assemblies, and its
/// global-metadata.dat plus the binary's registration
/// synthesize the same schemas (see il2cpp_layout). A Mono
/// title's source is untouched by the fallback.
fn load_managed_schemas(target: &Path) -> (Vec<AssemblySchema>, Vec<String>) {
    let managed_dir = target.join("Managed");
    let mut dll_paths: Vec<PathBuf> = Vec::new();
    if managed_dir.is_dir()
        && let Ok(entries) = std::fs::read_dir(&managed_dir)
    {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "dll") {
                dll_paths.push(path);
            }
        }
    }
    dll_paths.sort();
    let mut assemblies = Vec::new();
    let mut notes = Vec::new();
    for path in dll_paths {
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        match std::fs::read(&path) {
            Ok(bytes) => match parse_schema(&bytes) {
                Ok(Some(schema)) => assemblies.push(schema),
                Ok(None) => notes.push(format!("{name}: PE carries no CLI metadata")),
                Err(error) => {
                    notes.push(format!("{name}: {}", truncate_chars(&error.message, 80)));
                }
            },
            Err(error) => notes.push(format!(
                "{name}: {}",
                truncate_chars(&error.to_string(), 80)
            )),
        }
    }
    if assemblies.is_empty() {
        // No Managed metadata: an IL2CPP title carries its
        // layouts in global-metadata.dat and the native
        // binary instead. Synthesize the same schemas from
        // those artefacts; a directory that is not an
        // IL2CPP title yields nothing here either.
        let (il2cpp_assemblies, il2cpp_notes) = crate::il2cpp_layout::load_il2cpp_schemas(target);
        assemblies.extend(il2cpp_assemblies);
        notes.extend(il2cpp_notes);
    }
    (assemblies, notes)
}

/// A title's Managed-metadata field expander for single
/// payloads (cubism recovery rung): the same layout
/// reconstruction and exact-consumption decoder that
/// `expand_unity_monobehaviours` runs over a whole title,
/// addressed one MonoBehaviour at a time by script identity.
/// Class layouts are built once per identity and cached.
pub(crate) struct FieldExpander<'a> {
    builder: &'a LayoutBuilder<'a>,
    classes: BTreeMap<ScriptIdentity, ClassEntry>,
    decoder: Decoder<'a>,
    index: &'a TypeIndex,
}

impl FieldExpander<'_> {
    /// Decode one MonoBehaviour's script field data (the
    /// bytes after its fixed header and m_Name) against its
    /// class layout. Err names the refused construct.
    pub(crate) fn decode(
        &mut self,
        identity: &ScriptIdentity,
        field_data: &[u8],
        little: bool,
    ) -> Result<Value, String> {
        if !self.classes.contains_key(identity) {
            let entry = build_class_entry(self.index, self.builder, identity);
            self.classes.insert(identity.clone(), entry);
        }
        let Some(entry) = self.classes.get(identity) else {
            return Err("class entry missing".to_string());
        };
        let Some(root) = &entry.node else {
            let construct = entry
                .info
                .get("construct")
                .and_then(Value::as_str)
                .unwrap_or("class tree refused");
            return Err(format!("class tree refused: {construct}"));
        };
        self.decoder
            .decode_object(root, field_data, little)
            .map_err(|error| truncate_chars(&error.render(), 160))
    }
}

/// Load `data_dir`'s Managed DLL schemas and run `f` with a
/// field expander over them. Returns `f`'s result and the
/// DLL notes (unparseable assemblies, named).
pub(crate) fn with_field_expander<R>(
    data_dir: &Path,
    f: impl FnOnce(&mut FieldExpander<'_>) -> R,
) -> (R, Vec<String>) {
    let (schemas, notes) = load_managed_schemas(data_dir);
    let index = TypeIndex::new(schemas);
    let builder = LayoutBuilder::new(&index, None);
    let mut expander = FieldExpander {
        builder: &builder,
        classes: BTreeMap::new(),
        decoder: Decoder::new(&builder),
        index: &index,
    };
    (f(&mut expander), notes)
}

/// Expand the MonoBehaviours of one Unity data directory:
/// reconstruct each script class's serialized layout from
/// the directory's Managed DLLs and decode every payload
/// against its layout, exactly consuming its bytes or
/// refusing it by named construct.
#[allow(clippy::too_many_lines)]
/// One layout era's expansion kit: the builder pinned
/// to that era's Unity version and the class entries
/// built under it.
struct LayoutKit<'a> {
    builder: LayoutBuilder<'a>,
    entries: BTreeMap<ScriptIdentity, ClassEntry>,
}

pub fn expand_unity_monobehaviours(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let target_raw = require_str(args, "target")?;
    let target = paths::validate_target(config, Path::new(target_raw))?;
    let metadata = std::fs::metadata(&target).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot stat target {}: {error}", target.display()),
        )
    })?;
    if !metadata.is_dir() {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "expand_unity_monobehaviours target {} is not a directory",
                target.display()
            ),
        ));
    }
    let target_name = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let (schemas, dll_notes) = load_managed_schemas(&target);
    let assembly_names: Vec<String> = {
        let mut names: Vec<String> = schemas
            .iter()
            .map(|schema| {
                if schema.name.is_empty() {
                    "?".to_string()
                } else {
                    schema.name.clone()
                }
            })
            .collect();
        names.sort();
        names
    };
    let index = TypeIndex::new(schemas);
    let selected_variants = parse_layout_variants(args)?;
    let mut value_filter = parse_value_sample_classes(args)?;
    let value_sample_class_limit = parse_value_sample_class_limit(args, value_filter.is_some())?;
    let value_sample_class_bytes_limit =
        parse_value_sample_class_bytes_limit(args, value_filter.is_some())?;

    let (candidates, walk_capped, walk_unreadable) = walk_mb_candidates(&target);
    // Expand candidates into sources (loose files + bundle
    // nodes). Bundle members ride streaming node sources:
    // the expansion walks its sources twice without ever
    // holding a bundle's nodes whole.
    let mut sources: Vec<MbSource> = Vec::new();
    let mut failed: Vec<Value> = Vec::new();
    for candidate in &candidates {
        let rel = candidate
            .strip_prefix(&target)
            .unwrap_or(candidate)
            .display()
            .to_string();
        let name = candidate
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let is_bundle = std::fs::File::open(candidate)
            .and_then(|mut f| {
                use std::io::Read as _;
                let mut sig = [0u8; 8];
                f.read_exact(&mut sig).map(|()| sig)
            })
            .map(|sig| &sig == b"UnityFS\0")
            .unwrap_or(false);
        if is_bundle {
            match bundle_serialized_sources(candidate) {
                Ok(nodes) => {
                    for (node_path, node) in nodes {
                        let display = format!("{rel}!{node_path}");
                        let key = node_path
                            .rsplit(['/', '\\'])
                            .next()
                            .unwrap_or(&node_path)
                            .to_string();
                        sources.push(MbSource {
                            key,
                            display,
                            container: "bundle_node",
                            load: MbSourceLoad::BundleNode(node),
                        });
                    }
                }
                Err(reason) => failed.push(json!({"error": reason, "source": rel})),
            }
        } else {
            sources.push(MbSource {
                key: name,
                display: rel,
                container: "serialized_file",
                load: MbSourceLoad::Loose(candidate.clone()),
            });
        }
    }
    if sources.is_empty() {
        return Err(FathomError::new(
            ErrorCode::InvalidRequest,
            format!(
                "no readable SerializedFiles under {} ({} candidate file(s), {} failed)",
                target.display(),
                candidates.len(),
                failed.len()
            ),
        ));
    }
    // Pass 1: parse every source and build the script
    // registry — (file base name, path id) -> identity.
    let mut parsed: Vec<ExpandParsed> = Vec::new();
    let mut registry: BTreeMap<(String, i64), ScriptIdentity> = BTreeMap::new();
    let mut script_anomalies: Vec<String> = Vec::new();
    let mut script_anomaly_count: u64 = 0;
    for source in &sources {
        let sf = match mb_source_sf(&source.load) {
            Ok(sf) => sf,
            Err(reason) => {
                failed.push(json!({"error": reason, "source": source.display}));
                continue;
            }
        };
        let mut summary = match sf.parse_capped(UNITY_MB_OBJECTS_MAX) {
            Ok(summary) => summary,
            Err(error) => {
                failed.push(json!({"error": error.message, "source": source.display}));
                continue;
            }
        };
        let externals = match sf.externals() {
            Ok(externals) => externals,
            Err(error) => {
                failed.push(json!({"error": error.message, "source": source.display}));
                continue;
            }
        };
        for payload in &summary.payloads {
            if payload.class_id != CLASS_MONO_SCRIPT {
                continue;
            }
            let slice = match sf.payload(&summary, payload) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => {
                    script_anomaly_count += 1;
                    if script_anomalies.len() < 100 {
                        script_anomalies.push(format!(
                            "{}: MonoScript {} payload lies outside the file bytes",
                            source.display, payload.path_id
                        ));
                    }
                    continue;
                }
                Err(reason) => {
                    script_anomaly_count += 1;
                    if script_anomalies.len() < 100 {
                        script_anomalies.push(format!(
                            "{}: MonoScript {} payload does not read ({reason})",
                            source.display, payload.path_id
                        ));
                    }
                    continue;
                }
            };
            match parse_mono_script(&slice, summary.little) {
                Ok(identity) => {
                    let reg_key = (source.key.clone(), payload.path_id);
                    if let Some(existing) = registry.get(&reg_key) {
                        if *existing != identity {
                            script_anomaly_count += 1;
                            if script_anomalies.len() < 100 {
                                script_anomalies.push(format!(
                                    "{}: MonoScript {} redeclared with a different identity; the first stands",
                                    source.display, payload.path_id
                                ));
                            }
                        }
                    } else {
                        registry.insert(reg_key, identity);
                    }
                }
                Err(reason) => {
                    script_anomaly_count += 1;
                    if script_anomalies.len() < 100 {
                        script_anomalies.push(format!(
                            "{}: MonoScript {} does not parse ({reason})",
                            source.display, payload.path_id
                        ));
                    }
                }
            }
        }
        // The expansion reads only the summary's payload
        // rows and scalar facts in pass 2; the census rows
        // (one JSON value per object and per type) are
        // dropped here so a run's retained summaries stay
        // proportional to payload rows, not to the census
        // document. The counts themselves stand in
        // `object_count` / `objects_truncated`.
        summary.objects.clear();
        summary.types.clear();
        summary.objects_by_class = Value::Null;
        // Pass 1 is done with this source's bytes;
        // releasing keeps the run's node bytes bounded
        // by one node across both passes.
        sf.release();
        parsed.push(ExpandParsed {
            container: source.container,
            display: source.display.clone(),
            externals,
            key: source.key.clone(),
            source: sf,
            summary,
        });
    }
    // Pass 2: expand the MonoBehaviours of every parsed
    // source against the completed registry. Layouts are
    // built per layout era: a holding can mix Unity
    // versions whose native serialization differs (see
    // `opaque_layout`), so each source expands under a
    // builder pinned to its own file's version, and the
    // per-era class entries merge for the report below.
    let mut kits: BTreeMap<LayoutEra, LayoutKit> = BTreeMap::new();
    let mut decoded: u64 = 0;
    let mut file_rows: Vec<Value> = Vec::new();
    let mut objects: Vec<Value> = Vec::new();
    let mut refusal_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut refused: u64 = 0;
    let mut total_monobehaviours: u64 = 0;
    let mut truncated_files: Vec<String> = Vec::new();
    let mut raw_payloads: Vec<Value> = Vec::new();
    let mut raw_payload_bytes: usize = 0;
    let mut raw_payloads_omitted: u64 = 0;
    let mut value_samples: Vec<Value> = Vec::new();
    let mut value_samples_bytes: usize = 0;
    let mut value_samples_open = true;
    let mut value_samples_omitted: u64 = 0;
    let mut class_samples: BTreeMap<String, ClassSampleState> = BTreeMap::new();
    fn retain_object_row(objects: &mut Vec<Value>, row: Value) {
        if objects.len() < OBJECT_ROWS_RETAINED_MAX {
            objects.push(row);
        }
    }
    for source in &parsed {
        let version = parse_unity_version(source.summary.unity_version.as_deref());
        let kit = kits
            .entry(layout_era(version))
            .or_insert_with(|| LayoutKit {
                builder: LayoutBuilder::new(&index, version),
                entries: BTreeMap::new(),
            });
        let LayoutKit { builder, entries } = kit;
        builder.set_layout_variants(selected_variants.clone());
        let mut decoder = Decoder::new(builder);
        let mut file_behaviours: u64 = 0;
        let mut file_decoded: u64 = 0;
        let mut file_refused: u64 = 0;
        for payload in &source.summary.payloads {
            if payload.class_id != CLASS_MONO_BEHAVIOUR {
                continue;
            }
            file_behaviours += 1;
            total_monobehaviours += 1;
            let mut record = Map::new();
            record.insert("file".to_string(), json!(source.key));
            record.insert("path_id".to_string(), json!(payload.path_id));
            let refuse = |record: &mut Map<String, Value>,
                          refusal_counts: &mut BTreeMap<String, u64>,
                          file_refused: &mut u64,
                          refused: &mut u64,
                          construct: String,
                          detail: Option<String>| {
                record.insert("status".to_string(), json!("refused"));
                record.insert("construct".to_string(), json!(construct.clone()));
                if let Some(detail) = detail {
                    record.insert("detail".to_string(), json!(detail));
                }
                *refusal_counts.entry(construct).or_insert(0) += 1;
                *file_refused += 1;
                *refused += 1;
            };
            let slice = match source.source.payload(&source.summary, payload) {
                Ok(Some(bytes)) => bytes,
                Ok(None) => {
                    refuse(
                        &mut record,
                        &mut refusal_counts,
                        &mut file_refused,
                        &mut refused,
                        "payload lies outside the file bytes".to_string(),
                        None,
                    );
                    retain_object_row(&mut objects, Value::Object(record));
                    continue;
                }
                Err(reason) => {
                    refuse(
                        &mut record,
                        &mut refusal_counts,
                        &mut file_refused,
                        &mut refused,
                        "payload does not read".to_string(),
                        Some(truncate_chars(&reason, 80)),
                    );
                    retain_object_row(&mut objects, Value::Object(record));
                    continue;
                }
            };
            let header = match parse_mb_header(&slice, source.summary.little) {
                Ok(header) => header,
                Err(reason) => {
                    refuse(
                        &mut record,
                        &mut refusal_counts,
                        &mut file_refused,
                        &mut refused,
                        "header parse failure".to_string(),
                        Some(truncate_chars(&reason, 80)),
                    );
                    retain_object_row(&mut objects, Value::Object(record));
                    continue;
                }
            };
            record.insert("object_name".to_string(), json!(header.name));
            if header.script_path == 0 {
                refuse(
                    &mut record,
                    &mut refusal_counts,
                    &mut file_refused,
                    &mut refused,
                    "null script reference".to_string(),
                    None,
                );
                retain_object_row(&mut objects, Value::Object(record));
                continue;
            }
            let target_key = if header.script_file == 0 {
                Some(source.key.clone())
            } else if header.script_file > 0 {
                source
                    .externals
                    .get(usize::try_from(header.script_file - 1).unwrap_or(usize::MAX))
                    .cloned()
            } else {
                None
            };
            let identity = target_key.and_then(|key| registry.get(&(key, header.script_path)));
            let Some(identity) = identity else {
                refuse(
                    &mut record,
                    &mut refusal_counts,
                    &mut file_refused,
                    &mut refused,
                    "script reference unresolved".to_string(),
                    None,
                );
                retain_object_row(&mut objects, Value::Object(record));
                continue;
            };
            let identity = identity.clone();
            record.insert(
                "class".to_string(),
                json!(format!(
                    "{}:{}.{}",
                    identity.assembly, identity.namespace, identity.class
                )),
            );
            if !entries.contains_key(&identity) {
                let entry = build_class_entry(&index, builder, &identity);
                entries.insert(identity.clone(), entry);
            }
            let entry = entries.get(&identity).ok_or_else(|| {
                FathomError::new(ErrorCode::InvalidRequest, "class entry vanished")
            })?;
            let Some(root) = &entry.node else {
                let construct = entry
                    .info
                    .get("construct")
                    .and_then(Value::as_str)
                    .unwrap_or("class tree refused")
                    .to_string();
                refuse(
                    &mut record,
                    &mut refusal_counts,
                    &mut file_refused,
                    &mut refused,
                    format!("class tree refused: {construct}"),
                    None,
                );
                retain_object_row(&mut objects, Value::Object(record));
                continue;
            };
            let data = &slice[slice.len() - header.payload_bytes..];
            match decoder.decode_object(root, data, source.summary.little) {
                Ok(value) => {
                    record.insert("status".to_string(), json!("decoded"));
                    record.insert("consumed".to_string(), json!(data.len()));
                    record.insert("digest".to_string(), json!(value_digest(&value)));
                    match &mut value_filter {
                        Some(filter) => {
                            if filter.matches(&identity) {
                                let state = class_samples
                                    .entry(ValueSampleFilter::class_key(&identity))
                                    .or_insert_with(|| ClassSampleState {
                                        decoded: 0,
                                        retained: 0,
                                        omitted: 0,
                                        bytes: 0,
                                        open: true,
                                    });
                                state.decoded += 1;
                                let mut retained = false;
                                if state.open && state.retained < value_sample_class_limit {
                                    let sample = json!({
                                        "class": ValueSampleFilter::class_key(&identity),
                                        "file": source.key,
                                        "path_id": payload.path_id,
                                        "values": value,
                                    });
                                    let sample_bytes = serde_json::to_string(&sample)
                                        .map_or(usize::MAX, |text| text.len());
                                    if state.bytes + sample_bytes <= value_sample_class_bytes_limit
                                    {
                                        state.bytes += sample_bytes;
                                        state.retained += 1;
                                        value_samples.push(sample);
                                        retained = true;
                                    } else {
                                        state.open = false;
                                    }
                                }
                                if !retained {
                                    state.omitted += 1;
                                    value_samples_omitted += 1;
                                }
                            }
                        }
                        None => {
                            let mut retained = false;
                            if value_samples_open
                                && value_samples.len() < DECODED_VALUES_RETAINED_MAX
                            {
                                let sample = json!({
                                    "file": source.key,
                                    "path_id": payload.path_id,
                                    "values": value,
                                });
                                let sample_bytes = serde_json::to_string(&sample)
                                    .map_or(usize::MAX, |text| text.len());
                                if value_samples_bytes + sample_bytes <= DECODED_VALUES_BYTES_MAX {
                                    value_samples_bytes += sample_bytes;
                                    value_samples.push(sample);
                                    retained = true;
                                } else {
                                    value_samples_open = false;
                                }
                            }
                            if !retained {
                                value_samples_omitted += 1;
                            }
                        }
                    }
                    if let Some(payload_bytes) = find_magic_payload(&value) {
                        if raw_payloads.len() < RAW_PAYLOADS_RETAINED_MAX
                            && raw_payload_bytes + payload_bytes.len() <= RAW_PAYLOAD_BYTES_MAX
                        {
                            raw_payload_bytes += payload_bytes.len();
                            raw_payloads.push(json!({
                                "bytes": payload_bytes.len(),
                                "class": record.get("class").cloned().unwrap_or(Value::Null),
                                "file": source.key,
                                "hex": hex_encode(&payload_bytes),
                                "object_name": header.name,
                                "path_id": payload.path_id,
                                "sha256": sha256_hex(&payload_bytes),
                                "status": "decoded",
                            }));
                        } else {
                            raw_payloads_omitted += 1;
                        }
                    }
                    decoded += 1;
                    file_decoded += 1;
                }
                Err(error) => {
                    let construct = error.construct.to_string();
                    refuse(
                        &mut record,
                        &mut refusal_counts,
                        &mut file_refused,
                        &mut refused,
                        construct,
                        Some(truncate_chars(&error.render(), 120)),
                    );
                    // Raw-data pass: a refused decode no
                    // longer drops the payload bytes; they
                    // are retained (bounded) for offline
                    // readers, marked refused with the
                    // construct that refused them.
                    if data.len() <= RAW_PAYLOAD_REFUSED_BYTES_MAX
                        && raw_payloads.len() < RAW_PAYLOADS_RETAINED_MAX
                        && raw_payload_bytes + data.len() <= RAW_PAYLOAD_BYTES_MAX
                    {
                        raw_payload_bytes += data.len();
                        raw_payloads.push(json!({
                            "bytes": data.len(),
                            "class": record.get("class").cloned().unwrap_or(Value::Null),
                            "construct": record
                                .get("construct")
                                .cloned()
                                .unwrap_or(Value::Null),
                            "file": source.key,
                            "hex": hex_encode(data),
                            "object_name": header.name,
                            "path_id": payload.path_id,
                            "sha256": sha256_hex(data),
                            "status": "refused",
                        }));
                    } else {
                        raw_payloads_omitted += 1;
                    }
                }
            }
            retain_object_row(&mut objects, Value::Object(record));
        }
        source.source.release();
        file_rows.push(json!({
            "container": source.container,
            "decoded": file_decoded,
            "monobehaviours": file_behaviours,
            "objects_total": source.summary.object_count,
            "objects_truncated": source.summary.objects_truncated,
            "refused": file_refused,
            "source": source.display,
        }));
        if source.summary.objects_truncated {
            truncated_files.push(source.display.clone());
        }
    }
    // Pass 2 is done: the parsed sources (summaries and
    // byte sources alike) are released before the report
    // is assembled, so the assembly's peak is the report
    // document itself, not the document plus every source
    // it was built from.
    let files_examined = parsed.len();
    drop(parsed);
    // Merge the per-era class entries into the single
    // map the report reads. A class expanded under both
    // eras keeps the entry that reconstructed a layout,
    // when only one did.
    let mut class_entries: BTreeMap<ScriptIdentity, ClassEntry> = BTreeMap::new();
    for (_, kit) in kits {
        for (identity, entry) in kit.entries {
            match class_entries.entry(identity) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(entry);
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    if slot.get().node.is_none() && entry.node.is_some() {
                        slot.insert(entry);
                    }
                }
            }
        }
    }
    // Unrecovered classes: script classes that ship with
    // the title — a MonoScript identity in the expanded
    // files, or a ScriptableObject-derived definition in a
    // non-engine Managed assembly — but received no
    // MonoBehaviour instance in any expanded file. They are
    // reported NOT RECOVERED by name, with the reason: never
    // silently absent (a reader diffing the class census
    // against the expansion could not otherwise tell a
    // class with no shipped instance from a class the
    // expansion forgot), and never given invented values.
    let unrecovered_classes: Vec<Value> = {
        let mut seen: HashSet<(String, String, String)> = HashSet::new();
        let mut rows: Vec<(String, String, String, &'static str)> = Vec::new();
        for identity in registry.values() {
            let key = (
                identity.assembly.clone(),
                identity.namespace.clone(),
                identity.class.clone(),
            );
            if class_entries.contains_key(identity) || !seen.insert(key.clone()) {
                continue;
            }
            rows.push((
                key.0,
                key.1,
                key.2,
                "MonoScript ships in the expanded files but no MonoBehaviour instance references it",
            ));
        }
        for (asm_index, assembly) in index.assemblies.iter().enumerate() {
            if assembly.name.starts_with("UnityEngine") {
                continue;
            }
            for (td_index, type_def) in assembly.type_defs.iter().enumerate() {
                if type_def.name == "<Module>"
                    || !index.reaches_type(asm_index, td_index, "UnityEngine", "ScriptableObject")
                {
                    continue;
                }
                let key = (
                    assembly.name.clone(),
                    type_def.namespace.clone(),
                    type_def.name.clone(),
                );
                let shipped_as_script = registry.values().any(|identity| {
                    identity.namespace == type_def.namespace && identity.class == type_def.name
                });
                let expanded = class_entries.keys().any(|identity| {
                    identity.namespace == type_def.namespace && identity.class == type_def.name
                });
                if shipped_as_script || expanded || !seen.insert(key.clone()) {
                    continue;
                }
                rows.push((
                    key.0,
                    key.1,
                    key.2,
                    "ScriptableObject class in the Managed metadata has no MonoScript in the expanded files",
                ));
            }
        }
        rows.sort();
        rows.into_iter()
            .map(|(assembly, namespace, class, reason)| {
                json!({
                    "assembly": assembly,
                    "class": class,
                    "namespace": namespace,
                    "reason": reason,
                    "status": "not_recovered",
                })
            })
            .collect()
    };
    let unrecovered_class_count = unrecovered_classes.len() as u64;
    let objects_omitted = total_monobehaviours.saturating_sub(objects.len() as u64);
    let classes: Vec<Value> = class_entries
        .values()
        .map(|entry| entry.info.clone())
        .collect();
    let refusals_by_construct: Value = json!(
        refusal_counts
            .iter()
            .map(|(construct, count)| (construct.clone(), json!(count)))
            .collect::<Map<String, Value>>()
    );
    let mut record = json!({
        "assemblies": assembly_names,
        "classes": classes,
        "decoded": decoded,
        "dll_notes": dll_notes,
        "files": file_rows,
        "files_examined": files_examined,
        "files_failed": failed,
        "monoscript_anomalies": script_anomalies,
        "monoscript_anomaly_count": script_anomaly_count,
        "objects": objects,
        "objects_omitted": objects_omitted,
        "raw_payload_bytes": raw_payload_bytes,
        "raw_payloads": raw_payloads,
        "raw_payloads_omitted": raw_payloads_omitted,
        "refusals_by_construct": refusals_by_construct,
        "refused": refused,
        "root": target_name,
        "total_monobehaviours": total_monobehaviours,
        "unrecovered_class_count": unrecovered_class_count,
        "unrecovered_classes": unrecovered_classes,
        "value_samples": value_samples,
        "value_samples_omitted": value_samples_omitted,
    });
    if let Some(filter) = &value_filter {
        record["value_samples_filter"] = json!(filter.selectors);
        record["value_samples_class_limit"] = json!(value_sample_class_limit);
        record["value_samples_class_bytes_limit"] = json!(value_sample_class_bytes_limit);
        let by_class: Map<String, Value> = class_samples
            .iter()
            .map(|(class, state)| {
                (
                    class.clone(),
                    json!({
                        "decoded": state.decoded,
                        "omitted": state.omitted,
                        "retained": state.retained,
                        "truncated": state.omitted > 0,
                    }),
                )
            })
            .collect();
        record["value_samples_by_class"] = Value::Object(by_class);
        record["value_samples_filter_unmatched"] = json!(filter.unmatched());
    }
    if !selected_variants.is_empty() {
        record["layout_variants"] = json!(
            selected_variants
                .iter()
                .map(SelectedVariant::describe)
                .collect::<Vec<_>>()
        );
    }
    // Retention binds to the expansion record's own hash.
    let canonical = serde_json::to_string(&record).unwrap_or_default();
    let key = sha256_hex(canonical.as_bytes());
    let (digest, retention_note) =
        match proof::retain_export(config, &key, "unity_monobehaviour_expansion", &record) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    let mut facts = record;
    facts["export_digest"] = match &digest {
        Some(digest) => json!(digest),
        None => Value::Null,
    };
    let mut evidence = Evidence::new("expand_unity_monobehaviours", "unity");
    evidence.add_finding(Finding::new(
        "unity_monobehaviour_expansion",
        Confidence::Observed,
        facts,
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "expansion retention failed ({note}); the expansion facts stand, but no proof can bind this run"
            ),
        );
    }
    if !failed.is_empty() {
        evidence.add_unknown(
            "sources",
            format!(
                "{} source(s) could not be expanded: {}",
                failed.len(),
                failed
                    .iter()
                    .map(|row| format!("{} ({})", row["source"], row["error"]))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        );
    }
    if !dll_notes.is_empty() {
        evidence.add_unknown(
            "managed assemblies",
            format!(
                "{} Managed DLL(s) carried no usable schema: {}",
                dll_notes.len(),
                dll_notes.join("; ")
            ),
        );
    }
    if unrecovered_class_count > 0 {
        evidence.add_unknown(
            "unrecovered classes",
            format!(
                "{unrecovered_class_count} script class(es) ship with the title but have no \
                 MonoBehaviour instance in the expanded files; they are named in the expansion \
                 record as not_recovered and no values are claimed for them"
            ),
        );
    }
    let unresolved_total = refusal_counts
        .get("script reference unresolved")
        .copied()
        .unwrap_or(0);
    if unresolved_total > 0 {
        evidence.add_unknown(
            "script references",
            format!(
                "{unresolved_total} MonoBehaviour(s) reference a MonoScript that is not in the expanded files; they are counted under refusals_by_construct, never dropped"
            ),
        );
    }
    if script_anomaly_count > 0 {
        evidence.add_unknown(
            "payload anomalies",
            format!(
                "{script_anomaly_count} MonoScript payload(s) did not parse; they are named in the expansion record and counted in its totals"
            ),
        );
    }
    if !truncated_files.is_empty() {
        evidence.add_unknown(
            "object rows",
            format!(
                "object rows were truncated at UNITY_MB_OBJECTS_MAX in: {}; counts for those files are a floor, not a total",
                truncated_files.join(", ")
            ),
        );
    }
    if objects_omitted > 0 {
        evidence.add_unknown(
            "object rows retained",
            format!(
                "{objects_omitted} per-object row(s) were omitted past OBJECT_ROWS_RETAINED_MAX ({OBJECT_ROWS_RETAINED_MAX}); decoded/refused counts stay exact"
            ),
        );
    }
    if walk_capped {
        evidence.add_unknown(
            "walk coverage",
            format!(
                "the directory walk stopped at UNITY_MB_FILES_MAX ({UNITY_MB_FILES_MAX}) candidate files; counts are a floor, not a total"
            ),
        );
    }
    if walk_unreadable > 0 {
        evidence.add_unknown(
            "walk coverage",
            format!("{walk_unreadable} directory entries could not be read and are uncounted"),
        );
    }
    evidence.coverage.examined = files_examined as u64;
    evidence.coverage.total = sources.len() as u64;
    evidence.coverage.exhaustive =
        evidence.coverage.examined == evidence.coverage.total && evidence.unknowns.is_empty();
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fathom_managed::schema::{FieldSchema, TypeDefSchema, TypeRefSchema};

    /// Positive control for the matrix-3 raw-data pass:
    /// a byte array carrying the MOC3 magic is found
    /// inside a decoded value tree; a same-shaped array
    /// without the magic is not retained.
    #[test]
    fn validation_magic_payload_finder() {
        let moc: Vec<Value> = b"MOC3\x05rest".iter().map(|byte| json!(*byte)).collect();
        let value = json!({"_bytes": moc, "name": "model"});
        let found = find_magic_payload(&value).expect("magic payload found");
        assert_eq!(&found[..4], b"MOC3");
        let plain = json!({"_bytes": [1, 2, 3, 4, 5, 6, 7, 8]});
        assert!(find_magic_payload(&plain).is_none());
        let raw = json!({"blob": {"@raw": "4d4f433305"}});
        assert_eq!(find_magic_payload(&raw).unwrap()[..4], *b"MOC3");
    }

    fn type_ref(name: &str, namespace: &str) -> TypeRefSchema {
        TypeRefSchema {
            name: name.to_string(),
            namespace: namespace.to_string(),
            scope_assembly: Some("mscorlib".to_string()),
        }
    }

    /// One assembly "Asm" whose TypeDef row 1 is `Widget` in
    /// namespace `Game`, extending the TypeRef named by
    /// `base` (namespace, name). Fields are (flags, name,
    /// signature blob); attributes map field row -> names.
    fn fixture_assembly(
        base: (&str, &str),
        fields: Vec<(u16, &str, Vec<u8>)>,
        attributes: Vec<(usize, &str)>,
    ) -> AssemblySchema {
        let mut attrs: BTreeMap<(usize, usize), Vec<String>> = BTreeMap::new();
        for (row, name) in attributes {
            attrs.insert((TABLE_FIELD, row), vec![name.to_string()]);
        }
        AssemblySchema {
            assembly_refs: vec!["mscorlib".to_string()],
            attributes: attrs,
            class_layouts: BTreeMap::new(),
            field_layouts: BTreeMap::new(),
            fields: fields
                .iter()
                .map(|(flags, name, sig)| FieldSchema {
                    flags: *flags,
                    name: (*name).to_string(),
                    signature: sig.clone(),
                })
                .collect(),
            name: "Asm".to_string(),
            type_defs: vec![TypeDefSchema {
                extends: Some((TABLE_TYPE_REF, 1)),
                field_begin: 1,
                field_end: fields.len() + 1,
                flags: 0,
                method_begin: 1,
                method_end: 1,
                name: "Widget".to_string(),
                namespace: "Game".to_string(),
            }],
            type_refs: vec![type_ref(base.1, base.0)],
            type_specs: Vec::new(),
        }
    }

    fn sig_i4() -> Vec<u8> {
        vec![0x06, 0x08]
    }

    fn sig_string() -> Vec<u8> {
        vec![0x06, 0x0E]
    }

    fn sig_u1() -> Vec<u8> {
        vec![0x06, 0x05]
    }

    fn class_node(fields: Vec<FieldLayout>) -> Node {
        let node = Node::new("Widget".to_string(), NodeKind::Class, -1, 1);
        *node.resolved.borrow_mut() = Some(Rc::new(fields));
        node
    }

    fn typed_class_node(typedef: usize, fields: Vec<FieldLayout>) -> Node {
        let mut node = class_node(fields);
        node.class_ref = Some(ClassRef {
            assembly: 0,
            subst: None,
            typedef,
        });
        node
    }

    #[test]
    fn flatten_stops_at_recursive_class() {
        // Class A (typedef 0) holds a B (typedef 1); B holds
        // an A again. Flattening must emit the recursive A
        // row but not descend into it: 3 rows, no truncation.
        let back_ref = typed_class_node(
            0,
            vec![field(
                "leaf",
                Node::new("i4".to_string(), NodeKind::Prim, 4, 4),
            )],
        );
        let middle = typed_class_node(1, vec![field("again", back_ref)]);
        let root = typed_class_node(0, vec![field("middle", middle)]);
        let builder = empty_builder();
        let mut out: Vec<Value> = Vec::new();
        let mut state = FlattenState {
            ancestors: Vec::new(),
            rows_left: TREE_ROWS_MAX,
            skipped: Vec::new(),
            truncated: false,
            type_status: Vec::new(),
        };
        flatten_tree(&builder, &root, 0, "A", &mut out, &mut state)
            .expect("flatten of a recursive graph terminates");
        assert_eq!(out.len(), 3);
        assert!(!state.truncated);
    }

    fn field(name: &str, node: Node) -> FieldLayout {
        FieldLayout {
            name: name.to_string(),
            node: Rc::new(node),
        }
    }

    /// A builder over an empty index for decoder tests whose
    /// nodes are all hand-built (the index is leaked; test
    /// processes are short-lived).
    fn empty_builder() -> LayoutBuilder<'static> {
        let index: &'static TypeIndex = Box::leak(Box::new(TypeIndex::new(Vec::new())));
        LayoutBuilder::new(index, None)
    }

    #[test]
    fn validation_layout_field_selection() {
        let assembly = fixture_assembly(
            ("System", "Object"),
            vec![
                (FIELD_PUBLIC, "count", sig_i4()),
                (0, "label", sig_string()),
                (0, "hidden", sig_i4()),
                (FIELD_PUBLIC | FIELD_STATIC, "shared", sig_i4()),
            ],
            vec![(2, "UnityEngine.SerializeField")],
        );
        let index = TypeIndex::new(vec![assembly]);
        let builder = LayoutBuilder::new(&index, None);
        let (fields, skipped) = builder.class_fields(0, 0, None).unwrap();
        let names: Vec<&str> = fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["count", "label"]);
        let reasons: Vec<(&str, &str)> = skipped
            .iter()
            .map(|(n, r)| (n.as_str(), r.as_str()))
            .collect();
        assert_eq!(
            reasons,
            vec![
                ("hidden", "non-public without [SerializeField]"),
                ("shared", "static field"),
            ]
        );
    }

    /// Field signature: CLASS TypeDef row 2.
    fn sig_class_typedef2() -> Vec<u8> {
        vec![0x06, 0x12, 0x08]
    }

    /// A two-class fixture: `Game.Widget` (TypeDef row 1)
    /// holds an inline `Game.Inner` (TypeDef row 2).
    /// Widget carries a static and a literal field; Inner
    /// carries a static and a non-public field. Every one
    /// is a field decision the class record must carry,
    /// qualified by its owning type.
    fn nested_fixture() -> AssemblySchema {
        let mut assembly = fixture_assembly(
            ("System", "Object"),
            vec![
                (FIELD_PUBLIC, "count", sig_i4()),
                (FIELD_PUBLIC | FIELD_STATIC, "shared", sig_i4()),
                (FIELD_PUBLIC | FIELD_LITERAL, "limit", sig_i4()),
                (FIELD_PUBLIC, "inner", sig_class_typedef2()),
            ],
            Vec::new(),
        );
        assembly.fields.push(FieldSchema {
            flags: FIELD_PUBLIC,
            name: "value".to_string(),
            signature: sig_i4(),
        });
        assembly.fields.push(FieldSchema {
            flags: 0,
            name: "secret".to_string(),
            signature: sig_i4(),
        });
        assembly.fields.push(FieldSchema {
            flags: FIELD_PUBLIC | FIELD_STATIC,
            name: "cache".to_string(),
            signature: sig_i4(),
        });
        assembly.type_defs.push(TypeDefSchema {
            extends: Some((TABLE_TYPE_REF, 1)),
            field_begin: 5,
            field_end: 8,
            flags: 0,
            method_begin: 1,
            method_end: 1,
            name: "Inner".to_string(),
            namespace: "Game".to_string(),
        });
        assembly
    }

    fn widget_entry(assembly: AssemblySchema) -> ClassEntry {
        let index = TypeIndex::new(vec![assembly]);
        let builder = LayoutBuilder::new(&index, None);
        build_class_entry(
            &index,
            &builder,
            &ScriptIdentity {
                assembly: "Asm".to_string(),
                class: "Widget".to_string(),
                namespace: "Game".to_string(),
            },
        )
    }

    fn skipped_row(rows: &[Value], owner: &str, name: &str, reason: &str) -> bool {
        rows.iter()
            .any(|row| row["owner"] == owner && row["name"] == name && row["reason"] == reason)
    }

    #[test]
    fn validation_record_keeps_static_and_literal_decisions() {
        // D2: the root record used to filter "static field"
        // and "literal field" decisions out of
        // skipped_fields; every field decision is recorded.
        let entry = widget_entry(nested_fixture());
        assert_eq!(entry.info["status"], json!("reconstructed"));
        let rows = entry.info["skipped_fields"].as_array().unwrap();
        assert!(
            skipped_row(rows, "Game.Widget", "shared", "static field"),
            "static decision recorded: {rows:?}"
        );
        assert!(
            skipped_row(rows, "Game.Widget", "limit", "literal field"),
            "literal decision recorded: {rows:?}"
        );
    }

    #[test]
    fn validation_record_keeps_nested_class_decisions() {
        // D1: decisions inside an inlined nested class used
        // to be discarded with the nested class's skipped
        // list; the root record carries them, qualified by
        // the owning type.
        let entry = widget_entry(nested_fixture());
        let rows = entry.info["skipped_fields"].as_array().unwrap();
        assert!(
            skipped_row(
                rows,
                "Game.Inner",
                "secret",
                "non-public without [SerializeField]"
            ),
            "nested non-public decision recorded: {rows:?}"
        );
        assert!(
            skipped_row(rows, "Game.Inner", "cache", "static field"),
            "nested static decision recorded: {rows:?}"
        );
    }

    #[test]
    fn validation_record_states_serializable_status() {
        // D3: no [Serializable] anywhere in the fixture:
        // both types expand under the corpus rule, and the
        // record states that basis for the root class and
        // for every inlined type.
        let entry = widget_entry(nested_fixture());
        assert_eq!(entry.info["serializable_status"], json!("corpus-rule"));
        let rows = entry.info["inlined_type_status"].as_array().unwrap();
        assert!(
            rows.iter()
                .any(|row| { row["type"] == "Game.Inner" && row["status"] == "corpus-rule" }),
            "inlined type status recorded: {rows:?}"
        );
    }

    #[test]
    fn validation_serializable_attribute_is_the_recorded_basis() {
        // D3: a type carrying [Serializable] is recorded
        // with that basis, root and inlined alike.
        let mut assembly = nested_fixture();
        for row in [1, 2] {
            assembly.attributes.insert(
                (TABLE_TYPE_DEF, row),
                vec!["System.SerializableAttribute".to_string()],
            );
        }
        let entry = widget_entry(assembly);
        assert_eq!(
            entry.info["serializable_status"],
            json!("serializable-attribute")
        );
        let rows = entry.info["inlined_type_status"].as_array().unwrap();
        assert!(
            rows.iter().any(|row| {
                row["type"] == "Game.Inner" && row["status"] == "serializable-attribute"
            }),
            "inlined attribute basis recorded: {rows:?}"
        );
    }

    #[test]
    fn validation_class_byte_field_widens_to_four() {
        let assembly = fixture_assembly(
            ("System", "Object"),
            vec![(FIELD_PUBLIC, "tab", sig_u1())],
            Vec::new(),
        );
        let index = TypeIndex::new(vec![assembly]);
        let builder = LayoutBuilder::new(&index, None);
        let (fields, _skipped) = builder.class_fields(0, 0, None).unwrap();
        assert_eq!(fields[0].node.size.get(), 4);
        assert_eq!(fields[0].node.align.get(), 4);
    }

    #[test]
    fn validation_struct_byte_field_packs() {
        let assembly = fixture_assembly(
            ("System", "ValueType"),
            vec![(FIELD_PUBLIC, "r", sig_u1())],
            Vec::new(),
        );
        let index = TypeIndex::new(vec![assembly]);
        let builder = LayoutBuilder::new(&index, None);
        let (fields, _skipped) = builder.class_fields(0, 0, None).unwrap();
        assert_eq!(fields[0].node.size.get(), 1);
    }

    #[test]
    fn adversarial_native_ptr_class_refused_by_name() {
        // m_Ptr's signature is native int (ET_I = 0x18), a
        // type Unity does not serialize from declarations.
        let assembly = fixture_assembly(
            ("System", "Object"),
            vec![(0, "m_Ptr", vec![0x06, 0x18])],
            Vec::new(),
        );
        let index = TypeIndex::new(vec![assembly]);
        let builder = LayoutBuilder::new(&index, None);
        let Err(error) = builder.class_fields(0, 0, None) else {
            panic!("native m_Ptr class must refuse by name");
        };
        assert_eq!(
            error.construct,
            "native-serialized type without managed layout"
        );
        assert_eq!(error.detail, "Game.Widget");
    }

    #[test]
    fn adversarial_unsubstituted_generic_parameter() {
        let builder = empty_builder();
        let sig = SigType {
            assembly: 0,
            kind: SigKind::Var(0),
        };
        let Err(error) = builder.node_for_type(0, &sig, "items") else {
            panic!("unsubstituted generic parameter must refuse by name");
        };
        assert_eq!(error.construct, "unsubstituted generic parameter");
    }

    #[test]
    fn validation_decode_exact_values() {
        let builder = empty_builder();
        let mut decoder = Decoder::new(&builder);
        let root = class_node(vec![
            field("hp", Node::prim("int", "i4", 4, 4)),
            field(
                "name",
                Node::new("string".to_string(), NodeKind::String, -1, 4),
            ),
            field("alive", Node::prim("bool", "bool", 4, 4)),
        ]);
        let mut data = Vec::new();
        data.extend_from_slice(&42_i32.to_le_bytes());
        data.extend_from_slice(&3_i32.to_le_bytes());
        data.extend_from_slice(b"imp");
        data.push(0);
        data.extend_from_slice(&1_i32.to_le_bytes());
        let value = decoder.decode_object(&root, &data, true).unwrap();
        assert_eq!(value, json!({"alive": true, "hp": 42, "name": "imp"}));
    }

    #[test]
    fn adversarial_decode_trailing_byte_refused() {
        let builder = empty_builder();
        let mut decoder = Decoder::new(&builder);
        let root = class_node(vec![field("hp", Node::prim("int", "i4", 4, 4))]);
        let mut data = 42_i32.to_le_bytes().to_vec();
        data.push(0);
        let error = decoder.decode_object(&root, &data, true).unwrap_err();
        assert_eq!(error.construct, "byte consumption mismatch");
        assert_eq!(error.detail, "consumed 4 of 5");
    }

    #[test]
    fn validation_decode_large_array_within_budget() {
        // A wide but honest array decodes in full: the
        // element budget refuses combinatorial blowups,
        // not legitimate bulk.
        let builder = empty_builder();
        let mut decoder = Decoder::new(&builder);
        let mut array = Node::new("Array".to_string(), NodeKind::Array, -1, 4);
        array.elem = Some(Rc::new(Node::prim("int", "i4", 4, 4)));
        let root = class_node(vec![field("values", array)]);
        let mut data = Vec::new();
        data.extend_from_slice(&100_000_i32.to_le_bytes());
        for value in 0..100_000_i32 {
            data.extend_from_slice(&value.to_le_bytes());
        }
        let value = decoder.decode_object(&root, &data, true).unwrap();
        assert_eq!(value["values"].as_array().unwrap().len(), 100_000);
        assert_eq!(value["values"][99_999], json!(99_999));
    }

    #[test]
    fn adversarial_decode_nested_zero_width_arrays_refused_by_budget() {
        // Nested arrays of zero-width elements multiply:
        // a 1,000,000-count array of classes whose only
        // field is a 1,000,000-count array of empty classes
        // names 10^12 values in twenty stream bytes. The
        // per-array and per-depth bounds each pass; the
        // total element budget refuses by name.
        let builder = empty_builder();
        let mut decoder = Decoder::new(&builder);
        let mut inner_array = Node::new("Array".to_string(), NodeKind::Array, -1, 4);
        inner_array.elem = Some(Rc::new(class_node(vec![])));
        let row = class_node(vec![field("items", inner_array)]);
        let mut outer_array = Node::new("Array".to_string(), NodeKind::Array, -1, 4);
        outer_array.elem = Some(Rc::new(row));
        let root = class_node(vec![field("rows", outer_array)]);
        let mut data = Vec::new();
        data.extend_from_slice(&1_000_000_i32.to_le_bytes());
        for _ in 0..4 {
            data.extend_from_slice(&1_000_000_i32.to_le_bytes());
        }
        let error = decoder.decode_object(&root, &data, true).unwrap_err();
        assert_eq!(error.construct, "decoded element count out of bounds");
    }

    #[test]
    fn adversarial_decode_truncated_string_refused() {
        let builder = empty_builder();
        let mut decoder = Decoder::new(&builder);
        let root = class_node(vec![field(
            "name",
            Node::new("string".to_string(), NodeKind::String, -1, 4),
        )]);
        let mut data = Vec::new();
        data.extend_from_slice(&10_i32.to_le_bytes());
        data.extend_from_slice(b"ab");
        let error = decoder.decode_object(&root, &data, true).unwrap_err();
        assert_eq!(error.construct, "unexpected end of payload");
    }

    #[test]
    fn adversarial_decode_bool_out_of_range_refused() {
        let builder = empty_builder();
        let mut decoder = Decoder::new(&builder);
        let root = class_node(vec![field("alive", Node::prim("bool", "bool", 4, 4))]);
        let data = 7_i32.to_le_bytes().to_vec();
        let error = decoder.decode_object(&root, &data, true).unwrap_err();
        assert_eq!(error.construct, "bool value out of range");
    }

    /// An index whose two TypeDefs are the TMP pair the
    /// registered layout variant names: row 1 TMP_TextInfo,
    /// row 2 TextMeshProUGUI, both in namespace TMPro. The
    /// decoder tests below hand-build their nodes; the
    /// index exists so class references resolve to the
    /// names the variant registry keys on.
    fn tmp_fixture_index() -> TypeIndex {
        let typedef = |name: &str| TypeDefSchema {
            extends: None,
            field_begin: 1,
            field_end: 1,
            flags: 0,
            method_begin: 1,
            method_end: 1,
            name: name.to_string(),
            namespace: "TMPro".to_string(),
        };
        TypeIndex::new(vec![AssemblySchema {
            assembly_refs: Vec::new(),
            attributes: BTreeMap::new(),
            class_layouts: BTreeMap::new(),
            field_layouts: BTreeMap::new(),
            fields: Vec::new(),
            name: "Unity.TextMeshPro.dll".to_string(),
            type_defs: vec![typedef("TMP_TextInfo"), typedef("TextMeshProUGUI")],
            type_refs: Vec::new(),
            type_specs: Vec::new(),
        }])
    }

    fn i4_array_node() -> Node {
        let mut node = Node::new("Array".to_string(), NodeKind::Array, -1, 4);
        node.elem = Some(Rc::new(Node::prim("int", "i4", 4, 4)));
        node
    }

    /// A TextMeshProUGUI-shaped root: m_textInfo (a
    /// TMP_TextInfo with one scalar count and two of the
    /// six count-only arrays) and a final i4 field.
    fn tmp_root_node() -> Node {
        let text_info = typed_class_node(
            0,
            vec![
                field("characterCount", Node::prim("int", "i4", 4, 4)),
                field("characterInfo", i4_array_node()),
                field("wordInfo", i4_array_node()),
            ],
        );
        typed_class_node(
            1,
            vec![
                field("m_textInfo", text_info),
                field("m_maskOffset", Node::prim("int", "i4", 4, 4)),
            ],
        )
    }

    /// The variant-shaped payload for `tmp_root_node`:
    /// counts inline, zero element bytes, the 72-byte zero
    /// tail.
    fn tmp_variant_payload() -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&2_i32.to_le_bytes());
        data.extend_from_slice(&1_i32.to_le_bytes());
        data.extend_from_slice(&0_i32.to_le_bytes());
        data.extend_from_slice(&9_i32.to_le_bytes());
        data.extend_from_slice(&[0_u8; 72]);
        data
    }

    fn tmp_variant_builder(index: &TypeIndex) -> LayoutBuilder<'_> {
        let mut builder = LayoutBuilder::new(index, None);
        builder.set_layout_variants(
            parse_layout_variants(
                &json!({"layout_variants": ["TMPro.TextMeshProUGUI=2018-count-only-text-info"]}),
            )
            .unwrap(),
        );
        builder
    }

    #[test]
    fn validation_layout_variant_parse_and_registry() {
        let parsed = parse_layout_variants(
            &json!({"layout_variants": ["TMPro.TextMeshProUGUI=2018-count-only-text-info"]}),
        )
        .unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].namespace, "TMPro");
        assert_eq!(parsed[0].class, "TextMeshProUGUI");
        assert_eq!(parsed[0].variant.name, "2018-count-only-text-info");
        assert_eq!(parsed[0].variant.tail_zero_bytes, 72);
        assert_eq!(
            parsed[0].describe(),
            "TMPro.TextMeshProUGUI=2018-count-only-text-info"
        );
        // Absent argument: no selection, the default run.
        assert!(parse_layout_variants(&json!({})).unwrap().is_empty());
        // The registry resolves only the measured triple.
        assert!(layout_variant("TMPro", "TextMeshProUGUI", "2018-count-only-text-info").is_some());
        assert!(layout_variant("TMPro", "TextMeshProUGUI", "modern").is_none());
        assert!(layout_variant("TMPro", "TMP_TextInfo", "2018-count-only-text-info").is_none());
    }

    #[test]
    fn adversarial_layout_variant_unknown_entries_refused() {
        for args in [
            json!({"layout_variants": ["TMPro.TextMeshProUGUI=modern"]}),
            json!({"layout_variants": ["TMPro.TMP_TextInfo=2018-count-only-text-info"]}),
            json!({"layout_variants": ["TMPro.TextMeshProUGUI"]}),
            json!({"layout_variants": [42]}),
            json!({"layout_variants": "TMPro.TextMeshProUGUI=2018-count-only-text-info"}),
        ] {
            let Err(error) = parse_layout_variants(&args) else {
                panic!("entry {args} must be an invalid request");
            };
            assert_eq!(error.code, ErrorCode::InvalidRequest);
        }
    }

    #[test]
    fn validation_layout_variant_decodes_count_only_stream() {
        let index = tmp_fixture_index();
        let builder = tmp_variant_builder(&index);
        let mut decoder = Decoder::new(&builder);
        let value = decoder
            .decode_object(&tmp_root_node(), &tmp_variant_payload(), true)
            .unwrap();
        assert_eq!(
            value,
            json!({
                "m_maskOffset": 9,
                "m_textInfo": {
                    "characterCount": 2,
                    "characterInfo": {"@countonly": 1},
                    "wordInfo": {"@countonly": 0},
                },
            })
        );
    }

    #[test]
    fn adversarial_layout_variant_stream_refused_without_selection() {
        // The same bytes under the DLL layout (no variant
        // selected) refuse: the count-only stream misaligns
        // the ordinary decode. Selection is the only door.
        let index = tmp_fixture_index();
        let builder = LayoutBuilder::new(&index, None);
        let mut decoder = Decoder::new(&builder);
        assert!(
            decoder
                .decode_object(&tmp_root_node(), &tmp_variant_payload(), true)
                .is_err()
        );
    }

    #[test]
    fn adversarial_layout_variant_nonzero_tail_refused() {
        let index = tmp_fixture_index();
        let builder = tmp_variant_builder(&index);
        let mut decoder = Decoder::new(&builder);
        let mut data = tmp_variant_payload();
        let last = data.len() - 1;
        data[last] = 1;
        let error = decoder
            .decode_object(&tmp_root_node(), &data, true)
            .unwrap_err();
        assert_eq!(error.construct, "layout variant tail not zero");
    }

    #[test]
    fn adversarial_layout_variant_on_modern_stream_refused() {
        // A modern-layout stream (array elements inline, no
        // tail) forced under the variant refuses rather
        // than silently mis-decoding.
        let index = tmp_fixture_index();
        let builder = tmp_variant_builder(&index);
        let mut decoder = Decoder::new(&builder);
        let mut data = Vec::new();
        data.extend_from_slice(&2_i32.to_le_bytes());
        data.extend_from_slice(&1_i32.to_le_bytes());
        data.extend_from_slice(&77_i32.to_le_bytes());
        data.extend_from_slice(&0_i32.to_le_bytes());
        data.extend_from_slice(&9_i32.to_le_bytes());
        assert!(
            decoder
                .decode_object(&tmp_root_node(), &data, true)
                .is_err()
        );
    }

    #[test]
    fn decode_bool_array_elements_pack_one_byte() {
        // Corpus shape (GoblinMaster PlayMaker ActionData):
        // a bool class field occupies the 4-byte slot, while
        // bool array elements pack at 1 byte each; the array
        // aligns the stream to 4 after its elements and the
        // following i32 field decodes exactly.
        let builder = empty_builder();
        let mut decoder = Decoder::new(&builder);
        let mut array_node = Node::new("Array".to_string(), NodeKind::Array, -1, 4);
        array_node.elem = Some(Rc::new(Node::prim("bool", "bool", 1, 1)));
        let root = class_node(vec![
            field("alive", Node::prim("bool", "bool", 4, 4)),
            field("flags", array_node),
            field("count", Node::prim("int", "i4", 4, 4)),
        ]);
        let mut data = Vec::new();
        data.extend_from_slice(&1_i32.to_le_bytes()); // alive, 4-byte slot
        data.extend_from_slice(&3_i32.to_le_bytes()); // array count
        data.extend_from_slice(&[1_u8, 1_u8, 0_u8]); // three packed elements
        data.push(0_u8); // stream aligns to 4 after the array
        data.extend_from_slice(&42_i32.to_le_bytes()); // count field
        let value = decoder.decode_object(&root, &data, true).unwrap();
        assert_eq!(value["alive"], json!(true));
        assert_eq!(value["flags"], json!([true, true, false]));
        assert_eq!(value["count"], json!(42));
    }

    /// Field signature: VALUETYPE TypeDef row 2.
    fn sig_valuetype_typedef2() -> Vec<u8> {
        vec![0x06, 0x11, 0x08]
    }

    /// Append a second typedef (row 2), the byte-backed
    /// enum `Game.Link` extending System.Enum (a new
    /// TypeRef, row 2), with the `value__` field every
    /// enum carries.
    fn add_byte_enum_typedef(assembly: &mut AssemblySchema) {
        assembly.type_refs.push(type_ref("Enum", "System"));
        assembly.fields.push(FieldSchema {
            flags: FIELD_PUBLIC,
            name: "value__".to_string(),
            signature: sig_u1(),
        });
        let field_row = assembly.fields.len();
        assembly.type_defs.push(TypeDefSchema {
            extends: Some((TABLE_TYPE_REF, 2)),
            field_begin: field_row,
            field_end: field_row + 1,
            flags: 0,
            method_begin: 1,
            method_end: 1,
            name: "Link".to_string(),
            namespace: "Game".to_string(),
        });
    }

    #[test]
    fn validation_class_byte_enum_widens_to_four() {
        // Corpus shape (GoblinMaster PlayMaker
        // FsmTransition link enums, `: byte` in the DLL):
        // an enum field of a reference type occupies the
        // 4-byte int slot in the stream; the layout widens
        // it and the decode consumes the slot exactly, so
        // the following field lands on its own bytes.
        let mut assembly = fixture_assembly(
            ("System", "Object"),
            vec![
                (FIELD_PUBLIC, "link", sig_valuetype_typedef2()),
                (FIELD_PUBLIC, "hp", sig_i4()),
            ],
            Vec::new(),
        );
        add_byte_enum_typedef(&mut assembly);
        let index = TypeIndex::new(vec![assembly]);
        let builder = LayoutBuilder::new(&index, None);
        let (fields, _skipped) = builder.class_fields(0, 0, None).unwrap();
        assert_eq!(fields[0].node.kind.as_str(), "enum");
        assert_eq!(fields[0].node.size.get(), 4);
        assert_eq!(fields[0].node.align.get(), 4);
        let root = class_node((*fields).clone());
        let mut decoder = Decoder::new(&builder);
        let mut data = Vec::new();
        data.extend_from_slice(&2_i32.to_le_bytes());
        data.extend_from_slice(&150_i32.to_le_bytes());
        let value = decoder.decode_object(&root, &data, true).unwrap();
        assert_eq!(value, json!({"hp": 150, "link": 2}));
    }

    #[test]
    fn validation_struct_byte_enum_packs() {
        // Inside a value type the same enum keeps its
        // underlying width, like a byte field.
        let mut assembly = fixture_assembly(
            ("System", "ValueType"),
            vec![(FIELD_PUBLIC, "link", sig_valuetype_typedef2())],
            Vec::new(),
        );
        add_byte_enum_typedef(&mut assembly);
        let index = TypeIndex::new(vec![assembly]);
        let builder = LayoutBuilder::new(&index, None);
        let (fields, _skipped) = builder.class_fields(0, 0, None).unwrap();
        assert_eq!(fields[0].node.size.get(), 1);
    }

    #[test]
    fn adversarial_packed_byte_enum_stream_refused() {
        // Control: a stream that carries the byte enum
        // packed at its underlying width (the pre-cure
        // reading) must refuse under the widened layout —
        // the 4-byte read runs the following field off
        // the end of the payload.
        let mut assembly = fixture_assembly(
            ("System", "Object"),
            vec![
                (FIELD_PUBLIC, "link", sig_valuetype_typedef2()),
                (FIELD_PUBLIC, "hp", sig_i4()),
            ],
            Vec::new(),
        );
        add_byte_enum_typedef(&mut assembly);
        let index = TypeIndex::new(vec![assembly]);
        let builder = LayoutBuilder::new(&index, None);
        let (fields, _skipped) = builder.class_fields(0, 0, None).unwrap();
        let root = class_node((*fields).clone());
        let mut decoder = Decoder::new(&builder);
        let mut data = vec![2_u8];
        data.extend_from_slice(&150_i32.to_le_bytes());
        let error = decoder.decode_object(&root, &data, true).unwrap_err();
        assert_eq!(error.construct, "unexpected end of payload");
    }

    #[test]
    fn validation_value_type_size_rounds_up_to_four() {
        // Layout level: a struct (base ValueType) carrying
        // a single packed byte field has packed size 1;
        // its serialized size is 4.
        let assembly = fixture_assembly(
            ("System", "ValueType"),
            vec![(FIELD_PUBLIC, "value", sig_u1())],
            Vec::new(),
        );
        let index = TypeIndex::new(vec![assembly]);
        let builder = LayoutBuilder::new(&index, None);
        let node = builder
            .node_for_class(0, 0, "attr", None, None)
            .unwrap()
            .expect("struct node");
        assert!(node.value_type);
        builder.class_node_fields(&node).unwrap();
        assert_eq!(node.size.get(), 4);
    }

    #[test]
    fn validation_value_type_array_elements_pad_to_size() {
        // Decoder level, the MagicaCloth2 shape: an array
        // of a one-byte struct followed by a bool. Each
        // element occupies a 4-byte slot in the stream;
        // the bool after the array reads its own slot.
        let builder = empty_builder();
        let mut decoder = Decoder::new(&builder);
        let mut attr = class_node(vec![field("value", Node::prim("byte", "u1", 1, 1))]);
        attr.value_type = true;
        attr.size.set(4);
        let mut array_node = Node::new("Array".to_string(), NodeKind::Array, -1, 4);
        array_node.elem = Some(Rc::new(attr));
        let root = class_node(vec![
            field("attributes", array_node),
            field("userEdit", Node::prim("bool", "bool", 4, 4)),
        ]);
        let mut data = Vec::new();
        data.extend_from_slice(&2_i32.to_le_bytes());
        data.extend_from_slice(&[1, 0, 0, 0]);
        data.extend_from_slice(&[2, 0, 0, 0]);
        data.extend_from_slice(&1_i32.to_le_bytes());
        let value = decoder.decode_object(&root, &data, true).unwrap();
        assert_eq!(
            value,
            json!({"attributes": [{"value": 1}, {"value": 2}], "userEdit": true})
        );
    }

    #[test]
    fn adversarial_value_type_unpadded_stream_refused() {
        // The pre-fill reading of the same shape: elements
        // packed at 1 byte under-consume the stream and
        // the bool lands out of range -- the refusal the
        // BDSM Oasis census recorded 154 times.
        let builder = empty_builder();
        let mut decoder = Decoder::new(&builder);
        let attr = class_node(vec![field("value", Node::prim("byte", "u1", 1, 1))]);
        let mut array_node = Node::new("Array".to_string(), NodeKind::Array, -1, 4);
        array_node.elem = Some(Rc::new(attr));
        let root = class_node(vec![
            field("attributes", array_node),
            field("userEdit", Node::prim("bool", "bool", 4, 4)),
        ]);
        let mut data = Vec::new();
        data.extend_from_slice(&2_i32.to_le_bytes());
        data.extend_from_slice(&[1, 0, 0, 0]);
        data.extend_from_slice(&[2, 0, 0, 0]);
        data.extend_from_slice(&1_i32.to_le_bytes());
        let error = decoder.decode_object(&root, &data, true).unwrap_err();
        assert_eq!(error.construct, "bool value out of range");
    }

    #[test]
    fn adversarial_decode_negative_array_count_refused() {
        let builder = empty_builder();
        let mut decoder = Decoder::new(&builder);
        let mut array_node = Node::new("Array".to_string(), NodeKind::Array, -1, 4);
        array_node.elem = Some(Rc::new(Node::prim("int", "i4", 4, 4)));
        let root = class_node(vec![field("values", array_node)]);
        let data = (-1_i32).to_le_bytes().to_vec();
        let error = decoder.decode_object(&root, &data, true).unwrap_err();
        assert_eq!(error.construct, "array count out of bounds");
    }

    #[test]
    fn validation_decode_nested_struct_float_values() {
        // Positive control for the nested-struct float
        // cure: a root class holding an inner struct with
        // three r4 fields and a trailing r4, decoded from
        // independently constructed little-endian bytes.
        // The expected values are known before decoding:
        // (0.5, -0.407, 20.0) and a scale of 0.45 — the
        // same magnitudes the JinkakuHaisetsu controls of
        // record carry (Vignette centre 0.5, DynamicBone
        // damping 0.45).
        let builder = empty_builder();
        let mut decoder = Decoder::new(&builder);
        let inner = class_node(vec![
            field("x", Node::prim("float", "r4", 4, 4)),
            field("y", Node::prim("float", "r4", 4, 4)),
            field("z", Node::prim("float", "r4", 4, 4)),
        ]);
        let root = class_node(vec![
            field("id", Node::prim("int", "i4", 4, 4)),
            field("offset", inner),
            field("damping", Node::prim("float", "r4", 4, 4)),
        ]);
        let mut data = Vec::new();
        data.extend_from_slice(&7_i32.to_le_bytes());
        data.extend_from_slice(&0.5_f32.to_le_bytes());
        data.extend_from_slice(&(-0.407_f32).to_le_bytes());
        data.extend_from_slice(&20.0_f32.to_le_bytes());
        data.extend_from_slice(&0.45_f32.to_le_bytes());
        let value = decoder.decode_object(&root, &data, true).unwrap();
        let hex = |v: &Value| v["@r4"].as_str().unwrap().to_string();
        assert_eq!(hex(&value["offset"]["x"]), "3f000000");
        assert_eq!(float_from_r4_hex(&hex(&value["offset"]["x"])).unwrap(), 0.5);
        assert_eq!(
            float_from_r4_hex(&hex(&value["offset"]["y"])).unwrap(),
            -0.407_f32
        );
        assert_eq!(
            float_from_r4_hex(&hex(&value["offset"]["z"])).unwrap(),
            20.0
        );
        assert_eq!(float_from_r4_hex(&hex(&value["damping"])).unwrap(), 0.45);
    }

    #[test]
    fn validation_r4_hex_is_bit_pattern_not_stream_bytes() {
        // Known bit patterns, independently stated:
        // 1.0, 0.5, 0.025, 0.6 and the r8 pattern for 1.0.
        assert_eq!(float_from_r4_hex("3f800000").unwrap(), 1.0);
        assert_eq!(float_from_r4_hex("3f000000").unwrap(), 0.5);
        assert_eq!(float_from_r4_hex("3ccccccd").unwrap(), 0.025_f32);
        assert_eq!(float_from_r4_hex("3f19999a").unwrap(), 0.6_f32);
        assert_eq!(float_from_r8_hex("3ff0000000000000").unwrap(), 1.0);
    }

    #[test]
    fn adversarial_r4_hex_byte_swap_denormal_refused() {
        // The defect this cure names: interpreting the
        // hex as stream-order bytes and unpacking them
        // little-endian turns 1.0f into a denormal near
        // 4.6e-41. The helper must not produce it, and
        // malformed encodings refuse by name.
        let swapped = f32::from_le_bytes([0x3f, 0x80, 0x00, 0x00]);
        assert!(swapped > 0.0 && swapped < 1e-40, "control: {swapped}");
        assert_eq!(float_from_r4_hex("3f800000").unwrap(), 1.0);
        assert_ne!(float_from_r4_hex("3f800000").unwrap(), swapped);
        let Err(error) = float_from_r4_hex("3f80000") else {
            panic!("short r4 hex must refuse");
        };
        assert_eq!(error.construct, "r4 hex length");
        let Err(error) = float_from_r4_hex("zz800000") else {
            panic!("non-hex r4 must refuse");
        };
        assert_eq!(error.construct, "r4 hex digits");
        let Err(error) = float_from_r8_hex("3ff000000000000") else {
            panic!("short r8 hex must refuse");
        };
        assert_eq!(error.construct, "r8 hex length");
    }

    #[test]
    fn validation_canonical_json_matches_prototype_encoding() {
        let value = json!({
            "@r4": "3f800000",
            "label": "café \"quoted\"\nline",
            "nums": [1, -2, 3],
            "nested": {"b": 1, "a": [true, null]},
        });
        let canonical = canonical_json(&value);
        assert_eq!(
            canonical,
            "{\"@r4\":\"3f800000\",\"label\":\"café \\\"quoted\\\"\\nline\",\"nested\":{\"a\":[true,null],\"b\":1},\"nums\":[1,-2,3]}"
        );
        assert_eq!(value_digest(&value), sha256_hex(canonical.as_bytes()));
    }

    #[test]
    fn validation_serialize_reference_on_int_field_decodes_inline() {
        // Corpus shape (Aura2 EnemyConfig.Level, int32): a
        // [SerializeReference] attribute on a primitive field
        // is inert; the field occupies its ordinary inline
        // slot and carries no managed-reference id, so the
        // object carries no reference block either.
        let assembly = fixture_assembly(
            ("System", "Object"),
            vec![(0, "level", sig_i4()), (FIELD_PUBLIC, "hp", sig_i4())],
            vec![(1, "UnityEngine.SerializeReference")],
        );
        let index = TypeIndex::new(vec![assembly]);
        let builder = LayoutBuilder::new(&index, None);
        let (fields, _skipped) = builder.class_fields(0, 0, None).unwrap();
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].node.kind.as_str(), "prim");
        let root = class_node((*fields).clone());
        let mut decoder = Decoder::new(&builder);
        let mut data = Vec::new();
        data.extend_from_slice(&7_i32.to_le_bytes());
        data.extend_from_slice(&150_i32.to_le_bytes());
        let value = decoder.decode_object(&root, &data, true).unwrap();
        assert_eq!(value, json!({"hp": 150, "level": 7}));
    }

    #[test]
    fn adversarial_serialize_reference_on_int_trailing_garbage_refused() {
        // Planted control for the inert-primitive shape: the
        // inline decode is still governed by exact
        // consumption, so trailing garbage refuses by name
        // rather than decoding a prefix.
        let assembly = fixture_assembly(
            ("System", "Object"),
            vec![(0, "level", sig_i4()), (FIELD_PUBLIC, "hp", sig_i4())],
            vec![(1, "UnityEngine.SerializeReference")],
        );
        let index = TypeIndex::new(vec![assembly]);
        let builder = LayoutBuilder::new(&index, None);
        let (fields, _skipped) = builder.class_fields(0, 0, None).unwrap();
        let root = class_node((*fields).clone());
        let mut decoder = Decoder::new(&builder);
        let mut data = Vec::new();
        data.extend_from_slice(&7_i32.to_le_bytes());
        data.extend_from_slice(&150_i32.to_le_bytes());
        data.push(0);
        let error = decoder.decode_object(&root, &data, true).unwrap_err();
        assert_eq!(error.construct, "byte consumption mismatch");
        assert_eq!(error.detail, "consumed 8 of 9");
    }

    #[test]
    fn validation_serialize_reference_on_string_serializes_inline() {
        // Supersedes the earlier adversarial boundary
        // (adversarial_serialize_reference_on_string_still_
        // refused_by_name, struck 2026-12-05): game #15's
        // PictureContent carries [SerializeReference] on
        // its string field m_showFlagName (the attribute is
        // present in the IL2CPP metadata, read independently
        // by two attribute readers), and its payloads carry
        // the string inline — a hand parse of
        // sharedassets2.assets path 12981 reads the value
        // "EncountEnemy1" in place and consumes the payload
        // exactly (124 of 124 bytes). A string is a sealed
        // value in the stream, never a managed reference, so
        // the attribute is inert on it exactly as on a sized
        // primitive; the class builds and the field decodes
        // as an ordinary string.
        let assembly = fixture_assembly(
            ("System", "Object"),
            vec![(0, "label", sig_string())],
            vec![(1, "UnityEngine.SerializeReference")],
        );
        let index = TypeIndex::new(vec![assembly]);
        let builder = LayoutBuilder::new(&index, None);
        let (fields, _skipped) = builder.class_fields(0, 0, None).unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].name, "label");
        let root = class_node((*fields).clone());
        let mut decoder = Decoder::new(&builder);
        let mut data = Vec::new();
        data.extend_from_slice(&5_i32.to_le_bytes());
        data.extend_from_slice(b"flag1");
        data.push(0);
        data.extend_from_slice(&[0, 0]);
        let value = decoder.decode_object(&root, &data, true).unwrap();
        assert_eq!(value["label"], json!("flag1"));
    }

    #[test]
    fn adversarial_serialize_reference_on_multidim_array_refused_by_name() {
        // The adversarial boundary that remains: a
        // multi-dimensional array is not a reference shape
        // either (managed references are single references
        // or one-dimensional collections), and it is not a
        // value shape the inert rule covers, so it still
        // refuses by the original named construct.
        let assembly = fixture_assembly(
            ("System", "Object"),
            vec![(0, "grid", sig_multidim_i4())],
            vec![(1, "UnityEngine.SerializeReference")],
        );
        let index = TypeIndex::new(vec![assembly]);
        let builder = LayoutBuilder::new(&index, None);
        let Err(error) = builder.class_fields(0, 0, None) else {
            panic!("[SerializeReference] on a multi-dimensional array must refuse by name");
        };
        assert_eq!(
            error.construct,
            "[SerializeReference] on non-reference type"
        );
        assert_eq!(error.detail, "grid");
    }

    /// Field signature: rank-1 ARRAY of i4 with no sizes or
    /// bounds (a multi-dimensional array shape).
    fn sig_multidim_i4() -> Vec<u8> {
        vec![0x06, 0x14, 0x08, 0x01, 0x00, 0x00]
    }

    /// Field signature: SZARRAY of CLASS TypeDef row 2.
    fn sig_array_of_typedef2() -> Vec<u8> {
        vec![0x06, 0x1D, 0x12, 0x08]
    }

    /// Append a second typedef (row 2) named `Entry` in
    /// namespace `Game` to a fixture assembly, with one
    /// public i4 field `v` and the given TypeDef flags.
    fn add_entry_typedef(assembly: &mut AssemblySchema, flags: u32) {
        assembly.fields.push(FieldSchema {
            flags: FIELD_PUBLIC,
            name: "v".to_string(),
            signature: sig_i4(),
        });
        let field_row = assembly.fields.len();
        assembly.type_defs.push(TypeDefSchema {
            extends: Some((TABLE_TYPE_REF, 1)),
            field_begin: field_row,
            field_end: field_row + 1,
            flags,
            method_begin: 1,
            method_end: 1,
            name: "Entry".to_string(),
            namespace: "Game".to_string(),
        });
    }

    #[test]
    fn validation_abstract_class_array_field_carries_no_bytes() {
        // Corpus shape (Aura2 EnemyConfig.Conditions, an
        // abstract BaseBattleConditionData[]): Unity writes
        // no bytes for the field, so the layout skips it by
        // name and the remaining fields decode exactly.
        let mut assembly = fixture_assembly(
            ("System", "Object"),
            vec![
                (FIELD_PUBLIC, "items", sig_array_of_typedef2()),
                (FIELD_PUBLIC, "hp", sig_i4()),
            ],
            Vec::new(),
        );
        add_entry_typedef(&mut assembly, TYPE_ABSTRACT);
        let index = TypeIndex::new(vec![assembly]);
        let builder = LayoutBuilder::new(&index, None);
        let (fields, skipped) = builder.class_fields(0, 0, None).unwrap();
        let names: Vec<&str> = fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["hp"]);
        assert_eq!(
            skipped.as_slice(),
            &[(
                "items".to_string(),
                "abstract class type not serialized by Unity".to_string()
            )]
        );
        let root = class_node((*fields).clone());
        let mut decoder = Decoder::new(&builder);
        let data = 150_i32.to_le_bytes().to_vec();
        let value = decoder.decode_object(&root, &data, true).unwrap();
        assert_eq!(value, json!({"hp": 150}));
        // Exact consumption still governs: trailing garbage
        // after the skipped field's object refuses by name.
        let mut data = 150_i32.to_le_bytes().to_vec();
        data.push(0);
        let error = decoder.decode_object(&root, &data, true).unwrap_err();
        assert_eq!(error.construct, "byte consumption mismatch");
    }

    #[test]
    fn adversarial_concrete_class_array_field_not_skipped() {
        // Control: the abstract skip must not swallow an
        // array of a concrete class, which Unity serializes
        // inline element by element.
        let mut assembly = fixture_assembly(
            ("System", "Object"),
            vec![
                (FIELD_PUBLIC, "items", sig_array_of_typedef2()),
                (FIELD_PUBLIC, "hp", sig_i4()),
            ],
            Vec::new(),
        );
        add_entry_typedef(&mut assembly, 0);
        let index = TypeIndex::new(vec![assembly]);
        let builder = LayoutBuilder::new(&index, None);
        let (fields, skipped) = builder.class_fields(0, 0, None).unwrap();
        let names: Vec<&str> = fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["items", "hp"]);
        assert!(skipped.is_empty());
        let root = class_node((*fields).clone());
        let mut decoder = Decoder::new(&builder);
        let mut data = Vec::new();
        data.extend_from_slice(&2_i32.to_le_bytes());
        data.extend_from_slice(&5_i32.to_le_bytes());
        data.extend_from_slice(&6_i32.to_le_bytes());
        data.extend_from_slice(&9_i32.to_le_bytes());
        let value = decoder.decode_object(&root, &data, true).unwrap();
        assert_eq!(value, json!({"hp": 9, "items": [{"v": 5}, {"v": 6}]}));
    }

    #[test]
    fn validation_managed_reference_block_roundtrip() {
        // Assembly "Asm" with class Game.Thing { public i4 v }.
        let mut assembly = fixture_assembly(
            ("System", "Object"),
            vec![(FIELD_PUBLIC, "v", sig_i4())],
            Vec::new(),
        );
        assembly.type_defs[0].name = "Thing".to_string();
        let index = TypeIndex::new(vec![assembly]);
        let builder = LayoutBuilder::new(&index, None);
        let mut decoder = Decoder::new(&builder);
        let root = class_node(vec![field(
            "link",
            Node::new("managedref".to_string(), NodeKind::Ref, -1, 4),
        )]);
        let mut data = Vec::new();
        data.extend_from_slice(&5_i64.to_le_bytes()); // rid
        data.extend_from_slice(&2_i32.to_le_bytes()); // block marker
        data.extend_from_slice(&1_i32.to_le_bytes()); // entry count
        data.extend_from_slice(&5_i64.to_le_bytes()); // entry rid
        for text in ["Thing", "Game", "Asm"] {
            data.extend_from_slice(&i32::try_from(text.len()).unwrap().to_le_bytes());
            data.extend_from_slice(text.as_bytes());
            while !data.len().is_multiple_of(4) {
                data.push(0);
            }
        }
        data.extend_from_slice(&7_i32.to_le_bytes()); // Thing.v
        let value = decoder.decode_object(&root, &data, true).unwrap();
        assert_eq!(
            value,
            json!({"link": {"@ref": {
                "assembly": "Asm",
                "data": {"v": 7},
                "type": "Game.Thing",
            }}})
        );
    }

    #[test]
    fn validation_managed_reference_empty_type_entry_is_null() {
        // Planted control for the corpus-measured null
        // entry: a ref-block entry whose (class, namespace,
        // assembly) triple is empty carries NO data bytes
        // and resolves references to its rid to null, while
        // a non-empty unknown type still refuses by name.
        let mut assembly = fixture_assembly(
            ("System", "Object"),
            vec![(FIELD_PUBLIC, "v", sig_i4())],
            Vec::new(),
        );
        assembly.type_defs[0].name = "Thing".to_string();
        let index = TypeIndex::new(vec![assembly]);
        let builder = LayoutBuilder::new(&index, None);
        let root = class_node(vec![
            field(
                "link",
                Node::new("managedref".to_string(), NodeKind::Ref, -1, 4),
            ),
            field(
                "link2",
                Node::new("managedref".to_string(), NodeKind::Ref, -1, 4),
            ),
        ]);
        let push_str = |data: &mut Vec<u8>, text: &str| {
            data.extend_from_slice(&i32::try_from(text.len()).unwrap().to_le_bytes());
            data.extend_from_slice(text.as_bytes());
            while !data.len().is_multiple_of(4) {
                data.push(0);
            }
        };
        let mut data = Vec::new();
        data.extend_from_slice(&(-2_i64).to_le_bytes()); // link rid
        data.extend_from_slice(&5_i64.to_le_bytes()); // link2 rid
        data.extend_from_slice(&2_i32.to_le_bytes()); // block marker
        data.extend_from_slice(&2_i32.to_le_bytes()); // entry count
        data.extend_from_slice(&(-2_i64).to_le_bytes()); // null entry rid
        for _ in 0..3 {
            push_str(&mut data, ""); // empty triple, no data follows
        }
        data.extend_from_slice(&5_i64.to_le_bytes()); // Thing entry rid
        for text in ["Thing", "Game", "Asm"] {
            push_str(&mut data, text);
        }
        data.extend_from_slice(&7_i32.to_le_bytes()); // Thing.v
        let mut decoder = Decoder::new(&builder);
        let value = decoder.decode_object(&root, &data, true).unwrap();
        assert_eq!(
            value,
            json!({"link": null, "link2": {"@ref": {
                "assembly": "Asm",
                "data": {"v": 7},
                "type": "Game.Thing",
            }}})
        );
        // Negative half: a non-empty triple naming no known
        // type still refuses by name.
        let mut data = Vec::new();
        data.extend_from_slice(&5_i64.to_le_bytes());
        data.extend_from_slice(&2_i32.to_le_bytes());
        data.extend_from_slice(&1_i32.to_le_bytes());
        data.extend_from_slice(&5_i64.to_le_bytes());
        for text in ["Ghost", "Game", "Asm"] {
            push_str(&mut data, text);
        }
        let root = class_node(vec![field(
            "link",
            Node::new("managedref".to_string(), NodeKind::Ref, -1, 4),
        )]);
        let mut decoder = Decoder::new(&builder);
        let error = decoder.decode_object(&root, &data, true).unwrap_err();
        assert_eq!(error.construct, "managed reference type not found");
    }

    #[test]
    fn validation_unity_version_parsing() {
        assert_eq!(parse_unity_version(Some("2021.3.45f1")), Some((2021, 3)));
        assert_eq!(parse_unity_version(Some("6000.0.26f1")), Some((6000, 0)));
        assert_eq!(parse_unity_version(Some("2023.1.20f1")), Some((2023, 1)));
        assert_eq!(parse_unity_version(Some("5.6.7f1")), Some((5, 6)));
        assert_eq!(parse_unity_version(None), None);
        assert_eq!(parse_unity_version(Some("")), None);
        assert_eq!(parse_unity_version(Some("unknown")), None);
    }

    #[test]
    fn validation_gradient_size_follows_unity_era() {
        // The two corpus-proven sizes and the boundary
        // between them (see opaque_layout).
        assert_eq!(
            opaque_layout("UnityEngine", "Gradient", Some((2021, 3))),
            Some(168)
        );
        assert_eq!(
            opaque_layout("UnityEngine", "Gradient", Some((2022, 3))),
            Some(168)
        );
        assert_eq!(
            opaque_layout("UnityEngine", "Gradient", Some((2023, 1))),
            Some(164)
        );
        assert_eq!(
            opaque_layout("UnityEngine", "Gradient", Some((6000, 0))),
            Some(164)
        );
        // Unknown version: the classic size, the behaviour
        // this reader shipped before the cure.
        assert_eq!(opaque_layout("UnityEngine", "Gradient", None), Some(168));
        assert_eq!(
            opaque_layout("UnityEngine", "Keyframe", Some((6000, 0))),
            None
        );
    }

    /// An assembly whose Widget carries one Gradient field:
    /// TypeDef row 1 is Game.Widget extending System.Object,
    /// row 2 is UnityEngine.Gradient extending System.Object
    /// with no managed fields (its serialized form is
    /// native-written; see opaque_layout).
    fn gradient_fixture() -> AssemblySchema {
        AssemblySchema {
            assembly_refs: vec!["mscorlib".to_string()],
            attributes: BTreeMap::new(),
            class_layouts: BTreeMap::new(),
            field_layouts: BTreeMap::new(),
            fields: vec![FieldSchema {
                flags: FIELD_PUBLIC,
                name: "gradient".to_string(),
                // FIELD, CLASS, TypeDefOrRef coded index of
                // TypeDef row 2: (2 << 2) | 0.
                signature: vec![0x06, 0x12, 0x08],
            }],
            name: "Asm".to_string(),
            type_defs: vec![
                TypeDefSchema {
                    extends: Some((TABLE_TYPE_REF, 1)),
                    field_begin: 1,
                    field_end: 2,
                    flags: 0,
                    method_begin: 1,
                    method_end: 1,
                    name: "Widget".to_string(),
                    namespace: "Game".to_string(),
                },
                TypeDefSchema {
                    extends: Some((TABLE_TYPE_REF, 1)),
                    field_begin: 2,
                    field_end: 2,
                    flags: 0,
                    method_begin: 1,
                    method_end: 1,
                    name: "Gradient".to_string(),
                    namespace: "UnityEngine".to_string(),
                },
            ],
            type_refs: vec![type_ref("Object", "System")],
            type_specs: Vec::new(),
        }
    }

    fn gradient_root(index: &TypeIndex, version: Option<(u32, u32)>) -> (LayoutBuilder<'_>, Node) {
        let builder = LayoutBuilder::new(index, version);
        let (fields, _skipped) = builder.class_fields(0, 0, None).unwrap();
        let mut root = Node::new("Widget".to_string(), NodeKind::Class, -1, 1);
        root.class_ref = Some(ClassRef {
            assembly: 0,
            subst: None,
            typedef: 0,
        });
        *root.resolved.borrow_mut() = Some(fields);
        (builder, root)
    }

    #[test]
    fn validation_gradient_blob_decodes_in_its_own_era() {
        let index = TypeIndex::new(vec![gradient_fixture()]);
        // Classic era: a 168-byte blob decodes exactly.
        let (builder, root) = gradient_root(&index, Some((2021, 3)));
        let mut decoder = Decoder::new(&builder);
        let value = decoder.decode_object(&root, &[0_u8; 168], true).unwrap();
        assert_eq!(value["gradient"]["@opaque"], json!("Gradient"));
        assert_eq!(value["gradient"]["len"], json!(168));
        // Repacked era: a 164-byte blob decodes exactly.
        let (builder, root) = gradient_root(&index, Some((6000, 0)));
        let mut decoder = Decoder::new(&builder);
        let value = decoder.decode_object(&root, &[0_u8; 164], true).unwrap();
        assert_eq!(value["gradient"]["@opaque"], json!("Gradient"));
        assert_eq!(value["gradient"]["len"], json!(164));
    }

    #[test]
    fn adversarial_gradient_blob_of_the_other_era_refused() {
        // The planted-error control for the era cure: each
        // era's blob under the other era's size refuses by
        // name -- the refusal family game #23's
        // LensFlareDataSRP hit before the cure, and the one
        // that keeps the size claim falsifiable. A short
        // blob runs off the payload's end; a long one
        // leaves bytes unconsumed.
        let index = TypeIndex::new(vec![gradient_fixture()]);
        let (builder, root) = gradient_root(&index, Some((2021, 3)));
        let mut decoder = Decoder::new(&builder);
        let error = decoder
            .decode_object(&root, &[0_u8; 164], true)
            .unwrap_err();
        assert_eq!(error.construct, "unexpected end of payload");
        let (builder, root) = gradient_root(&index, Some((6000, 0)));
        let mut decoder = Decoder::new(&builder);
        let error = decoder
            .decode_object(&root, &[0_u8; 168], true)
            .unwrap_err();
        assert_eq!(error.construct, "byte consumption mismatch");
    }
}
