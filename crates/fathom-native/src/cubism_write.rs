//! Cubism model writer (sumus C2 lane, 2026-12-27).
//!
//! Writes one Live2D Cubism model set — a `.moc3` binary
//! (version 5), its `.model3.json`, and any physics / motion /
//! expression companions the spec carries — from an
//! estate-authored flat-rig spec: canvas, parts, parameters,
//! art-mesh drawables with per-keyform geometry, parameter
//! bindings, and draw-order groups. This is the write side of
//! the census reader in `cubism.rs`; the section layout below
//! is that reader's verified version-5 map, and the module's
//! round-trip test censuses the written model with the reader
//! itself.
//!
//! Honesty contract — what this writer does NOT do, and why:
//!
//! — **Deformers are written with their keyform data**
//!   (deformer-recovery extension, 2026-12-27). The keyform
//!   data layout was identified arithmetically on seven
//!   shipped specimens, closure exact on 7/7 (lane account:
//!   hatch ~/workspace/live2d-engines-20261227/
//!   FATHOM-DEFORMER-ACCOUNT.md): warp keyform grids pack
//!   at the head of the keyform-position array (entry 71)
//!   in warp-ordinal order, (rows+1) × (cols+1) xy points
//!   per keyform, zero-padded to a multiple of 16 floats,
//!   with per-record scalars at entry 59 and float offsets
//!   at entry 60; rotation keyforms are seven parallel f32
//!   arrays at entries 61-67 (a constant-1.0 scalar, the
//!   angle in degrees, the origin x/y, a per-deformer
//!   scale — 1/pixels-per-unit for root deformers, 1.0 for
//!   nested ones, carried by the spec when it names one -
//!   and two zero fields). The writer emits the
//!   old-generation-complete form: five of the seven
//!   specimens are complete files in exactly this form.
//!   Two new-generation features are NOT emitted — the
//!   entry-60 records past the warp keyforms and the
//!   keyform slots past the drawable-owned ones, seen only
//!   on the two largest specimens; their extents are
//!   identified, their semantics are not, and no spec
//!   field names them. Spec bindings name a drawable or
//!   a deformer target (E2 extension, 2026-12-27): when
//!   any binding names a deformer, every deformer's
//!   keyform count must equal the product of its
//!   bindings' key counts (1 when unbound), and the
//!   writer emits the deformer binding tables (entry 12
//!   unified, entry 18 specific indices, entries 19/25
//!   per-class) the reader cross-checks; a spec with no
//!   deformer bindings keeps the geometry-only form
//!   (no deformer binding tables). Part keyforms
//!   carry no binding reference in the shipped layout:
//!   count field 6 equals the part count on both
//!   new-generation specimens (29/29, 30/30), so parts
//!   hold exactly one keyform and are unbound by the
//!   format's own construction — the part block this
//!   writer emits is that form.
//! — **`.cmo3` is not emitted.** Three estate-held
//!   specimens (CAFF containers, 5.4-28.5 MB) exist, but
//!   their payloads are compressed/enciphered by a route
//!   the estate has not identified — no project text, no
//!   embedded assets recoverable (G-T5 census, 2026-12-27).
//!   A writer scoped on a header shape alone would be
//!   speculative, so none is built.
//! — **Count-info fields this writer cannot verify are
//!   written 0 and named here**: fields 20-22 and 25-31.
//!   Fields the writer sets are the reader-verified
//!   ones (0-5, 9-19) plus field 6 (part count — the
//!   value fathom's own fixture builder and both censused
//!   specimens carry), field 7 (the deformer-keyform
//!   record-space length — the warp keyform total in
//!   the form this writer emits), field 8 (the total
//!   rotation keyform count), and fields 23/24 (each
//!   the sum of fields 9, 7 and 8 — an identity exact
//!   on all seven deformer-recovery specimens, on the
//!   G-T5 specimen fit, and enforced by the real
//!   Core's consistency check). Load-testing against
//!   the real Cubism Core (see the SDK-loadability
//!   note below) shows the zeroed fields are not what
//!   the Core's load path refuses: revive, initialize
//!   and update all accept the file; the remaining
//!   refusal is the consistency audit described in
//!   that note.
//! — **Bindings are emitted in the shipped structure**
//!   (identified 2026-12-27, closure-verified on 118/118
//!   shipped specimens): parameter bindings form a global
//!   table owned per parameter (entries 56/57); their keys
//!   are concatenated into the keys array (entry 77) with
//!   begins (75) and counts (76); each bound drawable or
//!   deformer gets one keyform binding whose axes — its
//!   bindings, in the order the spec lists them for that
//!   target — are flattened into the
//!   parameter-binding-index table
//!   (entry 72) with begins/counts at entries 73/74;
//!   entry 34 records each drawable's keyform binding
//!   and entries 12/19/25 record each deformer's.
//!   Keyform binding 0 is the empty binding (zero axes);
//!   unbound drawables reference it — the shipped
//!   convention in 119/119 specimens, with no -1 object
//!   references anywhere. Count fields 11, 12 and 14 carry
//!   the three table lengths. The C2-era emission (entry
//!   72 as per-binding drawable indices, entry 73 as
//!   per-binding keyform begins, no keyform-binding
//!   layer, no keys) was this writer's own convention and
//!   did not match the shipped format; it is superseded.
//! - **Part-block arrays (entries 4–8)** are emitted in the
//!   shape both censused specimens carry for parts with
//!   exactly one keyform each — zeros, the identity, and
//!   three all-ones arrays; v1 parts carry exactly one
//!   keyform by construction. Their individual semantics are
//!   pattern-level evidence, stated as such.
//! - Sections the writer does not emit take the next
//!   emitted section's offset, entries past the shipped
//!   table's used range (152) are zero, and the file size
//!   is padded to a 64-byte multiple — the shipped offset
//!   table shape (9/9 distinct v5 specimens). The C2 text
//!   claimed un-emitted sections point at the file's end
//!   as "the shipped files' own convention"; that was
//!   wrong — it makes neighbouring-offset section sizes
//!   negative, and the real Cubism Core refuses such a
//!   file (see the SDK-loadability note below).
//! - **SDK loadability (verified 2026-12-27, G-T5).**
//!   Route: the estate-held Cubism Core for Windows
//!   5.1.0 DLL (from a shipped title's plug-ins) run
//!   under Wine on primo, driving csmReviveMocInPlace /
//!   csmHasMocConsistency / csmInitializeModelInPlace /
//!   csmUpdateModel through a small C harness; a
//!   single-file Cubism Core for Web 4.2.2 covers
//!   version 4 and below. Controls: the shipped
//!   atomholly model (version 5) revives, initializes
//!   and updates in Core 5.1.0; the shipped dora_cut
//!   model (version 4) loads in Core 4.2.2. Estate-
//!   written files: revive, initialize and update
//!   all pass in Core 5.1.0 - the unbound fixture,
//!   the single-bound fixture and the full
//!   two-drawable bound C2 fixture alike (counts
//!   read back by the Core: 3 parameters, 2
//!   drawables, 2 parts on the C2 fixture). The
//!   initialize fault that stood through several
//!   fix rounds was root-caused inside the Core:
//!   during initialization it converts entry 103's
//!   per-parameter key indices into pointers written
//!   into entry 102's reserve; with 102/103
//!   un-emitted, the offset-table completion made
//!   them share a live section's offset, the
//!   conversion overwrote that section (entry 107),
//!   and the keyform gather faulted on the pointer
//!   read as an index (Core RVA 0xf034). Emitting
//!   entries 102/103/104 in the shipped shapes, plus
//!   entry 107 and the sized sections below, cured
//!   it. The last refusal, csmHasMocConsistency,
//!   was closed 2026-12-27 (E2): the checker ranges
//!   over essentially the whole section table, and
//!   two writer defects fed it — sections were
//!   packed back-to-back instead of following the
//!   shipped span laws (array sections span their
//!   content rounded up to a 64-byte multiple from
//!   their own start; ID sections span their
//!   content plus padding to the next 64-byte
//!   boundary; entries 2/10/32/49/71 span exactly
//!   their content — laws fitted on four specimens,
//!   exact on all four), and the runtime sections
//!   were un-emitted (now emitted as zero blocks at
//!   their law sizes; the differential of record
//!   showed the checker requires their presence
//!   whenever the driving counts are non-zero).
//!   One content is validated at the checker's data
//!   stage: entry 22, the per-warp vertex counts
//!   (rows+1)×(cols+1), now written for real
//!   (bisection of record: every other runtime
//!   content passes as zeros). With those, the
//!   bound fixture returns consistency 1 alongside
//!   revive/initialize/update in Core 5.1.0.
//!   Residuals: entry 90's span law fits no count
//!   expression on the specimens (it is glue-driven
//!   and spans 0 while glue is 0, matching this
//!   writer's un-emitted form); the runtime arrays'
//!   shipped contents (per-drawable -1 tables,
//!   per-part 500.0 tables, sequential index
//!   tables) are the runtime's own scratch in
//!   shipped files and are written as zeros, which
//!   both the loader and the checker accept on the
//!   fixture.
//! - **The runtime sections are emitted in the
//!   shipped shapes**: entry 107 (per-drawable
//!   keyform begins in the unified keyform space;
//!   the Core's initializer reads it per drawable -
//!   without it even an unbound fixture faults),
//!   entries 102/103/104 (the parameter-key reserve
//!   and tables of the SDK note), entries 2, 37, 38,
//!   49, 54, 55 and 83 (sized reserves and flag
//!   blocks whose shapes the censused specimens
//!   fix exactly; see the constants' notes).
//!
//! Keyform order convention: a drawable bound by parameters
//! p1, p2, … (in the order its bindings are listed) with key
//! counts k1, k2, … holds k1 × k2 × … keyforms, ordered with
//! p1's key index varying FASTEST — the shipped convention,
//! verified by interpolation displacement on shipped models
//! (the C2 text said slowest; that was wrong and is struck).
//! The writer validates the supplied keyform count against
//! that product; spec authors supply positions in that
//! order.
//!
//! Clean-room note: this is format work from fathom's own
//! recovered census data. No Live2D SDK code or headers are
//! used; `.moc3` is Live2D Inc.'s proprietary format and this
//! writer is an interop exporter, not a format adoption.

use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::limits::{
    CUBISM_ART_MESH_KEYFORMS_MAX, CUBISM_DRAWABLE_MASKS_MAX, CUBISM_DRAWABLES_MAX,
    CUBISM_ID_SLOT_BYTES, CUBISM_KEYFORM_POSITIONS_MAX, CUBISM_PARAMETERS_MAX, CUBISM_PARTS_MAX,
    CUBISM_POSITION_INDICES_MAX, CUBISM_UV_VALUES_MAX,
};
use fathom_core::paths;
use fathom_core::registry::{Registry, require_str};

/// Offset-table entries in the version-5 layout (shipped
/// files carry 480; the count-info entry terminates the
/// table, so the count info lands at 64 + 480 × 4 = 1984,
/// the offset observed in shipped specimens).
const ENTRY_COUNT: usize = 480;
/// The count-info block's size in shipped files (the canvas
/// section follows it at +256).
const COUNT_INFO_BYTES: usize = 256;

/// Offset-table entries the shipped layout uses: entries
/// 0..151 carry the section offsets (non-decreasing; an
/// un-emitted section shares the next emitted section's
/// offset and trailing empties point at the file's end),
/// and entries 152..479 are zero — the shape of every
/// censused v5 specimen (9/9 distinct files).
const OFFSET_TABLE_USED_ENTRIES: usize = 152;

// Offset-table entry indices — the reader's verified map in
// cubism.rs. The round-trip test fails if these drift from
// the reader's.
const COUNT_INFO_ENTRY: usize = 0;
const CANVAS_INFO_ENTRY: usize = 1;
const PART_IDS_ENTRY: usize = 3;
const PART_BLOCK_ZERO_ENTRY: usize = 4;
const PART_KEYFORM_BEGINS_ENTRY: usize = 5;
const PART_BLOCK_ONES_A_ENTRY: usize = 6;
const PART_BLOCK_ONES_B_ENTRY: usize = 7;
const PART_BLOCK_ONES_C_ENTRY: usize = 8;
const PART_PARENT_INDICES_ENTRY: usize = 9;
const DEFORMER_IDS_ENTRY: usize = 11;
const DEFORMER_KEYFORM_BINDING_ENTRY: usize = 12;
const DEFORMER_PARENT_PART_ENTRY: usize = 15;
const DEFORMER_PARENT_DEFORMER_ENTRY: usize = 16;
const DEFORMER_TYPES_ENTRY: usize = 17;
const DEFORMER_SPECIFIC_INDICES_ENTRY: usize = 18;
const WARP_KEYFORM_BINDING_ENTRY: usize = 19;
const WARP_KEYFORM_BEGINS_ENTRY: usize = 20;
const WARP_KEYFORM_COUNTS_ENTRY: usize = 21;
const WARP_VERTEX_COUNTS_ENTRY: usize = 22;
const WARP_ROWS_ENTRY: usize = 23;
const WARP_COLS_ENTRY: usize = 24;
const ROTATION_KEYFORM_BINDING_ENTRY: usize = 25;
const ROTATION_KEYFORM_BEGINS_ENTRY: usize = 26;
const ROTATION_KEYFORM_COUNTS_ENTRY: usize = 27;
const ROTATION_BASE_ANGLES_ENTRY: usize = 28;
const DRAWABLE_IDS_ENTRY: usize = 33;
const MESH_KEYFORM_BEGINS_ENTRY: usize = 35;
const MESH_KEYFORM_COUNTS_ENTRY: usize = 36;
const MESH_PARENT_PART_INDICES_ENTRY: usize = 39;
const MESH_PARENT_DEFORMER_INDICES_ENTRY: usize = 40;
const MESH_TEXTURE_NUMBERS_ENTRY: usize = 41;
const DRAWABLE_FLAGS_ENTRY: usize = 42;
const MESH_VERTEX_COUNTS_ENTRY: usize = 43;
const MESH_UV_BEGIN_INDICES_ENTRY: usize = 44;
const MESH_POSITION_INDEX_BEGIN_INDICES_ENTRY: usize = 45;
const MESH_POSITION_INDEX_COUNTS_ENTRY: usize = 46;
const MESH_MASK_BEGIN_INDICES_ENTRY: usize = 47;
const MESH_MASK_COUNTS_ENTRY: usize = 48;
const PARAMETER_IDS_ENTRY: usize = 50;
const PARAMETER_MAXIMA_ENTRY: usize = 51;
const PARAMETER_MINIMA_ENTRY: usize = 52;
const PARAMETER_DEFAULTS_ENTRY: usize = 53;
const PARAM_BINDING_BEGINS_ENTRY: usize = 56;
const PARAM_BINDING_COUNTS_ENTRY: usize = 57;
const DEFORMER_KEYFORM_SCALARS_ENTRY: usize = 59;
const DEFORMER_KEYFORM_POSITION_BEGINS_ENTRY: usize = 60;
const ROTATION_KEYFORM_SCALAR_A_ENTRY: usize = 61;
const ROTATION_KEYFORM_ANGLES_ENTRY: usize = 62;
const ROTATION_KEYFORM_ORIGIN_X_ENTRY: usize = 63;
const ROTATION_KEYFORM_ORIGIN_Y_ENTRY: usize = 64;
const ROTATION_KEYFORM_SCALAR_B_ENTRY: usize = 65;
const ROTATION_KEYFORM_FIELD_66_ENTRY: usize = 66;
const ROTATION_KEYFORM_FIELD_67_ENTRY: usize = 67;
const MESH_KEYFORM_OPACITIES_ENTRY: usize = 68;
const MESH_KEYFORM_DRAW_ORDERS_ENTRY: usize = 69;
const MESH_KEYFORM_POSITION_BEGINS_ENTRY: usize = 70;
const KEYFORM_POSITIONS_ENTRY: usize = 71;
const PARAMETER_BINDING_INDEX_ENTRY: usize = 72;
const KEYFORM_BINDING_BEGINS_ENTRY: usize = 73;
const KEYFORM_BINDING_COUNTS_ENTRY: usize = 74;
const BINDING_KEY_BEGINS_ENTRY: usize = 75;
const BINDING_KEY_COUNTS_ENTRY: usize = 76;
const KEYS_ENTRY: usize = 77;
const MESH_KEYFORM_BINDING_ENTRY: usize = 34;
const UVS_ENTRY: usize = 78;
const POSITION_INDICES_ENTRY: usize = 79;
const DRAWABLE_MASKS_ENTRY: usize = 80;
const DRAW_ORDER_GROUP_OBJECT_BEGINS_ENTRY: usize = 81;
const DRAW_ORDER_GROUP_OBJECT_COUNTS_ENTRY: usize = 82;
const DRAW_ORDER_GROUP_MAXIMUMS_ENTRY: usize = 84;
const DRAW_ORDER_GROUP_MINIMUMS_ENTRY: usize = 85;
const DRAW_ORDER_OBJECT_TYPES_ENTRY: usize = 86;
const DRAW_ORDER_OBJECT_INDICES_ENTRY: usize = 87;
/// Per-drawable keyform begins in the runtime's unified
/// keyform space (deformer keyforms first, then meshes):
/// the section the real Cubism Core's model initializer
/// reads per drawable (entry 107; identified 2026-12-27
/// from the Core's own section map and specimen
/// arithmetic - entry 107[i] equals the warp + rotation
/// keyform totals + entry 35[i] on 10/10 specimens).
/// The base is the writer's warp + rotation keyform
/// total (zero for a deformer-free spec, when the
/// content equals entry 35).
const UNIFIED_KEYFORM_BEGINS_ENTRY: usize = 107;
/// Per-part zero reserve, 8 bytes per part (entry 2;
/// zeros in every censused specimen).
const PART_RESERVE_ENTRY: usize = 2;
/// Per-drawable visible flags (entry 37): 1 for every
/// drawable an estate spec authors (specs carry no
/// hidden-drawable state); shipped values are in
/// {0, 1} over the allocated drawable slots.
const MESH_VISIBLE_ENTRY: usize = 37;
/// Per-drawable enabled flags (entry 38); same shape
/// and disposition as entry 37.
const MESH_ENABLED_ENTRY: usize = 38;
/// Per-parameter zero reserve, 8 bytes per parameter
/// (entry 49; zeros in every censused specimen).
const PARAMETER_RESERVE_ENTRY: usize = 49;
/// Per-parameter zero block (entry 54), parameter
/// count rounded up to 16, times 4 bytes; zeros in
/// every censused specimen.
const PARAMETER_BLOCK54_ENTRY: usize = 54;
/// Per-parameter block (entry 55), same span as entry
/// 54: the value 3 on every parameter's slot and zero
/// padding, in every censused specimen (semantics not
/// identified; the shape is what the Core checks).
const PARAMETER_BLOCK55_ENTRY: usize = 55;
/// A 64-byte block whose first i32 is the drawable
/// count and whose remaining bytes are zero (entry
/// 83; same shape in every censused specimen).
const DRAWABLE_COUNT_BLOCK_ENTRY: usize = 83;
/// Reserved zero region the real Cubism Core converts
/// in place during initialization: it writes one
/// 8-byte key pointer per parameter here, built from
/// entry 103's indices and entry 77's base (Core
/// revive/initialize internals, read from the Core's
/// own code and the shipped section shapes, 2026-12-27).
/// Shipped span: parameter count rounded up to 8,
/// times 8 bytes; content is zeros in every specimen.
const PARAMETER_KEY_POINTERS_ENTRY: usize = 102;
/// Per-parameter key begins in the keys array (entry
/// 77) - the runtime form of entries 75/76, one row
/// per parameter. Shipped span: parameter count
/// rounded up to 16, times 4 bytes.
const PARAMETER_KEY_BEGINS_RT_ENTRY: usize = 103;
/// Per-parameter total key counts; on the censused
/// specimens these equal the steps of entry 103.
/// Same shipped span as entry 103.
const PARAMETER_KEY_COUNTS_RT_ENTRY: usize = 104;

fn invalid(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::InvalidRequest, message.into()).with_target("cubism model write")
}

fn resource(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::ResourceConstraint, message.into())
        .with_target("cubism model write")
}

// ----------------------------------------------------------------
// Spec model
// ----------------------------------------------------------------

struct PartSpec {
    id: String,
    parent: i32,
}

struct ParameterSpec {
    id: String,
    min: f32,
    max: f32,
    default: f32,
}

struct KeyformSpec {
    positions: Vec<f32>,
    opacity: f32,
    draw_order: f32,
}

struct DrawableSpec {
    id: String,
    part: i32,
    parent_deformer: i32,
    texture: i32,
    flags: u8,
    uvs: Vec<f32>,
    indices: Vec<i32>,
    masks: Vec<i32>,
    keyforms: Vec<KeyformSpec>,
}

struct WarpKeyformSpec {
    grid: Vec<f32>,
    opacity: f32,
}

struct RotationKeyformSpec {
    angle_degrees: f32,
    origin: [f32; 2],
    opacity: f32,
}

enum DeformerKindSpec {
    Warp {
        rows: i32,
        cols: i32,
        keyforms: Vec<WarpKeyformSpec>,
    },
    Rotation {
        base_angle: f32,
        /// Entry 65's per-deformer value when the spec
        /// carries one; otherwise the writer derives it
        /// by the specimen rule (1/pixels-per-unit for a
        /// root deformer, 1.0 for a nested one).
        keyform_scale: Option<f32>,
        keyforms: Vec<RotationKeyformSpec>,
    },
}

struct DeformerSpec {
    id: String,
    parent_part: i32,
    parent_deformer: i32,
    kind: DeformerKindSpec,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum BindingTarget {
    Drawable(usize),
    Deformer(usize),
}

struct BindingSpec {
    parameter: usize,
    target: BindingTarget,
    keys: Vec<f32>,
}

struct DrawOrderObjectSpec {
    kind: i32, // 0 = drawable, 1 = part (the reader's map)
    index: i32,
}

struct DrawOrderGroupSpec {
    min: i32,
    max: i32,
    objects: Vec<DrawOrderObjectSpec>,
}

struct CompanionSpec {
    group: Option<String>,
    name: String,
    file: String,
    document: Value,
}

struct Spec {
    name: String,
    canvas_ppu: f32,
    canvas_width: f32,
    canvas_height: f32,
    textures: Vec<String>,
    parts: Vec<PartSpec>,
    parameters: Vec<ParameterSpec>,
    deformers: Vec<DeformerSpec>,
    drawables: Vec<DrawableSpec>,
    bindings: Vec<BindingSpec>,
    draw_order_groups: Vec<DrawOrderGroupSpec>,
    eye_blink: Vec<String>,
    lip_sync: Vec<String>,
    physics: Option<Value>,
    motions: Vec<CompanionSpec>,
    expressions: Vec<CompanionSpec>,
}

// ----------------------------------------------------------------
// Spec parsing helpers (closed vocabularies, named refusals)
// ----------------------------------------------------------------

fn field<'a>(obj: &'a Map<String, Value>, key: &str, what: &str) -> Result<&'a Value, FathomError> {
    obj.get(key)
        .ok_or_else(|| invalid(format!("{what} is missing '{key}'")))
}

fn as_object<'a>(value: &'a Value, what: &str) -> Result<&'a Map<String, Value>, FathomError> {
    value
        .as_object()
        .ok_or_else(|| invalid(format!("{what} must be a JSON object")))
}

fn as_array<'a>(value: &'a Value, what: &str) -> Result<&'a Vec<Value>, FathomError> {
    value
        .as_array()
        .ok_or_else(|| invalid(format!("{what} must be a JSON array")))
}

fn as_str<'a>(value: &'a Value, what: &str) -> Result<&'a str, FathomError> {
    value
        .as_str()
        .ok_or_else(|| invalid(format!("{what} must be a string")))
}

fn as_f32(value: &Value, what: &str) -> Result<f32, FathomError> {
    let number = value
        .as_f64()
        .ok_or_else(|| invalid(format!("{what} must be a number")))?;
    let value = number as f32;
    if !value.is_finite() {
        return Err(invalid(format!("{what} is not a finite f32 value")));
    }
    Ok(value)
}

fn as_i32(value: &Value, what: &str) -> Result<i32, FathomError> {
    value
        .as_i64()
        .and_then(|number| i32::try_from(number).ok())
        .ok_or_else(|| invalid(format!("{what} must be an i32 integer")))
}

fn as_f32_array(value: &Value, what: &str) -> Result<Vec<f32>, FathomError> {
    as_array(value, what)?
        .iter()
        .enumerate()
        .map(|(index, item)| as_f32(item, &format!("{what}[{index}]")))
        .collect()
}

fn as_i32_array(value: &Value, what: &str) -> Result<Vec<i32>, FathomError> {
    as_array(value, what)?
        .iter()
        .enumerate()
        .map(|(index, item)| as_i32(item, &format!("{what}[{index}]")))
        .collect()
}

fn check_keys(obj: &Map<String, Value>, allowed: &[&str], what: &str) -> Result<(), FathomError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(invalid(format!("{what} carries unknown key '{key}'")));
        }
    }
    Ok(())
}

/// An ID as the format's 64-byte slots carry it: printable
/// ASCII, 1–63 bytes (one byte of NUL must remain).
fn check_id(id: &str, what: &str) -> Result<(), FathomError> {
    if id.is_empty()
        || id.len() >= CUBISM_ID_SLOT_BYTES
        || !id.bytes().all(|byte| (0x20..=0x7E).contains(&byte))
    {
        return Err(invalid(format!(
            "{what} ID '{id}' does not fit a moc3 ID slot (printable ASCII, 1–63 bytes)"
        )));
    }
    Ok(())
}

fn check_unique(ids: &[String], what: &str) -> Result<(), FathomError> {
    let mut seen = BTreeSet::new();
    for id in ids {
        if !seen.insert(id) {
            return Err(invalid(format!("{what} ID '{id}' is duplicated")));
        }
    }
    Ok(())
}

/// A plain file name for a written artefact: no path
/// separators, no parent references, bounded length.
fn check_file_name(name: &str, what: &str) -> Result<(), FathomError> {
    if name.is_empty()
        || name.len() > 128
        || name.starts_with('.')
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(invalid(format!(
            "{what} '{name}' is not a plain file name ([A-Za-z0-9._-], no leading dot)"
        )));
    }
    Ok(())
}

fn parse_companions(
    value: Option<&Value>,
    what: &str,
    grouped: bool,
) -> Result<Vec<CompanionSpec>, FathomError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let mut companions = Vec::new();
    for (index, item) in as_array(value, what)?.iter().enumerate() {
        let item_what = format!("{what}[{index}]");
        let obj = as_object(item, &item_what)?;
        check_keys(obj, &["group", "name", "file", "document"], &item_what)?;
        let name = as_str(field(obj, "name", &item_what)?, &item_what)?.to_string();
        let file = as_str(field(obj, "file", &item_what)?, &item_what)?.to_string();
        check_file_name(&file, &format!("{item_what} file"))?;
        let document = field(obj, "document", &item_what)?.clone();
        if !document.is_object() {
            return Err(invalid(format!(
                "{item_what} document must be a JSON object"
            )));
        }
        let group = if grouped {
            Some(
                obj.get("group")
                    .map(|value| as_str(value, &item_what).map(str::to_string))
                    .transpose()?
                    .unwrap_or_else(|| "Idle".to_string()),
            )
        } else {
            None
        };
        companions.push(CompanionSpec {
            group,
            name,
            file,
            document,
        });
    }
    Ok(companions)
}

impl Spec {
    fn parse(value: &Value) -> Result<Spec, FathomError> {
        let root = as_object(value, "spec")?;
        check_keys(
            root,
            &[
                "name",
                "canvas",
                "textures",
                "parts",
                "parameters",
                "drawables",
                "bindings",
                "draw_order_groups",
                "groups",
                "physics",
                "motions",
                "expressions",
                "deformers",
            ],
            "spec",
        )?;
        let name = as_str(field(root, "name", "spec")?, "spec name")?.to_string();
        check_file_name(&name, "spec name")?;

        let canvas = as_object(field(root, "canvas", "spec")?, "spec canvas")?;
        check_keys(
            canvas,
            &["pixels_per_unit", "width", "height"],
            "spec canvas",
        )?;
        let canvas_ppu = as_f32(
            field(canvas, "pixels_per_unit", "spec canvas")?,
            "canvas pixels_per_unit",
        )?;
        let canvas_width = as_f32(field(canvas, "width", "spec canvas")?, "canvas width")?;
        let canvas_height = as_f32(field(canvas, "height", "spec canvas")?, "canvas height")?;
        if canvas_ppu <= 0.0 || canvas_width <= 0.0 || canvas_height <= 0.0 {
            return Err(invalid(
                "canvas pixels_per_unit, width, and height must be positive",
            ));
        }

        let mut textures = Vec::new();
        if let Some(value) = root.get("textures") {
            for (index, item) in as_array(value, "spec textures")?.iter().enumerate() {
                let path = as_str(item, &format!("spec textures[{index}]"))?;
                if path.is_empty()
                    || path.starts_with('/')
                    || path.split('/').any(|part| part == ".." || part.is_empty())
                {
                    return Err(invalid(format!(
                        "spec textures[{index}] '{path}' is not a plain relative texture path"
                    )));
                }
                textures.push(path.to_string());
            }
        }

        let mut parts = Vec::new();
        for (index, item) in as_array(field(root, "parts", "spec")?, "spec parts")?
            .iter()
            .enumerate()
        {
            let what = format!("spec parts[{index}]");
            let obj = as_object(item, &what)?;
            check_keys(obj, &["id", "parent"], &what)?;
            parts.push(PartSpec {
                id: as_str(field(obj, "id", &what)?, &what)?.to_string(),
                parent: as_i32(field(obj, "parent", &what)?, &what)?,
            });
        }
        if parts.is_empty() {
            return Err(invalid("spec must name at least one part"));
        }
        if parts.len() > CUBISM_PARTS_MAX {
            return Err(resource(format!(
                "spec names {} parts, over CUBISM_PARTS_MAX ({CUBISM_PARTS_MAX})",
                parts.len()
            )));
        }
        for (index, part) in parts.iter().enumerate() {
            check_id(&part.id, "part")?;
            if part.parent < -1
                || (part.parent >= 0
                    && (part.parent as usize >= parts.len() || part.parent == index as i32))
            {
                return Err(invalid(format!(
                    "part '{}' parent {} does not name another part (or -1 for root)",
                    part.id, part.parent
                )));
            }
        }
        check_unique(
            &parts.iter().map(|part| part.id.clone()).collect::<Vec<_>>(),
            "part",
        )?;

        let mut parameters = Vec::new();
        if let Some(value) = root.get("parameters") {
            for (index, item) in as_array(value, "spec parameters")?.iter().enumerate() {
                let what = format!("spec parameters[{index}]");
                let obj = as_object(item, &what)?;
                check_keys(obj, &["id", "min", "max", "default"], &what)?;
                let parameter = ParameterSpec {
                    id: as_str(field(obj, "id", &what)?, &what)?.to_string(),
                    min: as_f32(field(obj, "min", &what)?, &what)?,
                    max: as_f32(field(obj, "max", &what)?, &what)?,
                    default: as_f32(field(obj, "default", &what)?, &what)?,
                };
                check_id(&parameter.id, "parameter")?;
                if parameter.min > parameter.max
                    || parameter.default < parameter.min
                    || parameter.default > parameter.max
                {
                    return Err(invalid(format!(
                        "parameter '{}' default {} is outside [{}, {}]",
                        parameter.id, parameter.default, parameter.min, parameter.max
                    )));
                }
                parameters.push(parameter);
            }
        }
        if parameters.len() > CUBISM_PARAMETERS_MAX {
            return Err(resource(format!(
                "spec names {} parameters, over CUBISM_PARAMETERS_MAX ({CUBISM_PARAMETERS_MAX})",
                parameters.len()
            )));
        }
        check_unique(
            &parameters
                .iter()
                .map(|parameter| parameter.id.clone())
                .collect::<Vec<_>>(),
            "parameter",
        )?;

        // Deformers: parsed before the drawables, whose
        // parent-deformer indices name them.
        let mut deformers = Vec::new();
        if let Some(value) = root.get("deformers") {
            for (index, item) in as_array(value, "spec deformers")?.iter().enumerate() {
                let what = format!("spec deformers[{index}]");
                let obj = as_object(item, &what)?;
                let id = as_str(field(obj, "id", &what)?, &what)?.to_string();
                check_id(&id, "deformer")?;
                let parent_part = as_i32(field(obj, "parent_part", &what)?, &what)?;
                if parent_part < -1 || (parent_part >= 0 && parent_part as usize >= parts.len()) {
                    return Err(invalid(format!(
                        "{what} parent_part {parent_part} is out of range"
                    )));
                }
                let parent_deformer = as_i32(field(obj, "parent_deformer", &what)?, &what)?;
                if parent_deformer < -1 || parent_deformer == index as i32 {
                    return Err(invalid(format!(
                        "{what} parent_deformer {parent_deformer} does not name another deformer (or -1 for root)"
                    )));
                }
                let kind_name = as_str(field(obj, "type", &what)?, &what)?;
                let kind = match kind_name {
                    "warp" => {
                        check_keys(
                            obj,
                            &[
                                "id",
                                "type",
                                "parent_part",
                                "parent_deformer",
                                "rows",
                                "cols",
                                "keyforms",
                            ],
                            &what,
                        )?;
                        let rows = as_i32(field(obj, "rows", &what)?, &what)?;
                        let cols = as_i32(field(obj, "cols", &what)?, &what)?;
                        if rows <= 0 || cols <= 0 {
                            return Err(invalid(format!(
                                "{what} warp grid {rows}x{cols} must be positive"
                            )));
                        }
                        let grid_floats = (rows as usize + 1) * (cols as usize + 1) * 2;
                        let mut keyforms = Vec::new();
                        for (kf_index, kf) in
                            as_array(field(obj, "keyforms", &what)?, &format!("{what} keyforms"))?
                                .iter()
                                .enumerate()
                        {
                            let kf_what = format!("{what} keyforms[{kf_index}]");
                            let kf_obj = as_object(kf, &kf_what)?;
                            check_keys(kf_obj, &["grid", "opacity"], &kf_what)?;
                            let grid = as_f32_array(
                                field(kf_obj, "grid", &kf_what)?,
                                &format!("{kf_what} grid"),
                            )?;
                            if grid.len() != grid_floats {
                                return Err(invalid(format!(
                                    "{kf_what} grid holds {} values; a {rows}x{cols} warp grid holds {grid_floats} (({rows}+1) x ({cols}+1) points, x/y pairs)",
                                    grid.len()
                                )));
                            }
                            keyforms.push(WarpKeyformSpec {
                                grid,
                                opacity: as_f32(field(kf_obj, "opacity", &kf_what)?, &kf_what)?,
                            });
                        }
                        if keyforms.is_empty() {
                            return Err(invalid(format!("{what} must carry at least one keyform")));
                        }
                        DeformerKindSpec::Warp {
                            rows,
                            cols,
                            keyforms,
                        }
                    }
                    "rotation" => {
                        check_keys(
                            obj,
                            &[
                                "id",
                                "type",
                                "parent_part",
                                "parent_deformer",
                                "base_angle",
                                "keyform_scale",
                                "keyforms",
                            ],
                            &what,
                        )?;
                        let base_angle = as_f32(field(obj, "base_angle", &what)?, &what)?;
                        let keyform_scale = obj
                            .get("keyform_scale")
                            .map(|value| as_f32(value, &format!("{what} keyform_scale")))
                            .transpose()?;
                        let mut keyforms = Vec::new();
                        for (kf_index, kf) in
                            as_array(field(obj, "keyforms", &what)?, &format!("{what} keyforms"))?
                                .iter()
                                .enumerate()
                        {
                            let kf_what = format!("{what} keyforms[{kf_index}]");
                            let kf_obj = as_object(kf, &kf_what)?;
                            check_keys(kf_obj, &["angle_degrees", "origin", "opacity"], &kf_what)?;
                            let origin = as_f32_array(
                                field(kf_obj, "origin", &kf_what)?,
                                &format!("{kf_what} origin"),
                            )?;
                            if origin.len() != 2 {
                                return Err(invalid(format!(
                                    "{kf_what} origin must hold exactly 2 values (x, y)"
                                )));
                            }
                            keyforms.push(RotationKeyformSpec {
                                angle_degrees: as_f32(
                                    field(kf_obj, "angle_degrees", &kf_what)?,
                                    &kf_what,
                                )?,
                                origin: [origin[0], origin[1]],
                                opacity: as_f32(field(kf_obj, "opacity", &kf_what)?, &kf_what)?,
                            });
                        }
                        if keyforms.is_empty() {
                            return Err(invalid(format!("{what} must carry at least one keyform")));
                        }
                        DeformerKindSpec::Rotation {
                            base_angle,
                            keyform_scale,
                            keyforms,
                        }
                    }
                    other => {
                        return Err(invalid(format!(
                            "{what} type '{other}' is not 'warp' or 'rotation'"
                        )));
                    }
                };
                deformers.push(DeformerSpec {
                    id,
                    parent_part,
                    parent_deformer,
                    kind,
                });
            }
        }
        for deformer in &deformers {
            if deformer.parent_deformer >= deformers.len() as i32 {
                return Err(invalid(format!(
                    "deformer '{}' parent_deformer {} is out of range",
                    deformer.id, deformer.parent_deformer
                )));
            }
        }
        check_unique(
            &deformers
                .iter()
                .map(|deformer| deformer.id.clone())
                .collect::<Vec<_>>(),
            "deformer",
        )?;

        // Bindings first: a drawable's keyform count is the
        // product of its bound parameters' key counts, so the
        // bindings decide what the drawables must supply.
        let mut bindings = Vec::new();
        if let Some(value) = root.get("bindings") {
            for (index, item) in as_array(value, "spec bindings")?.iter().enumerate() {
                let what = format!("spec bindings[{index}]");
                let obj = as_object(item, &what)?;
                check_keys(obj, &["parameter", "drawable", "deformer", "keys"], &what)?;
                let parameter = as_i32(field(obj, "parameter", &what)?, &what)?;
                // A binding names exactly one target: a
                // drawable or a deformer (the shipped
                // keyform-binding layer drives both).
                let target = match (obj.get("drawable"), obj.get("deformer")) {
                    (Some(value), None) => BindingTarget::Drawable(as_i32(value, &what)? as usize),
                    (None, Some(value)) => BindingTarget::Deformer(as_i32(value, &what)? as usize),
                    _ => {
                        return Err(invalid(format!(
                            "{what} must name exactly one of 'drawable' or 'deformer'"
                        )));
                    }
                };
                if parameter < 0 || parameter as usize >= parameters.len() {
                    return Err(invalid(format!(
                        "{what} parameter index {parameter} is out of range"
                    )));
                }
                let keys = as_f32_array(field(obj, "keys", &what)?, &format!("{what} keys"))?;
                if keys.is_empty() {
                    return Err(invalid(format!("{what} keys must not be empty")));
                }
                let range = &parameters[parameter as usize];
                if keys.iter().any(|key| *key < range.min || *key > range.max)
                    || keys.windows(2).any(|pair| pair[0] >= pair[1])
                {
                    return Err(invalid(format!(
                        "{what} keys must be strictly increasing inside the parameter's [{}, {}]",
                        range.min, range.max
                    )));
                }
                bindings.push(BindingSpec {
                    parameter: parameter as usize,
                    target,
                    keys,
                });
            }
        }
        {
            let mut pairs = BTreeSet::new();
            for binding in &bindings {
                if !pairs.insert((binding.parameter, binding.target)) {
                    return Err(invalid(format!(
                        "parameter {} is bound to the same target twice",
                        binding.parameter
                    )));
                }
            }
        }
        // Deformer keyform counts are the product of
        // their bindings' key counts (1 when unbound) —
        // the shipped identity the reader enforces once
        // the deformer binding tables are emitted. The
        // tables are emitted when any binding names a
        // deformer; a spec with no deformer bindings is
        // the geometry-only form (no tables, as before),
        // so the identity is enforced exactly when the
        // tables will exist.
        if bindings
            .iter()
            .any(|binding| matches!(binding.target, BindingTarget::Deformer(_)))
        {
            for (index, deformer) in deformers.iter().enumerate() {
                let keyform_count = match &deformer.kind {
                    DeformerKindSpec::Warp { keyforms, .. } => keyforms.len(),
                    DeformerKindSpec::Rotation { keyforms, .. } => keyforms.len(),
                };
                let expected: usize = bindings
                    .iter()
                    .filter(|binding| binding.target == BindingTarget::Deformer(index))
                    .map(|binding| binding.keys.len())
                    .product::<usize>()
                    .max(1);
                if keyform_count != expected {
                    return Err(invalid(format!(
                        "deformer '{}' supplies {keyform_count} keyforms; its bindings require \
                     {expected} (the product of its bound parameters' key counts)",
                        deformer.id
                    )));
                }
            }
        }

        let mut drawables = Vec::new();
        for (index, item) in as_array(field(root, "drawables", "spec")?, "spec drawables")?
            .iter()
            .enumerate()
        {
            let what = format!("spec drawables[{index}]");
            let obj = as_object(item, &what)?;
            check_keys(
                obj,
                &[
                    "id",
                    "part",
                    "parent_deformer",
                    "texture",
                    "flags",
                    "uvs",
                    "indices",
                    "masks",
                    "keyforms",
                ],
                &what,
            )?;
            let uvs = as_f32_array(field(obj, "uvs", &what)?, &format!("{what} uvs"))?;
            if uvs.len() < 2 || !uvs.len().is_multiple_of(2) {
                return Err(invalid(format!(
                    "{what} uvs must hold at least one (x, y) pair"
                )));
            }
            let vertex_count = uvs.len() / 2;
            if vertex_count > 32_767 {
                return Err(resource(format!(
                    "{what} holds {vertex_count} vertices; moc3 position indices are i16, \
                     so a drawable holds at most 32767 vertices"
                )));
            }
            let indices = as_i32_array(field(obj, "indices", &what)?, &format!("{what} indices"))?;
            if indices.is_empty() || !indices.len().is_multiple_of(3) {
                return Err(invalid(format!(
                    "{what} indices must be a non-empty triangle list (a multiple of 3)"
                )));
            }
            if indices
                .iter()
                .any(|index| *index < 0 || *index as usize >= vertex_count)
            {
                return Err(invalid(format!(
                    "{what} indices name a vertex outside its own {vertex_count} vertices"
                )));
            }
            let part = as_i32(field(obj, "part", &what)?, &what)?;
            if part < -1 || (part >= 0 && part as usize >= parts.len()) {
                return Err(invalid(format!("{what} part {part} is out of range")));
            }
            let parent_deformer = match obj.get("parent_deformer") {
                Some(value) => as_i32(value, &what)?,
                None => -1,
            };
            if parent_deformer < -1
                || (parent_deformer >= 0 && parent_deformer as usize >= deformers.len())
            {
                return Err(invalid(format!(
                    "{what} parent_deformer {parent_deformer} is out of range"
                )));
            }
            let texture = as_i32(field(obj, "texture", &what)?, &what)?;
            if texture < 0 || texture as usize >= textures.len().max(1) {
                return Err(invalid(format!(
                    "{what} texture {texture} does not name a spec texture"
                )));
            }
            let flags = as_i32(field(obj, "flags", &what)?, &what)?;
            if !(0..=255).contains(&flags) {
                return Err(invalid(format!("{what} flags {flags} is not a u8")));
            }
            let mut keyforms = Vec::new();
            for (kf_index, kf) in
                as_array(field(obj, "keyforms", &what)?, &format!("{what} keyforms"))?
                    .iter()
                    .enumerate()
            {
                let kf_what = format!("{what} keyforms[{kf_index}]");
                let kf_obj = as_object(kf, &kf_what)?;
                check_keys(kf_obj, &["positions", "opacity", "draw_order"], &kf_what)?;
                let positions = as_f32_array(
                    field(kf_obj, "positions", &kf_what)?,
                    &format!("{kf_what} positions"),
                )?;
                if positions.len() != uvs.len() {
                    return Err(invalid(format!(
                        "{kf_what} positions hold {} values; the drawable has {} vertices ({} values)",
                        positions.len(),
                        vertex_count,
                        uvs.len()
                    )));
                }
                keyforms.push(KeyformSpec {
                    positions,
                    opacity: as_f32(field(kf_obj, "opacity", &kf_what)?, &kf_what)?,
                    draw_order: as_f32(field(kf_obj, "draw_order", &kf_what)?, &kf_what)?,
                });
            }
            // The binding product: the format's own
            // combinatorics for this drawable's keyforms.
            let expected: usize = bindings
                .iter()
                .filter(|binding| binding.target == BindingTarget::Drawable(index))
                .map(|binding| binding.keys.len())
                .product::<usize>()
                .max(1);
            if keyforms.len() != expected {
                return Err(invalid(format!(
                    "{what} supplies {} keyforms; its bindings require {expected} \
                     (the product of its bound parameters' key counts)",
                    keyforms.len()
                )));
            }
            drawables.push(DrawableSpec {
                id: as_str(field(obj, "id", &what)?, &what)?.to_string(),
                part,
                parent_deformer,
                texture,
                flags: flags as u8,
                uvs,
                indices,
                masks: if let Some(value) = obj.get("masks") {
                    as_i32_array(value, &format!("{what} masks"))?
                } else {
                    Vec::new()
                },
                keyforms,
            });
        }
        if drawables.is_empty() {
            return Err(invalid("spec must name at least one drawable"));
        }
        if drawables.len() > CUBISM_DRAWABLES_MAX {
            return Err(resource(format!(
                "spec names {} drawables, over CUBISM_DRAWABLES_MAX ({CUBISM_DRAWABLES_MAX})",
                drawables.len()
            )));
        }
        for drawable in &drawables {
            check_id(&drawable.id, "drawable")?;
            if drawable
                .masks
                .iter()
                .any(|mask| *mask < -1 || (*mask >= 0 && *mask as usize >= drawables.len()))
            {
                return Err(invalid(format!(
                    "drawable '{}' masks name a drawable outside the spec (or below -1)",
                    drawable.id
                )));
            }
        }
        check_unique(
            &drawables
                .iter()
                .map(|drawable| drawable.id.clone())
                .collect::<Vec<_>>(),
            "drawable",
        )?;
        for binding in &bindings {
            let out_of_range = match binding.target {
                BindingTarget::Drawable(index) => index >= drawables.len(),
                BindingTarget::Deformer(index) => index >= deformers.len(),
            };
            if out_of_range {
                return Err(invalid("a binding names a target out of range"));
            }
        }

        let mut draw_order_groups = Vec::new();
        if let Some(value) = root.get("draw_order_groups") {
            for (index, item) in as_array(value, "spec draw_order_groups")?
                .iter()
                .enumerate()
            {
                let what = format!("spec draw_order_groups[{index}]");
                let obj = as_object(item, &what)?;
                check_keys(obj, &["min", "max", "objects"], &what)?;
                let min = as_i32(field(obj, "min", &what)?, &what)?;
                let max = as_i32(field(obj, "max", &what)?, &what)?;
                if min > max {
                    return Err(invalid(format!("{what} min {min} exceeds max {max}")));
                }
                let mut objects = Vec::new();
                for (obj_index, object) in
                    as_array(field(obj, "objects", &what)?, &format!("{what} objects"))?
                        .iter()
                        .enumerate()
                {
                    let obj_what = format!("{what} objects[{obj_index}]");
                    let object = as_object(object, &obj_what)?;
                    check_keys(object, &["type", "index"], &obj_what)?;
                    let kind_name = as_str(field(object, "type", &obj_what)?, &obj_what)?;
                    let kind = match kind_name {
                        "drawable" => 0,
                        "part" => 1,
                        other => {
                            return Err(invalid(format!(
                                "{obj_what} type '{other}' is not 'drawable' or 'part'"
                            )));
                        }
                    };
                    let object_index = as_i32(field(object, "index", &obj_what)?, &obj_what)?;
                    let bound = if kind == 0 {
                        drawables.len()
                    } else {
                        parts.len()
                    };
                    if object_index < 0 || object_index as usize >= bound {
                        return Err(invalid(format!(
                            "{obj_what} index {object_index} is out of range"
                        )));
                    }
                    objects.push(DrawOrderObjectSpec {
                        kind,
                        index: object_index,
                    });
                }
                draw_order_groups.push(DrawOrderGroupSpec { min, max, objects });
            }
        }

        let (mut eye_blink, mut lip_sync) = (Vec::new(), Vec::new());
        if let Some(value) = root.get("groups") {
            let groups = as_object(value, "spec groups")?;
            check_keys(groups, &["eye_blink", "lip_sync"], "spec groups")?;
            let mut read_group = |key: &str| -> Result<Vec<String>, FathomError> {
                let mut ids = Vec::new();
                if let Some(group) = groups.get(key) {
                    for item in as_array(group, &format!("spec groups {key}"))? {
                        let id = as_str(item, "spec groups")?.to_string();
                        if !parameters.iter().any(|parameter| parameter.id == id) {
                            return Err(invalid(format!(
                                "spec groups {key} names '{id}', which is not a spec parameter"
                            )));
                        }
                        ids.push(id);
                    }
                }
                Ok(ids)
            };
            eye_blink = read_group("eye_blink")?;
            lip_sync = read_group("lip_sync")?;
        }

        let physics = match root.get("physics") {
            Some(value) => {
                if !value.is_object() {
                    return Err(invalid("spec physics must be a physics3 JSON object"));
                }
                Some(value.clone())
            }
            None => None,
        };
        let motions = parse_companions(root.get("motions"), "spec motions", true)?;
        let expressions = parse_companions(root.get("expressions"), "spec expressions", false)?;

        Ok(Spec {
            name,
            canvas_ppu,
            canvas_width,
            canvas_height,
            textures,
            parts,
            parameters,
            deformers,
            drawables,
            bindings,
            draw_order_groups,
            eye_blink,
            lip_sync,
            physics,
            motions,
            expressions,
        })
    }
}

// ----------------------------------------------------------------
// moc3 emission
// ----------------------------------------------------------------

fn i32_bytes(values: &[i32]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

fn f32_bytes(values: &[f32]) -> Vec<u8> {
    values
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

fn id_table_bytes(ids: &[String]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ids.len() * CUBISM_ID_SLOT_BYTES);
    for id in ids {
        let mut slot = [0_u8; CUBISM_ID_SLOT_BYTES];
        slot[..id.len()].copy_from_slice(id.as_bytes());
        out.extend_from_slice(&slot);
    }
    out
}

/// Build the moc3 bytes for a validated spec. Every count
/// identity the reader checks holds by construction: totals
/// are the sums of the per-item tables they total, keyform
/// windows partition their arrays, and binding ranges
/// partition [0, total).
fn build_moc3(spec: &Spec) -> Result<Vec<u8>, FathomError> {
    let part_count = spec.parts.len();
    let parameter_count = spec.parameters.len();
    let drawable_count = spec.drawables.len();
    let deformer_count = spec.deformers.len();

    // Deformer derived tables. The warp keyform grids
    // pack at the head of the keyform-position array, in
    // warp-ordinal order, each window zero-padded to a
    // multiple of 16 floats; entries 59/60 are the
    // per-record scalar and float-offset tables over
    // exactly those records (the old-generation form).
    // Rotation keyforms are the seven parallel arrays at
    // entries 61–67.
    let mut deformer_parent_parts: Vec<i32> = Vec::with_capacity(deformer_count);
    let mut deformer_parent_deformers: Vec<i32> = Vec::with_capacity(deformer_count);
    let mut deformer_types: Vec<i32> = Vec::with_capacity(deformer_count);
    let mut warp_begins: Vec<i32> = Vec::new();
    let mut warp_counts: Vec<i32> = Vec::new();
    let mut warp_rows: Vec<i32> = Vec::new();
    let mut warp_cols: Vec<i32> = Vec::new();
    let mut rotation_begins: Vec<i32> = Vec::new();
    let mut rotation_counts: Vec<i32> = Vec::new();
    let mut rotation_base_angles: Vec<f32> = Vec::new();
    let mut record_scalars: Vec<f32> = Vec::new();
    let mut record_begins: Vec<i32> = Vec::new();
    let mut rotation_scalar_a: Vec<f32> = Vec::new();
    let mut rotation_angles: Vec<f32> = Vec::new();
    let mut rotation_origin_xs: Vec<f32> = Vec::new();
    let mut rotation_origin_ys: Vec<f32> = Vec::new();
    let mut rotation_scalar_b: Vec<f32> = Vec::new();
    let mut warp_positions: Vec<f32> = Vec::new();
    for deformer in &spec.deformers {
        deformer_parent_parts.push(deformer.parent_part);
        deformer_parent_deformers.push(deformer.parent_deformer);
        match &deformer.kind {
            DeformerKindSpec::Warp {
                rows,
                cols,
                keyforms,
            } => {
                deformer_types.push(0);
                warp_begins.push(record_begins.len() as i32);
                warp_counts.push(keyforms.len() as i32);
                warp_rows.push(*rows);
                warp_cols.push(*cols);
                for keyform in keyforms {
                    record_begins.push(warp_positions.len() as i32);
                    record_scalars.push(keyform.opacity);
                    warp_positions.extend_from_slice(&keyform.grid);
                    while !warp_positions.len().is_multiple_of(16) {
                        warp_positions.push(0.0);
                    }
                }
            }
            DeformerKindSpec::Rotation {
                base_angle,
                keyform_scale,
                keyforms,
            } => {
                deformer_types.push(1);
                rotation_begins.push(rotation_angles.len() as i32);
                rotation_counts.push(keyforms.len() as i32);
                rotation_base_angles.push(*base_angle);
                let scale = keyform_scale.unwrap_or(if deformer.parent_deformer == -1 {
                    1.0 / spec.canvas_ppu
                } else {
                    1.0
                });
                for keyform in keyforms {
                    rotation_scalar_a.push(keyform.opacity);
                    rotation_angles.push(keyform.angle_degrees);
                    rotation_origin_xs.push(keyform.origin[0]);
                    rotation_origin_ys.push(keyform.origin[1]);
                    rotation_scalar_b.push(scale);
                }
            }
        }
    }
    let warp_keyform_total = record_begins.len();
    let rotation_keyform_total = rotation_angles.len();

    // Per-drawable derived tables.
    let mut vertex_counts: Vec<i32> = Vec::with_capacity(drawable_count);
    let mut uv_begins: Vec<i32> = Vec::with_capacity(drawable_count);
    let mut index_begins: Vec<i32> = Vec::with_capacity(drawable_count);
    let mut index_counts: Vec<i32> = Vec::with_capacity(drawable_count);
    let mut mask_begins: Vec<i32> = Vec::with_capacity(drawable_count);
    let mut mask_counts: Vec<i32> = Vec::with_capacity(drawable_count);
    let mut keyform_begins: Vec<i32> = Vec::with_capacity(drawable_count);
    let mut keyform_counts: Vec<i32> = Vec::with_capacity(drawable_count);
    let mut all_uvs: Vec<f32> = Vec::new();
    let mut all_indices: Vec<i16> = Vec::new();
    let mut all_masks: Vec<i32> = Vec::new();
    let mut keyform_opacities: Vec<f32> = Vec::new();
    let mut keyform_draw_orders: Vec<f32> = Vec::new();
    let mut keyform_position_begins: Vec<i32> = Vec::new();
    // The drawable keyform windows follow the warp
    // prefix in the keyform-position array, each window
    // zero-padded to a multiple of 16 floats, as shipped
    // specimens pack them.
    let mut keyform_positions: Vec<f32> = warp_positions;
    for drawable in &spec.drawables {
        vertex_counts.push((drawable.uvs.len() / 2) as i32);
        uv_begins.push(all_uvs.len() as i32);
        all_uvs.extend_from_slice(&drawable.uvs);
        index_begins.push(all_indices.len() as i32);
        index_counts.push(drawable.indices.len() as i32);
        all_indices.extend(drawable.indices.iter().map(|index| *index as i16));
        mask_begins.push(all_masks.len() as i32);
        mask_counts.push(drawable.masks.len() as i32);
        all_masks.extend_from_slice(&drawable.masks);
        keyform_begins.push(keyform_opacities.len() as i32);
        keyform_counts.push(drawable.keyforms.len() as i32);
        for keyform in &drawable.keyforms {
            keyform_position_begins.push(keyform_positions.len() as i32);
            keyform_positions.extend_from_slice(&keyform.positions);
            while !keyform_positions.len().is_multiple_of(16) {
                keyform_positions.push(0.0);
            }
            keyform_opacities.push(keyform.opacity);
            keyform_draw_orders.push(keyform.draw_order);
        }
    }
    if keyform_opacities.len() > CUBISM_ART_MESH_KEYFORMS_MAX
        || keyform_positions.len() > CUBISM_KEYFORM_POSITIONS_MAX
        || all_uvs.len() > CUBISM_UV_VALUES_MAX
        || all_indices.len() > CUBISM_POSITION_INDICES_MAX
        || all_masks.len() > CUBISM_DRAWABLE_MASKS_MAX
    {
        return Err(resource(
            "spec geometry exceeds a CUBISM_*_MAX bound the reader enforces",
        ));
    }

    // Bindings, in the shipped layout (see the module
    // contract). Parameter bindings are flattened in
    // parameter order; each binding's flat index is
    // recorded for the keyform-binding pass.
    let mut binding_begins: Vec<i32> = Vec::with_capacity(parameter_count);
    let mut binding_counts: Vec<i32> = Vec::with_capacity(parameter_count);
    let mut key_begins: Vec<i32> = Vec::new();
    let mut key_counts: Vec<i32> = Vec::new();
    let mut all_keys: Vec<f32> = Vec::new();
    let mut flat_of: Vec<(usize, BindingTarget, i32)> = Vec::new();
    for parameter in 0..parameter_count {
        binding_begins.push(key_counts.len() as i32);
        let mut count = 0_i32;
        for binding in spec.bindings.iter().filter(|b| b.parameter == parameter) {
            flat_of.push((parameter, binding.target, key_counts.len() as i32));
            key_begins.push(all_keys.len() as i32);
            key_counts.push(binding.keys.len() as i32);
            all_keys.extend_from_slice(&binding.keys);
            count += 1;
        }
        binding_counts.push(count);
    }
    // Runtime parameter-key tables (entries 102-104):
    // per parameter, the begin of its first binding's
    // keys and its total key count, in the same packed
    // order as entries 75-77. A parameter with no
    // bindings gets the running total as its begin and
    // a zero count (an empty range, never dereferenced).
    let mut param_key_begins: Vec<i32> = Vec::with_capacity(parameter_count);
    let mut param_key_counts: Vec<i32> = Vec::with_capacity(parameter_count);
    let mut keys_so_far = 0_i32;
    for parameter in 0..parameter_count {
        let first = binding_begins[parameter] as usize;
        let total: i32 = key_counts[first..first + binding_counts[parameter] as usize]
            .iter()
            .sum();
        param_key_begins.push(keys_so_far);
        param_key_counts.push(total);
        keys_so_far += total;
    }
    let rt_slots = parameter_count.next_multiple_of(16);
    let mut param_key_begins_rt = param_key_begins.clone();
    param_key_begins_rt.resize(rt_slots, 0);
    let mut param_key_counts_rt = param_key_counts.clone();
    param_key_counts_rt.resize(rt_slots, 0);
    let key_pointer_reserve = vec![0_u8; parameter_count.next_multiple_of(8) * 8];
    // Keyform bindings: index 0 is the empty binding
    // (zero axes) that unbound drawables reference —
    // the shipped convention in 119/119 specimens —
    // then one per bound drawable, in drawable order;
    // a drawable's axes are its bindings in the order
    // the spec lists them.
    let mut binding_index_table: Vec<i32> = Vec::new();
    let mut keyform_binding_begins: Vec<i32> = vec![0];
    let mut keyform_binding_counts: Vec<i32> = vec![0];
    let mut mesh_binding_indices: Vec<i32> = Vec::with_capacity(drawable_count);
    // One keyform binding per bound object: drawables
    // first (in drawable order), then deformers (in
    // deformer order). Unbound objects reference the
    // empty binding 0.
    let mut assign_binding = |target: BindingTarget,
                              binding_index_table: &mut Vec<i32>,
                              keyform_binding_begins: &mut Vec<i32>,
                              keyform_binding_counts: &mut Vec<i32>|
     -> i32 {
        let axes: Vec<i32> = spec
            .bindings
            .iter()
            .filter(|b| b.target == target)
            .map(|b| {
                flat_of
                    .iter()
                    .find(|(parameter, flat_target, _)| {
                        *parameter == b.parameter && *flat_target == target
                    })
                    .map(|(_, _, flat)| *flat)
                    .expect("every spec binding was flattened above")
            })
            .collect();
        if axes.is_empty() {
            0
        } else {
            let index = keyform_binding_begins.len() as i32;
            keyform_binding_begins.push(binding_index_table.len() as i32);
            keyform_binding_counts.push(axes.len() as i32);
            binding_index_table.extend_from_slice(&axes);
            index
        }
    };
    for drawable in 0..drawable_count {
        mesh_binding_indices.push(assign_binding(
            BindingTarget::Drawable(drawable),
            &mut binding_index_table,
            &mut keyform_binding_begins,
            &mut keyform_binding_counts,
        ));
    }
    // Deformer binding tables (entries 12/18/19/25):
    // entry 12 is the unified per-deformer reference;
    // entries 19/25 repeat it per warp / rotation ordinal
    // and entry 18 gives each deformer's ordinal within
    // its class — the reader cross-checks all four.
    let mut deformer_binding_indices: Vec<i32> = Vec::with_capacity(deformer_count);
    let mut specific_indices: Vec<i32> = Vec::with_capacity(deformer_count);
    let mut warp_binding_indices: Vec<i32> = Vec::new();
    let mut rotation_binding_indices: Vec<i32> = Vec::new();
    let any_deformer_bound = spec
        .bindings
        .iter()
        .any(|b| matches!(b.target, BindingTarget::Deformer(_)));
    for deformer in 0..deformer_count {
        let index = if any_deformer_bound {
            assign_binding(
                BindingTarget::Deformer(deformer),
                &mut binding_index_table,
                &mut keyform_binding_begins,
                &mut keyform_binding_counts,
            )
        } else {
            0
        };
        deformer_binding_indices.push(index);
        match &spec.deformers[deformer].kind {
            DeformerKindSpec::Warp { .. } => {
                specific_indices.push(warp_binding_indices.len() as i32);
                warp_binding_indices.push(index);
            }
            DeformerKindSpec::Rotation { .. } => {
                specific_indices.push(rotation_binding_indices.len() as i32);
                rotation_binding_indices.push(index);
            }
        }
    }

    // Draw-order groups flattened.
    let mut group_begins: Vec<i32> = Vec::new();
    let mut group_counts: Vec<i32> = Vec::new();
    let mut group_maximums: Vec<i32> = Vec::new();
    let mut group_minimums: Vec<i32> = Vec::new();
    let mut object_types: Vec<i32> = Vec::new();
    let mut object_indices: Vec<i32> = Vec::new();
    for group in &spec.draw_order_groups {
        group_begins.push(object_types.len() as i32);
        group_counts.push(group.objects.len() as i32);
        group_maximums.push(group.max);
        group_minimums.push(group.min);
        for object in &group.objects {
            object_types.push(object.kind);
            object_indices.push(object.index);
        }
    }

    let part_ids: Vec<String> = spec.parts.iter().map(|part| part.id.clone()).collect();
    let parameter_ids: Vec<String> = spec
        .parameters
        .iter()
        .map(|parameter| parameter.id.clone())
        .collect();
    let drawable_ids: Vec<String> = spec
        .drawables
        .iter()
        .map(|drawable| drawable.id.clone())
        .collect();

    // Entry 107 values: the mesh keyform begins shifted
    // by the deformer keyform total (the unified space
    // orders deformer keyforms before mesh keyforms).
    let unified_keyform_base = (warp_keyform_total + rotation_keyform_total) as i32;
    let unified_keyform_begins: Vec<i32> = keyform_begins
        .iter()
        .map(|begin| begin + unified_keyform_base)
        .collect();
    let mut sections: Vec<(usize, Vec<u8>)> = vec![
        (
            CANVAS_INFO_ENTRY,
            // The shipped canvas block is 64 bytes: the
            // five f32 values, then zeros.
            {
                let mut block = vec![0_u8; 64];
                block[..20].copy_from_slice(&f32_bytes(&[
                    spec.canvas_ppu,
                    spec.canvas_width / 2.0,
                    spec.canvas_height / 2.0,
                    spec.canvas_width,
                    spec.canvas_height,
                ]));
                block
            },
        ),
        (
            PART_RESERVE_ENTRY,
            vec![0_u8; part_count * 8],
        ),
        (PART_IDS_ENTRY, id_table_bytes(&part_ids)),
        (PART_BLOCK_ZERO_ENTRY, i32_bytes(&vec![0; part_count])),
        (
            PART_KEYFORM_BEGINS_ENTRY,
            i32_bytes(&(0..part_count as i32).collect::<Vec<_>>()),
        ),
        (PART_BLOCK_ONES_A_ENTRY, i32_bytes(&vec![1; part_count])),
        (PART_BLOCK_ONES_B_ENTRY, i32_bytes(&vec![1; part_count])),
        (PART_BLOCK_ONES_C_ENTRY, i32_bytes(&vec![1; part_count])),
        (
            PART_PARENT_INDICES_ENTRY,
            i32_bytes(
                &spec
                    .parts
                    .iter()
                    .map(|part| part.parent)
                    .collect::<Vec<_>>(),
            ),
        ),
        (DRAWABLE_IDS_ENTRY, id_table_bytes(&drawable_ids)),
        (MESH_KEYFORM_BEGINS_ENTRY, i32_bytes(&keyform_begins)),
        (MESH_KEYFORM_COUNTS_ENTRY, i32_bytes(&keyform_counts)),
        (
            MESH_PARENT_PART_INDICES_ENTRY,
            i32_bytes(&spec.drawables.iter().map(|d| d.part).collect::<Vec<_>>()),
        ),
        (
            MESH_PARENT_DEFORMER_INDICES_ENTRY,
            i32_bytes(
                &spec
                    .drawables
                    .iter()
                    .map(|d| d.parent_deformer)
                    .collect::<Vec<_>>(),
            ),
        ),
        (
            MESH_TEXTURE_NUMBERS_ENTRY,
            i32_bytes(&spec.drawables.iter().map(|d| d.texture).collect::<Vec<_>>()),
        ),
        (
            DRAWABLE_FLAGS_ENTRY,
            spec.drawables.iter().map(|d| d.flags).collect::<Vec<_>>(),
        ),
        (MESH_VERTEX_COUNTS_ENTRY, i32_bytes(&vertex_counts)),
        (MESH_UV_BEGIN_INDICES_ENTRY, i32_bytes(&uv_begins)),
        (
            MESH_POSITION_INDEX_BEGIN_INDICES_ENTRY,
            i32_bytes(&index_begins),
        ),
        (MESH_POSITION_INDEX_COUNTS_ENTRY, i32_bytes(&index_counts)),
        (MESH_MASK_BEGIN_INDICES_ENTRY, i32_bytes(&mask_begins)),
        (MESH_MASK_COUNTS_ENTRY, i32_bytes(&mask_counts)),
        (
            PARAMETER_RESERVE_ENTRY,
            vec![0_u8; parameter_count * 8],
        ),
        (PARAMETER_IDS_ENTRY, id_table_bytes(&parameter_ids)),
        (
            PARAMETER_MAXIMA_ENTRY,
            f32_bytes(&spec.parameters.iter().map(|p| p.max).collect::<Vec<_>>()),
        ),
        (
            PARAMETER_MINIMA_ENTRY,
            f32_bytes(&spec.parameters.iter().map(|p| p.min).collect::<Vec<_>>()),
        ),
        (
            PARAMETER_DEFAULTS_ENTRY,
            f32_bytes(
                &spec
                    .parameters
                    .iter()
                    .map(|p| p.default)
                    .collect::<Vec<_>>(),
            ),
        ),
        (
            PARAMETER_BLOCK54_ENTRY,
            i32_bytes(&vec![0; parameter_count.next_multiple_of(16)]),
        ),
        (
            PARAMETER_BLOCK55_ENTRY,
            i32_bytes(
                &std::iter::repeat(3_i32)
                    .take(parameter_count)
                    .chain(std::iter::repeat(0_i32))
                    .take(parameter_count.next_multiple_of(16))
                    .collect::<Vec<_>>(),
            ),
        ),
        (PARAM_BINDING_BEGINS_ENTRY, i32_bytes(&binding_begins)),
        (PARAM_BINDING_COUNTS_ENTRY, i32_bytes(&binding_counts)),
        (MESH_KEYFORM_OPACITIES_ENTRY, f32_bytes(&keyform_opacities)),
        (
            MESH_KEYFORM_DRAW_ORDERS_ENTRY,
            f32_bytes(&keyform_draw_orders),
        ),
        (
            MESH_KEYFORM_POSITION_BEGINS_ENTRY,
            i32_bytes(&keyform_position_begins),
        ),
        (KEYFORM_POSITIONS_ENTRY, f32_bytes(&keyform_positions)),
        (MESH_VISIBLE_ENTRY, i32_bytes(&vec![1; drawable_count])),
        (MESH_ENABLED_ENTRY, i32_bytes(&vec![1; drawable_count])),
        (MESH_KEYFORM_BINDING_ENTRY, i32_bytes(&mesh_binding_indices)),
        (
            UNIFIED_KEYFORM_BEGINS_ENTRY,
            // Shipped span: drawable count rounded up
            // to 16, times 4 (atomholly 512 B / 128
            // drawables, Puerincatenis 448 B / 109).
            i32_bytes(
                &unified_keyform_begins
                    .iter()
                    .copied()
                    .chain(std::iter::repeat(0))
                    .take(drawable_count.next_multiple_of(16))
                    .collect::<Vec<_>>(),
            ),
        ),
        (
            PARAMETER_BINDING_INDEX_ENTRY,
            i32_bytes(&binding_index_table),
        ),
        (
            KEYFORM_BINDING_BEGINS_ENTRY,
            i32_bytes(&keyform_binding_begins),
        ),
        (
            KEYFORM_BINDING_COUNTS_ENTRY,
            i32_bytes(&keyform_binding_counts),
        ),
        (
            PARAMETER_KEY_POINTERS_ENTRY,
            key_pointer_reserve,
        ),
        (
            PARAMETER_KEY_BEGINS_RT_ENTRY,
            i32_bytes(&param_key_begins_rt),
        ),
        (
            PARAMETER_KEY_COUNTS_RT_ENTRY,
            i32_bytes(&param_key_counts_rt),
        ),
        (BINDING_KEY_BEGINS_ENTRY, i32_bytes(&key_begins)),
        (BINDING_KEY_COUNTS_ENTRY, i32_bytes(&key_counts)),
        (KEYS_ENTRY, f32_bytes(&all_keys)),
        (UVS_ENTRY, f32_bytes(&all_uvs)),
        (
            POSITION_INDICES_ENTRY,
            all_indices
                .iter()
                .flat_map(|index| index.to_le_bytes())
                .collect(),
        ),
        (DRAWABLE_MASKS_ENTRY, i32_bytes(&all_masks)),
        (
            DRAWABLE_COUNT_BLOCK_ENTRY,
            {
                let mut block = vec![0_u8; 64];
                block[..4].copy_from_slice(&(drawable_count as i32).to_le_bytes());
                block
            },
        ),
        (
            DRAW_ORDER_GROUP_OBJECT_BEGINS_ENTRY,
            i32_bytes(&group_begins),
        ),
        (
            DRAW_ORDER_GROUP_OBJECT_COUNTS_ENTRY,
            i32_bytes(&group_counts),
        ),
        (DRAW_ORDER_GROUP_MAXIMUMS_ENTRY, i32_bytes(&group_maximums)),
        (DRAW_ORDER_GROUP_MINIMUMS_ENTRY, i32_bytes(&group_minimums)),
        (DRAW_ORDER_OBJECT_TYPES_ENTRY, i32_bytes(&object_types)),
        (DRAW_ORDER_OBJECT_INDICES_ENTRY, i32_bytes(&object_indices)),
    ];
    // Runtime sections the base writer never emitted
    // (E2 consistency build, 2026-12-27): shipped files
    // carry a runtime section for nearly every count
    // class, sized by the span laws fitted on four
    // specimens (yukie_choose, research_yukie, atomholly,
    // Puerincatenis — neighbour-offset spans, exact on
    // 4/4 unless noted): entry 10 = deformers × 8 (exact
    // span, packed class), 13/14 = deformers × 4,
    // 29/30/31 = drawables × 8,
    // 32 = drawables × 8 (exact span, packed class),
    // 58 = parts × 4, 88 = drawables × 4, 101/105 =
    // warp deformers × 4, 106 = rotation deformers × 4,
    // 108–113 = total keyforms × 4, 114–116 =
    // parameters × 4, 137/138 = warp keyforms × 4,
    // 139/140 = rotation keyforms × 4, 141/142 = mesh
    // keyforms × 4. Contents are zero blocks: the laws
    // of record are span laws, and the sections are the
    // runtime's own scratch/result arrays in shipped
    // files. Sections driven by counts this writer
    // always writes 0 (glue fields 20–22 → entries
    // 89–100; fields 25–28 → entries 117–130) stay
    // un-emitted, matching the shipped files' own
    // zero-count form (span 0 on the glue-free
    // specimens); entry 90's span law fits no count
    // expression on the specimens and it is
    // glue-driven (span 0 when glue is 0), so it stays
    // un-emitted while glue is unmodelled.
    {
        let mesh_keyform_total = keyform_opacities.len();
        let total_keyforms = warp_keyform_total + rotation_keyform_total + mesh_keyform_total;
        let warp_deformer_count = warp_counts.len();
        let rotation_deformer_count = rotation_counts.len();
        let mut runtime: Vec<(usize, usize)> = vec![
            (10, deformer_count * 8),
            (13, deformer_count * 4),
            (14, deformer_count * 4),
            (29, drawable_count * 8),
            (30, drawable_count * 8),
            (31, drawable_count * 8),
            (32, drawable_count * 8),
            (58, part_count * 4),
            (88, drawable_count * 4),
            (101, warp_deformer_count * 4),
            (105, warp_deformer_count * 4),
            (106, rotation_deformer_count * 4),
            (137, warp_keyform_total * 4),
            (138, warp_keyform_total * 4),
            (139, rotation_keyform_total * 4),
            (140, rotation_keyform_total * 4),
            (141, mesh_keyform_total * 4),
            (142, mesh_keyform_total * 4),
        ];
        for entry in 108..=113 {
            runtime.push((entry, total_keyforms * 4));
        }
        for entry in 114..=116 {
            runtime.push((entry, parameter_count * 4));
        }
        for (entry, size) in runtime {
            if size > 0 {
                sections.push((entry, vec![0_u8; size]));
            }
        }
    }
    if deformer_count > 0 {
        let deformer_ids: Vec<String> = spec
            .deformers
            .iter()
            .map(|deformer| deformer.id.clone())
            .collect();
        sections.push((DEFORMER_IDS_ENTRY, id_table_bytes(&deformer_ids)));
        if any_deformer_bound {
            sections.push((
                DEFORMER_KEYFORM_BINDING_ENTRY,
                i32_bytes(&deformer_binding_indices),
            ));
            sections.push((
                DEFORMER_SPECIFIC_INDICES_ENTRY,
                i32_bytes(&specific_indices),
            ));
            sections.push((WARP_KEYFORM_BINDING_ENTRY, i32_bytes(&warp_binding_indices)));
            sections.push((
                ROTATION_KEYFORM_BINDING_ENTRY,
                i32_bytes(&rotation_binding_indices),
            ));
        }
        sections.push((
            DEFORMER_PARENT_PART_ENTRY,
            i32_bytes(&deformer_parent_parts),
        ));
        sections.push((
            DEFORMER_PARENT_DEFORMER_ENTRY,
            i32_bytes(&deformer_parent_deformers),
        ));
        sections.push((DEFORMER_TYPES_ENTRY, i32_bytes(&deformer_types)));
        sections.push((WARP_KEYFORM_BEGINS_ENTRY, i32_bytes(&warp_begins)));
        sections.push((WARP_KEYFORM_COUNTS_ENTRY, i32_bytes(&warp_counts)));
        // Entry 22 (warp vertex counts): (rows+1) ×
        // (cols+1) per warp deformer — the one runtime
        // section whose CONTENT the real Core's
        // consistency checker validates at its data
        // stage (bisection of record, E2 account: with
        // every other runtime section present as a zero
        // block, a zero here alone flips the verdict to
        // "Data section is invalid").
        sections.push((
            WARP_VERTEX_COUNTS_ENTRY,
            i32_bytes(
                &spec
                    .deformers
                    .iter()
                    .filter_map(|deformer| match &deformer.kind {
                        DeformerKindSpec::Warp { rows, cols, .. } => Some((rows + 1) * (cols + 1)),
                        DeformerKindSpec::Rotation { .. } => None,
                    })
                    .collect::<Vec<_>>(),
            ),
        ));
        sections.push((WARP_ROWS_ENTRY, i32_bytes(&warp_rows)));
        sections.push((WARP_COLS_ENTRY, i32_bytes(&warp_cols)));
        sections.push((ROTATION_KEYFORM_BEGINS_ENTRY, i32_bytes(&rotation_begins)));
        sections.push((ROTATION_KEYFORM_COUNTS_ENTRY, i32_bytes(&rotation_counts)));
        sections.push((ROTATION_BASE_ANGLES_ENTRY, f32_bytes(&rotation_base_angles)));
    }
    if warp_keyform_total > 0 {
        sections.push((DEFORMER_KEYFORM_SCALARS_ENTRY, f32_bytes(&record_scalars)));
        sections.push((
            DEFORMER_KEYFORM_POSITION_BEGINS_ENTRY,
            i32_bytes(&record_begins),
        ));
    }
    if rotation_keyform_total > 0 {
        sections.push((
            ROTATION_KEYFORM_SCALAR_A_ENTRY,
            f32_bytes(&rotation_scalar_a),
        ));
        sections.push((ROTATION_KEYFORM_ANGLES_ENTRY, f32_bytes(&rotation_angles)));
        sections.push((
            ROTATION_KEYFORM_ORIGIN_X_ENTRY,
            f32_bytes(&rotation_origin_xs),
        ));
        sections.push((
            ROTATION_KEYFORM_ORIGIN_Y_ENTRY,
            f32_bytes(&rotation_origin_ys),
        ));
        sections.push((
            ROTATION_KEYFORM_SCALAR_B_ENTRY,
            f32_bytes(&rotation_scalar_b),
        ));
        sections.push((
            ROTATION_KEYFORM_FIELD_66_ENTRY,
            f32_bytes(&vec![0.0; rotation_keyform_total]),
        ));
        sections.push((
            ROTATION_KEYFORM_FIELD_67_ENTRY,
            f32_bytes(&vec![0.0; rotation_keyform_total]),
        ));
    }
    sections.sort_by_key(|(entry, _)| *entry);

    // Count info: reader-verified fields carry the spec's
    // true totals; field 6 is the part count, field 7 the
    // deformer-keyform record-space length (the warp
    // keyform total in this writer's form), field 8 the
    // rotation-keyform total, and fields 23/24 the
    // field-9 + field-7 + field-8 identity, per the module
    // contract; every other unverified field is 0.
    let mut counts = [0_i32; 32];
    counts[0] = part_count as i32;
    counts[1] = deformer_count as i32;
    counts[2] = warp_counts.len() as i32;
    counts[3] = rotation_counts.len() as i32;
    counts[4] = drawable_count as i32;
    counts[5] = parameter_count as i32;
    counts[6] = part_count as i32;
    counts[7] = warp_keyform_total as i32;
    counts[8] = rotation_keyform_total as i32;
    counts[9] = keyform_opacities.len() as i32;
    counts[10] = keyform_positions.len() as i32;
    counts[11] = binding_index_table.len() as i32;
    counts[12] = keyform_binding_begins.len() as i32;
    counts[13] = key_counts.len() as i32;
    counts[14] = all_keys.len() as i32;
    counts[15] = all_uvs.len() as i32;
    counts[16] = all_indices.len() as i32;
    counts[17] = all_masks.len() as i32;
    counts[18] = spec.draw_order_groups.len() as i32;
    counts[19] = object_types.len() as i32;
    // Fields 23/24: total keyforms (the three keyform
    // table lengths, fields 7+8+9) - equal in both
    // censused specimens (atomholly 1490, yukie 904),
    // and the identity the real Core's consistency
    // check enforces on the count info (its "header
    // section"); zero here refused the file.
    let total_keyforms = counts[7] + counts[8] + counts[9];
    counts[23] = total_keyforms;
    counts[24] = total_keyforms;

    let count_info_at = 64 + ENTRY_COUNT * 4;
    let mut offsets = vec![0_u32; ENTRY_COUNT];
    offsets[COUNT_INFO_ENTRY] = count_info_at as u32;
    let mut cursor = count_info_at + COUNT_INFO_BYTES;
    let mut placed: Vec<(usize, Vec<u8>)> = Vec::with_capacity(sections.len());
    for (entry, bytes) in sections {
        // Shipped layout (E2 span census, 2026-12-27,
        // four specimens, neighbour-offset spans fitted
        // on 4/4): every section occupies its law span.
        // Array sections (the default) span their
        // content size rounded up to a multiple of 64 —
        // including when the next section is a packed
        // one (shipped entry 9 spans 128 before packed
        // entry 10, not its 116-byte content). Packed
        // sections (entries 2/10/32/49 — per-class ×8
        // reserves with exact spans; entry 71 — the
        // keyform positions, a multiple of 64 long in
        // shipped files) span exactly their content.
        // ID-table sections (3/11/33/50) and the canvas
        // block (1) span their content plus the padding
        // that brings the next section to a 64-byte
        // boundary. The earlier 8-byte alignment
        // produced spans the real Core's consistency
        // checker does not derive (see the module
        // contract's SDK note).
        const PACKED: [usize; 5] = [2, 10, 32, 49, 71];
        const ID_CLASS: [usize; 5] = [1, 3, 11, 33, 50];
        offsets[entry] = cursor as u32;
        cursor += bytes.len();
        if ID_CLASS.contains(&entry) {
            cursor = cursor.next_multiple_of(64);
        } else if !PACKED.contains(&entry) {
            // Array span: content rounded up to 64,
            // measured from this section's own start.
            cursor = (offsets[entry] as usize + bytes.len()).next_multiple_of(64);
        }
        placed.push((entry, bytes));
    }
    // The file size is padded to a 64-byte multiple —
    // the shipped convention (121/121 specimens) and a
    // hard requirement of the real Cubism Core, whose
    // csmReviveMocInPlace refuses other sizes as
    // '"size" is invalid' (verified against Core 5.1,
    // 2026-12-27). Un-emitted sections point at this
    // padded end, as in shipped files.
    let total = cursor.next_multiple_of(64);
    // Complete the offset table in the shipped shape (see
    // OFFSET_TABLE_USED_ENTRIES): walking down from the
    // last entry, every un-emitted entry inside the used
    // range takes the next emitted section's offset (the
    // padded file end above the highest emitted section),
    // so the used range is non-decreasing and every
    // section's size — the runtime computes it as the
    // difference of neighbouring offsets — is non-negative.
    // Entries past the used range stay zero.
    let mut next_placed = total as u32;
    for index in (0..ENTRY_COUNT).rev() {
        if offsets[index] != 0 {
            next_placed = offsets[index];
        } else if index < OFFSET_TABLE_USED_ENTRIES {
            offsets[index] = next_placed;
        }
    }

    let mut out = vec![0_u8; total];
    out[..4].copy_from_slice(b"MOC3");
    out[4] = 5; // version 5 — the only layout the reader verifies
    out[5] = 0; // little-endian flag
    for (index, offset) in offsets.iter().enumerate() {
        out[64 + index * 4..64 + index * 4 + 4].copy_from_slice(&offset.to_le_bytes());
    }
    for (index, count) in counts.iter().enumerate() {
        out[count_info_at + index * 4..count_info_at + index * 4 + 4]
            .copy_from_slice(&count.to_le_bytes());
    }
    for (entry, bytes) in &placed {
        let at = offsets[*entry] as usize;
        out[at..at + bytes.len()].copy_from_slice(bytes);
    }
    Ok(out)
}

/// The model3.json document (Version 3) for a spec — the
/// schema `cubism_recover::model3` synthesizes and the
/// census parses.
fn build_model3(spec: &Spec) -> Value {
    let mut refs = Map::new();
    refs.insert("Moc".to_string(), json!(format!("{}.moc3", spec.name)));
    refs.insert("Textures".to_string(), json!(spec.textures));
    if spec.physics.is_some() {
        refs.insert(
            "Physics".to_string(),
            json!(format!("{}.physics3.json", spec.name)),
        );
    }
    if !spec.expressions.is_empty() {
        let entries: Vec<Value> = spec
            .expressions
            .iter()
            .map(|expression| json!({"Name": expression.name, "File": expression.file}))
            .collect();
        refs.insert("Expressions".to_string(), json!(entries));
    }
    if !spec.motions.is_empty() {
        let mut groups = Map::new();
        for motion in &spec.motions {
            let group = motion.group.as_deref().unwrap_or("Idle");
            groups
                .entry(group.to_string())
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .expect("motion group is an array")
                .push(json!({"File": motion.file}));
        }
        refs.insert("Motions".to_string(), Value::Object(groups));
    }
    let mut groups = Vec::new();
    if !spec.eye_blink.is_empty() {
        groups.push(json!({"Target": "Parameter", "Name": "EyeBlink", "Ids": spec.eye_blink}));
    }
    if !spec.lip_sync.is_empty() {
        groups.push(json!({"Target": "Parameter", "Name": "LipSync", "Ids": spec.lip_sync}));
    }
    let mut doc = Map::new();
    doc.insert("Version".to_string(), json!(3));
    doc.insert("FileReferences".to_string(), Value::Object(refs));
    if !groups.is_empty() {
        doc.insert("Groups".to_string(), json!(groups));
    }
    Value::Object(doc)
}

// ----------------------------------------------------------------
// The tool
// ----------------------------------------------------------------

/// Write one Cubism model set from an estate-authored spec
/// (see the module contract). Arguments: `spec` — the rig
/// spec object; `output_dir` — an empty directory under a
/// configured target root.
pub fn write_cubism_model(
    _: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value, FathomError> {
    let spec_value = args
        .get("spec")
        .ok_or_else(|| invalid("missing 'spec' (the rig spec object)"))?;
    let spec = Spec::parse(spec_value)?;
    // Build every artefact in memory before touching disk:
    // a spec that fails builds nothing.
    let moc3 = build_moc3(&spec)?;
    let model3 = build_model3(&spec);

    let out_dir = paths::validate_output_dir(config, Path::new(require_str(args, "output_dir")?))?;
    std::fs::create_dir_all(&out_dir).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot create output_dir {}: {error}", out_dir.display()),
        )
    })?;
    if std::fs::read_dir(&out_dir)
        .map_err(|error| {
            FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("cannot list output_dir {}: {error}", out_dir.display()),
            )
        })?
        .next()
        .is_some()
    {
        return Err(invalid(
            "output_dir must be empty (a model write is atomic per call)",
        ));
    }

    let mut files: Vec<Value> = Vec::new();
    let mut bytes_written: u64 = 0;
    let mut write_file = |name: &str, bytes: &[u8]| -> Result<(), FathomError> {
        let path = out_dir.join(name);
        std::fs::write(&path, bytes).map_err(|error| {
            FathomError::new(
                ErrorCode::TargetUnavailable,
                format!("cannot write {}: {error}", path.display()),
            )
        })?;
        bytes_written += bytes.len() as u64;
        files.push(json!({"bytes": bytes.len(), "file": name}));
        Ok(())
    };

    let moc3_name = format!("{}.moc3", spec.name);
    write_file(&moc3_name, &moc3)?;
    let model3_name = format!("{}.model3.json", spec.name);
    let model3_bytes = serde_json::to_string_pretty(&model3)
        .expect("model3 document serializes")
        .into_bytes();
    write_file(&model3_name, &model3_bytes)?;
    if let Some(physics) = &spec.physics {
        let physics_name = format!("{}.physics3.json", spec.name);
        let physics_bytes = serde_json::to_string_pretty(physics)
            .expect("physics document serializes")
            .into_bytes();
        write_file(&physics_name, &physics_bytes)?;
    }
    for companion in spec.motions.iter().chain(spec.expressions.iter()) {
        let bytes = serde_json::to_string_pretty(&companion.document)
            .expect("companion document serializes")
            .into_bytes();
        write_file(&companion.file, &bytes)?;
    }

    Ok(json!({
        "tool": "write_cubism_model",
        "model": spec.name,
        "output_dir": out_dir.display().to_string(),
        "moc3_file": moc3_name,
        "moc3_bytes": moc3.len(),
        "model3_file": model3_name,
        "files": files,
        "bytes_written": bytes_written,
        "counts": {
            "parts": spec.parts.len(),
            "parameters": spec.parameters.len(),
            "deformers": spec.deformers.len(),
            "deformer_keyforms": spec
                .deformers
                .iter()
                .map(|deformer| match &deformer.kind {
                    DeformerKindSpec::Warp { keyforms, .. } => keyforms.len(),
                    DeformerKindSpec::Rotation { keyforms, .. } => keyforms.len(),
                })
                .sum::<usize>(),
            "drawables": spec.drawables.len(),
            "keyforms": spec.drawables.iter().map(|d| d.keyforms.len()).sum::<usize>(),
            "bindings": spec.bindings.len(),
            "draw_order_groups": spec.draw_order_groups.len(),
        },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cubism::census_cubism_model;
    use std::fs;
    use std::path::PathBuf;

    /// The round-trip fixture: two parts, three parameters,
    /// two drawables — one bound by a 3-key parameter and a
    /// 2-key parameter (6 keyforms), one unbound (1 keyform) —
    /// two deformers (a 2×2 warp with 2 keyforms parented to
    /// the body drawable, a root rotation with 3 keyforms),
    /// one draw-order group, and all three companion kinds.
    fn fixture_spec() -> Value {
        let quad = |x: f32, y: f32, w: f32, h: f32| -> Vec<f32> {
            vec![x, y, x + w, y, x + w, y + h, x, y + h]
        };
        let keyform = |positions: Vec<f32>, opacity: f32, draw_order: f32| json!({"positions": positions, "opacity": opacity, "draw_order": draw_order});
        let mut bound_keyforms = Vec::new();
        for step in 0..6 {
            bound_keyforms.push(keyform(
                quad(-0.5 + 0.25 * step as f32, 0.25, 0.25, 0.125),
                1.0,
                500.0,
            ));
        }
        // The warp's 2x2 grid: 3x3 points, row-major.
        let grid = |dx: f32| -> Vec<f32> {
            let mut points = Vec::new();
            for y in [-0.5_f32, 0.0, 0.5] {
                for x in [-0.5_f32, 0.0, 0.5] {
                    points.push(x + dx);
                    points.push(y);
                }
            }
            points
        };
        json!({
            "name": "FixtureRig",
            "canvas": {"pixels_per_unit": 1000.0, "width": 1000.0, "height": 1000.0},
            "textures": ["FixtureRig.1024/texture_00.png"],
            "parts": [
                {"id": "PartRoot", "parent": -1},
                {"id": "PartEye", "parent": 0},
            ],
            "parameters": [
                {"id": "ParamAngleX", "min": -30.0, "max": 30.0, "default": 0.0},
                {"id": "ParamEyeLOpen", "min": 0.0, "max": 1.0, "default": 1.0},
                {"id": "ParamMouthOpenY", "min": 0.0, "max": 1.0, "default": 0.0},
            ],
            "drawables": [
                {
                    "id": "ArtMeshEye", "part": 1, "texture": 0, "flags": 0,
                    "uvs": [0.125, 0.125, 0.25, 0.125, 0.25, 0.25, 0.125, 0.25],
                    "indices": [0, 1, 2, 0, 2, 3],
                    "masks": [],
                    "keyforms": bound_keyforms,
                },
                {
                    "id": "ArtMeshBody", "part": 0, "parent_deformer": 0, "texture": 0, "flags": 0,
                    "uvs": [0.0, 0.0, 1.0, 0.0, 1.0, 1.0, 0.0, 1.0],
                    "indices": [0, 1, 2, 0, 2, 3],
                    "masks": [-1],
                    "keyforms": [keyform(quad(-1.0, -1.0, 2.0, 2.0), 1.0, 100.0)],
                },
            ],
            "deformers": [
                {
                    "id": "WarpCloth", "type": "warp", "parent_part": 0, "parent_deformer": -1,
                    "rows": 2, "cols": 2,
                    "keyforms": [
                        {"grid": grid(0.0), "opacity": 1.0},
                        {"grid": grid(0.25), "opacity": 0.5},
                    ],
                },
                {
                    "id": "RotNeck", "type": "rotation", "parent_part": 0, "parent_deformer": -1,
                    "base_angle": 0.0,
                    "keyforms": [
                        {"angle_degrees": -30.0, "origin": [0.0, 0.5], "opacity": 1.0},
                        {"angle_degrees": 0.0, "origin": [0.0, 0.5], "opacity": 1.0},
                        {"angle_degrees": 30.0, "origin": [0.0, 0.5], "opacity": 1.0},
                    ],
                },
            ],
            "bindings": [
                {"parameter": 0, "drawable": 0, "keys": [-30.0, 0.0, 30.0]},
                {"parameter": 1, "drawable": 0, "keys": [0.0, 1.0]},
                {"parameter": 1, "deformer": 0, "keys": [0.0, 1.0]},
                {"parameter": 0, "deformer": 1, "keys": [-30.0, 0.0, 30.0]},
            ],
            "draw_order_groups": [
                {"min": 0, "max": 1000, "objects": [
                    {"type": "drawable", "index": 1},
                    {"type": "drawable", "index": 0},
                ]},
            ],
            "groups": {"eye_blink": ["ParamEyeLOpen"], "lip_sync": ["ParamMouthOpenY"]},
            "physics": {
                "Version": 3,
                "Meta": {"PhysicsSettingCount": 1, "TotalInputCount": 1, "TotalOutputCount": 1, "VertexCount": 2},
                "PhysicsSettings": [{
                    "Id": "PhysicsSetting1",
                    "Input": [{"Source": {"Target": "Parameter", "Id": "ParamAngleX"}, "Weight": 100, "Type": "X", "Reflect": false}],
                    "Output": [{"Destination": {"Target": "Parameter", "Id": "ParamEyeLOpen"}, "VertexIndex": 1, "Scale": 1.0, "Weight": 100, "Type": "X", "Reflect": false}],
                    "Vertices": [
                        {"Position": {"X": 0.0, "Y": 0.0}, "Mobility": 1.0, "Delay": 1.0, "Acceleration": 1.0, "Radius": 1.0},
                        {"Position": {"X": 0.0, "Y": -1.0}, "Mobility": 1.0, "Delay": 1.0, "Acceleration": 1.0, "Radius": 1.0},
                    ],
                    "Normalization": {"Position": {"Minimum": -30.0, "Default": 0.0, "Maximum": 30.0}, "Angle": {"Minimum": -30.0, "Default": 0.0, "Maximum": 30.0}},
                }],
            },
            "motions": [{
                "group": "Idle", "name": "idle", "file": "idle.motion3.json",
                "document": {
                    "Version": 3,
                    "Meta": {"Duration": 1.0, "Fps": 30.0, "Loop": true, "AreBeziersRestricted": true, "CurveCount": 1, "TotalSegmentCount": 1, "TotalPointCount": 2, "UserDataCount": 0, "TotalUserDataSize": 0},
                    "Curves": [{
                        "Target": "Parameter", "Id": "ParamAngleX",
                        "Segments": [0.0, 0.0, 0, 1.0, 30.0, 1.0, 30.0],
                    }],
                },
            }],
            "expressions": [{
                "name": "smile", "file": "smile.exp3.json",
                "document": {
                    "Type": "Live2D Expression",
                    "Parameters": [{"Id": "ParamEyeLOpen", "Value": 0.0, "Blend": "Add"}],
                },
            }],
        })
    }

    fn test_config(root: &Path) -> Config {
        Config::from_toml_str(&format!(
            "state_dir = {:?}\ntarget_roots = [{:?}]\n",
            root.join("state"),
            root,
        ))
        .unwrap()
    }

    fn write_fixture(test_name: &str) -> (PathBuf, Value) {
        let root = std::env::temp_dir().join(format!(
            "fathom-cubism-write-test-{}-{test_name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let out = root.join("model");
        let config = test_config(&root);
        let args = json!({"spec": fixture_spec(), "output_dir": out.display().to_string()});
        let report = write_cubism_model(&Registry::new(), &config, &args).unwrap();
        (root, report)
    }

    fn census_facts(root: &Path, model: &Path) -> Value {
        let config = test_config(root);
        let args = json!({"target": model.display().to_string()});
        let census = census_cubism_model(&Registry::new(), &config, &args).unwrap();
        census["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|finding| finding["kind"] == "cubism_census")
            .map(|finding| finding["facts"].clone())
            .unwrap()
    }

    #[test]
    fn round_trip_recovers_the_spec() {
        let (root, report) = write_fixture("round-trip");
        assert_eq!(report["counts"]["parts"], 2);
        assert_eq!(report["counts"]["keyforms"], 7);
        assert_eq!(report["counts"]["deformers"], 2);
        assert_eq!(report["counts"]["deformer_keyforms"], 5);
        let model = root.join("model");
        let facts = census_facts(&root, &model);
        let moc = &facts["moc3"];
        assert_eq!(moc["counts"]["parts"], 2);
        assert_eq!(moc["counts"]["drawables"], 2);
        assert_eq!(moc["counts"]["parameters"], 3);
        assert_eq!(moc["counts"]["art_mesh_keyforms"], 7);
        assert_eq!(moc["counts"]["deformers"], 2);
        assert_eq!(moc["counts"]["warp_deformers"], 1);
        assert_eq!(moc["counts"]["rotation_deformers"], 1);
        // Deformers: the table and the keyform data both
        // round-trip with the spec's own values.
        let deformers = moc["deformers"].as_array().unwrap();
        assert_eq!(deformers[0]["kind"], "warp");
        assert_eq!(deformers[0]["grid_rows"], 2);
        assert_eq!(deformers[0]["grid_cols"], 2);
        assert_eq!(deformers[0]["keyform_count"], 2);
        assert_eq!(deformers[1]["kind"], "rotation");
        assert_eq!(deformers[1]["base_angle"], 0.0);
        assert_eq!(deformers[1]["keyform_count"], 3);
        let deformer_keyforms = &moc["deformer_keyforms"];
        assert_eq!(deformer_keyforms["extra_keyform_slots"], 0);
        assert!(deformer_keyforms["extra_records"].is_null());
        let warp = &deformer_keyforms["warp"][0]["keyforms"];
        assert_eq!(warp.as_array().unwrap().len(), 2);
        assert_eq!(warp[0]["position_begin"], 0);
        assert_eq!(warp[0]["grid"][4], json!([0.0, 0.0]));
        assert_eq!(warp[1]["position_begin"], 32);
        assert_eq!(warp[1]["opacity"], 0.5);
        assert_eq!(warp[1]["grid"][4], json!([0.25, 0.0]));
        let rotation = &deformer_keyforms["rotation"][0]["keyforms"];
        assert_eq!(rotation.as_array().unwrap().len(), 3);
        assert_eq!(rotation[0]["angle_degrees"], -30.0);
        assert_eq!(rotation[2]["angle_degrees"], 30.0);
        assert_eq!(rotation[0]["origin"], json!([0.0, 0.5]));
        // A root rotation's keyform scale defaults to
        // 1/pixels-per-unit (canvas ppu 1000).
        assert_eq!(rotation[0]["keyform_scale"], json!(0.001_f32));
        assert_eq!(rotation[0]["field_66"], 0.0);
        assert_eq!(moc["parts"], json!(["PartRoot", "PartEye"]));
        assert_eq!(
            moc["parameters"],
            json!(["ParamAngleX", "ParamEyeLOpen", "ParamMouthOpenY"])
        );
        assert_eq!(moc["ranges_consistent"], true);
        assert_eq!(moc["parameter_ranges"][0]["min"], -30.0);
        assert_eq!(moc["parameter_ranges"][0]["max"], 30.0);
        assert_eq!(moc["parameter_ranges"][1]["default"], 1.0);
        assert_eq!(moc["canvas"]["origin_is_canvas_centre"], true);
        // Geometry: present, with the spec's own values.
        let eye = &moc["drawables"][0];
        assert_eq!(eye["id"], "ArtMeshEye");
        assert_eq!(eye["parent_part_index"], 1);
        let geometry = &eye["geometry"];
        assert_eq!(geometry["vertex_count"], 4);
        assert_eq!(geometry["uvs"][1], json!([0.25, 0.125]));
        assert_eq!(geometry["indices"], json!([0, 1, 2, 0, 2, 3]));
        assert_eq!(geometry["keyforms"].as_array().unwrap().len(), 6);
        assert_eq!(geometry["keyforms"][3]["positions"][0], json!([0.25, 0.25]));
        assert_eq!(geometry["keyforms"][3]["draw_order"], 500.0);
        let body = &moc["drawables"][1];
        assert_eq!(body["geometry"]["parent_deformer_index"], 0);
        assert_eq!(body["geometry"]["masks"], json!([-1]));
        assert_eq!(body["geometry"]["keyforms"].as_array().unwrap().len(), 1);
        // Bindings: four, partitioning the total — each
        // parameter binds the eye drawable and one
        // deformer.
        let bindings = moc["parameter_bindings"].as_array().unwrap();
        assert_eq!(bindings[0]["bindings"].as_array().unwrap().len(), 2);
        assert_eq!(bindings[0]["bindings"][0]["key_count"], 3);
        assert_eq!(
            bindings[0]["bindings"][0]["keys"],
            json!([-30.0, 0.0, 30.0])
        );
        assert_eq!(bindings[1]["bindings"].as_array().unwrap().len(), 2);
        assert_eq!(bindings[1]["bindings"][0]["key_count"], 2);
        assert_eq!(bindings[1]["bindings"][0]["keys"], json!([0.0, 1.0]));
        // Keyform bindings: the empty binding at index 0
        // (holding the unbound body drawable), then the
        // eye drawable's binding with both parameters as
        // axes in spec order, then the two deformer
        // bindings in deformer order.
        let keyform_bindings = moc["keyform_bindings"].as_array().unwrap();
        assert_eq!(keyform_bindings.len(), 4);
        assert_eq!(keyform_bindings[0]["axes"].as_array().unwrap().len(), 0);
        assert_eq!(keyform_bindings[0]["drawables"], json!([1]));
        assert_eq!(keyform_bindings[1]["axes"].as_array().unwrap().len(), 2);
        assert_eq!(keyform_bindings[1]["axes"][0]["parameter_index"], 0);
        assert_eq!(
            keyform_bindings[1]["axes"][0]["keys"],
            json!([-30.0, 0.0, 30.0])
        );
        assert_eq!(keyform_bindings[1]["axes"][1]["parameter_index"], 1);
        assert_eq!(keyform_bindings[1]["drawables"], json!([0]));
        assert_eq!(keyform_bindings[1]["deformers"], json!([]));
        assert_eq!(keyform_bindings[2]["axes"].as_array().unwrap().len(), 1);
        assert_eq!(keyform_bindings[2]["axes"][0]["parameter_index"], 1);
        assert_eq!(keyform_bindings[2]["deformers"], json!([0]));
        assert_eq!(keyform_bindings[3]["axes"].as_array().unwrap().len(), 1);
        assert_eq!(keyform_bindings[3]["axes"][0]["parameter_index"], 0);
        assert_eq!(keyform_bindings[3]["deformers"], json!([1]));
        assert_eq!(bindings[2]["bindings"].as_array().unwrap().len(), 0);
        // Draw order: one group, both drawables, spec order.
        let groups = moc["draw_order_groups"].as_array().unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0]["minimum"], 0);
        assert_eq!(groups[0]["maximum"], 1000);
        assert_eq!(groups[0]["objects"][0]["index"], 1);
        assert_eq!(groups[0]["objects"][1]["type"], "art_mesh");
        // Companions landed and are referenced.
        assert_eq!(facts["model3"]["groups"][0]["name"], "EyeBlink");
        assert_eq!(facts["model3"]["physics"]["present"], true);
        assert!(model.join("idle.motion3.json").exists());
        assert!(model.join("smile.exp3.json").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn structure_matches_specimen_shape() {
        let (root, _) = write_fixture("structure");
        let bytes = fs::read(root.join("model").join("FixtureRig.moc3")).unwrap();
        assert_eq!(&bytes[..4], b"MOC3");
        assert_eq!(bytes[4], 5);
        assert_eq!(bytes[5], 0);
        assert!(bytes[6..64].iter().all(|byte| *byte == 0));
        // The count info terminates a 480-entry offset table,
        // as in shipped specimens.
        let count_info_at = u32::from_le_bytes(bytes[64..68].try_into().unwrap()) as usize;
        assert_eq!(count_info_at, 64 + 480 * 4);
        // Every offset-table entry points inside the file.
        for index in 0..480 {
            let offset =
                u32::from_le_bytes(bytes[64 + index * 4..68 + index * 4].try_into().unwrap());
            assert!(offset as usize <= bytes.len(), "entry {index} overruns");
        }
        // Entry 107 carries the per-drawable unified
        // keyform begins: the fixture's deformer
        // keyforms (2 warp + 3 rotation) precede the
        // mesh keyforms, so the eye's six start at 5
        // and the body's one at 11.
        let e107_at =
            u32::from_le_bytes(bytes[64 + 107 * 4..68 + 107 * 4].try_into().unwrap()) as usize;
        let e107: Vec<i32> = (0..2)
            .map(|i| {
                i32::from_le_bytes(bytes[e107_at + i * 4..e107_at + i * 4 + 4].try_into().unwrap())
            })
            .collect();
        assert_eq!(e107, vec![5, 11]);
        // Entries 102-104: the runtime parameter-key
        // tables. 102 is a zero reserve of
        // round_up(3, 8) * 8 = 64 bytes; 103/104 carry
        // the fixture's per-parameter key begins
        // [0, 6, 10] and counts [6, 4, 0] (each
        // parameter's two bindings pooled).
        let offset_of = |entry: usize| {
            u32::from_le_bytes(bytes[64 + entry * 4..68 + entry * 4].try_into().unwrap())
                as usize
        };
        assert_eq!(offset_of(103) - offset_of(102), 64);
        assert!(bytes[offset_of(102)..offset_of(103)]
            .iter()
            .all(|byte| *byte == 0));
        let table_at = |entry: usize| {
            (0..3)
                .map(|i| {
                    i32::from_le_bytes(
                        bytes[offset_of(entry) + i * 4..offset_of(entry) + i * 4 + 4]
                            .try_into()
                            .unwrap(),
                    )
                })
                .collect::<Vec<i32>>()
        };
        assert_eq!(table_at(103), vec![0, 6, 10]);
        assert_eq!(table_at(104), vec![6, 4, 0]);
        // Count-info fields 23/24: total keyforms
        // (fields 7+8+9 = 2+3+7 on the fixture).
        let count_field = |field: usize| {
            i32::from_le_bytes(
                bytes[count_info_at + field * 4..count_info_at + field * 4 + 4]
                    .try_into()
                    .unwrap(),
            )
        };
        assert_eq!(count_field(23), 12);
        assert_eq!(count_field(24), 12);
        // The sized runtime sections: entry 37/38 are
        // per-drawable ones; entry 55 is 3 per
        // parameter; entry 83's first i32 is the
        // drawable count; entries 2/49 are zero
        // reserves of parts*8 / parameters*8 bytes.
        let pair_at = |entry: usize| {
            (0..2)
                .map(|i| {
                    i32::from_le_bytes(
                        bytes[offset_of(entry) + i * 4..offset_of(entry) + i * 4 + 4]
                            .try_into()
                            .unwrap(),
                    )
                })
                .collect::<Vec<i32>>()
        };
        assert_eq!(pair_at(37), vec![1, 1]);
        assert_eq!(pair_at(38), vec![1, 1]);
        assert_eq!(table_at(55), vec![3, 3, 3]);
        assert_eq!(offset_of(3) - offset_of(2), 16);
        assert_eq!(offset_of(50) - offset_of(49), 24);
        let e83_at = offset_of(83);
        assert_eq!(
            i32::from_le_bytes(bytes[e83_at..e83_at + 4].try_into().unwrap()),
            2
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn adversarial_specs_are_refused_by_name() {
        let root = std::env::temp_dir().join(format!(
            "fathom-cubism-write-test-{}-refusals",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let config = test_config(&root);
        let out = root.join("model");
        let run = |spec: Value| {
            write_cubism_model(
                &Registry::new(),
                &config,
                &json!({"spec": spec, "output_dir": out.display().to_string()}),
            )
        };
        // A deformer missing its type is refused by name.
        let mut spec = fixture_spec();
        spec["deformers"] = json!([{"id": "Warp1"}]);
        let error = run(spec).unwrap_err();
        assert!(error.to_string().contains("deformers"), "{error}");
        // A warp grid that does not match its dimensions.
        let mut spec = fixture_spec();
        spec["deformers"][0]["keyforms"][0]["grid"] = json!([0.0, 0.0]);
        assert!(run(spec).is_err());
        // A drawable parented to a deformer that does not exist.
        let mut spec = fixture_spec();
        spec["drawables"][1]["parent_deformer"] = json!(7);
        assert!(run(spec).is_err());
        // A keyform count that is not the binding product.
        let mut spec = fixture_spec();
        spec["drawables"][0]["keyforms"]
            .as_array_mut()
            .unwrap()
            .pop();
        assert!(run(spec).is_err());
        // A default outside its parameter's range.
        let mut spec = fixture_spec();
        spec["parameters"][0]["default"] = json!(45.0);
        assert!(run(spec).is_err());
        // An index naming a vertex the drawable does not have.
        let mut spec = fixture_spec();
        spec["drawables"][1]["indices"] = json!([0, 1, 9]);
        assert!(run(spec).is_err());
        // An unknown top-level key (closed vocabulary).
        let mut spec = fixture_spec();
        spec["surprise"] = json!(true);
        assert!(run(spec).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn non_empty_output_dir_is_refused() {
        let (root, _) = write_fixture("non-empty");
        let config = test_config(&root);
        let out = root.join("model");
        let args = json!({"spec": fixture_spec(), "output_dir": out.display().to_string()});
        assert!(write_cubism_model(&Registry::new(), &config, &args).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn corrupted_warp_padding_declines_deformer_keyforms() {
        let (root, _) = write_fixture("padding");
        let model = root.join("model");
        let moc3_path = model.join("FixtureRig.moc3");
        let mut bytes = fs::read(&moc3_path).unwrap();
        // Entry 71's offset from the offset table: the
        // first warp window holds 18 grid floats, so float
        // 20 sits inside its zero padding. Dirty it.
        let entry71 =
            u32::from_le_bytes(bytes[64 + 71 * 4..68 + 71 * 4].try_into().unwrap()) as usize;
        bytes[entry71 + 20 * 4] = 1;
        fs::write(&moc3_path, &bytes).unwrap();
        let facts = census_facts(&root, &model);
        // The deformer table still validates; the keyform
        // data is declined whole, never partially read.
        assert!(facts["moc3"]["deformers"].is_array());
        assert!(facts["moc3"]["deformer_keyforms"].is_null());
        let _ = fs::remove_dir_all(&root);
    }

    /// Specimen reproduction: for each estate specimen
    /// present on this machine (skipped when absent —
    /// set FATHOM_REQUIRE_SPECIMENS to make absence a
    /// failure, as the lane gate does), build a spec from
    /// the census's own deformer table and keyform data,
    /// write it, and require the re-census to recover the
    /// deformer table and keyform geometry exactly. The
    /// new-generation extra records are not reproduced:
    /// the re-written file carries none, and the specimen
    /// side is asserted to carry them where recorded.
    #[test]
    fn specimen_deformer_geometry_reproduces() {
        const SPECIMENS: [&str; 2] = [
            "/mnt/bulk2/originals/Radium_live2d/Live2 assets/Hollyradium runtime/atomholly.moc3",
            "/mnt/bulk2/_preservation/p-mnt-bulk2-pax-seats-originals-translation-waves-20261212/deliverables/w1a/T0158/www/img/live2d/research/research_yukie.moc3",
        ];
        let mut ran = 0_usize;
        for specimen in SPECIMENS {
            let specimen = Path::new(specimen);
            if !specimen.exists() {
                continue;
            }
            ran += 1;
            let root = std::env::temp_dir().join(format!(
                "fathom-cubism-write-test-{}-specimen-{ran}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            let source_dir = root.join("source");
            fs::create_dir_all(&source_dir).unwrap();
            fs::copy(specimen, source_dir.join("Specimen.moc3")).unwrap();
            fs::write(
                source_dir.join("Specimen.model3.json"),
                "{\"Version\": 3, \"FileReferences\": {\"Moc\": \"Specimen.moc3\", \"Textures\": []}}",
            )
            .unwrap();
            let facts = census_facts(&root, &source_dir);
            let moc = &facts["moc3"];
            let recovered = &moc["deformer_keyforms"];
            assert!(
                recovered.is_object(),
                "specimen {} deformer keyforms unrecorded",
                specimen.display()
            );
            // Parts: the census's IDs in order, all roots —
            // part parents do not touch deformer geometry.
            let parts: Vec<Value> = moc["parts"]
                .as_array()
                .unwrap()
                .iter()
                .map(|id| json!({"id": id, "parent": -1}))
                .collect();
            let flat = |pairs: &Value| -> Vec<f32> {
                pairs
                    .as_array()
                    .unwrap()
                    .iter()
                    .flat_map(|pair| {
                        [
                            pair[0].as_f64().unwrap() as f32,
                            pair[1].as_f64().unwrap() as f32,
                        ]
                    })
                    .collect()
            };
            let mut warp_ordinal = 0_usize;
            let mut rotation_ordinal = 0_usize;
            let mut deformer_specs = Vec::new();
            for row in moc["deformers"].as_array().unwrap() {
                if row["kind"] == "warp" {
                    let keyforms: Vec<Value> = recovered["warp"][warp_ordinal]["keyforms"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|keyform| {
                            json!({
                                "grid": flat(&keyform["grid"]),
                                "opacity": keyform["opacity"],
                            })
                        })
                        .collect();
                    warp_ordinal += 1;
                    deformer_specs.push(json!({
                        "id": row["id"],
                        "type": "warp",
                        "parent_part": row["parent_part_index"],
                        "parent_deformer": row["parent_deformer_index"],
                        "rows": row["grid_rows"],
                        "cols": row["grid_cols"],
                        "keyforms": keyforms,
                    }));
                } else {
                    let recovered_keyforms = &recovered["rotation"][rotation_ordinal]["keyforms"];
                    rotation_ordinal += 1;
                    // Entry 65 is constant per deformer on
                    // every specimen; the spec carries the
                    // one value.
                    let scale = recovered_keyforms[0]["keyform_scale"].as_f64().unwrap();
                    assert!(
                        recovered_keyforms
                            .as_array()
                            .unwrap()
                            .iter()
                            .all(|keyform| keyform["keyform_scale"].as_f64().unwrap() == scale),
                        "specimen rotation keyform scale is not per-deformer constant"
                    );
                    let keyforms: Vec<Value> = recovered_keyforms
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|keyform| {
                            json!({
                                "angle_degrees": keyform["angle_degrees"],
                                "origin": keyform["origin"],
                                "opacity": keyform["opacity"],
                            })
                        })
                        .collect();
                    deformer_specs.push(json!({
                        "id": row["id"],
                        "type": "rotation",
                        "parent_part": row["parent_part_index"],
                        "parent_deformer": row["parent_deformer_index"],
                        "base_angle": row["base_angle"],
                        "keyform_scale": scale,
                        "keyforms": keyforms,
                    }));
                }
            }
            let spec = json!({
                "name": "Repro",
                "canvas": {
                    "pixels_per_unit": moc["canvas"]["pixels_per_unit"],
                    "width": moc["canvas"]["canvas_width"],
                    "height": moc["canvas"]["canvas_height"],
                },
                "textures": [],
                "parts": parts,
                "parameters": [],
                "drawables": [{
                    "id": "ReproMesh", "part": 0, "texture": 0, "flags": 0,
                    "uvs": [0.0, 0.0, 1.0, 0.0, 1.0, 1.0, 0.0, 1.0],
                    "indices": [0, 1, 2, 0, 2, 3],
                    "masks": [],
                    "keyforms": [{
                        "positions": [0.0, 0.0, 1.0, 0.0, 1.0, 1.0, 0.0, 1.0],
                        "opacity": 1.0, "draw_order": 0.0,
                    }],
                }],
                "deformers": deformer_specs,
            });
            let config = test_config(&root);
            let out = root.join("repro");
            write_cubism_model(
                &Registry::new(),
                &config,
                &json!({"spec": spec, "output_dir": out.display().to_string()}),
            )
            .unwrap();
            let repro = census_facts(&root, &out)["moc3"].clone();
            assert_eq!(repro["deformers"], moc["deformers"]);
            assert_eq!(
                repro["deformer_keyforms"]["warp"],
                recovered["warp"],
                "warp keyform geometry differs for {}",
                specimen.display()
            );
            assert_eq!(
                repro["deformer_keyforms"]["rotation"],
                recovered["rotation"],
                "rotation keyform records differ for {}",
                specimen.display()
            );
            // The old-generation form carries no extra
            // records or tail slots, whatever the specimen
            // carried.
            assert!(repro["deformer_keyforms"]["extra_records"].is_null());
            assert_eq!(repro["deformer_keyforms"]["extra_keyform_slots"], 0);
            let _ = fs::remove_dir_all(&root);
        }
        if std::env::var("FATHOM_REQUIRE_SPECIMENS").is_ok() {
            assert_eq!(ran, SPECIMENS.len(), "specimens required but absent");
        }
    }
}
