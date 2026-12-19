//! Estate session-table artefact (Cheat Engine programme
//! design §3, lane L2): one deterministic file per RE
//! session — the .CT concept re-homed as an estate-original
//! JSON format (JSON envelope + content hashes, no XML).
//!
//! A table binds one target identity (binary SHA-256, GNU
//! build-id when the binary carries one, pointer size) and
//! carries the session's products: scan sessions (embedded
//! in full), pointer chains, dissected structures,
//! watchpoint censuses, and patch records. The format's
//! three designed properties:
//!
//! - **re-runnable** — no timestamps or host-specific
//!   fields; identical inputs reproduce identical bytes,
//!   hence an identical content hash and table id, so a
//!   second run against identical target state diffs to
//!   zero;
//! - **diff-able** — [`diff_tables`] compares two tables
//!   section by section; across game builds the diff *is*
//!   the update report;
//! - **consumable** — build lanes read the file directly;
//!   structure layouts feed schema work, pointer chains
//!   feed runtime verification.
//!
//! Pointer chains are typed here because lane L2 owns
//! them, and dissected structures because lane L3 owns
//! them; the watchpoint / patch sections are carried as
//! opaque deterministic JSON in v1 — the lanes that
//! produce them (L4 / L6) own their shapes, and the
//! envelope treats every opaque entry by its canonical
//! JSON identity. Scan sessions are likewise embedded as the
//! JSON of the `fathom-scan-session/1` artefact, shallowly
//! validated here (format tag + identity fields) and
//! deeply validated by the producing lane's loader.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::config::Config;
use crate::error::{ErrorCode, FathomError};
use crate::evidence::sha256_hex;
use crate::limits::{
    DISSECT_FIELDS_MAX, DISSECT_SIZE_MAX, POINTER_CHAIN_OFFSETS_MAX, SESSION_TABLE_BYTES_MAX,
    SESSION_TABLE_ENTRIES_MAX,
};

/// On-disk format tag of a session-table artefact.
pub const SESSION_TABLE_FORMAT: &str = "fathom-session-table/1";

/// Format tag of the scan-session artefact this format
/// embeds (owned by the scan family, lane L1).
pub const SCAN_SESSION_FORMAT_TAG: &str = "fathom-scan-session/1";

/// Format tag of the watchpoint-census artefact the
/// `watchpoints` section carries (owned by the
/// watchpoint family, lane L4).
pub const WATCH_CENSUS_FORMAT_TAG: &str = "fathom-watch-census/1";

/// State subdirectory holding session tables written under
/// a bare or relative name.
pub const SESSION_TABLES_DIR_NAME: &str = "session-tables";

/// Prefix of every session-table id.
pub const SESSION_TABLE_ID_PREFIX: &str = "table-";

/// One pointer chain: the durable, restart-surviving form
/// of a runtime address. Resolution against a live target
/// or a pointermap: `p = *(module_base + base_offset)`,
/// then `p = *(p + offsets[i])` for every offset but the
/// last, and the chain's address is `p + offsets[last]`.
#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub struct PointerChain {
    /// Module file name the chain roots in (e.g.
    /// `game.exe`); the root slot is a static in this
    /// module's mappings.
    pub module: String,
    /// Offset of the root pointer slot from the module's
    /// load base.
    pub base_offset: u64,
    /// Per-hop offsets, in resolution order; never empty.
    pub offsets: Vec<u64>,
}

impl PointerChain {
    /// Validate the chain's shape (the checks every
    /// producer and consumer relies on).
    pub fn validate(&self) -> Result<(), FathomError> {
        if self.module.trim().is_empty() {
            return Err(invalid("a pointer chain needs a module name"));
        }
        if self.offsets.is_empty() || self.offsets.len() > POINTER_CHAIN_OFFSETS_MAX {
            return Err(invalid(format!(
                "a pointer chain carries 1..={POINTER_CHAIN_OFFSETS_MAX} offsets, not {}",
                self.offsets.len()
            )));
        }
        Ok(())
    }

    /// The chain's canonical identity string for diffs:
    /// its canonical JSON (object keys are sorted by the
    /// JSON model, so this is stable across producers).
    pub fn identity(&self) -> String {
        serde_json::to_string(self).expect("pointer chain serializes")
    }
}

/// The field-type vocabulary of a dissected structure:
/// the scan family's numeric census (lane L1) plus the
/// three layout kinds dissection adds — a pointer-width
/// slot that held an address into a mapped region, an
/// opaque byte run (padding, text, unclassified spans),
/// and a slot no evidence classified.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub enum FieldType {
    #[serde(rename = "u8")]
    U8,
    #[serde(rename = "i8")]
    I8,
    #[serde(rename = "u16")]
    U16,
    #[serde(rename = "i16")]
    I16,
    #[serde(rename = "u32")]
    U32,
    #[serde(rename = "i32")]
    I32,
    #[serde(rename = "u64")]
    U64,
    #[serde(rename = "i64")]
    I64,
    #[serde(rename = "f32")]
    F32,
    #[serde(rename = "f64")]
    F64,
    #[serde(rename = "pointer")]
    Pointer,
    #[serde(rename = "bytes")]
    Bytes,
    #[serde(rename = "unknown")]
    Unknown,
}

impl FieldType {
    /// Parse the wire name; the scan family's aliases
    /// (`dword`, `float`, ...) resolve to the same types.
    pub fn parse(text: &str) -> Result<Self, FathomError> {
        Ok(match text {
            "u8" | "byte" => FieldType::U8,
            "i8" => FieldType::I8,
            "u16" | "word" | "2byte" => FieldType::U16,
            "i16" => FieldType::I16,
            "u32" | "dword" | "4byte" => FieldType::U32,
            "i32" => FieldType::I32,
            "u64" | "qword" | "8byte" => FieldType::U64,
            "i64" => FieldType::I64,
            "f32" | "float" => FieldType::F32,
            "f64" | "double" => FieldType::F64,
            "pointer" | "ptr" => FieldType::Pointer,
            "bytes" | "byte_array" => FieldType::Bytes,
            "unknown" => FieldType::Unknown,
            other => {
                return Err(invalid(format!(
                    "field type '{other}' is not supported; use one of u8, i8, u16, i16, u32, i32, u64, i64, f32, f64, pointer, bytes, unknown"
                )));
            }
        })
    }

    /// Canonical wire name.
    pub fn name(self) -> &'static str {
        match self {
            FieldType::U8 => "u8",
            FieldType::I8 => "i8",
            FieldType::U16 => "u16",
            FieldType::I16 => "i16",
            FieldType::U32 => "u32",
            FieldType::I32 => "i32",
            FieldType::U64 => "u64",
            FieldType::I64 => "i64",
            FieldType::F32 => "f32",
            FieldType::F64 => "f64",
            FieldType::Pointer => "pointer",
            FieldType::Bytes => "bytes",
            FieldType::Unknown => "unknown",
        }
    }

    /// The width a field of this type must occupy when
    /// the type fixes it; `None` for the variable kinds
    /// (a pointer field takes the target's pointer
    /// width; byte runs and unclassified slots are as
    /// wide as the evidence found them).
    pub fn fixed_size(self) -> Option<u64> {
        match self {
            FieldType::U8 | FieldType::I8 => Some(1),
            FieldType::U16 | FieldType::I16 => Some(2),
            FieldType::U32 | FieldType::I32 | FieldType::F32 => Some(4),
            FieldType::U64 | FieldType::I64 | FieldType::F64 => Some(8),
            FieldType::Pointer | FieldType::Bytes | FieldType::Unknown => None,
        }
    }

    /// Whether the type is one of the float kinds.
    pub fn is_float(self) -> bool {
        matches!(self, FieldType::F32 | FieldType::F64)
    }
}

/// One field of a dissected structure: where it sits,
/// how wide it is, the type the dissection evidence
/// supports, and the named evidence behind the call.
/// The evidence tags are the dissect design's sources:
/// `value_pattern` (the bytes decode plausibly as the
/// type), `zero_filled` (zero in every instance),
/// `ascii_pattern` (printable text), the pointer tag
/// `points_into_mapped_region`, the comparison tags
/// `cross_instance_stable` / `cross_instance_varies`,
/// and `caller_hint` (the operator's guess, which
/// outranks the heuristics).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DissectedField {
    /// Byte offset from the structure's base.
    pub offset: u64,
    /// Width in bytes; at least 1.
    pub size: u64,
    /// The guessed (or caller-given) type.
    pub field_type: FieldType,
    /// Caller-assigned field name, when one was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Named evidence tags behind the type call,
    /// sorted; empty for a hand-authored field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
}

/// Prefix of every content-derived structure name.
pub const DISSECTED_STRUCTURE_ID_PREFIX: &str = "struct-";

/// One dissected structure definition: a named field
/// layout spanning `size` bytes. Layout only — no
/// runtime addresses ride in the definition — so the
/// same target state reproduces the same entry at any
/// load base, and a structure's identity in a diff is
/// its name: across game builds, a same-named structure
/// whose layout moved is the update report.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DissectedStructure {
    /// The structure's name: caller-given, or the
    /// content-derived `struct-<16 hex>` of
    /// [`DissectedStructure::content_id`].
    pub name: String,
    /// Total span of the structure in bytes.
    pub size: u64,
    /// Fields in ascending offset order, never
    /// overlapping, each ending inside `size`.
    pub fields: Vec<DissectedField>,
}

impl DissectedStructure {
    /// The content-derived name for an unnamed layout:
    /// a digest of the canonical (size, fields) form.
    /// Identical dissection reproduces the identical
    /// name on any run; a caller-given name is never an
    /// input to it.
    pub fn content_id(&self) -> String {
        let seed = serde_json::json!({ "size": self.size, "fields": self.fields });
        let digest = sha256_hex(seed.to_string().as_bytes());
        format!("{DISSECTED_STRUCTURE_ID_PREFIX}{}", &digest[..16])
    }

    /// Validate the layout against a target pointer
    /// width: the shape checks every producer and
    /// consumer relies on.
    pub fn validate(&self, pointer_size: u8) -> Result<(), FathomError> {
        if self.name.trim().is_empty() {
            return Err(invalid("a dissected structure needs a name"));
        }
        if self.size == 0 || self.size > DISSECT_SIZE_MAX {
            return Err(invalid(format!(
                "dissected structure '{}' spans {} bytes; the span is 1..={DISSECT_SIZE_MAX}",
                self.name, self.size
            )));
        }
        if self.fields.len() > DISSECT_FIELDS_MAX {
            return Err(invalid(format!(
                "dissected structure '{}' carries {} fields, over the {DISSECT_FIELDS_MAX} cap",
                self.name,
                self.fields.len()
            )));
        }
        let mut end = 0u64;
        for field in &self.fields {
            if field.size == 0 {
                return Err(invalid(format!(
                    "structure '{}' field at offset {} has zero width",
                    self.name, field.offset
                )));
            }
            if field.offset < end {
                return Err(invalid(format!(
                    "structure '{}' fields overlap or are unordered at offset {}",
                    self.name, field.offset
                )));
            }
            end = field.offset.checked_add(field.size).ok_or_else(|| {
                invalid(format!(
                    "structure '{}' field at offset {} overflows the address space",
                    self.name, field.offset
                ))
            })?;
            if end > self.size {
                return Err(invalid(format!(
                    "structure '{}' field at offset {} ends at {end}, past the structure size {}",
                    self.name, field.offset, self.size
                )));
            }
            if let Some(fixed) = field.field_type.fixed_size()
                && field.size != fixed
            {
                return Err(invalid(format!(
                    "structure '{}' field at offset {} is {} bytes but type {} is {fixed} bytes",
                    self.name,
                    field.offset,
                    field.size,
                    field.field_type.name()
                )));
            }
            if field.field_type == FieldType::Pointer && field.size != u64::from(pointer_size) {
                return Err(invalid(format!(
                    "structure '{}' field at offset {} is a {}-byte pointer field on a {pointer_size}-byte-pointer target",
                    self.name, field.offset, field.size
                )));
            }
        }
        Ok(())
    }

    /// The structure's canonical identity string: its
    /// canonical JSON (object keys are sorted by the
    /// JSON model, so this is stable across producers).
    pub fn identity(&self) -> String {
        serde_json::to_string(self).expect("dissected structure serializes")
    }
}

/// The target identity a session table binds: the facts
/// that must match before two tables are about the same
/// target, and that a consumer checks before trusting the
/// carried chains against a live process.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TableTarget {
    /// SHA-256 of the target binary's bytes.
    pub exe_sha256: String,
    /// GNU build-id of the binary (lowercase hex) when it
    /// carries one; absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    /// Pointer width of the target in bytes (4 or 8).
    pub pointer_size: u8,
}

/// One session table (format [`SESSION_TABLE_FORMAT`]).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SessionTable {
    /// Format tag.
    pub format: String,
    /// Content-derived id (`table-<16 hex>`); see
    /// [`SessionTable::derive_id`].
    pub table_id: String,
    /// The bound target identity.
    pub target: TableTarget,
    /// Embedded scan-session artefacts (full JSON of each
    /// `fathom-scan-session/1` document).
    pub scan_sessions: Vec<Value>,
    /// Pointer chains found in this session.
    pub pointer_chains: Vec<PointerChain>,
    /// Dissected structures (typed; lane L3 owns the
    /// shape).
    pub structures: Vec<DissectedStructure>,
    /// Watchpoint censuses (opaque in v1; lane L4 owns
    /// the shape).
    pub watchpoints: Vec<Value>,
    /// Patch records (opaque in v1; lane L6 owns the
    /// shape).
    pub patch_records: Vec<Value>,
}

impl SessionTable {
    /// Assemble a table from its parts and derive its id.
    /// Sections are canonicalised on the way in: chains
    /// are validated, sorted, and deduplicated; opaque
    /// entries are sorted by canonical identity so input
    /// ordering never leaks into the artefact bytes.
    pub fn assemble(
        target: TableTarget,
        scan_sessions: Vec<Value>,
        mut pointer_chains: Vec<PointerChain>,
        mut structures: Vec<DissectedStructure>,
        watchpoints: Vec<Value>,
        patch_records: Vec<Value>,
    ) -> Result<SessionTable, FathomError> {
        if target.pointer_size != 4 && target.pointer_size != 8 {
            return Err(invalid(format!(
                "pointer_size {} is not a target width (4 or 8)",
                target.pointer_size
            )));
        }
        if target.exe_sha256.len() != 64
            || !target
                .exe_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(invalid("target exe_sha256 must be 64 lowercase hex digits"));
        }
        for (name, entries) in [
            ("scan_sessions", &scan_sessions),
            ("watchpoints", &watchpoints),
            ("patch_records", &patch_records),
        ] {
            if entries.len() > SESSION_TABLE_ENTRIES_MAX {
                return Err(invalid(format!(
                    "section {name} carries {} entries, over the {SESSION_TABLE_ENTRIES_MAX} cap",
                    entries.len()
                )));
            }
        }
        if pointer_chains.len() > SESSION_TABLE_ENTRIES_MAX {
            return Err(invalid(format!(
                "section pointer_chains carries {} entries, over the {SESSION_TABLE_ENTRIES_MAX} cap",
                pointer_chains.len()
            )));
        }
        if structures.len() > SESSION_TABLE_ENTRIES_MAX {
            return Err(invalid(format!(
                "section structures carries {} entries, over the {SESSION_TABLE_ENTRIES_MAX} cap",
                structures.len()
            )));
        }
        // Structures are canonicalised like chains: field
        // order is by offset, evidence tags are sorted,
        // entries are sorted by name. A name carried twice
        // must carry the identical layout or the assembly
        // refuses — a name is an identity, not a label two
        // layouts may share.
        for structure in &mut structures {
            structure.fields.sort_by_key(|f| f.offset);
            for field in &mut structure.fields {
                field.evidence.sort();
                field.evidence.dedup();
            }
        }
        structures.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.identity().cmp(&b.identity()))
        });
        let mut deduped: Vec<DissectedStructure> = Vec::with_capacity(structures.len());
        for structure in structures {
            match deduped.last() {
                Some(last) if last.name == structure.name => {
                    if *last != structure {
                        return Err(invalid(format!(
                            "two different layouts are both named '{}'; a structure name is an identity — refused",
                            structure.name
                        )));
                    }
                }
                _ => deduped.push(structure),
            }
        }
        let structures = deduped;
        for structure in &structures {
            structure.validate(target.pointer_size)?;
        }
        for chain in &pointer_chains {
            chain.validate()?;
        }
        for session in &scan_sessions {
            let (scan_id, sha) = scan_session_identity(session).ok_or_else(|| {
                invalid(
                    "a scan_sessions entry is not a fathom-scan-session/1 artefact \
                     (format, scan_id, and target_exe_sha256 are required)",
                )
            })?;
            if sha != target.exe_sha256 {
                return Err(invalid(format!(
                    "scan session {scan_id} binds target {sha}, not this table's target {}; \
                     a session table binds one target identity",
                    target.exe_sha256
                )));
            }
        }
        pointer_chains.sort();
        pointer_chains.dedup();
        let mut table = SessionTable {
            format: SESSION_TABLE_FORMAT.to_string(),
            table_id: String::new(),
            target,
            scan_sessions: sorted_opaque(scan_sessions),
            pointer_chains,
            structures,
            watchpoints: sorted_opaque(watchpoints),
            patch_records: sorted_opaque(patch_records),
        };
        table.table_id = table.derive_id();
        if table.canonical_bytes().len() > SESSION_TABLE_BYTES_MAX {
            return Err(invalid(format!(
                "the assembled table exceeds the {SESSION_TABLE_BYTES_MAX}-byte artefact cap"
            )));
        }
        Ok(table)
    }

    /// Canonical bytes of the artefact as persisted
    /// (pretty JSON + trailing newline) — the bytes the
    /// content hash is taken over.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let body = serde_json::to_string_pretty(self).expect("session table serializes");
        format!("{body}\n").into_bytes()
    }

    /// SHA-256 of the canonical bytes.
    pub fn content_hash(&self) -> String {
        sha256_hex(&self.canonical_bytes())
    }

    /// Derive the table id from the content with the id
    /// blanked: identical content reproduces the id.
    pub fn derive_id(&self) -> String {
        let mut seed = self.clone();
        seed.table_id = String::new();
        let digest = sha256_hex(&seed.canonical_bytes());
        format!("{SESSION_TABLE_ID_PREFIX}{}", &digest[..16])
    }

    /// The integrity gate every load runs: format tag,
    /// the id naming the content it rides on, section
    /// caps, and chain shapes.
    pub fn validate_integrity(&self) -> Result<(), FathomError> {
        if self.format != SESSION_TABLE_FORMAT {
            return Err(FathomError::new(
                ErrorCode::ArtifactIntegrityMismatch,
                format!(
                    "session table has format '{}', expected {SESSION_TABLE_FORMAT}; refused",
                    self.format
                ),
            ));
        }
        if self.table_id != self.derive_id() {
            return Err(FathomError::new(
                ErrorCode::ArtifactIntegrityMismatch,
                format!(
                    "session table id '{}' does not name its content (derived '{}'); refused",
                    self.table_id,
                    self.derive_id()
                ),
            ));
        }
        for chain in &self.pointer_chains {
            chain.validate()?;
        }
        for structure in &self.structures {
            structure.validate(self.target.pointer_size)?;
        }
        Ok(())
    }
}

/// The identity fields of an embedded scan session:
/// `(scan_id, target_exe_sha256)`, when the value is a
/// scan-session artefact at all.
pub fn scan_session_identity(session: &Value) -> Option<(String, String)> {
    let object = session.as_object()?;
    if object.get("format")?.as_str()? != SCAN_SESSION_FORMAT_TAG {
        return None;
    }
    let scan_id = object.get("scan_id")?.as_str()?.to_string();
    let sha = object.get("target_exe_sha256")?.as_str()?.to_string();
    Some((scan_id, sha))
}

/// The identity fields of a watchpoint-census entry:
/// `(watch_id, target_exe_sha256)`, when the value is a
/// watchpoint-census artefact at all.
pub fn watch_census_identity(census: &Value) -> Option<(String, String)> {
    let object = census.as_object()?;
    if object.get("format")?.as_str()? != WATCH_CENSUS_FORMAT_TAG {
        return None;
    }
    let watch_id = object.get("watch_id")?.as_str()?.to_string();
    let sha = object.get("target_exe_sha256")?.as_str()?.to_string();
    Some((watch_id, sha))
}

/// Canonical identity string of one opaque section entry.
fn opaque_identity(entry: &Value) -> String {
    serde_json::to_string(entry).expect("JSON value serializes")
}

/// Sort opaque entries by canonical identity (and drop
/// exact duplicates): producer ordering is not content.
fn sorted_opaque(mut entries: Vec<Value>) -> Vec<Value> {
    entries.sort_by_key(opaque_identity);
    entries.dedup_by(|a, b| opaque_identity(a) == opaque_identity(b));
    entries
}

fn invalid(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::InvalidRequest, message)
}

// ---------------------------------------------------------------------------
// Diff
// ---------------------------------------------------------------------------

/// One section's difference: entry identities added,
/// removed, or (for keyed entries) changed in place.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct SectionDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
}

impl SectionDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }

    pub fn difference_count(&self) -> usize {
        self.added.len() + self.removed.len() + self.changed.len()
    }
}

/// The full difference between two session tables.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TableDiff {
    /// True when nothing differs at all, target included.
    pub identical: bool,
    /// Whether the two tables bind the same target
    /// identity.
    pub target_same: bool,
    pub scan_sessions: SectionDiff,
    pub pointer_chains: SectionDiff,
    pub structures: SectionDiff,
    pub watchpoints: SectionDiff,
    pub patch_records: SectionDiff,
}

impl TableDiff {
    /// Total number of differing entries across sections
    /// (a target change counts once, separately, in
    /// `target_same`).
    pub fn difference_count(&self) -> usize {
        self.scan_sessions.difference_count()
            + self.pointer_chains.difference_count()
            + self.structures.difference_count()
            + self.watchpoints.difference_count()
            + self.patch_records.difference_count()
    }
}

/// Diff two entries keyed by identity: `changed` collects
/// keys present in both whose canonical form moved.
fn diff_keyed(a: &BTreeMap<String, String>, b: &BTreeMap<String, String>) -> SectionDiff {
    let mut diff = SectionDiff::default();
    for (key, canonical) in b {
        match a.get(key) {
            None => diff.added.push(key.clone()),
            Some(prior) if prior != canonical => diff.changed.push(key.clone()),
            _ => {}
        }
    }
    for key in a.keys() {
        if !b.contains_key(key) {
            diff.removed.push(key.clone());
        }
    }
    diff
}

/// Diff two unkeyed entry sets by canonical identity.
fn diff_unkeyed(a: &[String], b: &[String]) -> SectionDiff {
    let keyed = |items: &[String]| -> BTreeMap<String, String> {
        items.iter().map(|s| (s.clone(), s.clone())).collect()
    };
    let mut diff = diff_keyed(&keyed(a), &keyed(b));
    // Unkeyed entries cannot "change in place": an identity
    // that moved is an add plus a remove by construction,
    // and diff_keyed already reports it that way (the key
    // is the canonical form itself).
    diff.changed.clear();
    diff
}

/// Compare two session tables section by section. The
/// designed use: identical target state diffs to zero;
/// across builds, the diff is the update report.
pub fn diff_tables(a: &SessionTable, b: &SessionTable) -> TableDiff {
    let sessions = |table: &SessionTable| -> BTreeMap<String, String> {
        table
            .scan_sessions
            .iter()
            .filter_map(|s| scan_session_identity(s).map(|(id, _)| (id, opaque_identity(s))))
            .collect()
    };
    let chains = |table: &SessionTable| -> Vec<String> {
        table
            .pointer_chains
            .iter()
            .map(PointerChain::identity)
            .collect()
    };
    let opaque =
        |entries: &Vec<Value>| -> Vec<String> { entries.iter().map(opaque_identity).collect() };
    let scan_sessions = diff_keyed(&sessions(a), &sessions(b));
    let pointer_chains = diff_unkeyed(&chains(a), &chains(b));
    let structures_of = |table: &SessionTable| -> BTreeMap<String, String> {
        table
            .structures
            .iter()
            .map(|s| (s.name.clone(), s.identity()))
            .collect()
    };
    let structures = diff_keyed(&structures_of(a), &structures_of(b));
    let watchpoints = diff_unkeyed(&opaque(&a.watchpoints), &opaque(&b.watchpoints));
    let patch_records = diff_unkeyed(&opaque(&a.patch_records), &opaque(&b.patch_records));
    let target_same = a.target == b.target;
    let identical = target_same
        && scan_sessions.is_empty()
        && pointer_chains.is_empty()
        && structures.is_empty()
        && watchpoints.is_empty()
        && patch_records.is_empty();
    TableDiff {
        identical,
        target_same,
        scan_sessions,
        pointer_chains,
        structures,
        watchpoints,
        patch_records,
    }
}

// ---------------------------------------------------------------------------
// Persistence
// ---------------------------------------------------------------------------

/// Directory holding session tables written under a bare
/// or relative name.
pub fn session_tables_dir(config: &Config) -> PathBuf {
    config.state_dir.join(SESSION_TABLES_DIR_NAME)
}

/// Resolve a caller-named write path, confined to the
/// state dir (fail closed): a relative path lands under
/// `session-tables/`; an absolute path must already be
/// under the state dir. Writes never leave the artefact
/// home — reads are the operator's own affair.
pub fn resolve_table_write_path(config: &Config, path_arg: &str) -> Result<PathBuf, FathomError> {
    let state_root = config
        .state_dir
        .canonicalize()
        .unwrap_or_else(|_| config.state_dir.clone());
    let candidate = Path::new(path_arg);
    let resolved = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        if candidate
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(FathomError::new(
                ErrorCode::AccessDenied,
                format!(
                    "session-table path '{path_arg}' climbs out of the session-tables dir; refused"
                ),
            ));
        }
        session_tables_dir(config).join(candidate)
    };
    // Normalise lexically (no filesystem access needed):
    // collapse `.` and `..` against the accumulated path.
    let mut normalised = PathBuf::new();
    for component in resolved.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalised.pop();
            }
            other => normalised.push(other.as_os_str()),
        }
    }
    let normalised = if normalised.is_absolute() {
        normalised.canonicalize().unwrap_or(normalised)
    } else {
        normalised
    };
    if !normalised.starts_with(&state_root) {
        return Err(FathomError::new(
            ErrorCode::AccessDenied,
            format!(
                "session-table path '{path_arg}' resolves outside the state dir {}; \
                 table writes stay under the artefact home — refused",
                state_root.display()
            ),
        ));
    }
    Ok(normalised)
}

/// Persist a table at a caller-named path (resolved by
/// [`resolve_table_write_path`]); returns the resolved
/// path and the content hash.
pub fn save_table(
    config: &Config,
    path_arg: &str,
    table: &SessionTable,
) -> Result<(PathBuf, String), FathomError> {
    let path = resolve_table_write_path(config, path_arg)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            FathomError::new(
                ErrorCode::ArtifactOperationFailed,
                format!("cannot create session-table dir {} ({e})", parent.display()),
            )
        })?;
    }
    let bytes = table.canonical_bytes();
    fs::write(&path, &bytes).map_err(|e| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("cannot write session table {} ({e})", path.display()),
        )
    })?;
    Ok((path, sha256_hex(&bytes)))
}

/// Load a session table from a path and run the full
/// integrity gate. Reads are not confined: the operator
/// names the artefact they mean.
pub fn load_table(path: &Path) -> Result<SessionTable, FathomError> {
    let body = fs::read_to_string(path).map_err(|e| {
        FathomError::new(
            ErrorCode::InvalidRequest,
            format!("cannot read session table {} ({e})", path.display()),
        )
    })?;
    let table: SessionTable = serde_json::from_str(&body).map_err(|e| {
        FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!(
                "session table {} is malformed ({e}); refused",
                path.display()
            ),
        )
    })?;
    table.validate_integrity()?;
    Ok(table)
}

// ---------------------------------------------------------------------------
// Target identity facts (ELF)
// ---------------------------------------------------------------------------

/// Pointer width of an ELF binary from its class byte
/// (EI_CLASS): 4 or 8. `None` when the file is not an ELF
/// this parser claims.
pub fn elf_pointer_size(bytes: &[u8]) -> Option<u8> {
    if bytes.len() < 5 || &bytes[0..4] != b"\x7fELF" {
        return None;
    }
    match bytes[4] {
        1 => Some(4),
        2 => Some(8),
        _ => None,
    }
}

/// The GNU build-id of an ELF binary, lowercase hex, when
/// it carries one. The parser walks section headers to
/// `SHT_NOTE` sections and reads the `NT_GNU_BUILD_ID`
/// note; every offset is bounds-checked and any
/// malformation yields `None` — an identity fact we
/// cannot establish is reported absent, never guessed.
pub fn elf_build_id(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 0x40 || &bytes[0..4] != b"\x7fELF" {
        return None;
    }
    // Little-endian only (the seat targets are x86-64 /
    // AArch64 little-endian); a big-endian binary's
    // build-id is a fact this parser does not claim.
    if bytes[5] != 1 {
        return None;
    }
    let class = bytes[4];
    let u16_at = |off: usize| -> Option<u16> {
        bytes
            .get(off..off + 2)
            .map(|s| u16::from_le_bytes(s.try_into().unwrap()))
    };
    let u32_at = |off: usize| -> Option<u32> {
        bytes
            .get(off..off + 4)
            .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
    };
    let u64_at = |off: usize| -> Option<u64> {
        bytes
            .get(off..off + 8)
            .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
    };
    let (shoff, shentsize, shnum): (u64, u64, u64) = match class {
        2 => (u64_at(0x28)?, u16_at(0x3A)? as u64, u16_at(0x3C)? as u64),
        1 => (
            u32_at(0x20)? as u64,
            u16_at(0x2E)? as u64,
            u16_at(0x30)? as u64,
        ),
        _ => return None,
    };
    if shoff == 0 || shentsize == 0 {
        return None;
    }
    // Section header field readers for section `index`.
    let sh_field = |index: u64, off64: usize, off32: usize, wide: bool| -> Option<u64> {
        let base = (shoff + index.checked_mul(shentsize)?) as usize;
        match class {
            2 => {
                if wide {
                    u64_at(base + off64)
                } else {
                    u32_at(base + off64).map(|v| v as u64)
                }
            }
            1 => u32_at(base + off32).map(|v| v as u64),
            _ => None,
        }
    };
    // Extended numbering: a zero e_shnum keeps the real
    // count in section 0's sh_size.
    let shnum = if shnum == 0 {
        sh_field(0, 0x20, 0x14, true)?
    } else {
        shnum
    };
    if shnum > 100_000 {
        return None;
    }
    const SHT_NOTE: u64 = 7;
    const NT_GNU_BUILD_ID: u32 = 3;
    for index in 0..shnum {
        // sh_type: offset 4 in both classes.
        if sh_field(index, 4, 4, false)? != SHT_NOTE {
            continue;
        }
        // sh_offset / sh_size: (24, 32) in 64-bit, (16, 20)
        // in 32-bit.
        let offset = sh_field(index, 24, 16, true)? as usize;
        let size = sh_field(index, 32, 20, true)? as usize;
        let section = bytes.get(offset..offset.checked_add(size)?)?;
        let mut cursor = 0usize;
        while cursor + 12 <= section.len() {
            let namesz =
                u32::from_le_bytes(section[cursor..cursor + 4].try_into().unwrap()) as usize;
            let descsz =
                u32::from_le_bytes(section[cursor + 4..cursor + 8].try_into().unwrap()) as usize;
            let note_type =
                u32::from_le_bytes(section[cursor + 8..cursor + 12].try_into().unwrap());
            let name_start = cursor + 12;
            let desc_start = name_start.checked_add((namesz.checked_add(3)? / 4) * 4)?;
            let desc_end = desc_start.checked_add(descsz)?;
            if note_type == NT_GNU_BUILD_ID
                && section.get(name_start..name_start + namesz) == Some(b"GNU\0".as_slice())
            {
                let desc = section.get(desc_start..desc_end)?;
                let mut hex = String::with_capacity(desc.len() * 2);
                for b in desc {
                    hex.push_str(&format!("{b:02x}"));
                }
                return Some(hex);
            }
            cursor = desc_start.checked_add((descsz.checked_add(3)? / 4) * 4)?;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn target() -> TableTarget {
        TableTarget {
            exe_sha256: "a".repeat(64),
            build_id: Some("0123456789abcdef0123456789abcdef01234567".to_string()),
            pointer_size: 8,
        }
    }

    fn chain(module: &str, base_offset: u64, offsets: &[u64]) -> PointerChain {
        PointerChain {
            module: module.to_string(),
            base_offset,
            offsets: offsets.to_vec(),
        }
    }

    fn session(scan_id: &str, sha: &str, hits: u64) -> Value {
        json!({
            "format": SCAN_SESSION_FORMAT_TAG,
            "scan_id": scan_id,
            "target_exe_sha256": sha,
            "hits": hits,
        })
    }

    #[test]
    fn validation_assemble_derives_stable_id() {
        let a = SessionTable::assemble(
            target(),
            vec![session("scan-0123456789abcdef", &"a".repeat(64), 3)],
            vec![chain("game", 0x1000, &[0x10, 0x8])],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let b = SessionTable::assemble(
            target(),
            vec![session("scan-0123456789abcdef", &"a".repeat(64), 3)],
            vec![chain("game", 0x1000, &[0x10, 0x8])],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        assert_eq!(a, b);
        assert_eq!(a.table_id, b.table_id);
        assert!(a.table_id.starts_with(SESSION_TABLE_ID_PREFIX));
        a.validate_integrity().unwrap();
    }

    #[test]
    fn validation_input_order_does_not_change_the_artefact() {
        let a = SessionTable::assemble(
            target(),
            vec![],
            vec![
                chain("game", 0x2000, &[0x0]),
                chain("game", 0x1000, &[0x10, 0x8]),
                chain("game", 0x2000, &[0x0]),
            ],
            vec![structure("beta"), structure("alpha")],
            vec![],
            vec![],
        )
        .unwrap();
        let b = SessionTable::assemble(
            target(),
            vec![],
            vec![
                chain("game", 0x1000, &[0x10, 0x8]),
                chain("game", 0x2000, &[0x0]),
            ],
            vec![structure("alpha"), structure("beta")],
            vec![],
            vec![],
        )
        .unwrap();
        assert_eq!(a.canonical_bytes(), b.canonical_bytes());
        assert_eq!(a.pointer_chains.len(), 2);
    }

    #[test]
    fn adversarial_assemble_refuses_foreign_scan_session() {
        let err = SessionTable::assemble(
            target(),
            vec![session("scan-0123456789abcdef", &"b".repeat(64), 3)],
            vec![],
            vec![],
            vec![],
            vec![],
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest);
    }

    #[test]
    fn adversarial_assemble_refuses_bad_chain() {
        assert!(
            SessionTable::assemble(
                target(),
                vec![],
                vec![chain("game", 0x1000, &[])],
                vec![],
                vec![],
                vec![],
            )
            .is_err()
        );
        assert!(
            SessionTable::assemble(
                target(),
                vec![],
                vec![chain("", 0x1000, &[0x0])],
                vec![],
                vec![],
                vec![],
            )
            .is_err()
        );
    }

    #[test]
    fn adversarial_tampered_table_fails_integrity() {
        let mut table = SessionTable::assemble(
            target(),
            vec![],
            vec![chain("game", 0x1000, &[0x10])],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        table.pointer_chains[0].base_offset = 0x2000;
        let err = table.validate_integrity().unwrap_err();
        assert_eq!(err.code, ErrorCode::ArtifactIntegrityMismatch);
    }

    #[test]
    fn validation_diff_of_identical_tables_is_empty() {
        let a = SessionTable::assemble(
            target(),
            vec![session("scan-0123456789abcdef", &"a".repeat(64), 3)],
            vec![chain("game", 0x1000, &[0x10, 0x8])],
            vec![structure("alpha")],
            vec![],
            vec![],
        )
        .unwrap();
        let diff = diff_tables(&a, &a.clone());
        assert!(diff.identical);
        assert_eq!(diff.difference_count(), 0);
    }

    #[test]
    fn validation_diff_reports_added_chain_and_changed_session() {
        let a = SessionTable::assemble(
            target(),
            vec![session("scan-0123456789abcdef", &"a".repeat(64), 3)],
            vec![chain("game", 0x1000, &[0x10, 0x8])],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let b = SessionTable::assemble(
            target(),
            vec![session("scan-0123456789abcdef", &"a".repeat(64), 9)],
            vec![
                chain("game", 0x1000, &[0x10, 0x8]),
                chain("game", 0x3000, &[0x0]),
            ],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        let diff = diff_tables(&a, &b);
        assert!(!diff.identical);
        assert!(diff.target_same);
        assert_eq!(diff.pointer_chains.added.len(), 1);
        assert_eq!(
            diff.scan_sessions.changed,
            vec!["scan-0123456789abcdef".to_string()]
        );
    }

    #[test]
    fn validation_diff_reports_target_change() {
        let a = SessionTable::assemble(target(), vec![], vec![], vec![], vec![], vec![]).unwrap();
        let mut other = target();
        other.exe_sha256 = "b".repeat(64);
        let b = SessionTable::assemble(other, vec![], vec![], vec![], vec![], vec![]).unwrap();
        let diff = diff_tables(&a, &b);
        assert!(!diff.identical);
        assert!(!diff.target_same);
    }

    fn structure(name: &str) -> DissectedStructure {
        DissectedStructure {
            name: name.to_string(),
            size: 16,
            fields: vec![
                DissectedField {
                    offset: 0,
                    size: 4,
                    field_type: FieldType::U32,
                    name: None,
                    evidence: vec!["value_pattern".to_string()],
                },
                DissectedField {
                    offset: 8,
                    size: 8,
                    field_type: FieldType::Pointer,
                    name: None,
                    evidence: vec!["points_into_mapped_region".to_string()],
                },
            ],
        }
    }

    #[test]
    fn validation_field_type_wire_names() {
        let cases = [
            (FieldType::U8, "\"u8\""),
            (FieldType::I8, "\"i8\""),
            (FieldType::U16, "\"u16\""),
            (FieldType::I16, "\"i16\""),
            (FieldType::U32, "\"u32\""),
            (FieldType::I32, "\"i32\""),
            (FieldType::U64, "\"u64\""),
            (FieldType::I64, "\"i64\""),
            (FieldType::F32, "\"f32\""),
            (FieldType::F64, "\"f64\""),
            (FieldType::Pointer, "\"pointer\""),
            (FieldType::Bytes, "\"bytes\""),
            (FieldType::Unknown, "\"unknown\""),
        ];
        for (kind, wire) in cases {
            assert_eq!(serde_json::to_string(&kind).unwrap(), wire);
            assert_eq!(FieldType::parse(kind.name()).unwrap(), kind);
        }
        assert_eq!(FieldType::parse("dword").unwrap(), FieldType::U32);
        assert_eq!(FieldType::parse("float").unwrap(), FieldType::F32);
        assert!(FieldType::parse("string").is_err());
    }

    #[test]
    fn validation_structure_content_id_is_content_derived() {
        // The id is over (size, fields) only: the name a
        // caller gave is never an input, so two producers
        // dissecting the same layout derive the same id.
        let a = structure("alpha");
        let b = structure("beta");
        assert_eq!(a.content_id(), b.content_id());
        assert!(a.content_id().starts_with(DISSECTED_STRUCTURE_ID_PREFIX));
        let mut moved = structure("alpha");
        moved.fields[0].field_type = FieldType::I32;
        assert_ne!(a.content_id(), moved.content_id());
    }

    #[test]
    fn validation_diff_reports_changed_structure_by_name() {
        let a = SessionTable::assemble(
            target(),
            vec![],
            vec![],
            vec![structure("hero")],
            vec![],
            vec![],
        )
        .unwrap();
        let mut hero = structure("hero");
        hero.fields[0].field_type = FieldType::I32;
        let b =
            SessionTable::assemble(target(), vec![], vec![], vec![hero], vec![], vec![]).unwrap();
        let diff = diff_tables(&a, &b);
        assert!(!diff.identical);
        assert_eq!(diff.structures.changed, vec!["hero".to_string()]);
        assert_eq!(diff.difference_count(), 1);
    }

    #[test]
    fn adversarial_assemble_refuses_bad_structures() {
        let assemble = |structures: Vec<DissectedStructure>| {
            SessionTable::assemble(target(), vec![], vec![], structures, vec![], vec![])
        };
        // Overlapping fields.
        let mut bad = structure("bad");
        bad.fields[1].offset = 2;
        assert!(assemble(vec![bad]).is_err());
        // A pointer field at the wrong width for the target.
        let mut bad = structure("bad");
        bad.fields[1].size = 4;
        assert!(assemble(vec![bad]).is_err());
        // A fixed-type field at the wrong width.
        let mut bad = structure("bad");
        bad.fields[0].size = 8;
        assert!(assemble(vec![bad]).is_err());
        // A field ending past the structure size.
        let mut bad = structure("bad");
        bad.size = 12;
        assert!(assemble(vec![bad]).is_err());
        // Two different layouts under one name.
        let mut other = structure("alpha");
        other.fields[0].field_type = FieldType::I32;
        assert!(assemble(vec![structure("alpha"), other]).is_err());
        // Identical duplicates dedup to one entry.
        let table = assemble(vec![structure("alpha"), structure("alpha")]).unwrap();
        assert_eq!(table.structures.len(), 1);
    }

    #[test]
    fn validation_elf_facts_of_the_test_binary() {
        let exe = std::env::current_exe().unwrap();
        let bytes = fs::read(&exe).unwrap();
        assert_eq!(
            elf_pointer_size(&bytes),
            Some((std::mem::size_of::<usize>()) as u8)
        );
        // The toolchain emits a GNU build-id on this
        // platform; when present it is 40 lowercase hex
        // digits (a 20-byte SHA-1). Absence is reported,
        // never invented.
        if let Some(id) = elf_build_id(&bytes) {
            assert_eq!(id.len(), 40);
            assert!(
                id.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            );
        }
    }

    #[test]
    fn adversarial_elf_parsers_never_panic() {
        assert_eq!(elf_pointer_size(b""), None);
        assert_eq!(elf_pointer_size(b"\x7fELF\x03"), None);
        assert_eq!(elf_build_id(b""), None);
        assert_eq!(elf_build_id(b"\x7fELF"), None);
        let mut truncated = vec![0u8; 0x40];
        truncated[0..4].copy_from_slice(b"\x7fELF");
        truncated[4] = 2;
        truncated[5] = 1;
        // e_shoff points far past the end.
        truncated[0x28..0x30].copy_from_slice(&0xFFFF_FFFFu64.to_le_bytes());
        assert_eq!(elf_build_id(&truncated), None);
    }
}
