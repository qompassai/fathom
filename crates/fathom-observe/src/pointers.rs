//! Pointer family + session-table tool (Cheat Engine
//! programme design §2/§3, lane L2): pointermap snapshots,
//! pointer-chain scans, chain rescans, and the shared
//! session-table artefact, over the seat spine
//! (`fathom_core::seat`, design §5) — a seat-session
//! handle, never a bare PID.
//!
//! - `pointermap_snapshot` records a target's pointer
//!   graph as a deterministic artefact: every aligned
//!   pointer-sized slot whose value lands inside a mapped
//!   region becomes an edge, and the target's file-backed
//!   mappings are recorded as module spans. Same target
//!   state reproduces the same artefact bytes and id.
//! - `pointer_scan` walks one or more pointermaps
//!   backwards from a target address and returns the
//!   chains that root in a module, expressed as
//!   `module + base_offset + offsets` — the form that
//!   survives a restart. With several pointermaps the
//!   result is the intersect: a chain must be found in
//!   every map (CE's restart-survival discipline).
//! - `pointer_rescan` re-resolves chains against a live
//!   seat target or a second pointermap and reports which
//!   survive and where they land now.
//! - `session_table` writes / reads / diffs the estate
//!   session-table artefact (`fathom_core::session_table`).
//!
//! The scan and resolution engines are pure functions
//! over the pointermap data, so they are unit-tested
//! without a process; the live paths reuse the scan
//! family's memory access (`super::memscan`).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, sha256_hex, subject_for_file};
use fathom_core::limits::{
    MEMSCAN_CHUNK_BYTES, MEMSCAN_REGION_BYTES_MAX, POINTER_CHAIN_OFFSETS_MAX,
    POINTER_SCAN_CHAINS_MAX, POINTER_SCAN_OFFSET_LIMIT, POINTERMAP_EDGES_MAX,
};
use fathom_core::policy::ToolClass;
use fathom_core::registry::{Registry, descriptor, optional_str, require_str};
use fathom_core::seat::{SeatTarget, validate_seat_target};
use fathom_core::session_table::{
    DissectedStructure, PointerChain, SessionTable, TableTarget, diff_tables, elf_build_id,
    elf_pointer_size, load_table, save_table,
};

use super::memscan::{MemoryRegion, ProcMemory, ProtectionFilter, load_session, read_maps};

// ---------------------------------------------------------------------------
// Pointermap artefact
// ---------------------------------------------------------------------------

/// On-disk format tag of a pointermap artefact.
pub const POINTERMAP_FORMAT: &str = "fathom-pointermap/1";

/// State subdirectory holding pointermaps.
pub const POINTERMAPS_DIR_NAME: &str = "pointermaps";

/// Prefix of every pointermap id.
pub const POINTERMAP_ID_PREFIX: &str = "ptrmap-";

/// One mapped address range `[start, end)`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AddressRange {
    pub start: u64,
    pub end: u64,
}

/// One file-backed module's mappings in the target: the
/// spans a chain can root in. `base` is the lowest span
/// start — the load base chains are expressed against.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ModuleSpan {
    /// Module file name (e.g. `game.exe`).
    pub name: String,
    /// Full mapping path the name was taken from.
    pub path: String,
    /// Load base (lowest mapping start).
    pub base: u64,
    /// The module's mapped ranges, ascending.
    pub ranges: Vec<AddressRange>,
}

impl ModuleSpan {
    /// The span containing `address`, and the module, when
    /// `address` lies in any of the module's ranges.
    pub fn contains(&self, address: u64) -> bool {
        self.ranges
            .iter()
            .any(|r| address >= r.start && address < r.end)
    }
}

/// One recorded pointer: the slot at `address` held
/// `value` at snapshot time.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PointerEdge {
    pub address: u64,
    pub value: u64,
}

/// A persisted pointermap (design §3 artefact discipline:
/// deterministic fields only, so identical target state
/// reproduces identical bytes and an identical id).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PointerMap {
    pub format: String,
    pub pointermap_id: String,
    pub seat_session: String,
    pub target_pid: u32,
    pub target_exe_sha256: String,
    pub target_start_time_ticks: u64,
    /// Pointer width of the target in bytes (4 or 8).
    pub pointer_size: u8,
    pub modules: Vec<ModuleSpan>,
    /// All recorded edges, ascending by address.
    pub edges: Vec<PointerEdge>,
}

impl PointerMap {
    /// Canonical bytes of the artefact as persisted.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let body = serde_json::to_string_pretty(self).expect("pointermap serializes");
        format!("{body}\n").into_bytes()
    }

    /// SHA-256 of the canonical bytes.
    pub fn artefact_hash(&self) -> String {
        sha256_hex(&self.canonical_bytes())
    }

    /// Derive the pointermap id from the content with the
    /// id blanked.
    pub fn derive_id(&self) -> String {
        let mut seed = self.clone();
        seed.pointermap_id = String::new();
        let digest = sha256_hex(&seed.canonical_bytes());
        format!("{POINTERMAP_ID_PREFIX}{}", &digest[..16])
    }

    /// The module a slot address roots in, when it lies
    /// in any module span.
    pub fn module_at(&self, address: u64) -> Option<&ModuleSpan> {
        self.modules.iter().find(|m| m.contains(address))
    }

    /// The recorded value at exactly `address`, when the
    /// snapshot recorded an edge there.
    pub fn value_at(&self, address: u64) -> Option<u64> {
        self.edges
            .binary_search_by_key(&address, |e| e.address)
            .ok()
            .map(|i| self.edges[i].value)
    }
}

fn pointermaps_dir(config: &Config) -> PathBuf {
    config.state_dir.join(POINTERMAPS_DIR_NAME)
}

fn persist_pointermap(config: &Config, map: &PointerMap) -> Result<String, FathomError> {
    let dir = pointermaps_dir(config);
    fs::create_dir_all(&dir).map_err(|e| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("cannot create pointermap dir {} ({e})", dir.display()),
        )
    })?;
    let bytes = map.canonical_bytes();
    let hash = sha256_hex(&bytes);
    fs::write(dir.join(format!("{}.json", map.pointermap_id)), &bytes).map_err(|e| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!("cannot write pointermap {} ({e})", map.pointermap_id),
        )
    })?;
    Ok(hash)
}

/// Whether `text` is a well-formed pointermap id.
pub fn is_pointermap_id(text: &str) -> bool {
    let Some(hex) = text.strip_prefix(POINTERMAP_ID_PREFIX) else {
        return false;
    };
    hex.len() == 16
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Load a persisted pointermap by id, with the integrity
/// gate (format tag + self-naming id).
pub fn load_pointermap(config: &Config, pointermap_id: &str) -> Result<PointerMap, FathomError> {
    if !is_pointermap_id(pointermap_id) {
        return Err(invalid(format!(
            "'{pointermap_id}' is not a pointermap id (ptrmap-<16 hex>)"
        )));
    }
    let path = pointermaps_dir(config).join(format!("{pointermap_id}.json"));
    let body = fs::read_to_string(&path).map_err(|_| {
        FathomError::new(
            ErrorCode::InvalidRequest,
            format!("pointermap '{pointermap_id}' has no artefact under the state dir"),
        )
    })?;
    let map: PointerMap = serde_json::from_str(&body).map_err(|e| {
        FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("pointermap '{pointermap_id}' artefact is malformed ({e})"),
        )
    })?;
    if map.format != POINTERMAP_FORMAT || map.pointermap_id != pointermap_id {
        return Err(FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!("pointermap '{pointermap_id}' artefact does not name itself; refused"),
        ));
    }
    if map.derive_id() != pointermap_id {
        return Err(FathomError::new(
            ErrorCode::ArtifactIntegrityMismatch,
            format!(
                "pointermap '{pointermap_id}' id does not name its content (derived '{}'); refused",
                map.derive_id()
            ),
        ));
    }
    Ok(map)
}

fn invalid(message: impl Into<String>) -> FathomError {
    FathomError::new(ErrorCode::InvalidRequest, message)
}

// ---------------------------------------------------------------------------
// Snapshot engine
// ---------------------------------------------------------------------------

/// Group a target's regions into module spans by mapping
/// path. Only real file mappings are modules: the kernel's
/// bracketed pseudo-paths (`[stack]`, `[heap]`, `[vdso]`,
/// `[anon:…]`) and anonymous regions root no chains — a
/// chain's root slot must be a static in a file-backed
/// module, the restart-surviving form.
pub fn module_spans(regions: &[MemoryRegion]) -> Vec<ModuleSpan> {
    let mut by_path: BTreeMap<String, Vec<AddressRange>> = BTreeMap::new();
    for region in regions {
        let Some(path) = &region.pathname else {
            continue;
        };
        if !path.starts_with('/') {
            continue;
        }
        by_path.entry(path.clone()).or_default().push(AddressRange {
            start: region.start,
            end: region.end,
        });
    }
    let mut modules: Vec<ModuleSpan> = by_path
        .into_iter()
        .map(|(path, mut ranges)| {
            ranges.sort_by_key(|r| r.start);
            let base = ranges.first().map(|r| r.start).unwrap_or(0);
            let name = PathBuf::from(&path)
                .file_name()
                .map(|f| f.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.clone());
            ModuleSpan {
                name,
                path,
                base,
                ranges,
            }
        })
        .collect();
    modules.sort_by_key(|m| m.base);
    modules
}

/// Whether `value` lands inside any mapped range.
fn points_into(ranges: &[AddressRange], value: u64) -> bool {
    let idx = ranges.partition_point(|r| r.start <= value);
    idx > 0 && value < ranges[idx - 1].end
}

/// Outcome of one pointermap snapshot.
pub struct SnapshotOutcome {
    pub edges: Vec<PointerEdge>,
    pub regions_examined: u64,
    pub regions_skipped_unreadable: u64,
    pub bytes_examined: u64,
    pub truncated: bool,
}

/// Record the pointer graph of a target: every aligned
/// pointer-sized slot in the filtered regions whose value
/// lands inside a mapped region. A region that refuses
/// mid-read is dropped whole and counted, exactly as the
/// scan family treats it — partial coverage is reported,
/// never guessed.
pub fn snapshot_edges(
    memory: &ProcMemory,
    regions: &[MemoryRegion],
    filter: ProtectionFilter,
    pointer_size: u8,
) -> SnapshotOutcome {
    let width = pointer_size as u64;
    let size = pointer_size as usize;
    let mapped: Vec<AddressRange> = {
        let mut all: Vec<AddressRange> = regions
            .iter()
            .map(|r| AddressRange {
                start: r.start,
                end: r.end,
            })
            .collect();
        all.sort_by_key(|r| r.start);
        all
    };
    let mut edges: Vec<PointerEdge> = Vec::new();
    let mut examined = 0u64;
    let mut skipped = 0u64;
    let mut bytes = 0u64;
    let mut truncated = false;
    let mut buffer = vec![0u8; MEMSCAN_CHUNK_BYTES];
    'regions: for region in regions.iter().filter(|r| filter.admits(r)) {
        if region.len() > MEMSCAN_REGION_BYTES_MAX {
            skipped += 1;
            continue;
        }
        examined += 1;
        let region_edge_base = edges.len();
        let mut offset = 0u64;
        let mut carry: Vec<u8> = Vec::new();
        while offset < region.len() {
            let want = ((region.len() - offset) as usize).min(MEMSCAN_CHUNK_BYTES);
            let chunk = &mut buffer[..want];
            if memory.read_exact(region.start + offset, chunk).is_err() {
                skipped += 1;
                examined -= 1;
                edges.truncate(region_edge_base);
                break;
            }
            bytes += want as u64;
            let mut window: Vec<u8> = Vec::with_capacity(carry.len() + want);
            window.extend_from_slice(&carry);
            window.extend_from_slice(chunk);
            let window_base = region.start + offset - carry.len() as u64;
            let mut pos = ((width - window_base % width) % width) as usize;
            while pos + size <= window.len() {
                let address = window_base + pos as u64;
                if address.is_multiple_of(width) {
                    let raw = &window[pos..pos + size];
                    let value = if size == 8 {
                        u64::from_le_bytes(raw.try_into().unwrap())
                    } else {
                        u32::from_le_bytes(raw.try_into().unwrap()) as u64
                    };
                    if points_into(&mapped, value) {
                        if edges.len() >= POINTERMAP_EDGES_MAX {
                            truncated = true;
                            break 'regions;
                        }
                        edges.push(PointerEdge { address, value });
                    }
                }
                pos += size;
            }
            carry = window[window.len().saturating_sub(size - 1)..].to_vec();
            offset += want as u64;
        }
    }
    edges.sort_by_key(|e| e.address);
    edges.dedup_by_key(|e| e.address);
    SnapshotOutcome {
        edges,
        regions_examined: examined,
        regions_skipped_unreadable: skipped,
        bytes_examined: bytes,
        truncated,
    }
}

// ---------------------------------------------------------------------------
// Scan engine (pure over pointermap data)
// ---------------------------------------------------------------------------

/// Walk `map` backwards from `target_address` and return
/// every chain that roots in a module, sorted. A chain
/// step from value `v` to a slot holding it costs the
/// offset `current - v`, admitted while it is within
/// `max_offset`; a chain is at most `max_depth` offsets
/// long. The boolean reports truncation at the chain cap.
pub fn scan_chains(
    map: &PointerMap,
    target_address: u64,
    max_depth: usize,
    max_offset: u64,
) -> (Vec<PointerChain>, bool) {
    // Reverse index: value -> slot addresses (ascending,
    // because the edges are).
    let mut by_value: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for edge in &map.edges {
        by_value.entry(edge.value).or_default().push(edge.address);
    }
    let mut chains: BTreeSet<PointerChain> = BTreeSet::new();
    let mut truncated = false;
    // Frontier entries: (address to find pointers to,
    // offsets accumulated from the target side backwards).
    let mut frontier: Vec<(u64, Vec<u64>)> = vec![(target_address, Vec::new())];
    let mut depth = 0usize;
    while depth < max_depth && !frontier.is_empty() {
        let mut next: Vec<(u64, Vec<u64>)> = Vec::new();
        let mut seen: HashSet<(u64, Vec<u64>)> = HashSet::new();
        for (current, accumulated) in &frontier {
            let low = current.saturating_sub(max_offset);
            for (value, slots) in by_value.range(low..=*current) {
                let step = current - value;
                for slot in slots {
                    let mut offsets = accumulated.clone();
                    offsets.push(step);
                    if let Some(module) = map.module_at(*slot) {
                        let mut resolution_order = offsets.clone();
                        resolution_order.reverse();
                        let chain = PointerChain {
                            module: module.name.clone(),
                            base_offset: slot - module.base,
                            offsets: resolution_order,
                        };
                        if chains.len() >= POINTER_SCAN_CHAINS_MAX && !chains.contains(&chain) {
                            truncated = true;
                        } else {
                            chains.insert(chain);
                        }
                    } else if depth + 1 < max_depth {
                        let key = (*slot, offsets.clone());
                        if seen.insert(key) {
                            next.push((*slot, offsets));
                        }
                    }
                }
            }
        }
        frontier = next;
        depth += 1;
    }
    (chains.into_iter().collect(), truncated)
}

// ---------------------------------------------------------------------------
// Chain resolution
// ---------------------------------------------------------------------------

/// Resolve a chain through a pointermap's recorded edges.
/// The `Err` names the hop that broke, in operator terms.
pub fn resolve_chain_in_map(map: &PointerMap, chain: &PointerChain) -> Result<u64, String> {
    let module = map
        .modules
        .iter()
        .find(|m| m.name == chain.module)
        .ok_or_else(|| format!("module '{}' is not in the pointermap", chain.module))?;
    let root = module
        .base
        .checked_add(chain.base_offset)
        .ok_or_else(|| "the root slot address overflows".to_string())?;
    let mut value = map
        .value_at(root)
        .ok_or_else(|| format!("the root slot {root:#x} holds no recorded pointer"))?;
    let (last, hops) = chain
        .offsets
        .split_last()
        .ok_or_else(|| "the chain carries no offsets".to_string())?;
    for (i, offset) in hops.iter().enumerate() {
        let address = value
            .checked_add(*offset)
            .ok_or_else(|| format!("hop {} address overflows", i + 1))?;
        value = map.value_at(address).ok_or_else(|| {
            format!(
                "hop {} address {address:#x} holds no recorded pointer",
                i + 1
            )
        })?;
    }
    value
        .checked_add(*last)
        .ok_or_else(|| "the final address overflows".to_string())
}

/// Read one pointer-sized value from a live target.
fn read_pointer(memory: &ProcMemory, address: u64, pointer_size: u8) -> Result<u64, String> {
    let mut buf = [0u8; 8];
    let size = pointer_size as usize;
    memory
        .read_exact(address, &mut buf[..size])
        .map_err(|e| format!("read at {address:#x} failed ({e})"))?;
    Ok(if size == 8 {
        u64::from_le_bytes(buf)
    } else {
        u32::from_le_bytes(buf[..4].try_into().unwrap()) as u64
    })
}

/// Resolve a chain against a live target's memory. Every
/// hop's address must land in a mapped region; the final
/// address is reported, not dereferenced.
pub fn resolve_chain_live(
    memory: &ProcMemory,
    regions: &[MemoryRegion],
    pointer_size: u8,
    chain: &PointerChain,
) -> Result<u64, String> {
    let modules = module_spans(regions);
    let module = modules
        .iter()
        .find(|m| m.name == chain.module)
        .ok_or_else(|| format!("module '{}' is not mapped in the live target", chain.module))?;
    let root = module
        .base
        .checked_add(chain.base_offset)
        .ok_or_else(|| "the root slot address overflows".to_string())?;
    let mapped: Vec<AddressRange> = regions
        .iter()
        .map(|r| AddressRange {
            start: r.start,
            end: r.end,
        })
        .collect();
    let mut value = read_pointer(memory, root, pointer_size)?;
    let (last, hops) = chain
        .offsets
        .split_last()
        .ok_or_else(|| "the chain carries no offsets".to_string())?;
    for (i, offset) in hops.iter().enumerate() {
        let address = value
            .checked_add(*offset)
            .ok_or_else(|| format!("hop {} address overflows", i + 1))?;
        if !points_into(&mapped, address) {
            return Err(format!(
                "hop {} address {address:#x} is not in a mapped region",
                i + 1
            ));
        }
        value = read_pointer(memory, address, pointer_size)?;
    }
    value
        .checked_add(*last)
        .ok_or_else(|| "the final address overflows".to_string())
}

// ---------------------------------------------------------------------------
// Argument helpers
// ---------------------------------------------------------------------------

/// Parse an address argument: a JSON number, or a string
/// in `0x…` hex or decimal (the by-hand form).
pub(crate) fn parse_address(raw: &Value) -> Result<u64, FathomError> {
    if let Some(n) = raw.as_u64() {
        return Ok(n);
    }
    if let Some(text) = raw.as_str() {
        let text = text.trim();
        let parsed = if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"))
        {
            u64::from_str_radix(hex, 16)
        } else {
            text.parse::<u64>()
        };
        if let Ok(n) = parsed {
            return Ok(n);
        }
    }
    Err(invalid(format!(
        "address {raw} is not a u64 (a number, or a 0x… / decimal string)"
    )))
}

fn require_arg<'a>(args: &'a Value, field: &str) -> Result<&'a Value, FathomError> {
    args.get(field).filter(|v| !v.is_null()).ok_or_else(|| {
        FathomError::new(
            ErrorCode::InvalidRequest,
            format!("argument '{field}' is required"),
        )
    })
}

fn parse_chain(raw: &Value) -> Result<PointerChain, FathomError> {
    let chain: PointerChain = serde_json::from_value(raw.clone()).map_err(|e| {
        invalid(format!(
            "pointer chain {raw} is malformed ({e}); the shape is \
             {{\"module\": name, \"base_offset\": n, \"offsets\": [n, …]}}"
        ))
    })?;
    chain.validate()?;
    Ok(chain)
}

pub(crate) fn evidence_for(tool: &str, target: &SeatTarget) -> Evidence {
    let mut evidence = Evidence::new(tool, "process");
    if let Ok(subject) = subject_for_file(&target.exe_path) {
        evidence.subject = Some(subject);
    }
    evidence
}

/// Pointer width of a seat target from its binary's ELF
/// class; a non-ELF target is refused by name.
pub(crate) fn target_pointer_size(target: &SeatTarget) -> Result<u8, FathomError> {
    let bytes = fs::read(&target.exe_path).map_err(|e| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!(
                "cannot read target binary {} ({e})",
                target.exe_path.display()
            ),
        )
    })?;
    elf_pointer_size(&bytes).ok_or_else(|| {
        invalid(format!(
            "target binary {} is not an ELF this build reads; pointer width cannot be established",
            target.exe_path.display()
        ))
    })
}

// ---------------------------------------------------------------------------
// Tool handlers
// ---------------------------------------------------------------------------

/// `pointermap_snapshot`: record a seat target's pointer
/// graph as a deterministic artefact.
fn pointermap_snapshot(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let seat_session = require_str(args, "target")?;
    // A pointer graph spans read-only data too (vtables,
    // static tables), so the snapshot's default filter is
    // all_readable — wider than the scan family's.
    let filter = match optional_str(args, "protection_filter") {
        None => ProtectionFilter::AllReadable,
        some => ProtectionFilter::parse(some)?,
    };
    let target = validate_seat_target(config, seat_session)?;
    let pointer_size = target_pointer_size(&target)?;
    let regions = read_maps(target.record.pid)?;
    let memory = ProcMemory::open(target.record.pid)?;
    let outcome = snapshot_edges(&memory, &regions, filter, pointer_size);
    let mut map = PointerMap {
        format: POINTERMAP_FORMAT.to_string(),
        pointermap_id: String::new(),
        seat_session: seat_session.to_string(),
        target_pid: target.record.pid,
        target_exe_sha256: target.record.exe_sha256.clone(),
        target_start_time_ticks: target.record.start_time_ticks,
        pointer_size,
        modules: module_spans(&regions),
        edges: outcome.edges,
    };
    map.pointermap_id = map.derive_id();
    let artefact_hash = persist_pointermap(config, &map)?;
    let mut evidence = evidence_for("pointermap_snapshot", &target);
    evidence.coverage.examined = outcome.bytes_examined;
    evidence.coverage.total = outcome.bytes_examined;
    evidence.coverage.exhaustive = outcome.regions_skipped_unreadable == 0 && !outcome.truncated;
    if outcome.regions_skipped_unreadable > 0 {
        evidence.status = fathom_core::evidence::Completeness::Partial;
        evidence.unknowns.push(fathom_core::evidence::Unknown {
            aspect: "region coverage".to_string(),
            reason: format!(
                "{} region(s) could not be read whole (unmapped or changed mid-snapshot) and were excluded",
                outcome.regions_skipped_unreadable
            ),
        });
    }
    if outcome.truncated {
        evidence.status = fathom_core::evidence::Completeness::Partial;
        evidence.unknowns.push(fathom_core::evidence::Unknown {
            aspect: "edge list".to_string(),
            reason: format!("edge cap {POINTERMAP_EDGES_MAX} reached; the edge list is truncated"),
        });
    }
    evidence.add_finding(Finding::new(
        "pointermap",
        Confidence::Observed,
        json!({
            "pointermap_id": map.pointermap_id,
            "artefact_sha256": artefact_hash,
            "edge_count": map.edges.len(),
            "module_count": map.modules.len(),
            "pointer_size": pointer_size,
            "protection_filter": filter.name(),
            "regions_examined": outcome.regions_examined,
            "seat_session": map.seat_session,
        }),
    ));
    Ok(evidence.to_value())
}

/// `pointer_scan`: backward chain search over one or more
/// pointermaps; with several maps, the intersect.
fn pointer_scan(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let target_address = parse_address(require_arg(args, "target_address")?)?;
    let map_ids: Vec<String> = args
        .get("pointermaps")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("argument 'pointermaps' must be an array of pointermap ids"))?
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_string)
                .ok_or_else(|| invalid("every 'pointermaps' entry must be a pointermap id string"))
        })
        .collect::<Result<_, _>>()?;
    if map_ids.is_empty() || map_ids.len() > 8 {
        return Err(invalid("pointer_scan takes 1..=8 pointermaps"));
    }
    let max_depth = args.get("max_depth").and_then(Value::as_u64).unwrap_or(5) as usize;
    if max_depth == 0 || max_depth > POINTER_CHAIN_OFFSETS_MAX {
        return Err(invalid(format!(
            "max_depth must be between 1 and {POINTER_CHAIN_OFFSETS_MAX}"
        )));
    }
    let max_offset = match args.get("max_offset") {
        Some(raw) => parse_address(raw)?,
        None => 4096,
    };
    if max_offset > POINTER_SCAN_OFFSET_LIMIT {
        return Err(invalid(format!(
            "max_offset must not exceed {POINTER_SCAN_OFFSET_LIMIT}"
        )));
    }
    let mut maps = Vec::with_capacity(map_ids.len());
    for id in &map_ids {
        maps.push(load_pointermap(config, id)?);
    }
    let target_sha = maps[0].target_exe_sha256.clone();
    if maps.iter().any(|m| m.target_exe_sha256 != target_sha) {
        return Err(invalid(
            "the pointermaps bind different target binaries; an intersect is only \
             meaningful across snapshots of one binary — refused",
        ));
    }
    let mut per_map_counts = Vec::with_capacity(maps.len());
    let mut surviving: Option<BTreeSet<PointerChain>> = None;
    let mut truncated_any = false;
    for map in &maps {
        let (chains, truncated) = scan_chains(map, target_address, max_depth, max_offset);
        per_map_counts.push(json!({
            "pointermap_id": map.pointermap_id,
            "chain_count": chains.len(),
        }));
        truncated_any |= truncated;
        let set: BTreeSet<PointerChain> = chains.into_iter().collect();
        surviving = Some(match surviving {
            None => set,
            Some(prior) => prior.intersection(&set).cloned().collect(),
        });
    }
    let chains: Vec<PointerChain> = surviving.unwrap_or_default().into_iter().collect();
    let mut evidence = Evidence::new("pointer_scan", "process");
    evidence.coverage.examined = chains.len() as u64;
    evidence.coverage.total = chains.len() as u64;
    evidence.coverage.exhaustive = !truncated_any;
    if truncated_any {
        evidence.status = fathom_core::evidence::Completeness::Partial;
        evidence.unknowns.push(fathom_core::evidence::Unknown {
            aspect: "chain list".to_string(),
            reason: format!(
                "chain cap {POINTER_SCAN_CHAINS_MAX} reached in at least one pointermap; \
                 the chain list may be truncated"
            ),
        });
    }
    evidence.add_finding(Finding::new(
        "pointer_chains",
        Confidence::Observed,
        json!({
            "target_address": target_address,
            "target_address_hex": format!("{target_address:#x}"),
            "target_exe_sha256": target_sha,
            "max_depth": max_depth,
            "max_offset": max_offset,
            "per_pointermap": per_map_counts,
            "chain_count": chains.len(),
            "chains": chains,
        }),
    ));
    Ok(evidence.to_value())
}

/// `pointer_rescan`: re-resolve chains against a live
/// seat target or a second pointermap.
fn pointer_rescan(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let raw_chains = args
        .get("chains")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("argument 'chains' must be an array of pointer chains"))?;
    if raw_chains.is_empty() || raw_chains.len() > POINTER_SCAN_CHAINS_MAX {
        return Err(invalid(format!(
            "pointer_rescan takes 1..={POINTER_SCAN_CHAINS_MAX} chains"
        )));
    }
    let mut chains = Vec::with_capacity(raw_chains.len());
    for raw in raw_chains {
        chains.push(parse_chain(raw)?);
    }
    let target_arg = require_str(args, "target")?;
    // The resolver is chosen by the target's shape: a
    // pointermap id resolves through recorded edges, a
    // seat handle resolves live.
    enum RescanMode {
        Map(PointerMap),
        Live(SeatTarget, Vec<MemoryRegion>, ProcMemory, u8),
    }
    let mode = if is_pointermap_id(target_arg) {
        RescanMode::Map(load_pointermap(config, target_arg)?)
    } else {
        let target = validate_seat_target(config, target_arg)?;
        let pointer_size = target_pointer_size(&target)?;
        let regions = read_maps(target.record.pid)?;
        let memory = ProcMemory::open(target.record.pid)?;
        RescanMode::Live(target, regions, memory, pointer_size)
    };
    let mut results = Vec::with_capacity(chains.len());
    let mut surviving = 0u64;
    for chain in &chains {
        let resolved = match &mode {
            RescanMode::Map(map) => resolve_chain_in_map(map, chain),
            RescanMode::Live(_, regions, memory, pointer_size) => {
                resolve_chain_live(memory, regions, *pointer_size, chain)
            }
        };
        let (ok, address, reason) = match resolved {
            Ok(address) => (true, Some(address), None),
            Err(reason) => (false, None, Some(reason)),
        };
        if ok {
            surviving += 1;
        }
        results.push(json!({
            "chain": chain,
            "survives": ok,
            "resolved_address": address,
            "resolved_address_hex": address.map(|a| format!("{a:#x}")),
            "reason": reason,
        }));
    }
    let (mut evidence, mode_facts) = match &mode {
        RescanMode::Map(map) => (
            Evidence::new("pointer_rescan", "process"),
            json!({"mode": "pointermap", "pointermap_id": map.pointermap_id}),
        ),
        RescanMode::Live(target, _, _, _) => (
            evidence_for("pointer_rescan", target),
            json!({"mode": "live", "seat_session": target.record.session_id}),
        ),
    };
    evidence.coverage.examined = chains.len() as u64;
    evidence.coverage.total = chains.len() as u64;
    evidence.coverage.exhaustive = true;
    evidence.add_finding(Finding::new(
        "pointer_rescan",
        Confidence::Observed,
        json!({
            "target": mode_facts,
            "chain_count": chains.len(),
            "surviving": surviving,
            "results": results,
        }),
    ));
    Ok(evidence.to_value())
}

/// `session_table`: write / read / diff the estate
/// session-table artefact.
fn session_table(_: &Registry, config: &Config, args: &Value) -> Result<Value, FathomError> {
    let op = require_str(args, "op")?;
    match op {
        "write" => session_table_write(config, args),
        "read" => {
            let path = require_str(args, "path")?;
            let table = load_table(std::path::Path::new(path))?;
            let mut evidence = Evidence::new("session_table", "process");
            evidence.coverage.examined = 1;
            evidence.coverage.total = 1;
            evidence.coverage.exhaustive = true;
            evidence.add_finding(Finding::new(
                "session_table",
                Confidence::Observed,
                json!({
                    "table_id": table.table_id,
                    "content_sha256": table.content_hash(),
                    "path": path,
                    "table": serde_json::to_value(&table).expect("table serializes"),
                }),
            ));
            Ok(evidence.to_value())
        }
        "diff" => {
            let path = require_str(args, "path")?;
            let other = require_str(args, "other_path")?;
            let a = load_table(std::path::Path::new(path))?;
            let b = load_table(std::path::Path::new(other))?;
            let diff = diff_tables(&a, &b);
            let mut evidence = Evidence::new("session_table", "process");
            evidence.coverage.examined = 2;
            evidence.coverage.total = 2;
            evidence.coverage.exhaustive = true;
            evidence.add_finding(Finding::new(
                "session_table_diff",
                Confidence::Observed,
                json!({
                    "a": {"table_id": a.table_id, "content_sha256": a.content_hash(), "path": path},
                    "b": {"table_id": b.table_id, "content_sha256": b.content_hash(), "path": other},
                    "identical": diff.identical,
                    "target_same": diff.target_same,
                    "difference_count": diff.difference_count(),
                    "diff": serde_json::to_value(&diff).expect("diff serializes"),
                }),
            ));
            Ok(evidence.to_value())
        }
        other => Err(invalid(format!(
            "session_table op '{other}' is not one of write, read, diff"
        ))),
    }
}

/// Parse one `structures` entry of a session-table
/// write into the typed shape (lane L3 owns it): a
/// malformed or invalid layout refuses by name.
fn parse_structure(raw: &Value, pointer_size: u8) -> Result<DissectedStructure, FathomError> {
    let structure: DissectedStructure = serde_json::from_value(raw.clone()).map_err(|e| {
        invalid(format!(
            "structure entry {raw} is malformed ({e}); the shape is \
             {{\"name\": ..., \"size\": n, \"fields\": [{{\"offset\": n, \"size\": n, \"field_type\": \"u32\"}}]}} \
             as returned by dissect_structure / dissect_compare"
        ))
    })?;
    structure.validate(pointer_size)?;
    Ok(structure)
}

fn session_table_write(config: &Config, args: &Value) -> Result<Value, FathomError> {
    let path = require_str(args, "path")?;
    let seat_session = require_str(args, "target")?;
    let target = validate_seat_target(config, seat_session)?;
    let exe_bytes = fs::read(&target.exe_path).map_err(|e| {
        FathomError::new(
            ErrorCode::ArtifactOperationFailed,
            format!(
                "cannot read target binary {} ({e})",
                target.exe_path.display()
            ),
        )
    })?;
    let pointer_size = elf_pointer_size(&exe_bytes).ok_or_else(|| {
        invalid(format!(
            "target binary {} is not an ELF this build reads; pointer width cannot be established",
            target.exe_path.display()
        ))
    })?;
    let table_target = TableTarget {
        exe_sha256: target.record.exe_sha256.clone(),
        build_id: elf_build_id(&exe_bytes),
        pointer_size,
    };
    let mut scan_sessions = Vec::new();
    if let Some(ids) = args.get("scan_sessions") {
        let ids = ids.as_array().ok_or_else(|| {
            invalid("argument 'scan_sessions' must be an array of scan-session ids")
        })?;
        for id in ids {
            let id = id.as_str().ok_or_else(|| {
                invalid("every 'scan_sessions' entry must be a scan-session id string")
            })?;
            let session = load_session(config, id)?;
            scan_sessions.push(serde_json::to_value(&session).map_err(|e| {
                FathomError::new(
                    ErrorCode::ArtifactOperationFailed,
                    format!("cannot embed scan session {id} ({e})"),
                )
            })?);
        }
    }
    let mut pointer_chains = Vec::new();
    if let Some(raw) = args.get("pointer_chains") {
        let raw = raw.as_array().ok_or_else(|| {
            invalid("argument 'pointer_chains' must be an array of pointer chains")
        })?;
        for entry in raw {
            pointer_chains.push(parse_chain(entry)?);
        }
    }
    let mut structures = Vec::new();
    if let Some(raw) = args.get("structures") {
        let raw = raw.as_array().ok_or_else(|| {
            invalid("argument 'structures' must be an array of dissected structures")
        })?;
        for entry in raw {
            structures.push(parse_structure(entry, pointer_size)?);
        }
    }
    let opaque = |field: &str| -> Result<Vec<Value>, FathomError> {
        match args.get(field) {
            None => Ok(Vec::new()),
            Some(value) => value
                .as_array()
                .cloned()
                .ok_or_else(|| invalid(format!("argument '{field}' must be an array"))),
        }
    };
    let table = SessionTable::assemble(
        table_target,
        scan_sessions,
        pointer_chains,
        structures,
        opaque("watchpoints")?,
        opaque("patch_records")?,
    )?;
    let (resolved_path, content_hash) = save_table(config, path, &table)?;
    let mut evidence = evidence_for("session_table", &target);
    evidence.coverage.examined = 1;
    evidence.coverage.total = 1;
    evidence.coverage.exhaustive = true;
    evidence.add_finding(Finding::new(
        "session_table",
        Confidence::Observed,
        json!({
            "table_id": table.table_id,
            "content_sha256": content_hash,
            "path": resolved_path.display().to_string(),
            "target_exe_sha256": table.target.exe_sha256,
            "build_id": table.target.build_id,
            "scan_sessions": table.scan_sessions.len(),
            "pointer_chains": table.pointer_chains.len(),
            "structures": table.structures.len(),
            "watchpoints": table.watchpoints.len(),
            "patch_records": table.patch_records.len(),
        }),
    ));
    Ok(evidence.to_value())
}

// ---------------------------------------------------------------------------
// Registration
// ---------------------------------------------------------------------------

const SEAT_ARG: &str =
    "Seat-session handle issued for the target (seat-<16 hex>); a bare PID is never accepted";

const CHAIN_SHAPE: &str =
    "A pointer chain {module, base_offset, offsets} as returned by pointer_scan";

/// Register the pointer family and the session-table
/// tool (provider `process`, observe pack). Also called
/// directly by the family's integration tests.
pub fn register_pointers(registry: &mut Registry) {
    registry.register(
        descriptor(
            "pointermap_snapshot",
            ToolClass::Observe,
            "process",
            "Snapshot a seat target's pointer graph as a deterministic pointermap artefact: every aligned pointer-sized slot whose value lands inside a mapped region, plus the target's module spans; returns the pointermap id and edge/module counts",
            json!({
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": SEAT_ARG},
                    "protection_filter": {"type": "string", "enum": ["writable", "executable", "copy_on_write", "all_readable"], "description": "Region filter by protection; default all_readable (a pointer graph spans read-only data too)"},
                },
                "required": ["target"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(pointermap_snapshot),
    );
    registry.register(
        descriptor(
            "pointer_scan",
            ToolClass::Observe,
            "process",
            "Find pointer chains to a target address by walking one or more pointermaps backwards; chains root in a module as module + base_offset + offsets (the restart-surviving form); with several pointermaps the result is the intersect — a chain must appear in every map",
            json!({
                "type": "object",
                "properties": {
                    "target_address": {"description": "The address to find chains to: a number, or a 0x… / decimal string"},
                    "pointermaps": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 8, "description": "Pointermap ids from pointermap_snapshot; all must bind the same target binary"},
                    "max_depth": {"type": "integer", "minimum": 1, "maximum": 16, "description": "Maximum chain length in offsets; default 5"},
                    "max_offset": {"description": "Maximum per-hop offset from a pointed-to value; a number or 0x… string; default 4096"},
                },
                "required": ["target_address", "pointermaps"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(pointer_scan),
    );
    registry.register(
        descriptor(
            "pointer_rescan",
            ToolClass::Observe,
            "process",
            "Re-resolve pointer chains against a live seat target or a second pointermap: reports per chain whether it survives and the address it resolves to now",
            json!({
                "type": "object",
                "properties": {
                    "chains": {"type": "array", "items": {"type": "object"}, "minItems": 1, "description": CHAIN_SHAPE},
                    "target": {"type": "string", "description": "A seat-session handle (live resolution) or a pointermap id (resolution through the recorded edges)"},
                },
                "required": ["chains", "target"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(pointer_rescan),
    );
    registry.register(
        descriptor(
            "session_table",
            ToolClass::Observe,
            "process",
            "Write, read, or diff the estate session-table artefact (target identity + scan sessions + pointer chains + structures + watchpoints + patch records in one deterministic file). Write binds a seat target and stays under the state dir; diff of two runs over identical target state is empty",
            json!({
                "type": "object",
                "properties": {
                    "op": {"type": "string", "enum": ["write", "read", "diff"]},
                    "path": {"type": "string", "description": "The table file: for write, a name under the state dir's session-tables/ or an absolute path under the state dir; for read/diff, the path to read"},
                    "other_path": {"type": "string", "description": "The second table file (diff only)"},
                    "target": {"type": "string", "description": "Seat-session handle whose target identity the table binds (write only)"},
                    "scan_sessions": {"type": "array", "items": {"type": "string"}, "description": "Scan-session ids to embed in full (write only); each must bind the same target binary"},
                    "pointer_chains": {"type": "array", "items": {"type": "object"}, "description": "Pointer chains to record (write only)"},
                    "structures": {"type": "array", "items": {"type": "object"}, "description": "Dissected-structure entries to record (write only); each a typed structure {name, size, fields} as returned by dissect_structure / dissect_compare"},
                    "watchpoints": {"type": "array", "items": {}, "description": "Watchpoint-census entries to record (write only)"},
                    "patch_records": {"type": "array", "items": {}, "description": "Patch records to record (write only)"},
                },
                "required": ["op", "path"],
                "additionalProperties": false,
            }),
        ),
        Arc::new(session_table),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map_with(edges: &[(u64, u64)], modules: Vec<ModuleSpan>) -> PointerMap {
        let mut map = PointerMap {
            format: POINTERMAP_FORMAT.to_string(),
            pointermap_id: String::new(),
            seat_session: "seat-0123456789abcdef".to_string(),
            target_pid: 42,
            target_exe_sha256: "a".repeat(64),
            target_start_time_ticks: 1,
            pointer_size: 8,
            modules,
            edges: edges
                .iter()
                .map(|(address, value)| PointerEdge {
                    address: *address,
                    value: *value,
                })
                .collect(),
        };
        map.pointermap_id = map.derive_id();
        map
    }

    fn game_module() -> ModuleSpan {
        ModuleSpan {
            name: "game".to_string(),
            path: "/seat/game".to_string(),
            base: 0x1000,
            ranges: vec![AddressRange {
                start: 0x1000,
                end: 0x2000,
            }],
        }
    }

    /// The planted graph of the engine tests: root slot in
    /// the module at 0x1010 holds 0x5000; 0x5010 holds
    /// 0x8000; the value cell is 0x8008. Plus a depth-1
    /// chain: slot 0x1020 holds 0x9000 exactly.
    fn planted_map() -> PointerMap {
        map_with(
            &[
                (0x1010, 0x5000),
                (0x1020, 0x9000),
                (0x5010, 0x8000),
                (0x9000, 0x1111),
            ],
            vec![game_module()],
        )
    }

    #[test]
    fn validation_scan_finds_planted_chains_exactly() {
        let map = planted_map();
        let (chains, truncated) = scan_chains(&map, 0x8008, 4, 0x20);
        assert!(!truncated);
        assert_eq!(
            chains,
            vec![PointerChain {
                module: "game".to_string(),
                base_offset: 0x10,
                offsets: vec![0x10, 0x8],
            }]
        );
        let (chains, _) = scan_chains(&map, 0x9000, 4, 0x20);
        assert_eq!(
            chains,
            vec![PointerChain {
                module: "game".to_string(),
                base_offset: 0x20,
                offsets: vec![0x0],
            }]
        );
    }

    #[test]
    fn validation_scan_respects_depth_and_offset_bounds() {
        let map = planted_map();
        // Depth 1 cannot reach the depth-2 chain's target.
        let (chains, _) = scan_chains(&map, 0x8008, 1, 0x20);
        assert!(chains.is_empty());
        // Offset 0x4 cannot afford the 0x8 final hop.
        let (chains, _) = scan_chains(&map, 0x8008, 4, 0x4);
        assert!(chains.is_empty());
    }

    #[test]
    fn validation_resolve_in_map_round_trips() {
        let map = planted_map();
        let chain = PointerChain {
            module: "game".to_string(),
            base_offset: 0x10,
            offsets: vec![0x10, 0x8],
        };
        assert_eq!(resolve_chain_in_map(&map, &chain).unwrap(), 0x8008);
    }

    #[test]
    fn adversarial_resolve_names_the_broken_hop() {
        let map = planted_map();
        let chain = PointerChain {
            module: "game".to_string(),
            base_offset: 0x10,
            offsets: vec![0x18, 0x8],
        };
        let err = resolve_chain_in_map(&map, &chain).unwrap_err();
        assert!(err.contains("hop 1"), "{err}");
        let foreign = PointerChain {
            module: "other".to_string(),
            base_offset: 0x0,
            offsets: vec![0x0],
        };
        assert!(
            resolve_chain_in_map(&map, &foreign)
                .unwrap_err()
                .contains("not in the pointermap")
        );
    }

    #[test]
    fn validation_pointermap_id_shape() {
        assert!(is_pointermap_id("ptrmap-0123456789abcdef"));
        assert!(!is_pointermap_id("ptrmap-0123456789abcdeg"));
        assert!(!is_pointermap_id("scan-0123456789abcdef"));
        assert!(!is_pointermap_id("12345"));
    }

    #[test]
    fn validation_parse_address_forms() {
        assert_eq!(parse_address(&json!(4096)).unwrap(), 4096);
        assert_eq!(parse_address(&json!("0x1000")).unwrap(), 4096);
        assert_eq!(parse_address(&json!("4096")).unwrap(), 4096);
        assert!(parse_address(&json!("0xZZ")).is_err());
        assert!(parse_address(&json!(-1)).is_err());
    }
}
