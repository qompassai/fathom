//! FMOD Studio strings-bank decode: the GUID-to-path table.
//!
//! An FMOD Studio project ships one or more `.strings.bank`
//! files beside its content banks. A strings bank is the
//! project's path directory: it maps every registered path
//! (events, buses, banks, snapshots, parameters) to the GUID
//! the runtime and the title's own serialized data reference
//! it by. Until this rung fathom could carve and decode the
//! FSB5 audio inside a content bank but could not read the
//! directory, so a GUID carried in a title's data (a dialogue
//! line's voice cue, say) could not be resolved to its event
//! path by any estate tool. This module closes that gap.
//!
//! The container is RIFF with the `FEV ` form type. The
//! payload of record is the `STDT` chunk (carried in the
//! specimen inside the top-level `LIST`/`PROJ` chunk; the
//! walker accepts `STDT` at the top level or inside any
//! `LIST`, and requires exactly one). The `STDT` layout, as
//! reverse-engineered from the estate specimen and proven by
//! the cross-validation below, is four sections in order:
//!
//! 1. **Path-tree stream.** A header word (format version,
//!    the only supported value is 1), a `u16` word count `W`
//!    and a `u16` header field (8 in the specimen; reported,
//!    not interpreted), then `W` little-endian `u32` words:
//!    `(W - 1) / 2` node records of two words each, plus one
//!    trailing word whose meaning is not established (it is
//!    reported verbatim, never interpreted). A node record is
//!    a fragment word — `u16` offset into the string blob,
//!    a `u8` marker (`0xFF` exactly when the offset is
//!    `0xFFFF`, i.e. the node carries no fragment), and a
//!    `u8` holding the fragment's first character lowercased
//!    (FMOD paths are case-insensitive) — and a link word:
//!    a `u16` `X`, a reserved `u8` (zero), and a `u8` `Z`.
//!    When `Z > 0` the node's children are the `Z` consecutive
//!    nodes starting at index `X`; when `Z == 0` the node is
//!    a leaf and `X` is its GUID-table index. Node 0 is the
//!    root and carries no fragment. A node with no fragment
//!    anywhere below the root is the terminal marker for a
//!    path that is also a prefix of longer paths (the bank
//!    path `bank:/PlayerBaseSound` beside
//!    `bank:/PlayerBaseSound.strings`; the master bus `bus:/`
//!    beside its sub-buses): its path is its parent's path.
//!    A node's path is the concatenation of the fragments on
//!    the chain from the root.
//! 2. **GUID table.** One 16-byte GUID per leaf, in GUID
//!    index order, each stored as four little-endian `i32`
//!    components (`Data1`..`Data4`) — the same component form
//!    the title's own serialized data carries, so a GUID read
//!    from game data matches a table row component for
//!    component.
//! 3. **String blob.** A `u16` byte length, then that many
//!    bytes: the radix fragments as consecutive
//!    NUL-terminated printable-ASCII strings, tiling the blob
//!    exactly.
//! 4. **Lookup maps.** A `u16` GUID count and that many
//!    `u24` node indices (the GUID-index-to-node inverse of
//!    the tree's leaf assignment), then a `u16` node count
//!    and that many `u24` parent indices (`0xFFFFFF` for the
//!    root). These are FMOD's runtime lookup structures;
//!    here they are a third, independent statement of the
//!    tree, and the decode cross-checks them against it.
//!
//! Fail-closed contract: the three statements of the table
//! (tree, GUID table, lookup maps) must agree exactly —
//! children ranges tile the node set with every non-root
//! node claimed exactly once, leaf GUID indices are a
//! permutation of `0..G`, GUIDs are distinct, every fragment
//! offset lands on a fragment start and its recorded first
//! character matches, both lookup maps equal the maps
//! derived from the tree, and the chunk is consumed to the
//! byte. Any disagreement, truncation, or unknown version
//! is a named refusal; no partial table is ever served.
//! Bounds are structural: the word count is a `u16`, so a
//! tree holds at most 32,767 nodes; the blob is a `u16`
//! length; all reads are cursor-checked.
//!
//! Provenance: the layout was recovered from the Delilah
//! strings bank (`PlayerBaseSound.strings.bank`, 41,954
//! bytes, SHA-256 `5246f299…`) in the succubus-successor
//! RE seat, where the decode resolves 994 GUIDs (978
//! events) and all 436 dialogue voice GUIDs carried in the
//! title's `DialogDataSetting` resolve to their
//! `event:/Voice/…` paths (lane record:
//! fathom-strings-bank-20261223).
//!
//! BLOCH: origin_lane=ntranch, content_label=sfw mechanism —
//! a public-format directory decode; reports carry the
//! bank's own path table and GUIDs only.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file};
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, FathomError>;

fn mismatch(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

/// The one STDT format version this decoder has proven.
/// Any other version is refused by name rather than
/// assumed to share the layout.
const STDT_VERSION: u32 = 1;

/// One decoded table row: a GUID and the path it names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StringsBankEntry {
    /// The leaf's GUID-table index (the link word's `X`).
    pub guid_index: u32,
    /// The GUID as stored: four little-endian `i32`
    /// components (`Data1`..`Data4`).
    pub guid: [i32; 4],
    /// The 16 GUID bytes in file order, lowercase hex.
    pub guid_hex: String,
    /// The full path assembled from the root chain.
    pub path: String,
}

/// A fully cross-validated strings-bank decode.
#[derive(Clone, Debug)]
pub struct StringsBank {
    /// Table rows in GUID-table order.
    pub entries: Vec<StringsBankEntry>,
    /// Total tree nodes, root included.
    pub node_count: usize,
    /// Fragments in the string blob.
    pub fragment_count: usize,
    /// The STDT header field (8 in the specimen): reported,
    /// not interpreted.
    pub header_field: u16,
    /// The tree stream's trailing word, verbatim.
    pub tree_trailing_word: u32,
}

// ----------------------------------------------------------------
// Cursor: every read is bounds-checked and names its section.
// ----------------------------------------------------------------

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Cursor { bytes, pos: 0 }
    }

    fn take(&mut self, count: usize, section: &str) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(count)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| mismatch(format!("stdt_truncated:{section}")))?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u16(&mut self, section: &str) -> Result<u16> {
        let b = self.take(2, section)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self, section: &str) -> Result<u32> {
        let b = self.take(4, section)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u24(&mut self, section: &str) -> Result<u32> {
        let b = self.take(3, section)?;
        Ok(u32::from(b[0]) | (u32::from(b[1]) << 8) | (u32::from(b[2]) << 16))
    }

    fn i32(&mut self, section: &str) -> Result<i32> {
        Ok(self.u32(section)? as i32)
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }
}

// ----------------------------------------------------------------
// RIFF/FEV walk: locate the single STDT chunk.
// ----------------------------------------------------------------

/// Walk one chunk sequence in `bytes[start..end]`, recursing
/// one level into `LIST` chunks, collecting STDT payloads.
fn collect_stdt<'a>(
    bytes: &'a [u8],
    start: usize,
    end: usize,
    depth: usize,
    found: &mut Vec<&'a [u8]>,
) -> Result<()> {
    let mut pos = start;
    while pos < end {
        if end - pos < 8 {
            return Err(mismatch(format!(
                "chunk_overrun:trailing {} bytes in chunk sequence",
                end - pos
            )));
        }
        let id = &bytes[pos..pos + 4];
        let size = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        let payload_start = pos + 8;
        let payload_end = payload_start
            .checked_add(size)
            .filter(|e| *e <= end)
            .ok_or_else(|| {
                mismatch(format!(
                    "chunk_overrun:{} declares {size} bytes past its sequence",
                    String::from_utf8_lossy(id)
                ))
            })?;
        let payload = &bytes[payload_start..payload_end];
        if id == b"STDT" {
            found.push(payload);
        } else if id == b"LIST" && depth == 0 && payload.len() >= 4 {
            collect_stdt(bytes, payload_start + 4, payload_end, depth + 1, found)?;
        }
        // Chunks are word-aligned: an odd payload is followed
        // by one pad byte, which the sequence must account
        // for exactly.
        pos = payload_end + (size & 1);
    }
    if pos != end {
        return Err(mismatch(format!(
            "chunk_overrun:chunk sequence ends {pos} != {end}"
        )));
    }
    Ok(())
}

/// Extract the STDT payload of a strings bank, or refuse.
fn find_stdt(bytes: &[u8]) -> Result<&[u8]> {
    if bytes.len() < 12 || &bytes[0..4] != b"RIFF" {
        return Err(mismatch(
            "not_a_riff_container: a strings bank is a RIFF/FEV file".to_string(),
        ));
    }
    if &bytes[8..12] != b"FEV " {
        return Err(mismatch(
            "not_an_fev_form: RIFF form type is not FEV".to_string(),
        ));
    }
    let riff_size = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    let riff_end = riff_size
        .checked_add(8)
        .ok_or_else(|| mismatch("riff_size_mismatch: RIFF size overflows the file".to_string()))?;
    if riff_end != bytes.len() {
        return Err(mismatch(format!(
            "riff_size_mismatch: RIFF declares end {riff_end}, file is {} bytes",
            bytes.len()
        )));
    }
    let mut found: Vec<&[u8]> = Vec::new();
    collect_stdt(bytes, 12, riff_end, 0, &mut found)?;
    match found.len() {
        0 => Err(mismatch(
            "stdt_not_found: the bank carries no STDT chunk".to_string(),
        )),
        1 => Ok(found[0]),
        n => Err(mismatch(format!(
            "stdt_duplicate: the bank carries {n} STDT chunks"
        ))),
    }
}

// ----------------------------------------------------------------
// STDT parse.
// ----------------------------------------------------------------

/// One raw tree node before path assembly.
struct RawNode {
    /// Blob offset of the fragment, or `None` for the
    /// fragment-less marker (offset `0xFFFF`).
    fragment_offset: Option<u32>,
    /// The recorded first character (lowercased) of the
    /// fragment; meaningless when there is no fragment.
    first_char: u8,
    /// Link word `X`: first child index, or the leaf's
    /// GUID-table index when `child_count == 0`.
    link_x: u16,
    /// Link word `Z`: child count; zero marks a leaf.
    child_count: u8,
}

/// Parse and cross-validate one STDT payload. See the
/// module docs for the layout and the fail-closed contract.
pub fn parse_stdt(stdt: &[u8]) -> Result<StringsBank> {
    let mut cur = Cursor::new(stdt);

    // Section 1 header.
    let version = cur.u32("header")?;
    if version != STDT_VERSION {
        return Err(mismatch(format!(
            "unsupported_stdt_version:{version} (this decoder proves version {STDT_VERSION})"
        )));
    }
    let word_count = cur.u16("header")?;
    let header_field = cur.u16("header")?;
    if word_count == 0 || word_count % 2 == 0 {
        return Err(mismatch(format!(
            "stdt_word_count:{word_count} (node records are word pairs plus one trailing word, so the count is odd)"
        )));
    }
    let node_count = (word_count as usize - 1) / 2;
    if node_count == 0 {
        return Err(mismatch(
            "stdt_empty_tree: the tree has no root".to_string(),
        ));
    }
    let tree_bytes = cur.take(word_count as usize * 4, "tree")?;
    let tree_trailing_word = u32::from_le_bytes([
        tree_bytes[tree_bytes.len() - 4],
        tree_bytes[tree_bytes.len() - 3],
        tree_bytes[tree_bytes.len() - 2],
        tree_bytes[tree_bytes.len() - 1],
    ]);

    // Node records.
    let mut nodes: Vec<RawNode> = Vec::with_capacity(node_count);
    for i in 0..node_count {
        let frag_word = &tree_bytes[i * 8..i * 8 + 4];
        let link_word = &tree_bytes[i * 8 + 4..i * 8 + 8];
        let offset = u16::from_le_bytes([frag_word[0], frag_word[1]]);
        let marker = frag_word[2];
        let first_char = frag_word[3];
        let fragment_offset = match (offset, marker) {
            (0xFFFF, 0xFF) => None,
            (_, 0) => Some(u32::from(offset)),
            _ => {
                return Err(mismatch(format!(
                    "stdt_node_marker:node {i} pairs offset {offset:#06x} with marker {marker:#04x}"
                )));
            }
        };
        if link_word[2] != 0 {
            return Err(mismatch(format!(
                "stdt_node_link_reserved:node {i} carries reserved byte {}",
                link_word[2]
            )));
        }
        nodes.push(RawNode {
            fragment_offset,
            first_char,
            link_x: u16::from_le_bytes([link_word[0], link_word[1]]),
            child_count: link_word[3],
        });
    }
    if nodes[0].fragment_offset.is_some() {
        return Err(mismatch(
            "stdt_node_marker:node 0 (the root) carries a fragment".to_string(),
        ));
    }

    // Children tiling and leaf GUID indices.
    let mut claims = vec![0u32; node_count];
    let mut parent = vec![u32::MAX; node_count];
    let mut leaf_guid: Vec<(usize, u32)> = Vec::new();
    for (i, node) in nodes.iter().enumerate() {
        if node.child_count > 0 {
            let first = node.link_x as usize;
            let end = first + node.child_count as usize;
            if end > node_count {
                return Err(mismatch(format!(
                    "stdt_child_range:node {i} claims children {first}..{end} of {node_count} nodes"
                )));
            }
            for child in first..end {
                claims[child] += 1;
                parent[child] = i as u32;
            }
        } else {
            leaf_guid.push((i, u32::from(node.link_x)));
        }
    }
    for (i, claim) in claims.iter().enumerate() {
        let want = if i == 0 { 0 } else { 1 };
        if *claim != want {
            return Err(mismatch(format!(
                "stdt_child_tiling:node {i} is claimed {claim} times as a child, want {want}"
            )));
        }
    }
    let guid_count = leaf_guid.len();
    {
        let mut indices: Vec<u32> = leaf_guid.iter().map(|(_, g)| *g).collect();
        indices.sort_unstable();
        for (want, got) in indices.iter().enumerate() {
            if *got != want as u32 {
                return Err(mismatch(format!(
                    "stdt_guid_index:leaf GUID indices are not a permutation of 0..{guid_count} (position {want} holds {got})"
                )));
            }
        }
    }
    let node_of_guid: Vec<usize> = {
        let mut inverse = vec![0usize; guid_count];
        for (node, g) in &leaf_guid {
            inverse[*g as usize] = *node;
        }
        inverse
    };

    // Section 2: the GUID table.
    let mut guids: Vec<[i32; 4]> = Vec::with_capacity(guid_count);
    let mut seen: BTreeSet<[i32; 4]> = BTreeSet::new();
    for index in 0..guid_count {
        let guid = [
            cur.i32("guid_table")?,
            cur.i32("guid_table")?,
            cur.i32("guid_table")?,
            cur.i32("guid_table")?,
        ];
        if !seen.insert(guid) {
            return Err(mismatch(format!(
                "stdt_duplicate_guid:table index {index} repeats an earlier GUID"
            )));
        }
        guids.push(guid);
    }

    // Section 3: the string blob.
    let blob_len = cur.u16("string_blob")? as usize;
    let blob = cur.take(blob_len, "string_blob")?;
    let mut fragments: BTreeMap<u32, String> = BTreeMap::new();
    {
        let mut pos = 0usize;
        while pos < blob.len() {
            let nul = blob[pos..].iter().position(|b| *b == 0).ok_or_else(|| {
                mismatch("stdt_blob_unterminated:the blob ends mid-fragment".to_string())
            })?;
            let frag = &blob[pos..pos + nul];
            if frag.is_empty() {
                return Err(mismatch(format!("stdt_blob_empty_fragment:offset {pos}")));
            }
            if !frag.iter().all(|b| (0x20..=0x7E).contains(b)) {
                return Err(mismatch(format!(
                    "stdt_blob_fragment_char:offset {pos} carries a non-printable byte"
                )));
            }
            // Printable ASCII is valid UTF-8 by construction.
            fragments.insert(
                pos as u32,
                String::from_utf8(frag.to_vec())
                    .map_err(|_| mismatch(format!("stdt_blob_fragment_char:offset {pos}")))?,
            );
            pos += nul + 1;
        }
    }

    // Fragment validation against the blob.
    for (i, node) in nodes.iter().enumerate() {
        if let Some(offset) = node.fragment_offset {
            let frag = fragments.get(&offset).ok_or_else(|| {
                mismatch(format!(
                    "stdt_fragment_offset:node {i} points at blob offset {offset}, which is not a fragment start"
                ))
            })?;
            let want = frag.as_bytes()[0].to_ascii_lowercase();
            if node.first_char != want {
                return Err(mismatch(format!(
                    "stdt_fragment_first_char:node {i} records {:#04x}, fragment starts {:#04x}",
                    node.first_char, want
                )));
            }
        }
    }

    // Path assembly: depth-first walk from the root over
    // the (already tiled) child ranges. Tiling alone does
    // not exclude a child cycle detached from the root (two
    // nodes claiming each other), so reachability is proven
    // here: every node must be visited exactly from the
    // root, or its subtree's paths would be assembled from
    // an empty prefix and served as fact.
    let mut paths: Vec<String> = vec![String::new(); node_count];
    {
        let mut visited = vec![false; node_count];
        let mut stack: Vec<usize> = vec![0];
        visited[0] = true;
        while let Some(i) = stack.pop() {
            let node = &nodes[i];
            if node.child_count > 0 {
                let first = node.link_x as usize;
                for child in (first..first + node.child_count as usize).rev() {
                    let mut p = paths[i].clone();
                    if let Some(offset) = nodes[child].fragment_offset {
                        p.push_str(&fragments[&offset]);
                    }
                    paths[child] = p;
                    visited[child] = true;
                    stack.push(child);
                }
            }
        }
        for (i, seen) in visited.iter().enumerate() {
            if !seen {
                return Err(mismatch(format!(
                    "stdt_unreachable_node:node {i} is not reachable from the root"
                )));
            }
        }
    }

    // Section 4: the lookup maps, cross-checked against
    // the maps derived from the tree.
    let lookup_guid_count = cur.u16("lookup_guid_count")? as usize;
    if lookup_guid_count != guid_count {
        return Err(mismatch(format!(
            "stdt_lookup_guid_count:{lookup_guid_count} != {guid_count} (the tree's leaf count)"
        )));
    }
    for (g, want_node) in node_of_guid.iter().enumerate() {
        let node = cur.u24("lookup_guid_map")?;
        if node as usize != *want_node {
            return Err(mismatch(format!(
                "stdt_lookup_guid_map:guid {g} maps to node {node}, the tree says {want_node}"
            )));
        }
    }
    let lookup_node_count = cur.u16("lookup_node_count")? as usize;
    if lookup_node_count != node_count {
        return Err(mismatch(format!(
            "stdt_lookup_node_count:{lookup_node_count} != {node_count}"
        )));
    }
    for (i, derived_parent) in parent.iter().enumerate() {
        let p = cur.u24("lookup_parent_map")?;
        let want = if i == 0 { 0x00FF_FFFF } else { *derived_parent };
        if p != want {
            return Err(mismatch(format!(
                "stdt_lookup_parent_map:node {i} has parent {p}, the tree says {want}"
            )));
        }
    }
    if cur.remaining() != 0 {
        return Err(mismatch(format!(
            "stdt_trailing_bytes:{} unconsumed bytes after the lookup maps",
            cur.remaining()
        )));
    }

    // Rows in GUID-table order.
    let mut entries: Vec<StringsBankEntry> = Vec::with_capacity(guid_count);
    for (g, guid) in guids.iter().enumerate() {
        let node = node_of_guid[g];
        let mut hex = String::with_capacity(32);
        for component in guid {
            for byte in component.to_le_bytes() {
                hex.push_str(&format!("{byte:02x}"));
            }
        }
        entries.push(StringsBankEntry {
            guid_index: g as u32,
            guid: *guid,
            guid_hex: hex,
            path: paths[node].clone(),
        });
    }

    Ok(StringsBank {
        entries,
        node_count,
        fragment_count: fragments.len(),
        header_field,
        tree_trailing_word,
    })
}

// ----------------------------------------------------------------
// The decode_fmod_strings_bank tool.
// ----------------------------------------------------------------

/// Decode one FMOD Studio strings bank into its full
/// GUID-to-path table. See the module docs for the format
/// story and the fail-closed contract.
pub fn decode_fmod_strings_bank(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file(&path)?;
    let sha256 = subject.sha256.clone();
    let bytes = std::fs::read(&path)
        .map_err(|error| mismatch(format!("cannot read target {}: {error}", path.display())))?;
    if bytes.len() as u64 != subject.size_bytes {
        return Err(mismatch(format!(
            "target_changed: {} was {} bytes at census, {} read",
            path.display(),
            subject.size_bytes,
            bytes.len()
        )));
    }
    let stdt = find_stdt(&bytes)?;
    let bank = parse_stdt(stdt)?;

    let mut prefix_counts: BTreeMap<&str, u64> = BTreeMap::new();
    for entry in &bank.entries {
        let prefix = entry.path.split('/').next().unwrap_or("");
        *prefix_counts.entry(prefix).or_insert(0) += 1;
    }
    let rows: Vec<Value> = bank
        .entries
        .iter()
        .map(|entry| {
            json!({
                "guid": {
                    "data1": entry.guid[0],
                    "data2": entry.guid[1],
                    "data3": entry.guid[2],
                    "data4": entry.guid[3],
                },
                "guid_hex": entry.guid_hex,
                "guid_index": entry.guid_index,
                "path": entry.path,
            })
        })
        .collect();
    let document = json!({"entries": rows});
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "fmod_strings_bank", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };

    let mut evidence = Evidence::new("decode_fmod_strings_bank", "fmod");
    evidence.subject = Some(subject);
    evidence.coverage.examined = bank.entries.len() as u64;
    evidence.coverage.total = bank.entries.len() as u64;
    evidence.add_finding(
        Finding::new(
            "fmod_strings_bank",
            Confidence::Observed,
            json!({
                "export_digest": digest,
                "format": "FMOD Studio strings bank (RIFF/FEV, STDT path tree + GUID table + lookup maps, cross-validated)",
                "fragment_count": bank.fragment_count,
                "guid_count": bank.entries.len(),
                "node_count": bank.node_count,
                "path_prefix_counts": prefix_counts,
                "stdt_header_field": bank.header_field,
                "stdt_version": STDT_VERSION,
                "target_sha256": sha256,
                "tree_trailing_word": format!("{:#010x}", bank.tree_trailing_word),
            }),
        )
        .with_limitation(
            "the layout proven here is the STDT form of the estate specimen (FMOD Studio 2.x strings bank); a bank whose STDT departs from it is refused by named check, never partially decoded",
        )
        .with_limitation(
            "GUIDs are reported as the four stored i32 components (the form the title's own serialized data carries) plus the raw byte hex; no byte-swapped canonical rendering is asserted",
        ),
    );
    evidence.add_finding(Finding::new(
        "entries",
        Confidence::Observed,
        json!({"entries": rows, "returned": rows.len(), "total": bank.entries.len()}),
    ));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "table retention failed ({note}); the decode facts stand, but no proof can bind this run"
            ),
        );
    }
    evidence.coverage.exhaustive = evidence.unknowns.is_empty();
    Ok(evidence.to_value())
}

// ----------------------------------------------------------------
// Tests. The fixture builder assembles a bank from an
// explicit node list; the parser under test derives every
// map independently, so builder and parser agree only when
// both are right. Validation half first, adversarial half
// second (the estate 50/50 gate split).
// ----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use fathom_core::config::{Config, ConfigFile};
    use std::path::PathBuf;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fathom-strings-bank-{tag}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn config_with_root(root: &Path) -> Config {
        Config::from_file_form(ConfigFile {
            target_roots: Some(vec![root.to_path_buf()]),
            ..ConfigFile::default()
        })
        .unwrap()
    }

    fn write_temp(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    /// Section offsets inside a built STDT, for byte-exact
    /// adversarial patching.
    struct Sections {
        guid_table: usize,
        lookup: usize,
    }

    /// The specimen tree: two event leaves under a shared
    /// fragment, one event leaf directly under `event:/`,
    /// and the master-bus terminal marker (a fragment-less
    /// leaf whose path is its parent's, assembled through
    /// the shared first fragment `b`).
    ///
    /// nodes: (fragment, link_x, child_count); leaves carry
    /// their GUID index in link_x.
    fn specimen_nodes() -> Vec<(Option<&'static str>, u16, u8)> {
        vec![
            (None, 1, 2),            // 0 root -> 1, 2
            (Some("event:/"), 3, 2), // 1 -> 3, 4
            (Some("b"), 5, 1),       // 2 -> 5
            (Some("A"), 6, 2),       // 3 -> 6, 7
            (Some("B"), 2, 0),       // 4 leaf, guid 2
            (Some("us:/"), 8, 1),    // 5 -> 8
            (Some("/One"), 0, 0),    // 6 leaf, guid 0
            (Some("/Two"), 1, 0),    // 7 leaf, guid 1
            (None, 3, 0),            // 8 leaf, guid 3 (bus:/)
        ]
    }

    fn specimen_guids() -> Vec<[i32; 4]> {
        vec![
            [1, 2, 3, 4],
            [5, 6, 7, 8],
            [9, 10, 11, 12],
            [13, 14, 15, 16],
        ]
    }

    /// Assemble an STDT from explicit parts. The lookup maps
    /// are derived from the node list here (the test's own
    /// statement of the tree); the parser derives them again
    /// from the node records alone.
    fn build_stdt(nodes: &[(Option<&str>, u16, u8)], guids: &[[i32; 4]]) -> (Vec<u8>, Sections) {
        // Blob: fragments in node order.
        let mut blob: Vec<u8> = Vec::new();
        let mut offsets: Vec<Option<u32>> = Vec::new();
        for (frag, _, _) in nodes {
            match frag {
                Some(text) => {
                    offsets.push(Some(blob.len() as u32));
                    blob.extend_from_slice(text.as_bytes());
                    blob.push(0);
                }
                None => offsets.push(None),
            }
        }
        // Lookup maps derived from the node list.
        let mut parent = vec![0x00FF_FFFFu32; nodes.len()];
        let mut node_of_guid = vec![0u32; guids.len()];
        for (i, (_, x, z)) in nodes.iter().enumerate() {
            if *z > 0 {
                for slot in &mut parent[*x as usize..(*x as usize + *z as usize)] {
                    *slot = i as u32;
                }
            } else {
                node_of_guid[*x as usize] = i as u32;
            }
        }
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&STDT_VERSION.to_le_bytes());
        let word_count = (nodes.len() * 2 + 1) as u16;
        out.extend_from_slice(&word_count.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        for (i, (_, x, z)) in nodes.iter().enumerate() {
            match offsets[i] {
                Some(off) => {
                    out.extend_from_slice(&(off as u16).to_le_bytes());
                    out.push(0);
                    let frag = nodes[i].0.expect("fragment text");
                    out.push(frag.as_bytes()[0].to_ascii_lowercase());
                }
                None => {
                    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
                    out.push(0xFF);
                    out.push(0);
                }
            }
            out.extend_from_slice(&x.to_le_bytes());
            out.push(0);
            out.push(*z);
        }
        out.extend_from_slice(&0x0010_07DDu32.to_le_bytes()); // trailing word
        let guid_table = out.len();
        for guid in guids {
            for component in guid {
                out.extend_from_slice(&component.to_le_bytes());
            }
        }
        out.extend_from_slice(&(blob.len() as u16).to_le_bytes());
        out.extend_from_slice(&blob);
        let lookup = out.len();
        out.extend_from_slice(&(guids.len() as u16).to_le_bytes());
        for node in &node_of_guid {
            out.extend_from_slice(&node.to_le_bytes()[..3]);
        }
        out.extend_from_slice(&(nodes.len() as u16).to_le_bytes());
        for p in &parent {
            out.extend_from_slice(&p.to_le_bytes()[..3]);
        }
        (out, Sections { guid_table, lookup })
    }

    fn chunk(id: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(id);
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        if payload.len() % 2 == 1 {
            out.push(0);
        }
        out
    }

    /// Wrap an STDT in the specimen's container shape: RIFF
    /// `FEV ` with an FMT chunk and the STDT inside
    /// LIST/PROJ.
    fn wrap_riff(stdt: &[u8]) -> Vec<u8> {
        let mut proj: Vec<u8> = Vec::new();
        proj.extend_from_slice(b"PROJ");
        proj.extend_from_slice(&chunk(b"BNKI", &[0u8; 32]));
        proj.extend_from_slice(&chunk(b"STDT", stdt));
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(b"FEV ");
        body.extend_from_slice(&chunk(b"FMT ", &[142, 0, 0, 0, 140, 0, 0, 0]));
        body.extend_from_slice(&chunk(b"LIST", &proj));
        let mut out = Vec::new();
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    fn specimen_bank() -> Vec<u8> {
        let (stdt, _) = build_stdt(&specimen_nodes(), &specimen_guids());
        wrap_riff(&stdt)
    }

    fn decode(bytes: &[u8]) -> Result<StringsBank> {
        parse_stdt(find_stdt(bytes)?)
    }

    // ---------------- validation half ----------------

    #[test]
    fn validation_specimen_decodes_to_the_exact_table() {
        let bank = decode(&specimen_bank()).expect("specimen decodes");
        assert_eq!(bank.node_count, 9);
        assert_eq!(bank.fragment_count, 7);
        assert_eq!(bank.header_field, 8);
        let table: Vec<([i32; 4], &str)> = bank
            .entries
            .iter()
            .map(|e| (e.guid, e.path.as_str()))
            .collect();
        assert_eq!(
            table,
            vec![
                ([1, 2, 3, 4], "event:/A/One"),
                ([5, 6, 7, 8], "event:/A/Two"),
                ([9, 10, 11, 12], "event:/B"),
                ([13, 14, 15, 16], "bus:/"),
            ]
        );
        // GUID hex is the stored bytes in file order.
        assert_eq!(bank.entries[0].guid_hex, "01000000020000000300000004000000");
        assert_eq!(bank.entries[3].guid_index, 3);
    }

    #[test]
    fn validation_top_level_stdt_and_odd_chunks_walk() {
        // STDT at the top level, behind an odd-sized unknown
        // chunk whose pad byte the walker must account for.
        let (stdt, _) = build_stdt(&specimen_nodes(), &specimen_guids());
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(b"FEV ");
        body.extend_from_slice(&chunk(b"JUNK", &[1, 2, 3]));
        body.extend_from_slice(&chunk(b"STDT", &stdt));
        let mut file: Vec<u8> = Vec::new();
        file.extend_from_slice(b"RIFF");
        file.extend_from_slice(&(body.len() as u32).to_le_bytes());
        file.extend_from_slice(&body);
        let bank = decode(&file).expect("top-level STDT decodes");
        assert_eq!(bank.entries.len(), 4);
        assert_eq!(bank.entries[2].path, "event:/B");
    }

    #[test]
    fn validation_handler_serves_the_table_as_evidence() {
        let dir = scratch("handler");
        let target = write_temp(&dir, "x.strings.bank", &specimen_bank());
        let config = config_with_root(&dir);
        let args = json!({"target": target.display().to_string()});
        let evidence =
            decode_fmod_strings_bank(&Registry::default(), &config, &args).expect("handler run");
        assert_eq!(evidence["tool"], "decode_fmod_strings_bank");
        assert_eq!(evidence["coverage"]["total"], 4);
        let entries = evidence["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .find(|f| f["kind"] == "entries")
            .expect("entries finding");
        let rows = entries["facts"]["entries"].as_array().expect("rows");
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0]["path"], "event:/A/One");
        assert_eq!(rows[0]["guid"]["data1"], 1);
        assert_eq!(rows[3]["path"], "bus:/");
    }

    #[test]
    fn validation_deep_chain_and_shared_fragments() {
        // A longer radix chain with a fragment reused by two
        // parents ("/" appears under both) and a prefix path
        // beside its extension (bank:/X and bank:/X.strings).
        let nodes: Vec<(Option<&str>, u16, u8)> = vec![
            (None, 1, 1),             // 0 root -> 1
            (Some("bank:/"), 2, 1),   // 1 -> 2
            (Some("X"), 3, 2),        // 2 -> 3, 4
            (None, 0, 0),             // 3 leaf guid 0: bank:/X
            (Some(".strings"), 1, 0), // 4 leaf guid 1: bank:/X.strings
        ];
        let guids = vec![[7, 0, 0, 0], [8, 0, 0, 0]];
        let (stdt, _) = build_stdt(&nodes, &guids);
        let bank = decode(&wrap_riff(&stdt)).expect("bank decode");
        assert_eq!(bank.entries[0].path, "bank:/X");
        assert_eq!(bank.entries[1].path, "bank:/X.strings");
    }

    // ---------------- adversarial half ----------------

    fn expect_refusal(bytes: &[u8], needle: &str) {
        match decode(bytes) {
            Ok(bank) => panic!(
                "bank decoded ({} entries), want refusal {needle}",
                bank.entries.len()
            ),
            Err(error) => assert!(
                error.message.contains(needle),
                "refusal {:?} does not name {needle}",
                error.message
            ),
        }
    }

    #[test]
    fn adversarial_every_truncation_refuses() {
        let bank = specimen_bank();
        for len in 0..bank.len() {
            assert!(
                decode(&bank[..len]).is_err(),
                "truncation to {len} bytes must refuse"
            );
        }
    }

    #[test]
    fn adversarial_no_single_byte_flip_panics() {
        let (stdt, _) = build_stdt(&specimen_nodes(), &specimen_guids());
        for i in 0..stdt.len() {
            let mut mutated = stdt.clone();
            mutated[i] ^= 0xFF;
            let _ = parse_stdt(&mutated); // Ok or named Err; never a panic
        }
    }

    #[test]
    fn adversarial_bad_magic_refuses_by_name() {
        let mut bank = specimen_bank();
        bank[0] = b'X';
        expect_refusal(&bank, "not_a_riff_container");
        let mut bank = specimen_bank();
        bank[8] = b'X';
        expect_refusal(&bank, "not_an_fev_form");
    }

    #[test]
    fn adversarial_missing_stdt_refuses_by_name() {
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(b"FEV ");
        body.extend_from_slice(&chunk(b"FMT ", &[0u8; 8]));
        let mut file: Vec<u8> = Vec::new();
        file.extend_from_slice(b"RIFF");
        file.extend_from_slice(&(body.len() as u32).to_le_bytes());
        file.extend_from_slice(&body);
        expect_refusal(&file, "stdt_not_found");
    }

    #[test]
    fn adversarial_unsupported_version_refuses_by_name() {
        let (mut stdt, _) = build_stdt(&specimen_nodes(), &specimen_guids());
        stdt[0..4].copy_from_slice(&2u32.to_le_bytes());
        expect_refusal(&wrap_riff(&stdt), "unsupported_stdt_version:2");
    }

    #[test]
    fn adversarial_child_range_overrun_refuses_by_name() {
        let (mut stdt, _) = build_stdt(&specimen_nodes(), &specimen_guids());
        // Node 1's link word: tree starts at 8; record 1 at
        // 8 + 8; its child-count byte is the record's last.
        stdt[8 + 8 + 7] = 250;
        expect_refusal(&wrap_riff(&stdt), "stdt_child_range:node 1");
    }

    #[test]
    fn adversarial_guid_table_overrun_refuses_by_name() {
        let (stdt, sections) = build_stdt(&specimen_nodes(), &specimen_guids());
        let cut = &stdt[..sections.guid_table + 8];
        expect_refusal(&wrap_riff(cut), "stdt_truncated:guid_table");
    }

    #[test]
    fn adversarial_duplicate_guid_refuses_by_name() {
        let (mut stdt, sections) = build_stdt(&specimen_nodes(), &specimen_guids());
        let first: Vec<u8> = stdt[sections.guid_table..sections.guid_table + 16].to_vec();
        stdt[sections.guid_table + 16..sections.guid_table + 32].copy_from_slice(&first);
        expect_refusal(&wrap_riff(&stdt), "stdt_duplicate_guid");
    }

    #[test]
    fn adversarial_duplicate_guid_index_refuses_by_name() {
        let (mut stdt, _) = build_stdt(&specimen_nodes(), &specimen_guids());
        // Node 7's link X (its GUID index) at 8 + 7*8 + 4.
        stdt[8 + 60..8 + 62].copy_from_slice(&0u16.to_le_bytes());
        expect_refusal(&wrap_riff(&stdt), "stdt_guid_index");
    }

    #[test]
    fn adversarial_fragment_offset_off_start_refuses_by_name() {
        let (mut stdt, _) = build_stdt(&specimen_nodes(), &specimen_guids());
        // Node 3's fragment ("A", blob offset 10) at 8 + 3*8;
        // 11 is the fragment's NUL, not a fragment start.
        stdt[8 + 24..8 + 26].copy_from_slice(&11u16.to_le_bytes());
        expect_refusal(&wrap_riff(&stdt), "stdt_fragment_offset:node 3");
    }

    #[test]
    fn adversarial_first_char_mismatch_refuses_by_name() {
        let (mut stdt, _) = build_stdt(&specimen_nodes(), &specimen_guids());
        // Node 1's recorded first character at 8 + 8 + 3.
        stdt[8 + 8 + 3] = b'x';
        expect_refusal(&wrap_riff(&stdt), "stdt_fragment_first_char:node 1");
    }

    #[test]
    fn adversarial_lookup_map_disagreement_refuses_by_name() {
        let (mut stdt, sections) = build_stdt(&specimen_nodes(), &specimen_guids());
        // GUID 0's node in the lookup map: lookup + count(2).
        stdt[sections.lookup + 2] = 7;
        expect_refusal(&wrap_riff(&stdt), "stdt_lookup_guid_map:guid 0");
        let (mut stdt, sections) = build_stdt(&specimen_nodes(), &specimen_guids());
        // Node 1's parent in the lookup parent map: after
        // the guid count + map and the node count.
        let parent_map = sections.lookup + 2 + 4 * 3 + 2;
        stdt[parent_map + 3] = 9;
        expect_refusal(&wrap_riff(&stdt), "stdt_lookup_parent_map:node 1");
    }

    #[test]
    fn adversarial_trailing_stdt_bytes_refuse_by_name() {
        let (mut stdt, _) = build_stdt(&specimen_nodes(), &specimen_guids());
        stdt.extend_from_slice(&[0u8; 3]);
        expect_refusal(&wrap_riff(&stdt), "stdt_trailing_bytes:3");
    }

    #[test]
    fn adversarial_detached_child_cycle_refuses_by_name() {
        // Nodes 1 and 2 claim each other; node 3 hangs off
        // the root. Tiling passes (every node claimed once)
        // but the cycle is unreachable from the root.
        let nodes: Vec<(Option<&str>, u16, u8)> = vec![
            (None, 3, 1),      // 0 root -> 3
            (Some("a"), 2, 1), // 1 -> 2
            (Some("b"), 1, 1), // 2 -> 1
            (Some("c"), 0, 0), // 3 leaf, guid 0
        ];
        let guids = vec![[1, 1, 1, 1]];
        let (stdt, _) = build_stdt(&nodes, &guids);
        expect_refusal(&wrap_riff(&stdt), "stdt_unreachable_node");
    }
}
