//! Wwise AKPK package census (`census_akpk_container`).
//!
//! AKPK is the Audiokinetic Wwise package format: a
//! `.pck` file holding sound banks (`.bnk`) and streamed
//! media (`.wem`) for a Wwise project. It shares nothing
//! with the Godot PCK format but the extension — the two
//! are told apart by magic, never by name: AKPK files
//! start with the bytes `AKPK`, Godot packs with `GDPC`.
//! This module is the census reader for the AKPK side;
//! `inspect_godot_pck` remains the reader for the GDPC
//! side, and the game-tree census routes `.pck` files by
//! the magic it reads, not by extension.
//!
//! Layout (little-endian throughout), reverse-engineered
//! from the Zenless Zone Zero install of record (113
//! packages, 9,946,943,902 bytes) and cross-validated
//! there: every bank-table entry's id and size was checked
//! against the bank found at its computed offset, and the
//! table sizes reconcile with the stored header size as
//! `header_size == 24 + language + banks + wems +
//! (external - 4)` on all 113 files.
//!
//! - Header (28 bytes): magic `AKPK`, u32 header size,
//!   u32 version, then the byte sizes of the four tables
//!   (languages, banks, loose wems, external wems). Each
//!   table is a u32 count followed by its entries, and
//!   its declared size counts those bytes exactly.
//! - Language table: count, then count (string offset,
//!   language id) pairs — offsets are relative to the
//!   table start — then the UTF-16LE names.
//! - Bank and loose-wem tables: count, then 20-byte
//!   entries (u32 id, u32 alignment marker 16, u32 size,
//!   u32 reserved, u32 language id). The external-wem
//!   table's entries are 24 bytes (u32 id, u32 reserved,
//!   u32 alignment marker 16, u32 size, u32 reserved,
//!   u32 reserved).
//! - Data area: starts at the first 16-byte boundary at
//!   or after the end of the tables. Banks are stored
//!   back to back in table order, each padded to a
//!   16-byte boundary; loose and external wems follow the
//!   banks the same way. A bank is a sequence of chunks
//!   (four-byte tag, u32 size, body): `BKHD` (bank header,
//!   carrying the bank id), `DIDX` (the bank's embedded
//!   wem index: 12-byte entries of id, offset relative to
//!   the `DATA` body, size), `DATA` (the embedded wem
//!   bytes), `HIRC` (the object hierarchy: a u32 object
//!   count, then objects of a type byte, a u32 size and a
//!   u32 id; type 4 is an Event), and others (`STID`,
//!   `STMG`, `ENVS`, `PLAT`, `INIT`, ...) inventoried by
//!   tag and size.
//!
//! Census only: nothing is decoded, played, or extracted.
//! vgmstream is the estate's named decode oracle for a
//! later rung; this reader reports inventory metadata —
//! ids, sizes, offsets, section tags, bank counts and
//! HIRC event counts — and names every structure it could
//! not reconcile as a limitation instead of skipping it.

use std::collections::BTreeMap;
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::ARCHIVE_TARGET_BYTES_MAX;
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, FathomError>;

/// The four magic bytes of a Wwise AKPK package.
pub(crate) const AKPK_MAGIC: &[u8; 4] = b"AKPK";
/// The four magic bytes of a Godot PCK pack.
pub(crate) const GODOT_PCK_MAGIC: &[u8; 4] = b"GDPC";

fn mismatch(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
        .with_target("wwise akpk package")
}

fn unsupported(message: String) -> FathomError {
    FathomError::new(ErrorCode::UnsupportedTarget, message).with_target("wwise akpk package")
}

pub(crate) fn u32_le(bytes: &[u8], at: usize) -> Option<u32> {
    let slice = bytes.get(at..at + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

pub(crate) fn align16(value: usize) -> usize {
    (value + 15) & !15
}

/// The parsed AKPK header and table locations.
struct AkpkHeader {
    header_size: u32,
    version: u32,
    language_table_size: u32,
    banks_table_size: u32,
    wems_table_size: u32,
    external_table_size: u32,
    /// Whether the stored sizes reconcile with the
    /// header size under the layout equation.
    sizes_reconcile: bool,
    /// Absolute offset of the first stored file.
    data_start: usize,
}

/// One bank/loose-wem/external table entry.
#[derive(Clone, Copy)]
pub(crate) struct TableEntry {
    pub(crate) id: u32,
    pub(crate) size: u32,
    pub(crate) language_id: u32,
}

/// Parse one file table at `table_off`: a u32 count then
/// `entry_len`-byte entries whose id/size/language fields
/// sit at the given offsets. Returns the entries and a
/// limitation when the table does not reconcile with its
/// declared size or an entry's alignment marker is wrong.
pub(crate) fn parse_file_table(
    bytes: &[u8],
    table_off: usize,
    declared_size: u32,
    entry_len: usize,
    id_off: usize,
    size_off: usize,
    language_off: usize,
    marker_off: usize,
    table_name: &str,
    limitations: &mut Vec<String>,
) -> Vec<TableEntry> {
    let mut entries = Vec::new();
    if declared_size < 4 {
        if declared_size != 0 {
            limitations.push(format!(
                "{table_name} table size {declared_size} is too small for its count word"
            ));
        }
        return entries;
    }
    let Some(count) = u32_le(bytes, table_off) else {
        limitations.push(format!("{table_name} table count word is out of bounds"));
        return entries;
    };
    let expected = 4usize.saturating_add((count as usize).saturating_mul(entry_len));
    if expected != declared_size as usize {
        limitations.push(format!(
            "{table_name} table: count {count} at {entry_len} bytes per entry implies {expected} bytes, but the header declares {declared_size}"
        ));
        return entries;
    }
    for index in 0..count as usize {
        let at = table_off + 4 + index * entry_len;
        let (Some(id), Some(size), Some(language_id), Some(marker)) = (
            u32_le(bytes, at + id_off),
            u32_le(bytes, at + size_off),
            u32_le(bytes, at + language_off),
            u32_le(bytes, at + marker_off),
        ) else {
            limitations.push(format!("{table_name} table entry {index} is out of bounds"));
            break;
        };
        if marker != 16 {
            limitations.push(format!(
                "{table_name} table entry {index} (id {id}) carries alignment marker {marker}, not 16"
            ));
        }
        entries.push(TableEntry {
            id,
            size,
            language_id,
        });
    }
    entries
}

/// Parse the language table at `table_off`: count, then
/// count (offset, id) pairs, then UTF-16LE names at the
/// stated offsets (relative to the table start).
pub(crate) fn parse_languages(bytes: &[u8], table_off: usize, declared_size: u32) -> Vec<Value> {
    let mut languages = Vec::new();
    let Some(count) = u32_le(bytes, table_off) else {
        return languages;
    };
    if 4usize.saturating_add((count as usize).saturating_mul(8)) > declared_size as usize {
        return languages;
    }
    for index in 0..count as usize {
        let pair_at = table_off + 4 + index * 8;
        let (Some(name_off), Some(id)) = (u32_le(bytes, pair_at), u32_le(bytes, pair_at + 4))
        else {
            break;
        };
        let mut name = String::new();
        let mut at = table_off + name_off as usize;
        loop {
            let Some(unit) = bytes
                .get(at..at + 2)
                .map(|slice| u16::from_le_bytes([slice[0], slice[1]]))
            else {
                break;
            };
            if unit == 0 {
                break;
            }
            match char::from_u32(unit as u32) {
                Some(ch) => name.push(ch),
                None => break,
            }
            at += 2;
            if name.len() > 64 {
                break;
            }
        }
        languages.push(json!({"id": id, "name": name}));
    }
    languages
}

/// One parsed bank: its chunk inventory, embedded wem
/// index, and HIRC facts.
struct BankParse {
    chunks: Vec<Value>,
    section_counts: BTreeMap<String, usize>,
    embedded_wems: Vec<Value>,
    hirc_objects: u32,
    event_count: u32,
    bank_id_in_header: Option<u32>,
}

/// Walk one bank's chunks, bounded by the bank's table
/// size. Chunk bodies are inventoried, never decoded.
fn parse_bank(
    bytes: &[u8],
    bank_offset: usize,
    bank_size: usize,
    bank_index: usize,
    limitations: &mut Vec<String>,
) -> BankParse {
    let mut parse = BankParse {
        chunks: Vec::new(),
        section_counts: BTreeMap::new(),
        embedded_wems: Vec::new(),
        hirc_objects: 0,
        event_count: 0,
        bank_id_in_header: None,
    };
    let bank_end = bank_offset + bank_size;
    let mut data_body: Option<usize> = None;
    let mut didx_entries: Vec<(u32, u32, u32)> = Vec::new();
    let mut pos = bank_offset;
    while pos + 8 <= bank_end && pos + 8 <= bytes.len() {
        let tag_bytes = &bytes[pos..pos + 4];
        if !tag_bytes.iter().all(|byte| (32..127).contains(byte)) {
            limitations.push(format!(
                "bank {bank_index} at {bank_offset}: chunk walk stopped at {pos} on a non-tag word"
            ));
            break;
        }
        let tag = String::from_utf8_lossy(tag_bytes).into_owned();
        let Some(chunk_size) = u32_le(bytes, pos + 4) else {
            break;
        };
        let body = pos + 8;
        let chunk_total = 8usize.saturating_add(chunk_size as usize);
        if body.saturating_add(chunk_size as usize) > bank_end {
            limitations.push(format!(
                "bank {bank_index} at {bank_offset}: chunk {tag} at {pos} declares {chunk_size} bytes, past the bank's table size"
            ));
            break;
        }
        *parse.section_counts.entry(tag.clone()).or_default() += 1;
        parse.chunks.push(json!({
            "offset": pos,
            "size": chunk_size,
            "tag": tag,
        }));
        match tag.as_str() {
            "BKHD" => {
                if chunk_size >= 8 {
                    parse.bank_id_in_header = u32_le(bytes, body + 4);
                }
            }
            "DIDX" => {
                let entry_count = (chunk_size / 12) as usize;
                for index in 0..entry_count {
                    let at = body + index * 12;
                    if let (Some(id), Some(offset), Some(size)) = (
                        u32_le(bytes, at),
                        u32_le(bytes, at + 4),
                        u32_le(bytes, at + 8),
                    ) {
                        didx_entries.push((id, offset, size));
                    }
                }
            }
            "DATA" => {
                data_body = Some(body);
            }
            "HIRC" => {
                if let Some(object_count) = u32_le(bytes, body) {
                    parse.hirc_objects = object_count;
                    let hirc_end = body + chunk_size as usize;
                    let mut object_at = body + 4;
                    for _ in 0..object_count {
                        let Some(object_type) = bytes.get(object_at).copied() else {
                            break;
                        };
                        let Some(object_size) = u32_le(bytes, object_at + 1) else {
                            break;
                        };
                        if object_type == 4 {
                            parse.event_count += 1;
                        }
                        object_at += 1 + 4 + object_size as usize;
                        if object_at > hirc_end {
                            limitations.push(format!(
                                "bank {bank_index} at {bank_offset}: HIRC object walk overran the HIRC chunk"
                            ));
                            break;
                        }
                    }
                }
            }
            _ => {}
        }
        pos += chunk_total;
    }
    for (id, offset, size) in didx_entries {
        parse.embedded_wems.push(json!({
            "bank_index": bank_index,
            "id": id,
            "offset": data_body.map(|base| base + offset as usize),
            "offset_in_bank_data": offset,
            "size": size,
        }));
    }
    parse
}

/// Census one Wwise AKPK package: header, tables, bank
/// inventory with section/DIDX/HIRC facts, and the loose
/// and external wem inventory. Census only.
pub fn census_akpk_container(
    _registry: &Registry,
    config: &Config,
    args: &Value,
) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, ARCHIVE_TARGET_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let bytes = std::fs::read(&path).map_err(|error| {
        FathomError::new(
            ErrorCode::TargetUnavailable,
            format!("cannot read target: {error}"),
        )
    })?;
    if bytes.len() < 28 {
        return Err(mismatch(format!(
            "file is {} bytes; an AKPK package header alone is 28",
            bytes.len()
        )));
    }
    if &bytes[0..4] != AKPK_MAGIC {
        let found = String::from_utf8_lossy(&bytes[0..4]).into_owned();
        return Err(unsupported(format!(
            "not a Wwise AKPK package: magic is {found:?}, not \"AKPK\" (a \"GDPC\" file is a Godot PCK pack — census it with inspect_godot_pck)"
        )));
    }
    let header = {
        let header_size = u32_le(&bytes, 4).unwrap_or(0);
        let version = u32_le(&bytes, 8).unwrap_or(0);
        let language_table_size = u32_le(&bytes, 12).unwrap_or(0);
        let banks_table_size = u32_le(&bytes, 16).unwrap_or(0);
        let wems_table_size = u32_le(&bytes, 20).unwrap_or(0);
        let external_table_size = u32_le(&bytes, 24).unwrap_or(0);
        let sizes_reconcile = header_size as usize
            == 24usize
                .saturating_add(language_table_size as usize)
                .saturating_add(banks_table_size as usize)
                .saturating_add(wems_table_size as usize)
                .saturating_add((external_table_size as usize).saturating_sub(4));
        let tables_end = 28usize
            .saturating_add(language_table_size as usize)
            .saturating_add(banks_table_size as usize)
            .saturating_add(wems_table_size as usize)
            .saturating_add(external_table_size as usize);
        AkpkHeader {
            header_size,
            version,
            language_table_size,
            banks_table_size,
            wems_table_size,
            external_table_size,
            sizes_reconcile,
            data_start: align16(tables_end),
        }
    };
    let mut limitations: Vec<String> = Vec::new();
    if !header.sizes_reconcile {
        limitations.push(format!(
            "header size {} does not reconcile with the table sizes ({} + {} + {} + ({} - 4) + 24)",
            header.header_size,
            header.language_table_size,
            header.banks_table_size,
            header.wems_table_size,
            header.external_table_size
        ));
    }
    if header.version != 1 {
        limitations.push(format!(
            "AKPK version {} is not the version 1 layout this reader was built against",
            header.version
        ));
    }
    let languages_off = 28usize;
    let banks_off = languages_off + header.language_table_size as usize;
    let wems_off = banks_off + header.banks_table_size as usize;
    let external_off = wems_off + header.wems_table_size as usize;
    let languages = parse_languages(&bytes, languages_off, header.language_table_size);
    let bank_entries = parse_file_table(
        &bytes,
        banks_off,
        header.banks_table_size,
        20,
        0,
        8,
        16,
        4,
        "banks",
        &mut limitations,
    );
    let wem_entries = parse_file_table(
        &bytes,
        wems_off,
        header.wems_table_size,
        20,
        0,
        8,
        16,
        4,
        "wems",
        &mut limitations,
    );
    let external_entries = parse_file_table(
        &bytes,
        external_off,
        header.external_table_size,
        24,
        0,
        12,
        20,
        8,
        "external wems",
        &mut limitations,
    );

    // Stored files are laid out in table order from the
    // data start, each padded to a 16-byte boundary:
    // banks first, then loose wems, then external wems.
    let mut bank_rows: Vec<Value> = Vec::new();
    let mut embedded_wem_rows: Vec<Value> = Vec::new();
    let mut section_totals: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_events = 0u64;
    let mut total_hirc_objects = 0u64;
    let mut bank_id_mismatches = 0usize;
    let mut cursor = header.data_start;
    for (index, entry) in bank_entries.iter().enumerate() {
        let offset = cursor;
        cursor = align16(cursor.saturating_add(entry.size as usize));
        if offset + entry.size as usize > bytes.len() {
            limitations.push(format!(
                "bank {index} (id {}) at {offset} declares {} bytes, past the end of the file",
                entry.id, entry.size
            ));
            continue;
        }
        let parse = parse_bank(&bytes, offset, entry.size as usize, index, &mut limitations);
        if parse.bank_id_in_header != Some(entry.id) {
            bank_id_mismatches += 1;
            limitations.push(format!(
                "bank {index}: table id {} does not match the BKHD bank id {:?}",
                entry.id, parse.bank_id_in_header
            ));
        }
        for (tag, count) in &parse.section_counts {
            *section_totals.entry(tag.clone()).or_default() += count;
        }
        total_events += parse.event_count as u64;
        total_hirc_objects += parse.hirc_objects as u64;
        embedded_wem_rows.extend(parse.embedded_wems.iter().cloned());
        bank_rows.push(json!({
            "bank_id": entry.id,
            "bank_index": index,
            "chunks": parse.chunks,
            "embedded_wem_count": parse.embedded_wems.len(),
            "event_count": parse.event_count,
            "hirc_object_count": parse.hirc_objects,
            "language_id": entry.language_id,
            "offset": offset,
            "size": entry.size,
        }));
    }
    if bank_id_mismatches > 0 {
        limitations.push(format!(
            "{bank_id_mismatches} bank(s) whose BKHD id disagrees with the bank table"
        ));
    }
    let mut loose_wem_rows: Vec<Value> = Vec::new();
    let mut riff_verified = 0usize;
    let loose_total = wem_entries.len() + external_entries.len();
    for (index, entry) in wem_entries.iter().chain(external_entries.iter()).enumerate() {
        let offset = cursor;
        cursor = align16(cursor.saturating_add(entry.size as usize));
        let is_riff = bytes.get(offset..offset + 4) == Some(b"RIFF".as_slice());
        if is_riff {
            riff_verified += 1;
        } else {
            limitations.push(format!(
                "loose wem {index} (id {}) at {offset} does not start with a RIFF header",
                entry.id
            ));
        }
        loose_wem_rows.push(json!({
            "id": entry.id,
            "language_id": entry.language_id,
            "offset": offset,
            "riff_verified": is_riff,
            "size": entry.size,
            "source_table": if index < wem_entries.len() { "wems" } else { "external" },
        }));
    }

    let mut evidence = Evidence::new("census_akpk_container", "wwise");
    evidence.subject = Some(subject);
    let document = json!({
        "akpk": {
            "bank_count": bank_rows.len(),
            "embedded_wem_count": embedded_wem_rows.len(),
            "event_count": total_events,
            "external_wem_count": external_entries.len(),
            "header_size": header.header_size,
            "hirc_object_count": total_hirc_objects,
            "languages": languages,
            "loose_wem_count": loose_total,
            "version": header.version,
        },
        "banks": bank_rows,
        "wems_embedded": embedded_wem_rows,
        "wems_loose": loose_wem_rows,
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "akpk_census", &document) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    let examined = (bank_rows.len() + loose_total + embedded_wem_rows.len()) as u64;
    evidence.coverage.examined = examined;
    evidence.coverage.total = examined;
    evidence.coverage.exhaustive = limitations.is_empty();
    for limitation in &limitations {
        evidence.add_unknown("akpk census", limitation.clone());
    }
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    evidence.add_finding(
        Finding::new(
            "akpk_census",
            Confidence::Observed,
            json!({
                "bank_count": bank_rows.len(),
                "bank_table_count": bank_entries.len(),
                "data_start": header.data_start,
                "embedded_wem_count": embedded_wem_rows.len(),
                "event_count": total_events,
                "export_digest": digest,
                "external_table_size": header.external_table_size,
                "external_wem_count": external_entries.len(),
                "format": "Wwise AKPK package (Audiokinetic Wwise .pck container of .bnk banks and .wem media)",
                "header_size": header.header_size,
                "header_sizes_reconcile": header.sizes_reconcile,
                "hirc_object_count": total_hirc_objects,
                "languages": languages,
                "loose_riff_verified": riff_verified,
                "loose_wem_count": loose_total,
                "section_totals": section_totals,
                "target_sha256": sha256,
                "version": header.version,
                "wem_table_count": wem_entries.len(),
            }),
        )
        .with_limitation(
            "census only: no audio is decoded and no payload is extracted; vgmstream is the named decode oracle for a later rung",
        ),
    );
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16le(text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for unit in text.encode_utf16().chain(std::iter::once(0)) {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }

    fn chunk(tag: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(tag);
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(body);
        out
    }

    /// A minimal AKPK package: one language ("sfx"), one
    /// bank (BKHD/DIDX/DATA/HIRC with one event), one
    /// loose wem.
    fn akpk_fixture() -> Vec<u8> {
        // Bank body.
        let mut bkhd = Vec::new();
        bkhd.extend_from_slice(&150u32.to_le_bytes());
        bkhd.extend_from_slice(&4242u32.to_le_bytes());
        bkhd.extend_from_slice(&[0u8; 20]);
        let mut didx = Vec::new();
        didx.extend_from_slice(&777u32.to_le_bytes());
        didx.extend_from_slice(&0u32.to_le_bytes());
        didx.extend_from_slice(&16u32.to_le_bytes());
        let data = vec![0x55u8; 16];
        let mut hirc = Vec::new();
        hirc.extend_from_slice(&1u32.to_le_bytes());
        hirc.push(4u8); // Event object.
        hirc.extend_from_slice(&8u32.to_le_bytes());
        hirc.extend_from_slice(&9001u32.to_le_bytes());
        hirc.extend_from_slice(&0u32.to_le_bytes());
        let mut bank = Vec::new();
        bank.extend_from_slice(&chunk(b"BKHD", &bkhd));
        bank.extend_from_slice(&chunk(b"DIDX", &didx));
        bank.extend_from_slice(&chunk(b"DATA", &data));
        bank.extend_from_slice(&chunk(b"HIRC", &hirc));
        // Loose wem: a 20-byte RIFF header stub.
        let mut wem = Vec::new();
        wem.extend_from_slice(b"RIFF");
        wem.extend_from_slice(&12u32.to_le_bytes());
        wem.extend_from_slice(b"WAVE");
        wem.extend_from_slice(&[0u8; 8]);
        // Tables.
        let mut language_table = Vec::new();
        language_table.extend_from_slice(&1u32.to_le_bytes());
        language_table.extend_from_slice(&12u32.to_le_bytes());
        language_table.extend_from_slice(&0u32.to_le_bytes());
        language_table.extend_from_slice(&utf16le("sfx"));
        let mut banks_table = Vec::new();
        banks_table.extend_from_slice(&1u32.to_le_bytes());
        banks_table.extend_from_slice(&4242u32.to_le_bytes());
        banks_table.extend_from_slice(&16u32.to_le_bytes());
        banks_table.extend_from_slice(&(bank.len() as u32).to_le_bytes());
        banks_table.extend_from_slice(&0u32.to_le_bytes());
        banks_table.extend_from_slice(&0u32.to_le_bytes());
        let mut wems_table = Vec::new();
        wems_table.extend_from_slice(&1u32.to_le_bytes());
        wems_table.extend_from_slice(&999u32.to_le_bytes());
        wems_table.extend_from_slice(&16u32.to_le_bytes());
        wems_table.extend_from_slice(&(wem.len() as u32).to_le_bytes());
        wems_table.extend_from_slice(&0u32.to_le_bytes());
        wems_table.extend_from_slice(&0u32.to_le_bytes());
        let external_table_size = 4u32;
        let header_size = 24
            + language_table.len() as u32
            + banks_table.len() as u32
            + wems_table.len() as u32
            + (external_table_size - 4);
        let mut out = Vec::new();
        out.extend_from_slice(b"AKPK");
        out.extend_from_slice(&header_size.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&(language_table.len() as u32).to_le_bytes());
        out.extend_from_slice(&(banks_table.len() as u32).to_le_bytes());
        out.extend_from_slice(&(wems_table.len() as u32).to_le_bytes());
        out.extend_from_slice(&external_table_size.to_le_bytes());
        out.extend_from_slice(&language_table);
        out.extend_from_slice(&banks_table);
        out.extend_from_slice(&wems_table);
        out.extend_from_slice(&0u32.to_le_bytes());
        while out.len() % 16 != 0 {
            out.push(0);
        }
        out.extend_from_slice(&bank);
        while out.len() % 16 != 0 {
            out.push(0);
        }
        out.extend_from_slice(&wem);
        out
    }

    #[test]
    fn fixture_header_reconciles_and_tables_parse() {
        let bytes = akpk_fixture();
        let mut limitations = Vec::new();
        let entries = parse_file_table(&bytes, 28 + 20, 24, 20, 0, 8, 16, 4, "banks", &mut limitations);
        assert!(limitations.is_empty(), "{limitations:?}");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, 4242);
        let languages = parse_languages(&bytes, 28, 20);
        assert_eq!(languages.len(), 1);
        assert_eq!(languages[0]["name"], "sfx");
    }

    #[test]
    fn fixture_bank_parse_counts_event_and_embedded_wem() {
        let bytes = akpk_fixture();
        // Bank starts at the data start: tables end at
        // 28 + 20 + 24 + 24 + 4 = 100, aligned to 112.
        let mut limitations = Vec::new();
        let bank_size = 36 + 20 + 24 + 25;
        let parse = parse_bank(&bytes, 112, bank_size, 0, &mut limitations);
        assert!(limitations.is_empty(), "{limitations:?}");
        assert_eq!(parse.bank_id_in_header, Some(4242));
        assert_eq!(parse.event_count, 1);
        assert_eq!(parse.hirc_objects, 1);
        assert_eq!(parse.embedded_wems.len(), 1);
        assert_eq!(parse.embedded_wems[0]["id"], 777);
    }
}
