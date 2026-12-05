//! Tauri embedded-asset census.
//!
//! A Tauri v2 desktop binary embeds its web frontend in the
//! ELF itself: an asset table in `.data.rel.ro` holds
//! 32-byte records of (key pointer, key length, value
//! pointer, value length). Key pointers and value pointers
//! are stored as zero and materialised at load time by
//! R_X86_64_RELATIVE relocations in `.rela.dyn`, whose
//! addends carry the real virtual addresses; keys are
//! `/`-rooted paths in `.rodata`, and every value is a
//! brotli stream. The census walks that table, decodes
//! each value in memory, and reports the asset manifest
//! (path, stored/decoded sizes, SHA-256 of the decoded
//! bytes). Nothing is written to disk: this is a census,
//! not an extractor.
//!
//! Fail-closed by name: a non-ELF target, a binary with
//! no `.rodata` / `.data.rel.ro` / `.rela.dyn` sections,
//! or a table scan that yields zero valid records are
//! all refusals, never empty successes.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::Read as IoRead;
use std::path::Path;

use fathom_core::config::Config;
use fathom_core::error::{ErrorCode, FathomError};
use fathom_core::evidence::{Confidence, Evidence, Finding, subject_for_file_with_bound};
use fathom_core::limits::ARCHIVE_TARGET_BYTES_MAX;
use fathom_core::paths;
use fathom_core::proof;
use fathom_core::registry::{Registry, require_str};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

type Result<T> = std::result::Result<T, FathomError>;

/// Read bound for one target binary (the census loads it whole).
const TAURI_ELF_BYTES_MAX: u64 = 1_073_741_824;
/// A stored (brotli) asset value longer than this is not a record.
const VALUE_STORED_MAX: u64 = 134_217_728;
/// Decoded-size cap per asset (fail-closed against zip-bomb records).
const VALUE_DECODED_MAX: usize = 536_870_912;
/// Asset keys are short `/`-rooted paths.
const KEY_LEN_MAX: u64 = 512;
/// R_X86_64_RELATIVE.
const R_RELATIVE: u64 = 8;

fn mismatch(message: String) -> FathomError {
    FathomError::new(ErrorCode::ArtifactIntegrityMismatch, message)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset + 8)?;
    let mut buf = [0u8; 8];
    buf.copy_from_slice(slice);
    Some(u64::from_le_bytes(buf))
}

/// One PT_LOAD segment: virtual-address to file-offset mapping.
struct LoadSeg {
    vaddr: u64,
    offset: u64,
    filesz: u64,
}

impl LoadSeg {
    fn file_offset(&self, vaddr: u64) -> Option<usize> {
        if vaddr >= self.vaddr && vaddr < self.vaddr + self.filesz {
            usize::try_from(self.offset + (vaddr - self.vaddr)).ok()
        } else {
            None
        }
    }
}

struct Section {
    addr: u64,
    offset: usize,
    size: usize,
}

/// Bounded brotli decode; `None` on any stream error or cap breach.
fn brotli_decode(stored: &[u8], cap: usize) -> Option<Vec<u8>> {
    let mut reader = brotli::reader::Decompressor::new(stored, 8192);
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() + n > cap {
                    return None;
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(_) => return None,
        }
    }
    Some(out)
}

/// The census core: ELF bytes in, manifest facts out.
fn tauri_asset_facts(bytes: &[u8]) -> Result<Value> {
    let elf = goblin::elf::Elf::parse(bytes)
        .map_err(|error| mismatch(format!("not an ELF binary: {error}")))?;
    let mut loads: Vec<LoadSeg> = Vec::new();
    for phdr in &elf.program_headers {
        if phdr.p_type == goblin::elf::program_header::PT_LOAD {
            loads.push(LoadSeg {
                vaddr: phdr.p_vaddr,
                offset: phdr.p_offset,
                filesz: phdr.p_filesz,
            });
        }
    }
    if loads.is_empty() {
        return Err(mismatch("ELF binary has no PT_LOAD segments".into()));
    }
    let vaddr_to_offset =
        |vaddr: u64| -> Option<usize> { loads.iter().find_map(|seg| seg.file_offset(vaddr)) };
    let mut sections: HashMap<String, Section> = HashMap::new();
    for header in &elf.section_headers {
        if let Some(name) = elf.shdr_strtab.get_at(header.sh_name) {
            sections.insert(
                name.to_string(),
                Section {
                    addr: header.sh_addr,
                    offset: usize::try_from(header.sh_offset).unwrap_or(0),
                    size: usize::try_from(header.sh_size).unwrap_or(0),
                },
            );
        }
    }
    let rodata = sections.get(".rodata").ok_or_else(|| {
        mismatch("ELF binary has no .rodata section (no Tauri asset table)".into())
    })?;
    let table = sections.get(".data.rel.ro").ok_or_else(|| {
        mismatch("ELF binary has no .data.rel.ro section (no Tauri asset table)".into())
    })?;
    let rela = sections.get(".rela.dyn").ok_or_else(|| {
        mismatch("ELF binary has no .rela.dyn section (no Tauri asset table)".into())
    })?;
    // R_X86_64_RELATIVE addends by slot virtual address.
    let mut relocs: HashMap<u64, u64> = HashMap::new();
    let rela_end = rela.offset.saturating_add(rela.size).min(bytes.len());
    let mut off = rela.offset;
    while off + 24 <= rela_end {
        let r_offset = read_u64(bytes, off).unwrap_or(0);
        let r_info = read_u64(bytes, off + 8).unwrap_or(0);
        let r_addend = read_u64(bytes, off + 16).unwrap_or(0);
        if r_info & 0xffff_ffff == R_RELATIVE {
            relocs.insert(r_offset, r_addend);
        }
        off += 24;
    }
    let resolve = |slot_vaddr: u64, stored: u64| -> u64 {
        relocs.get(&slot_vaddr).copied().unwrap_or(stored)
    };
    let rodata_range = rodata.offset..rodata.offset.saturating_add(rodata.size);
    let mut assets: BTreeMap<String, Value> = BTreeMap::new();
    let mut duplicates_skipped: u64 = 0;
    let table_end = table.offset.saturating_add(table.size).min(bytes.len());
    let mut off = table.offset;
    while off + 32 <= table_end {
        let slot = |i: usize| table.addr + (off - table.offset + i * 8) as u64;
        let found = (|| -> Option<(String, Vec<u8>, u64)> {
            let key_ptr = resolve(slot(0), read_u64(bytes, off)?);
            let key_len = read_u64(bytes, off + 8)?;
            let val_ptr = resolve(slot(2), read_u64(bytes, off + 16)?);
            let val_len = read_u64(bytes, off + 24)?;
            if !(2..=KEY_LEN_MAX).contains(&key_len) || val_len == 0 || val_len > VALUE_STORED_MAX {
                return None;
            }
            let key_off = vaddr_to_offset(key_ptr)?;
            let key_end = key_off.checked_add(usize::try_from(key_len).ok()?)?;
            if !rodata_range.contains(&key_off) || key_end > rodata_range.end {
                return None;
            }
            let key_bytes = bytes.get(key_off..key_end)?;
            if key_bytes.first() != Some(&b'/') {
                return None;
            }
            let key = std::str::from_utf8(key_bytes).ok()?;
            if key.chars().any(|c| c < ' ' || c == '\u{7f}') {
                return None;
            }
            let val_off = vaddr_to_offset(val_ptr)?;
            let val_end = val_off.checked_add(usize::try_from(val_len).ok()?)?;
            let stored = bytes.get(val_off..val_end)?;
            let decoded = brotli_decode(stored, VALUE_DECODED_MAX)?;
            Some((key.to_string(), decoded, val_len))
        })();
        if let Some((key, decoded, stored_len)) = found {
            if assets.contains_key(&key) {
                duplicates_skipped += 1;
            } else {
                let mut hasher = Sha256::new();
                hasher.update(&decoded);
                let digest = hasher.finalize();
                assets.insert(
                    key.clone(),
                    json!({
                        "path": key,
                        "stored_bytes": stored_len,
                        "bytes": decoded.len(),
                        "encoding": "brotli",
                        "sha256": hex(&digest),
                    }),
                );
            }
        }
        off += 8;
    }
    if assets.is_empty() {
        return Err(mismatch(
            "no Tauri embedded-asset records found in .data.rel.ro".into(),
        ));
    }
    let mut total_stored: u64 = 0;
    let mut total_decoded: u64 = 0;
    let mut by_extension: BTreeMap<String, u64> = BTreeMap::new();
    for asset in assets.values() {
        total_stored += asset["stored_bytes"].as_u64().unwrap_or(0);
        total_decoded += asset["bytes"].as_u64().unwrap_or(0);
        let path = asset["path"].as_str().unwrap_or("");
        let ext = path.rsplit('.').next().unwrap_or("").to_lowercase();
        *by_extension.entry(ext).or_insert(0) += 1;
    }
    let asset_list: Vec<Value> = assets.into_values().collect();
    Ok(json!({
        "format": "tauri-embedded-assets",
        "asset_count": asset_list.len(),
        "duplicates_skipped": duplicates_skipped,
        "total_stored_bytes": total_stored,
        "total_decoded_bytes": total_decoded,
        "by_extension": by_extension,
        "assets": asset_list,
    }))
}

pub fn census_tauri_assets(_registry: &Registry, config: &Config, args: &Value) -> Result<Value> {
    let path = paths::validate_target(config, Path::new(require_str(args, "target")?))?;
    let subject = subject_for_file_with_bound(&path, ARCHIVE_TARGET_BYTES_MAX)?;
    let sha256 = subject.sha256.clone();
    let file_len = subject.size_bytes;
    if file_len > TAURI_ELF_BYTES_MAX {
        return Err(FathomError::new(
            ErrorCode::ResourceConstraint,
            "binary exceeds the Tauri census read bound",
        ));
    }
    let mut evidence = Evidence::new("census_tauri_assets", "game");
    evidence.subject = Some(subject);
    let mut file =
        File::open(&path).map_err(|error| mismatch(format!("cannot open binary: {error}")))?;
    let mut bytes = Vec::with_capacity(file_len as usize);
    file.read_to_end(&mut bytes)
        .map_err(|error| mismatch(format!("cannot read binary: {error}")))?;
    let mut facts = tauri_asset_facts(&bytes)?;
    facts["target_sha256"] = json!(sha256);
    let retained = json!({
        "asset_count": facts["asset_count"],
        "total_decoded_bytes": facts["total_decoded_bytes"],
    });
    let (digest, retention_note) =
        match proof::retain_export(config, &sha256, "tauri_assets_census", &retained) {
            Ok(digest) => (Some(digest), None),
            Err(error) => (None, Some(error.message)),
        };
    facts["export_digest"] = json!(digest);
    evidence.add_finding(Finding::new("tauri_assets", Confidence::Observed, facts));
    if let Some(note) = retention_note {
        evidence.add_unknown(
            "retention",
            format!(
                "census retention failed ({note}); the census facts stand, but no proof can bind this run"
            ),
        );
    }
    Ok(evidence.to_value())
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x1_0000;
    const RODATA_OFF: usize = 0x100;
    const TABLE_OFF: usize = 0x200;
    const RELA_OFF: usize = 0x300;
    const SHSTR_OFF: usize = 0x400;
    const SHOFF: usize = 0x500;
    const TOTAL: usize = SHOFF + 5 * 64;

    fn put_u16(b: &mut [u8], off: usize, v: u16) {
        b[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put_u64(b: &mut [u8], off: usize, v: u64) {
        b[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn brotli_compress(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let params = brotli::enc::BrotliEncoderParams::default();
        brotli::BrotliCompress(&mut std::io::Cursor::new(data), &mut out, &params).unwrap();
        out
    }

    /// Minimal ELF64 (x86-64, one PT_LOAD, identity-plus-BASE
    /// mapping) carrying a one-record Tauri asset table.
    fn build_elf(key: &[u8], payload: &[u8]) -> Vec<u8> {
        let compressed = brotli_compress(payload);
        let mut b = vec![0u8; TOTAL];
        // ELF header.
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2; // 64-bit
        b[5] = 1; // little-endian
        b[6] = 1; // version
        put_u16(&mut b, 16, 3); // ET_DYN
        put_u16(&mut b, 18, 62); // EM_X86_64
        put_u32(&mut b, 20, 1);
        put_u64(&mut b, 32, 0x40); // e_phoff
        put_u64(&mut b, 40, SHOFF as u64); // e_shoff
        put_u16(&mut b, 52, 64);
        put_u16(&mut b, 54, 56);
        put_u16(&mut b, 56, 1); // e_phnum
        put_u16(&mut b, 58, 64);
        put_u16(&mut b, 60, 5); // e_shnum
        put_u16(&mut b, 62, 4); // e_shstrndx
        // Program header: one PT_LOAD over the whole file.
        put_u32(&mut b, 0x40, 1);
        put_u32(&mut b, 0x44, 5);
        put_u64(&mut b, 0x48, 0);
        put_u64(&mut b, 0x50, BASE);
        put_u64(&mut b, 0x58, BASE);
        put_u64(&mut b, 0x60, TOTAL as u64);
        put_u64(&mut b, 0x68, TOTAL as u64);
        put_u64(&mut b, 0x70, 0x1000);
        // .rodata: key at +0, compressed value at +0x20.
        b[RODATA_OFF..RODATA_OFF + key.len()].copy_from_slice(key);
        let val_off = RODATA_OFF + 0x20;
        b[val_off..val_off + compressed.len()].copy_from_slice(&compressed);
        // .data.rel.ro: one record (ptrs stored zero; relocations carry them).
        put_u64(&mut b, TABLE_OFF + 8, key.len() as u64);
        put_u64(&mut b, TABLE_OFF + 24, compressed.len() as u64);
        // .rela.dyn: RELATIVE relocations for slot 0 and slot 2.
        put_u64(&mut b, RELA_OFF, BASE + TABLE_OFF as u64);
        put_u64(&mut b, RELA_OFF + 8, R_RELATIVE);
        put_u64(&mut b, RELA_OFF + 16, BASE + RODATA_OFF as u64);
        put_u64(&mut b, RELA_OFF + 24, BASE + (TABLE_OFF + 16) as u64);
        put_u64(&mut b, RELA_OFF + 32, R_RELATIVE);
        put_u64(&mut b, RELA_OFF + 40, BASE + val_off as u64);
        // .shstrtab.
        let names = b"\0.rodata\0.data.rel.ro\0.rela.dyn\0.shstrtab\0";
        b[SHSTR_OFF..SHSTR_OFF + names.len()].copy_from_slice(names);
        // Section headers.
        let section = |b: &mut [u8],
                       idx: usize,
                       name: u32,
                       ty: u32,
                       flags: u64,
                       off: usize,
                       size: u64,
                       align: u64,
                       entsize: u64| {
            let base = SHOFF + idx * 64;
            put_u32(b, base, name);
            put_u32(b, base + 4, ty);
            put_u64(b, base + 8, flags);
            put_u64(b, base + 16, BASE + off as u64);
            put_u64(b, base + 24, off as u64);
            put_u64(b, base + 32, size);
            put_u64(b, base + 48, align);
            put_u64(b, base + 56, entsize);
        };
        section(&mut b, 1, 1, 1, 2, RODATA_OFF, 0x40, 1, 0); // .rodata
        section(&mut b, 2, 9, 1, 3, TABLE_OFF, 32, 8, 0); // .data.rel.ro
        section(&mut b, 3, 22, 4, 2, RELA_OFF, 48, 8, 24); // .rela.dyn
        section(&mut b, 4, 31, 3, 0, SHSTR_OFF, names.len() as u64, 1, 0); // .shstrtab
        b
    }

    #[test]
    fn census_reads_one_asset_record() {
        let payload = b"hello tauri census";
        let elf = build_elf(b"/test.txt", payload);
        let facts = tauri_asset_facts(&elf).expect("census should succeed");
        assert_eq!(facts["asset_count"], json!(1));
        assert_eq!(facts["duplicates_skipped"], json!(0));
        let asset = &facts["assets"][0];
        assert_eq!(asset["path"], json!("/test.txt"));
        assert_eq!(asset["bytes"], json!(payload.len()));
        assert_eq!(asset["encoding"], json!("brotli"));
        let mut hasher = Sha256::new();
        hasher.update(payload);
        assert_eq!(asset["sha256"], json!(hex(&hasher.finalize())));
        assert_eq!(facts["total_decoded_bytes"], json!(payload.len()),);
    }

    #[test]
    fn census_refuses_non_elf() {
        let err = tauri_asset_facts(b"definitely not an elf binary").unwrap_err();
        assert!(
            err.message.contains("not an ELF"),
            "unexpected refusal: {}",
            err.message
        );
    }

    #[test]
    fn census_refuses_when_no_records_match() {
        // Key does not start with '/', so the scan finds nothing
        // and must refuse by name rather than report zero assets.
        let elf = build_elf(b"xtest.txt", b"payload");
        let err = tauri_asset_facts(&elf).unwrap_err();
        assert!(
            err.message.contains("no Tauri embedded-asset records"),
            "unexpected refusal: {}",
            err.message
        );
    }
}
